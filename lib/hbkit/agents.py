"""The coding-agent sessions on this box (Claude Code, Codex, agy): who runs them, where, what each is
doing, and how hb could tell it something, such as that a reboot is coming.

Finding them is root's part, and reads only /proc. Looking closer means the users' own files,
sockets and programs: that happens in hbkit.agentlook, once for each user, in a process that has
become that user, with a bare environment and limits on time and on what it may answer. What comes
back is checked and cleaned here: a user can be wrong about their own sessions, never about
another's.

A session is an agent's process, or a thread loaded in a user's Codex background service (a plain
`codex` runs its sessions there; its window in the terminal isn't a second one). An agent started
by another agent is that one's job, not a session, unless a terminal multiplexer is between them.
One inside a container isn't looked at: its files and terminal are the container's.
"""
import json
import os
import pwd
import re
import sys
from concurrent import futures

from . import agentlook

LOOK_SECONDS = 60           # one user's sessions
TELL_SECONDS = 110          # and telling them something
LOOK_MAX = 4 << 20
ARGV_MAX = 16 << 10         # of an agent's command line; of any other process's only its first words
MEMORY_MAX = 64 << 20       # about what hb keeps of /proc, a kilobyte for each process and its words
AGENTS_MAX = 200            # one user's processes looked at: more is no ordinary use
STATES = ("working", "waiting", "idle", "unknown")
# long-lived parts of the agents themselves, by their first words: no sessions
HELPERS = {"claude": {"daemon", "mcp", "bg-pty-host", "remote-control"},
           "codex": {"app-server", "mcp-server", "exec-server", "remote-control", "sandbox"},
           "agy": {"server", "acp", "mic-serve", "remote-control", "mcp"}}
# Codex may have settings before its subcommand, each with its value in the next word
CODEX_SETTINGS = {"-c", "--config", "--enable", "--disable", "-p", "--profile"}
# run as the user: this file's neighbour, its text handed over (the user may not read hb's folder)
with open(agentlook.__file__) as _f:            # once: an update may replace it while hb waits
    SOURCE = _f.read()
BOOT = ("import json, sys; job = json.load(sys.stdin); ns = {'__name__': 'agentlook'}; "
        "exec(compile(job['source'], 'agentlook.py', 'exec'), ns); ns['child'](job)")


def tty_name(nr):
    """/dev's name for a terminal number from /proc/PID/stat, "" for none."""
    major, minor = (nr >> 8) & 0xfff, (nr & 0xff) | ((nr >> 12) & 0xfff00)
    if 136 <= major <= 143:
        return f"/dev/pts/{(major - 136) * 256 + minor}"
    return f"/dev/tty{minor}" if major == 4 and minor < 64 else f"/dev/ttyS{minor - 64}" if major == 4 else ""


def process(pid):
    """One process from /proc as a dict, or None when it is gone (or a zombie). agent says which agent
    it is, if any, and mux which terminal multiplexer's server. Of any other process only the first
    words of its command line are kept: root reads all of them."""
    d = os.path.join(agentlook.proc(), str(pid))
    try:
        with open(os.path.join(d, "stat"), errors="replace") as f:
            text = f.read()
        comm, rest = text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2:].split()
        with open(os.path.join(d, "status"), errors="replace") as f:
            uid = next(int(line.split()[1]) for line in f if line.startswith("Uid:"))
        with open(os.path.join(d, "cmdline"), "rb") as f:
            argv = [a.decode(errors="replace") for a in f.read(ARGV_MAX).split(b"\0")]
        p = {"pid": int(pid), "comm": comm, "state": rest[0], "ppid": int(rest[1]), "pgrp": int(rest[2]),
             "leader": int(rest[3]), "tty": tty_name(int(rest[4])), "tpgid": int(rest[5]), "start": int(rest[19]), "uid": uid,
             "argv": argv[:-1] if argv and argv[-1] == "" else argv}
    except (OSError, ValueError, IndexError, StopIteration):
        return None
    for name in ("exe", "cwd"):
        try:
            p[name] = os.readlink(os.path.join(d, name))
        except OSError:
            p[name] = ""
    p["agent"], p["mux"] = kind(p), agentlook.multiplexer(p)
    if not p["agent"]:
        p["argv"] = [a[:200] for a in p["argv"][:3]]
    return None if p["state"] in "ZXx" else p


class TooMuch(Exception):
    """More in /proc than hb reads: who is on this box can't be told."""


def processes():
    """{pid: process} of the whole box. Any user can start processes by the thousand, with long command
    lines: past MEMORY_MAX it is TooMuch, never a part of them taken for all."""
    table, kept = {}, 0
    for n in os.listdir(agentlook.proc()):
        p = process(n) if n.isdigit() else None
        if p:
            table[p["pid"]] = p
            kept += 1024 + sum(64 + len(a) for a in (*p["argv"], p["exe"], p["cwd"]))     # an empty word takes room too
            if kept > MEMORY_MAX:
                raise TooMuch("too many processes, or too long command lines, to look at them all")
    return table


def kind(p):
    """Which agent a process is, or None. By its name; Claude's own file is named by its version, so a
    copy of it started by that path shows in exe."""
    name = agentlook.base(p)
    if "claude" in (p["comm"], name) or re.search(r"/claude/versions/[^/]+$", p["exe"]):
        return "claude"
    if p["comm"] == "codex" or re.match(r"codex-(x86_64|aarch64)", p["comm"]):
        return "codex"
    return "agy" if p["comm"] == "agy" else None


def helper(p, k):
    """Whether it is one of the agent's own long-lived parts: its subcommand says so, the first word of
    its command line. Further on, the same word may be a prompt or a name (claude -p daemon)."""
    words = p["argv"][1:]
    while k == "codex" and words and words[0].split("=")[0] in CODEX_SETTINGS:
        words = words[1 if "=" in words[0] else 2:]
    return bool(words) and words[0] in HELPERS[k]


def pid_namespace(pid):
    try:
        return os.readlink(os.path.join(agentlook.proc(), str(pid), "ns", "pid"))
    except OSError:
        return ""


def candidates(table):
    """({uid: {pid: kind}} of the agents' processes that can be sessions, {uid: [pid]} of Codex's
    app-servers)."""
    kinds = {pid: p["agent"] for pid, p in table.items() if p["agent"]}
    here = pid_namespace("self")
    agents, services = {}, {}
    for pid, k in kinds.items():
        p, ns = table[pid], pid_namespace(pid)
        if here and ns and ns != here:
            continue                                       # a container's
        if helper(p, k):
            if k == "codex" and "app-server" in p["argv"][1:]:
                services.setdefault(p["uid"], []).append(pid)
            continue
        job = False
        for q in agentlook.above(pid, table):
            if table[q]["mux"]:
                break
            if q in kinds:
                job = True
                break
        if not job:
            agents.setdefault(p["uid"], {})[pid] = k
    return agents, services


def as_user(uid):
    """Popen's arguments to become that user, with their environment and nothing of ours."""
    pw = pwd.getpwuid(uid)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name,
           "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": f"/run/user/{uid}"}
    env.update({k: os.environ[k] for k in ("HB_PROC", "HB_CLAUDE_MANAGED") if k in os.environ})    # tests
    if os.geteuid() == uid:
        return {"env": env}
    return {"env": env, "user": uid, "group": pw.pw_gid, "extra_groups": os.getgrouplist(pw.pw_name, pw.pw_gid)}


def clean(text, length=80):
    """A user's text for hb's output: one line, no control characters, cut."""
    if not isinstance(text, str):
        return ""
    text = re.sub(r"\s+", " ", "".join(c if c.isprintable() or c.isspace() else "" for c in text)).strip()
    return text if len(text) <= length else text[:length - 1] + "…"


def of_user(uid, agents, services, table):
    """What the look at one user's sessions is told of /proc: their own processes, and of others' only
    the links between them and the top, with no word of what they are but a multiplexer's kind."""
    own = {pid: p for pid, p in table.items() if p["uid"] == uid}
    links = {q for pid in (*agents, *services) for q in agentlook.above(pid, table)} - set(own)
    return [*own.values(), *({"pid": q, "ppid": table[q]["ppid"], "mux": table[q]["mux"]} for q in sorted(links))]


def ask_as(uid, agents, services, table, want, seconds=None, **more):
    """What agentlook.child, run as that user, answers under the name want, or None when it fails."""
    try:
        job = {"source": SOURCE, "agents": sorted(agents), "services": sorted(services),
               "table": of_user(uid, agents, services, table), **more}
        rc, out = agentlook.run_limited([sys.executable, "-I", "-B", "-c", BOOT], seconds or LOOK_SECONDS, LOOK_MAX,
                                        json.dumps(job).encode(), **as_user(uid))
        return json.loads(out)[want] if rc == 0 else None
    except (KeyError, OSError, ValueError, TypeError, RecursionError):
        return None


def look_at(uid, agents, services, table, notice=None):
    """One user's sessions, from a process that runs as that user. When that fails, each agent's
    process is a session hb knows nothing about. Root's own aren't looked at: their terminal and
    the programs to ask may be a user's, and root must not run those."""
    known, why = {**agents, **{pid: "codex" for pid in services}}, "hb couldn't look at this user's sessions"
    if uid == 0:
        rows, why = None, "hb doesn't look at root's sessions, or write to them"
    elif len(known) > AGENTS_MAX:
        rows, why = None, f"hb doesn't look at more than {AGENTS_MAX} agents of one user"
        known = dict(sorted(known.items())[:1])
    else:
        rows = ask_as(uid, agents, services, table, "sessions", **({"notice": notice[0], "since": notice[1]} if notice else {}))
    if not isinstance(rows, list):
        rows = [{"pid": pid, "state": "unknown", "noway": why} for pid in sorted(known)]
    found = []
    for r in rows:
        if not isinstance(r, dict) or type(r.get("pid")) is not int or r["pid"] not in known:
            continue
        s = {"uid": uid, "pid": r["pid"], "kind": known[r["pid"]], "start": table[r["pid"]]["start"],
             "state": r.get("state") if r.get("state") in STATES else "unknown", "service": r.get("service") is True,
             "jobs": r["jobs"] if type(r.get("jobs")) is int and r["jobs"] > 0 else 0,
             "told": r.get("told") is True, "prompted": r["prompted"] if type(r.get("prompted")) is int else 0,
             **{k: clean(r.get(k), 200) for k in ("sid", "name", "cwd", "place", "pane", "tty", "route", "noway")}}
        if not s["route"] and not s["noway"]:
            s["noway"] = "hb couldn't find out how"
        s["key"] = f"{uid}:{agentlook.key(s)}" + ("" if s["service"] else f":{s['start']}")
        found.append(s)
    return found


def sessions(uids=None, notice=None):
    """Every agent session on this box (uids: only these users'), as dicts: uid, pid, start, kind, sid,
    name, cwd, state, jobs, place, pane, tty, service; route says how hb could tell it something,
    noway why it can't (one of the two is empty); key names the session for as long as it lives. With a
    notice (its ID, when it was first sent): told, whether the session's own record shows it was read,
    and prompted, when a person last wrote to it (epoch, 0: not since). TooMuch when they can't all be
    looked at."""
    table = processes()
    agents, services = candidates(table)
    found = []
    for uid in sorted({*agents, *services}):
        if uids is None or uid in uids:
            found += look_at(uid, agents.get(uid, {}), services.get(uid, []), table, notice)
    return sorted(found, key=lambda s: (s["uid"], s["kind"], s["pid"], s["sid"]))


def input_at(tty, uid):
    """When a terminal of that user had its last input, or None (not theirs, or none)."""
    try:
        st = os.stat(tty)
    except (OSError, ValueError):
        return None
    return int(st.st_atime) if st.st_uid == uid else None


def own_keys(tty, uid, r, before):
    """The input times of the terminal hb pressed keys in, as that user's process says, or {}. Only for a
    terminal of theirs, by root's own look at the process (before: its time then): nobody explains
    another's input away, nor what came before hb's keys."""
    now = input_at(tty, uid)
    if now is None or before is None or type(r.get("before")) is not int or type(r.get("after")) is not int:
        return {}
    return {"tty": tty, "before": max(r["before"], before), "after": min(r["after"], now)}


def tell(to, text, cancel, quiet, own=None):
    """Send these sessions a text, all users' at once. {key: {"sent": True, False or None (it can't be told
    whether it went out), "why": why not, "tty", "before", "after": the input times of the terminal hb
    pressed keys in}}. cancel: an open question may be cancelled for it. No key is pressed in a terminal
    where a person typed in the last quiet seconds (own: {tty: {"person", "own"}}, when hb did). Sent
    isn't read: sessions(notice=) tells that."""
    table = processes()
    agents, services = candidates(table)
    out = {s["key"]: {"sent": False, "why": s["noway"] or "hb couldn't reach it"} for s in to}

    def one(uid):
        mine = {agentlook.key(s): s["key"] for s in to if s["uid"] == uid
                and (s["service"] or table.get(s["pid"], {}).get("start") == s["start"])}
        if not uid or not mine:
            return
        theirs = {p["tty"] for p in table.values() if p["uid"] == uid}
        by_key = {s["key"]: s for s in to}
        before = {k: input_at(table[by_key[k]["pid"]]["tty"], uid) for k in mine.values() if not by_key[k]["service"]}
        got = ask_as(uid, agents.get(uid, {}), services.get(uid, []), table, "told", TELL_SECONDS, to=list(mine), text=text,
                     cancel=cancel, quiet=quiet, own={t: k for t, k in (own or {}).items() if t in theirs})
        if not isinstance(got, dict):                      # it ended in the middle: some may have got it
            out.update({k: {"sent": None, "why": "hb can't tell whether it got the message"} for k in mine.values()})
            return
        for k, r in got.items():
            if k in mine and isinstance(r, dict):
                s = by_key[mine[k]]
                out[mine[k]] = {"sent": r.get("sent") is True, "why": clean(r.get("why"), 200),
                                **(own_keys(table[s["pid"]]["tty"], uid, r, before[s["key"]]) if not s["service"] else {})}

    with futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(one, {s["uid"] for s in to}))
    return out


def unfinished(s):
    """Whether a session is at work, as far as hb can tell: in a turn, with commands of its own still
    running, or in a state hb doesn't know."""
    return s["state"] in ("working", "unknown") or s["jobs"] > 0


def title(s):
    """claude 4711 (alice), in ~/project"""
    path = folder(s)
    return f"{s['kind']} {s['pid']} ({user_name(s['uid'])})" + (f", in {path}" if path else "")


def doing(s):
    """One line on what keeps a session busy."""
    n = s["jobs"]
    what = "is working" if s["state"] == "working" else "may be working (hb can't tell)" if s["state"] == "unknown" else \
        f"has {n} command{'s' if n != 1 else ''} running"
    return f"{title(s)}, {what}"


def belongs(p, table):
    """Which agent session started a process: {"ids": [...], "pids": [...]}, both empty when none did.
    ids are the sessions its environment names, pids the agents it runs below. Not through a terminal
    multiplexer: what runs in its panes is whoever's types there, though the server may have been
    started by an agent and hand its environment on."""
    pids, found = [], {"ids": [], "pids": []}
    for q in agentlook.above(p["pid"], table):
        if table[q]["mux"]:
            if not pids:
                return found
            break
        if table[q]["agent"] and not helper(table[q], table[q]["agent"]):
            pids.append(q)
    env = agentlook.environ(p["pid"])
    return {"ids": [clean(env[v]) for v in agentlook.JOB_ID.values() if env.get(v)], "pids": pids}


# a shell that only waits for its user: no script, no command
SHELLS = {"bash", "zsh", "sh", "dash", "fish", "ksh", "tcsh", "csh"}
CLIENTS = {"tmux", "screen", "herdr", "zellij", "dtach", "abduco"}      # a person looking at other panes


def at_prompt(p):
    return agentlook.base(p) in SHELLS and all(a.startswith("-") and not (a[1:2] != "-" and "c" in a) for a in p["argv"][1:])


def panes_at_work(table):
    """The panes of terminal multiplexers whose foreground job is more than a shell at its prompt and no
    coding agent: busy reasons, each with its terminal."""
    panes, found = {}, []
    for pid, p in table.items():
        if p["tty"] and p["pgrp"] == p["tpgid"]:
            for q in agentlook.above(pid, table):
                if table[q]["agent"]:
                    break                                  # a terminal an agent gave to a command of its own
                if table[q]["mux"]:
                    if table[q]["tty"] != p["tty"]:
                        panes.setdefault((table[q]["mux"], p["tty"]), []).append(p)
                    break
    for (mux, tty), jobs in sorted(panes.items()):
        job = min(jobs, key=lambda p: (p["pid"] != p["tpgid"], p["pid"]))     # the job's first process
        if any(p["agent"] for p in jobs) or at_prompt(job) or (agentlook.base(job) in CLIENTS and not job["mux"]):
            continue
        found.append({"why": f"{mux} pane {tty.removeprefix('/dev/')} ({user_name(job['uid'])}) runs {clean(agentlook.base(job), 40)}",
                      "tty": tty, "pid": job["pid"]})
    return found


def user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def home_short(path, uid):
    """~/project for a folder in the user's home."""
    try:
        home = pwd.getpwuid(uid).pw_dir.rstrip("/")
    except KeyError:
        home = ""
    return "~" + path[len(home):] if home and (path == home or path.startswith(home + "/")) else path


def folder(s, length=44):
    """A session's folder, its end when it is long."""
    path = home_short(s["cwd"], s["uid"])
    return path if len(path) <= length else "…" + path[1 - length:]


def where(s):
    """herdr w2:p1, tmux main:0.1, screen, pts/4, or what else there is to say."""
    if s["service"]:
        return "Codex's service"
    tty = s["tty"].removeprefix("/dev/")
    if s["place"]:
        return f"{s['place']} {s['pane'] or tty}".strip()
    return tty or "no terminal"


def state_text(s):
    n = s["jobs"]
    return s["state"] + (f", {n} job{'s' if n != 1 else ''}" if n and s["state"] != "working" else "")


def report(found, several_users):
    """The sessions as a table, with how hb could tell each."""
    rows = [("STATE", "AGENT", "WHERE", "FOLDER", "HB COULD TELL IT BY")]
    for s in found:
        who = f"{s['kind']} {s['pid']}" + (f" ({user_name(s['uid'])})" if several_users else "")
        rows.append((state_text(s), who, where(s), folder(s),
                     s["route"] or f"NO WAY: {s['noway']}"))
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    return [("  ".join(c.ljust(w) for c, w in zip(r, widths)) + "  " + r[4]).rstrip() for r in rows]
