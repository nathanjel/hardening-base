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

from . import agentlook

LOOK_SECONDS = 60           # one user's sessions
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


def ask_as(uid, agents, services, table):
    """What agentlook.child, run as that user, answers: rows, or None when it fails."""
    try:
        with open(agentlook.__file__) as f:
            source = f.read()
        job = {"source": source, "agents": sorted(agents), "services": sorted(services),
               "table": of_user(uid, agents, services, table)}
        rc, out = agentlook.run_limited([sys.executable, "-I", "-B", "-c", BOOT], LOOK_SECONDS, LOOK_MAX,
                                        json.dumps(job).encode(), **as_user(uid))
        return json.loads(out)["sessions"] if rc == 0 else None
    except (KeyError, OSError, ValueError, TypeError, RecursionError):
        return None


def look_at(uid, agents, services, table):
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
        rows = ask_as(uid, agents, services, table)
    if not isinstance(rows, list):
        rows = [{"pid": pid, "state": "unknown", "noway": why} for pid in sorted(known)]
    found = []
    for r in rows:
        if not isinstance(r, dict) or type(r.get("pid")) is not int or r["pid"] not in known:
            continue
        s = {"uid": uid, "pid": r["pid"], "kind": known[r["pid"]], "start": table[r["pid"]]["start"],
             "state": r.get("state") if r.get("state") in STATES else "unknown", "service": r.get("service") is True,
             "jobs": r["jobs"] if type(r.get("jobs")) is int and r["jobs"] > 0 else 0,
             **{k: clean(r.get(k), 200) for k in ("sid", "name", "cwd", "place", "pane", "tty", "route", "noway")}}
        if not s["route"] and not s["noway"]:
            s["noway"] = "hb couldn't find out how"
        found.append(s)
    return found


def sessions(uids=None):
    """Every agent session on this box (uids: only these users'), as dicts: uid, pid, start, kind, sid,
    name, cwd, state, jobs, place, pane, tty, service; route says how hb could tell it something,
    noway why it can't (one of the two is empty). TooMuch when they can't all be looked at."""
    table = processes()
    agents, services = candidates(table)
    found = []
    for uid in sorted({*agents, *services}):
        if uids is None or uid in uids:
            found += look_at(uid, agents.get(uid, {}), services.get(uid, []), table)
    return sorted(found, key=lambda s: (s["uid"], s["kind"], s["pid"], s["sid"]))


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
