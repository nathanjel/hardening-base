"""What one user's coding agents (Claude Code, Codex, agy) are doing: the part of hbkit.agents that
runs as that user.

It reads files that belong to the user and talks to programs the user runs (Codex's background
service, herdr, tmux), so it must never run as root for someone else: hbkit.agents starts it in a
process of its own, with the user's uid, gid and groups, and hands it this file's text (the user
may not be able to read hb's folder). Hence only the standard library here, and no imports from
hbkit. Everything read has a limit in bytes, everything asked a limit in time.

child(job) gets the processes hbkit.agents found in /proc and prints the sessions as JSON. Nothing
here writes to a session: it only looks.
"""
import base64
import glob
import json
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

FILE_MAX = 4 << 20          # a settings or session file
TAIL_MAX = 32 << 20         # how far back a transcript is read for its last turn
OUT_MAX = 4 << 20           # what a program may answer
ASK_SECONDS = 8             # a program, a socket
MULTIPLEXERS = ("tmux", "screen", "herdr", "zellij", "dtach", "abduco")
# the variable each agent puts in the environment of the commands it runs: which session's they are
JOB_ID = {"claude": "CLAUDE_CODE_SESSION_ID", "codex": "CODEX_THREAD_ID", "agy": "ANTIGRAVITY_CONVERSATION_ID"}
TURN_BEGAN, TURN_ENDED = ("task_started", "turn_started"), ("task_complete", "turn_complete", "turn_aborted")


def proc():
    return os.environ.get("HB_PROC", "/proc")


def run_limited(argv, seconds, limit=OUT_MAX, data=None, **kw):
    """(exit code, stdout bytes) of a command that gets at most that long and may say at most that
    much; (None, b"") when it can't start, takes longer or says more. Its whole process group ends
    with it."""
    with tempfile.TemporaryFile() as stdin:
        if data:
            stdin.write(data)
            stdin.seek(0)
        try:
            p = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 cwd="/", start_new_session=True, **kw)
        except (OSError, subprocess.SubprocessError):
            return None, b""
        out, deadline, fine = b"", time.monotonic() + seconds, False
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([p.stdout], [], [], left)[0]:
                    break
                block = os.read(p.stdout.fileno(), 65536)
                if not block:
                    fine = True
                    break
                out += block
                if len(out) > limit:
                    break
            if fine:
                try:
                    return p.wait(max(0.1, deadline - time.monotonic())), out
                except subprocess.TimeoutExpired:
                    pass
            return None, b""
        finally:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                pass
            p.stdout.close()
            p.wait()


def read_json(path, limit=FILE_MAX):
    """A JSON file's object, or {} (missing, too large, not an object, not a plain file)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)      # a FIFO must not hang it
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return {}
            text = f.read(limit + 1)
        d = json.loads(text) if len(text) <= limit else {}
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def rows_backwards(path, limit=TAIL_MAX):
    """The JSON rows of a .jsonl file, the last one first, reading back at most limit bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return
        end, rest, size = f.seek(0, 2), b"", 256 << 10
        stop = max(0, end - limit)
        while end > stop:
            start = max(stop, end - size)
            f.seek(start)
            lines = (f.read(end - start) + rest).split(b"\n")
            rest, end, size = lines.pop(0), start, size * 2         # its beginning is in the block before
            for line in reversed(lines + ([] if start else [])):
                yield from _row(line)
        if end == 0:
            yield from _row(rest)


def _row(line):
    try:
        row = json.loads(line) if line.strip() else None
    except (ValueError, RecursionError):
        return
    if isinstance(row, dict):
        yield row


def environ(pid):
    """A process's environment as it was started with, {} when it can't be read."""
    try:
        with open(os.path.join(proc(), str(pid), "environ"), "rb") as f:
            parts = f.read(FILE_MAX).split(b"\0")
    except OSError:
        return {}
    out = {}
    for part in parts:
        k, eq, v = part.partition(b"=")
        if eq:
            out.setdefault(k.decode(errors="replace"), v.decode(errors="replace"))
    return out


def open_files(pid):
    """The paths a process holds open."""
    d, out = os.path.join(proc(), str(pid), "fd"), []
    try:
        names = os.listdir(d)
    except OSError:
        return out
    for n in names:
        try:
            out.append(os.readlink(os.path.join(d, n)))
        except OSError:
            continue
    return out


def listening(pid):
    """The paths of the Unix sockets a process listens on."""
    inodes = {m.group(1) for m in (re.fullmatch(r"socket:\[(\d+)\]", t) for t in open_files(pid)) if m}
    out = []
    try:
        with open(os.path.join(proc(), "net", "unix")) as f:
            for line in f:
                c = line.rstrip("\n").split(maxsplit=7)
                # Flags 00010000: it accepts connections (__SO_ACCEPTCON)
                if len(c) == 8 and c[3] == "00010000" and c[6] in inodes and c[7].startswith("/"):
                    out.append(c[7])
    except OSError:
        pass
    return out


# --- Claude Code ------------------------------------------------------------------------------

def claude_home(env):
    return env.get("CLAUDE_CONFIG_DIR") or os.path.join(env.get("HOME") or os.environ.get("HOME", "/"), ".claude")


def claude_state(p, home):
    """(session dict, whether it is one of Claude's own helpers). The record is this process's when its
    pid and start time say so: a pid is used again."""
    d = read_json(os.path.join(home, "sessions", f"{p['pid']}.json"))
    if d.get("pid") != p["pid"] or str(d.get("procStart")) != str(p["start"]):
        return {"state": "unknown", "why": "it has no record of a session (at its first question, or another version)"}, False
    if str(d.get("kind", "")).startswith("daemon"):
        return {}, True
    word = d.get("status")                                # "shell": its turn has ended, a background job runs
    state = {"idle": "idle", "shell": "idle", "waiting": "waiting"}.get(word, "working") if word else "unknown"
    out = {"state": state, "jobs": 1 if word == "shell" else 0, "sid": d.get("sessionId"), "cwd": d.get("cwd"), "name": d.get("name"),
           "inbox": d.get("messagingSocketPath")}
    if state == "unknown":
        out["why"] = "its record doesn't say what it is doing"
    return out, False


def is_socket(path):
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def claude_inbound(p, home, s):
    """Why Claude Code would not deliver a message from outside to this session, or "". Its settings
    decide (crossSessionInbound: a project's may only refuse), and without them its permission mode:
    a session that skips permission prompts holds messages for the user's approval."""
    given, argv = None, p["argv"]
    argv = argv[:argv.index("--")] if "--" in argv else argv                # after it comes the prompt
    for i, a in enumerate(argv):
        if a == "--settings" and i + 1 < len(argv):
            given = argv[i + 1]
        elif a.startswith("--settings="):
            given = a.split("=", 1)[1]
    flag = {}
    if given:
        try:
            flag = json.loads(given) if given.lstrip().startswith("{") else \
                read_json(os.path.join(p.get("cwd") or "/", given))
        except ValueError:
            pass
    etc = os.environ.get("HB_CLAUDE_MANAGED", "/etc/claude-code")
    managed = [read_json(f) for f in sorted(glob.glob(os.path.join(etc, "managed-settings.d", "*.json")), reverse=True)]
    managed.append(read_json(os.path.join(etc, "managed-settings.json")))
    cwd = s.get("cwd") if isinstance(s.get("cwd"), str) else None
    for name in ("settings.json", "settings.local.json") if cwd else ():
        if read_json(os.path.join(cwd, ".claude", name)).get("crossSessionInbound") == "refuse":
            return "its project's settings refuse messages (crossSessionInbound)"
    value = next((d["crossSessionInbound"] for d in (*managed, flag if isinstance(flag, dict) else {},
                                                     read_json(os.path.join(home, "settings.json")))
                  if d.get("crossSessionInbound")), None)
    if value == "accept":
        return ""
    if value in ("hold", "refuse"):
        return f"its settings {value} messages (crossSessionInbound)"
    asked = next((v for a, v in zip(argv, argv[1:]) if a == "--permission-mode"), None) or \
        next((a.split("=", 1)[1] for a in argv if a.startswith("--permission-mode=")), None)
    skips = asked == "bypassPermissions" or any(a in ("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions") for a in argv)
    mode = None
    sid = s.get("sid")
    if isinstance(sid, str) and re.fullmatch(r"[0-9A-Za-z-]+", sid):
        for path in glob.glob(os.path.join(glob.escape(home), "projects", "*", sid + ".jsonl")):
            mode = next((r["permissionMode"] for r in rows_backwards(path) if r.get("permissionMode")), None)
    if mode is None:                                       # nothing said yet: how it was started
        mode = "bypassPermissions" if "--dangerously-skip-permissions" in argv or \
            asked == "bypassPermissions" else "default"
    if mode == "bypassPermissions" or (mode == "plan" and skips):
        return ('it skips permission prompts, so it holds messages for your approval '
                '("crossSessionInbound": "accept" in its settings.json lets them in)')
    return ""


# --- Codex ------------------------------------------------------------------------------------

class CodexService:
    """A connection to the app-server a user's plain `codex` runs its sessions in: JSON over a
    websocket, on a Unix socket."""

    def __init__(self, path, seconds=ASK_SECONDS):
        self.deadline, self.n, self.buf = time.monotonic() + seconds, 0, b""
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._open(path)
        except BaseException:
            self.close()
            raise

    def _open(self, path):
        self._left()
        self.sock.connect(os.path.realpath(path))
        self.sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + base64.b64encode(os.urandom(16)) + b"\r\n\r\n")
        while b"\r\n\r\n" not in self.buf:
            self._more()
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n")[0] + b" ":
            raise OSError("it doesn't speak the protocol hb knows")
        self.call("initialize", {"clientInfo": {"name": "hb", "title": "hb", "version": "1"}})
        self._send({"method": "initialized"})

    def close(self):
        self.sock.close()

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no answer in time")
        self.sock.settimeout(left)

    def _more(self):
        self._left()
        block = self.sock.recv(65536)
        if not block:
            raise OSError("it hung up")
        self.buf += block
        if len(self.buf) > OUT_MAX:
            raise OSError("it answered too much")

    def _take(self, n):
        if n > OUT_MAX:
            raise OSError("it answered too much")
        while len(self.buf) < n:
            self._more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send(self, obj, opcode=1):
        data, mask = obj if isinstance(obj, bytes) else json.dumps(obj).encode(), os.urandom(4)
        n = len(data)
        size = bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        self._left()
        self.sock.sendall(bytes([0x80 | opcode]) + size + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(data)))

    def _message(self):
        """The next whole text message (a long one comes in several frames)."""
        text = b""
        while True:
            a, b = self._take(2)
            n = b & 127
            n = struct.unpack(">H", self._take(2))[0] if n == 126 else struct.unpack(">Q", self._take(8))[0] if n == 127 else n
            data, op = self._take(n), a & 15
            if op == 8:
                raise OSError("it hung up")
            if op == 9:
                self._send(data, opcode=10)
            if op in (0, 1):
                text += data
                if len(text) > OUT_MAX:
                    raise OSError("it answered too much")
                if a & 0x80:
                    return text

    def call(self, method, params):
        self.n += 1
        self._send({"id": self.n, "method": method, "params": params})
        while True:
            try:
                d = json.loads(self._message())
            except ValueError:
                raise OSError("it doesn't speak the protocol hb knows") from None
            if isinstance(d, dict) and d.get("id") == self.n and "method" not in d:
                if not isinstance(d.get("result"), dict):
                    raise OSError(f"{method}: refused")
                return d["result"]

    def sessions(self):
        """The threads loaded in it that are someone's session: not the throwaway ones (a thread's
        title is made by one) and not an agent's helpers."""
        out, cursor = [], None
        for _ in range(50):
            r = self.call("thread/loaded/list", {"cursor": cursor} if cursor else {})
            for tid in r.get("data") or []:
                t = self.call("thread/read", {"threadId": tid}).get("thread")
                if not isinstance(t, dict) or t.get("ephemeral") or t.get("parentThreadId"):
                    continue
                st = t.get("status") if isinstance(t.get("status"), dict) else {}
                flags = st.get("activeFlags") or []
                state = {"idle": "idle", "systemError": "idle", "notLoaded": None}.get(st.get("type"), "working")
                if state == "working" and any(str(f).startswith("waitingOn") for f in flags):
                    state = "waiting"
                if state:
                    out.append({"state": state, "sid": tid, "cwd": t.get("cwd"), "name": t.get("name")})
            cursor = r.get("nextCursor")
            if not cursor:
                break
        return out


def codex_socket(env):
    """Where the background service for a Codex with that environment listens."""
    home = env.get("CODEX_HOME") or os.path.join(env.get("HOME") or os.environ.get("HOME", "/"), ".codex")
    return os.path.realpath(os.path.join(home, "app-server-control", "app-server-control.sock"))


def codex_threads(pid):
    """[(thread ID, its rollout file or None)] a Codex process runs itself: it holds a lock file open
    for each, and the rollout file from its first turn on."""
    files = open_files(pid)
    ids = [m.group(1) for m in (re.search(r"/thread-writer-locks/([0-9a-f-]+)\.lock$", f) for f in files) if m]
    rollouts = {m.group(1): f for f, m in ((f, re.search(r"/rollout-[^/]*?-([0-9a-f]{8}-[0-9a-f-]{27})\.jsonl$", f))
                                           for f in files) if m}
    return [(i, rollouts.get(i)) for i in sorted(set(ids) | set(rollouts))]


def rollout_state(path):
    """(state, the thread's own facts) from a rollout file: working between a turn's beginning and its
    end. A turn so long that its beginning is further back than hb reads is still a turn."""
    meta = {}
    try:
        with open(path, "rb") as f:
            for row in _row(f.readline(FILE_MAX)):
                if row.get("type") == "session_meta" and isinstance(row.get("payload"), dict):
                    meta = row["payload"]
    except OSError:
        return "unknown", {}
    for row in rows_backwards(path):
        payload = row.get("payload")
        if row.get("type") == "event_msg" and isinstance(payload, dict):
            if payload.get("type") in TURN_ENDED:
                return "idle", meta
            if payload.get("type") in TURN_BEGAN:
                return "working", meta
    return ("working" if os.path.getsize(path) > TAIL_MAX else "idle"), meta


def codex_own(p):
    """The session a Codex process runs itself, or None: nothing started in it yet. With helpers of its
    own (threads another one started), it works when any of them does."""
    threads, main, state = codex_threads(p["pid"]), None, "idle"
    for tid, rollout in threads:
        st, meta = rollout_state(rollout) if rollout else ("idle", {})
        if st != "idle" and state != "working":
            state = st
        if main is None or (main[1].get("parent") and not isinstance(meta.get("source"), dict)):
            main = (tid, {"parent": isinstance(meta.get("source"), dict), **meta})
    if not main:
        return None
    return {"state": state, "sid": main[0], "cwd": main[1].get("cwd"), "batch": main[1].get("source") == "exec"}


# --- where a session is: herdr, tmux ---------------------------------------------------------

def herdr_panes(server):
    """{shell pid or foreground pid: {"pane", "foreground", "agent"}} of one herdr server, or None
    when it doesn't answer."""
    path = next((s for s in listening(server["pid"]) if os.path.basename(s) == "herdr.sock"), None)
    exe = program(server, "herdr", "~/.local/bin/herdr")
    if not path or not exe:
        return None
    env = {**os.environ, "HERDR_SOCKET_PATH": path}

    def ask(*words):
        rc, out = run_limited([exe, *words], ASK_SECONDS, env=env)
        try:
            d = json.loads(out).get("result") if rc == 0 else None
        except (ValueError, AttributeError):
            return None
        return d if isinstance(d, dict) else None

    panes, agents = ask("pane", "list"), ask("agent", "list")
    if panes is None or agents is None:
        return None
    states = {a.get("pane_id"): a.get("agent_status") for a in agents.get("agents") or [] if isinstance(a, dict)}
    found = {}
    for pane in panes.get("panes") or []:
        pid = pane.get("pane_id") if isinstance(pane, dict) else None
        info = (ask("pane", "process-info", "--pane", pid) or {}).get("process_info") if pid else None
        if not isinstance(info, dict):
            continue
        entry = {"pane": pid, "agent": states.get(pid)}
        for q in info.get("foreground_processes") or []:
            if isinstance(q, dict) and isinstance(q.get("pid"), int):
                found[q["pid"]] = {**entry, "foreground": True}
        if isinstance(info.get("shell_pid"), int):
            found.setdefault(info["shell_pid"], {**entry, "foreground": False})
    return found


def tmux_panes(server):
    """{terminal: "session:window.pane"} of one tmux server, or None when it doesn't answer."""
    path = next(iter(listening(server["pid"])), None)
    exe = program(server, "tmux", "/usr/bin/tmux")
    if not path or not exe:
        return None
    rc, out = run_limited([exe, "-S", path, "list-panes", "-a", "-F",
                           "#{pane_tty} #{session_name}:#{window_index}.#{pane_index}"], ASK_SECONDS)
    if rc != 0:
        return None
    return dict(line.split(" ", 1) for line in out.decode(errors="replace").splitlines() if " " in line)


def program(p, name, usual):
    """The program a process runs, or the usual place of it when its file was replaced since."""
    try:
        exe = os.readlink(os.path.join(proc(), str(p["pid"]), "exe"))
        if os.path.basename(exe) == name and os.access(exe, os.X_OK):
            return exe
    except OSError:
        pass
    usual = os.path.expanduser(usual)
    return usual if os.access(usual, os.X_OK) else None


# --- putting it together ----------------------------------------------------------------------

def jobs(kind, sid, pid, table, envs):
    """The commands a session runs that haven't ended: the topmost processes that carry its ID. Not its
    helpers: an MCP server of Claude's stays in Claude's own process session, a command gets one of its
    own; agy says in the environment what a process is for. Not what runs in a terminal multiplexer either: one started from a session
    hands its ID to everything a person does in it."""
    var, found = JOB_ID[kind], []
    for q, p in table.items():
        if q == pid or envs.get(q, {}).get(var) != sid:
            continue
        up = p["ppid"]
        if envs.get(up, {}).get(var) == sid and up != pid:
            continue                                       # below another one of them
        chain, seen = p, set()
        while chain and chain["pid"] not in seen and not chain["mux"]:
            seen.add(chain["pid"])
            chain = table.get(chain["ppid"])
        if chain and chain["mux"] and chain["pid"] not in above(pid, table):
            continue
        if up == pid and kind == "claude" and p["leader"] != q:
            continue
        if up == pid and kind == "agy" and "ANTIGRAVITY_SOURCE_METADATA" not in envs[q]:
            continue
        found.append(q)
    return found


def base(p):
    return os.path.basename(p["argv"][0]).lstrip("-") if p["argv"] and p["argv"][0] else p["comm"]


def multiplexer(p):
    """The terminal multiplexer whose server a process is, or ""."""
    if p["comm"].startswith("tmux: server"):
        return "tmux"
    if p["argv"] and os.path.basename(p["argv"][0]) == "SCREEN":
        return "screen"
    if p["comm"] == "herdr" and "server" in p["argv"][1:]:
        return "herdr"
    return p["comm"] if p["comm"] in MULTIPLEXERS[3:] else ""


def above(pid, table):
    """The pids a process runs below, nearest first."""
    out, p = [], table.get(pid)
    while p and p["ppid"] in table and p["ppid"] not in out:
        out.append(p["ppid"])
        p = table[p["ppid"]]
    return out


def route(s, p):
    """(how hb could tell this session something, None) or (None, why it can't)."""
    place, state, kind = s.get("place"), s["state"], s["kind"]
    if p["state"] in "Tt":
        return None, "it is suspended"
    if kind == "codex" and s.get("service"):
        return "Codex's background service", None
    if kind == "codex" and not s.get("sid"):
        return "nothing to tell: no session started in it yet", None
    keys = place in ("herdr", "tmux") and s.get("foreground")
    if kind == "claude":
        if s.get("closed"):
            return None, s["closed"]
        if state == "unknown":
            return None, s.get("why") or "hb can't tell what it is doing"
        box = s.get("inbox")                              # its own, with somebody there to read it, and a name
        if box not in listening(p["pid"]) or not is_socket(box):                    # to reach it by
            return None, "it has no inbox for messages"
        if state == "waiting":
            return ("Esc at its question, then its inbox", None) if keys else \
                (None, f"it waits at a question, and hb can't press Esc {'in ' + place if place else 'there'}")
        return "its inbox", None
    if s.get("batch"):
        return None, "a run without a terminal session takes no messages"
    if kind == "codex" and state == "idle":
        return "codex queue", None
    if place != "herdr" or not s.get("foreground"):
        return None, ("started with options, Codex takes messages while it works only in herdr" if kind == "codex"
                      else "agy takes messages only in herdr")
    if state == "unknown":
        return None, "herdr can't tell what it is doing"
    return "Esc at its question, then typed in herdr" if state == "waiting" else "typed in herdr", None


def look(job):
    """The sessions of this user: dicts with kind, pid, state (working, waiting, idle, unknown), and
    what is known of sid, name, cwd, place, pane, jobs; route (how hb could tell it) or noway (why
    not)."""
    table = {p["pid"]: p for p in job["table"]}
    envs = {pid: environ(pid) for pid, p in table.items() if "argv" in p}       # this user's own
    sessions, windows, services = [], [], set()
    for pid in job["services"]:                            # Codex's app-servers
        p, path = table[pid], codex_socket(envs[pid])
        if any(path == os.path.realpath(s) for s in listening(pid)):
            services.add(path)
            try:
                service = CodexService(path)
                try:
                    threads = service.sessions()
                finally:
                    service.close()
            except (OSError, ValueError) as e:
                sessions.append((p, {"kind": "codex", "state": "unknown", "service": True, "lost": True,
                                     "why": f"Codex's background service can't be asked: {str(e)[:120] or type(e).__name__}"}))
                continue
            sessions += [(p, {"kind": "codex", "service": True, **s}) for s in threads]
        else:                                              # an editor's: it runs its threads itself
            own = codex_own(p)
            if own:
                sessions.append((p, {"kind": "codex", **own, "editor": True}))
    for pid in job["agents"]:
        p, kind = table[pid], table[pid]["agent"]
        if kind == "claude":
            home = claude_home(envs[pid])
            s, helper = claude_state(p, home)
            if helper:
                continue
            if s["state"] != "unknown":
                s["closed"] = claude_inbound(p, home, s)
            sessions.append((p, {"kind": kind, **s}))
        elif kind == "codex":
            own = codex_own(p)
            if own:
                sessions.append((p, {"kind": kind, **own}))
            else:
                windows.append((p, codex_socket(envs[pid])))
        else:
            conv = next((m.group(1) for m in (re.search(r"/presence/([0-9a-f-]+)\.lock$", f) for f in open_files(pid)) if m), None)
            batch = any(a in ("-p", "--print", "--prompt") or a.startswith(("--print=", "--prompt=")) for a in p["argv"][1:])
            sessions.append((p, {"kind": kind, "state": "working" if batch else "unknown", "sid": conv, "batch": batch}))
    for p, path in windows:                                # a plain codex: only a window on the service's
        if path not in services:                           # sessions, or one before its first
            sessions.append((p, {"kind": "codex", "state": "idle"}))
    asked, out = {}, []
    for p, s in sessions:
        s["pid"] = p["pid"]
        s["cwd"] = s.get("cwd") or p.get("cwd")
        chain = [table[q] for q in above(p["pid"], table)]
        holder = next((q for q in chain if q["mux"]), None)
        if not s.get("service"):
            s["tty"] = p.get("tty")
            s["foreground"] = bool(p.get("tty")) and p["pgrp"] == p["tpgid"]
            s["place"] = holder["mux"] if holder else ""
        if holder and s.get("place") in ("herdr", "tmux") and "argv" not in holder:
            s["foreground"] = False                        # another user's: none of its programs are run here
        elif holder and s.get("place") in ("herdr", "tmux"):
            if holder["pid"] not in asked:
                asked[holder["pid"]] = herdr_panes(holder) if s["place"] == "herdr" else tmux_panes(holder)
            panes = asked[holder["pid"]]
            if panes is None:
                s["foreground"] = False                    # it doesn't answer: no keys through it
            elif s["place"] == "tmux":
                s["pane"] = panes.get(p.get("tty"))
                s["foreground"] = s["foreground"] and bool(s["pane"])
            else:
                here = panes.get(p["pid"]) or next((panes[q["pid"]] for q in chain if q["pid"] in panes), None) or {}
                s["pane"], s["foreground"] = here.get("pane"), bool(here.get("foreground")) and p["pid"] in panes
                word = here.get("agent") if s["foreground"] else None
                if s["kind"] == "agy" and not s.get("batch"):
                    s["state"] = {"idle": "idle", "done": "idle", "working": "working", "blocked": "waiting"}.get(word, "unknown")
                elif s["kind"] == "codex" and word == "blocked" and s["state"] == "working":
                    s["state"] = "waiting"
        if isinstance(s.get("sid"), str):
            s["jobs"] = max(s.get("jobs") or 0, len(jobs(s["kind"], s["sid"], p["pid"], table, envs)))
        s["route"], s["noway"] = (None, s["why"]) if s.get("lost") else route(s, p)
        if s.get("editor") and s.get("sid"):
            s["route"], s["noway"] = None, "it runs in an editor, where hb can't reach it"
        out.append({k: s.get(k) for k in ("kind", "pid", "state", "sid", "name", "cwd", "place", "pane", "tty", "service",
                                          "jobs", "route", "noway")})
    return out


def child(job):
    """What hbkit.agents runs as the user: the sessions, as JSON on stdout."""
    json.dump({"sessions": look(job)}, sys.stdout)
