"""hbkit.agents and hbkit.agentlook: the coding-agent sessions on a box, on a /proc of our own with
fake herdr, tmux and Codex servers behind it."""
import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tools import REPO  # noqa: E402
from hbkit import agentlook, agents  # noqa: E402

ME = os.geteuid()
TID = "01a28ea2-6be0-7112-aa8d-55ecf4827a33"
SID = "815fff43-c1be-4356-a689-24e63f361fed"


def pts(n):
    return (136 << 8) | n


class CodexServer(threading.Thread):
    """An app-server that knows three methods, as Codex 0.179 answers them."""

    def __init__(self, path, threads, mode="ok"):
        super().__init__(daemon=True)
        self.threads, self.mode, self.asked, self.turns = threads, mode, [], []
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        self.sock.listen(4)
        self.start()

    def turn(self, method, params):
        """A turn's end, or a text for one: steered only into the turn that runs, as Codex does."""
        t = self.threads[params["threadId"]]
        if method == "turn/interrupt":
            t["status"] = {"type": "idle"}
        elif method == "turn/steer" and (t["status"]["type"] != "active" or params["expectedTurnId"] != t.get("turn")):
            t["status"] = {"type": "idle"}                               # it ended just then
            return None
        self.turns.append((method, params["threadId"], params.get("turnId") or params.get("expectedTurnId"),
                           params["input"][0]["text"] if "input" in params else None))
        return {}

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                self.serve(c)
            except (OSError, ValueError, struct.error):
                pass
            c.close()

    def serve(self, c):
        f = c.makefile("rb")
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += f.readline()
        if self.mode == "http":
            c.sendall(b"HTTP/1.1 404 Not Found\r\n\r\n")
            return
        if self.mode == "silent":
            time.sleep(30)
            return
        key = next(line.split(b": ")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key"))
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            a, b = f.read(2)
            n = b & 127
            n = struct.unpack(">H", f.read(2))[0] if n == 126 else n
            mask, data = f.read(4), f.read(n)
            if a & 15 == 10:
                self.asked.append("pong")
                continue
            d = json.loads(bytes(x ^ mask[i % 4] for i, x in enumerate(data)))
            self.asked.append(d["method"])
            if "id" not in d:
                continue
            if d["method"] == "thread/loaded/list":        # a page for each thread
                at = int(d["params"].get("cursor", 0))
                r = {"data": list(self.threads)[at:at + 1], "nextCursor": str(at + 1) if at + 1 < len(self.threads) else None}
            elif d["method"] == "thread/read":
                r = {"thread": {"id": d["params"]["threadId"], **self.threads[d["params"]["threadId"]]}}
            elif d["method"].startswith("turn/"):
                r = self.turn(d["method"], d["params"])
            else:
                r = {}
            c.sendall(b"\x89\x02hi")                                     # a ping, which wants its pong
            text = json.dumps({"method": "some/event", "params": {}}).encode()
            c.sendall(bytes([0x81, len(text)]) + text)                   # an event in between
            text = json.dumps({"id": d["id"], **({"result": r} if r is not None else {"error": {"code": -1}})}).encode()
            part = len(text) // 2                                        # the answer in two frames
            for op, piece in ((0x01, text[:part]), (0x80, text[part:])):
                c.sendall(bytes([op, 126]) + struct.pack(">H", len(piece)) + piece)


class Box:
    """A /proc, a home and the servers behind them."""

    def __init__(self, case):
        self.d = tempfile.mkdtemp(prefix="a")
        self.proc, self.home = f"{self.d}/p", f"{self.d}/h"
        os.makedirs(f"{self.proc}/net")
        os.makedirs(f"{self.home}/.claude/sessions")
        self.unix = ["Num       RefCount Protocol Flags    Type St Inode Path\n"]
        self.inode = 100
        self.add(1, 0, "systemd", ["/sbin/init"])
        for k, v in (("HB_PROC", self.proc), ("HB_CLAUDE_MANAGED", f"{self.d}/etc")):
            old = os.environ.get(k)
            os.environ[k] = v
            case.addCleanup(lambda k=k, old=old: os.environ.pop(k) if old is None else os.environ.update({k: old}))
        self.case = case

    def add(self, pid, ppid, comm, argv, tty=0, env=None, files=(), state="S", front=True, start=None, uid=None, exe=None, leader=None,
            group=None):
        d = f"{self.proc}/{pid}"
        os.makedirs(f"{d}/fd")
        rest = [state, ppid, group or pid, leader or pid, tty, (group or pid) if front else 1] + [0] * 13 + [start or pid * 10] + [0] * 10
        for name, text in (("stat", f"{pid} ({comm}) " + " ".join(map(str, rest)) + "\n"),
                           ("status", f"Name:\t{comm}\nUid:\t" + "\t".join([str(ME if uid is None else uid)] * 4) + "\n"),
                           ("cmdline", "\0".join(argv) + "\0"),
                           ("environ", "".join(f"{k}={v}\0" for k, v in {"HOME": self.home, **(env or {})}.items()))):
            with open(f"{d}/{name}", "w") as f:
                f.write(text)
        for i, path in enumerate(files):
            os.symlink(path, f"{d}/fd/{i + 3}")
        os.symlink(exe or f"/usr/bin/{comm}", f"{d}/exe")
        os.symlink(f"{self.home}/work", f"{d}/cwd")
        return pid

    def listens(self, pid, path, flags="00010000"):
        self.inode += 1
        os.symlink(f"socket:[{self.inode}]", f"{self.proc}/{pid}/fd/{self.inode}")
        self.unix.append(f"0000000000000000: 00000002 00000000 {flags} 0001 01 {self.inode} {path}\n")
        with open(f"{self.proc}/net/unix", "w") as f:
            f.writelines(self.unix)

    def script(self, name, text):
        path = f"{self.d}/{name}"
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o755)
        return path

    def claude(self, pid, status="idle", inbox=True, record=None, sid=SID, **kw):
        """A Claude session with its record and its inbox."""
        sock = f"{self.d}/{pid}.sock"
        self.add(pid, kw.pop("ppid", 1), "claude", ["claude", *kw.pop("args", [])], tty=kw.pop("tty", pts(1)), **kw)
        if inbox:
            s = socket.socket(socket.AF_UNIX)
            s.bind(sock)
            self.case.addCleanup(s.close)
            self.listens(pid, sock)
        d = {"pid": pid, "procStart": str(pid * 10), "sessionId": sid, "cwd": f"{self.home}/work", "kind": "interactive",
             "status": status, "messagingSocketPath": sock, "name": "a name", **(record or {})}
        with open(f"{self.home}/.claude/sessions/{pid}.json", "w") as f:
            json.dump(d, f)
        return pid

    def write(self, path, data):
        path = f"{self.home}/{path}"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data) if isinstance(data, dict)
                    else "".join(json.dumps(r) + "\n" for r in data))
        return path

    def rollout(self, tid, *events, source="cli", more=()):
        return self.write(f".codex/sessions/rollout-2026-12-19T15-08-59-{tid}.jsonl",
                          [{"type": "session_meta", "payload": {"id": tid, "cwd": "/w/codex", "source": source}}, *more,
                           *({"type": "event_msg", "payload": {"type": e}} for e in events)])

    def herdr(self, pid, panes, **kw):
        """A herdr server whose panes are {pane: (shell pid, [foreground pids], its word for the agent)}."""
        answers = {"pane list": {"panes": [{"pane_id": p} for p in panes]},
                   "agent list": {"agents": [{"pane_id": p, "agent_status": w} for p, (_, _, w) in panes.items() if w]},
                   **{f"pane process-info --pane {p}": {"process_info": {"shell_pid": sh, "foreground_processes": [{"pid": q} for q in fg]}}
                      for p, (sh, fg, _) in panes.items()}}
        exe = self.script("herdr", "#!/usr/bin/python3 -I\nimport json, os, sys\n"
                          f"assert os.environ['HERDR_SOCKET_PATH'] == {self.d + '/herdr.sock'!r}\n"
                          f"print(json.dumps({{'result': {answers!r}[' '.join(sys.argv[1:])]}}))\n")
        self.add(pid, 1, "herdr", ["herdr", "server"], exe=exe, **kw)
        self.listens(pid, f"{self.d}/herdr-client.sock")
        self.listens(pid, f"{self.d}/herdr.sock")

    def tmux(self, pid, text):
        exe = self.script("tmux", f"#!/bin/sh\n[ \"$1 $2\" = '-S {self.d}/tmux.sock' ] && printf '%s\\n' '{text}'\n")
        self.add(pid, 1, "tmux: server", ["tmux", "new"], exe=exe)
        self.listens(pid, f"{self.d}/tmux.sock")

    def look(self):
        """{pid, or the thread of a Codex service: its session}, looked at in this process."""
        table = agents.processes()
        found, services = agents.candidates(table)
        mine, services = found.get(ME, {}), services.get(ME, [])
        rows = agentlook.look({"table": agents.of_user(ME, mine, services, table), "agents": sorted(mine), "services": services})
        return {r["sid"] if r["service"] and r["sid"] else r["pid"]: r for r in rows}


class ClaudeTest(unittest.TestCase):
    def setUp(self):
        self.box = Box(self)

    def one(self, pid=50):
        return self.box.look()[pid]

    def test_its_words_for_what_it_does(self):
        for pid, (word, state) in enumerate((("idle", "idle"), ("busy", "working"), ("waiting", "waiting"),
                                             ("shell", "idle"), ("a word of tomorrow", "working"), (None, "unknown")), 50):
            self.box.claude(pid, word)
            s = self.one(pid)
            self.assertEqual((s["state"], s["sid"], s["name"]), (state, SID, "a name"), word)
            self.assertEqual(s["jobs"], 1 if word == "shell" else 0)

    def test_the_inbox(self):
        self.box.claude(50)
        self.assertEqual((self.one()["route"], self.one()["noway"]), ("its inbox", None))
        self.box.claude(51, "busy")
        self.assertEqual(self.one(51)["route"], "its inbox")
        self.box.claude(52, inbox=False)
        self.assertEqual(self.one(52)["noway"], "it has no inbox for messages")
        self.box.claude(53, inbox=False, record={"messagingSocketPath": f"{self.box.d}/50.sock"})   # another session's
        self.assertEqual(self.one(53)["noway"], "it has no inbox for messages")
        self.box.claude(55, inbox=False)                                  # left there, and nobody listens any more
        self.box.listens(55, f"{self.box.d}/55.sock", flags="00000000")
        self.assertEqual(self.one(55)["noway"], "it has no inbox for messages")
        self.box.claude(56)                                               # its name is gone: nobody gets in
        os.unlink(f"{self.box.d}/56.sock")
        self.assertEqual(self.one(56)["noway"], "it has no inbox for messages")
        self.box.claude(54, inbox=False, record={"messagingSocketPath": ["no", "path"]})
        self.assertEqual(self.one(54)["noway"], "it has no inbox for messages")

    def test_a_record_of_another_process(self):
        """The pid was used again: what the old session's file says is nothing about this one."""
        self.box.claude(50, "idle", record={"procStart": "1"})
        self.assertEqual((self.one()["state"], self.one()["route"]), ("unknown", None))
        self.assertIn("no record", self.one()["noway"])

    def test_no_record_or_a_strange_one(self):
        self.box.add(50, 1, "claude", ["claude"], tty=pts(1))
        self.assertEqual(self.one()["state"], "unknown")
        for text in ("[]", "{", "null", "[" * 100000):
            self.box.write(".claude/sessions/50.json", text)
            self.assertEqual(self.one()["state"], "unknown")
        os.unlink(f"{self.box.home}/.claude/sessions/50.json")
        os.mkfifo(f"{self.box.home}/.claude/sessions/50.json")       # nobody writes to it: it mustn't hang
        self.assertEqual(self.one()["state"], "unknown")

    def test_its_own_helpers_are_no_sessions(self):
        self.box.claude(50, record={"kind": "daemon-worker"})
        self.box.add(51, 1, "claude", ["claude", "daemon", "run"])
        self.box.add(52, 1, "claude", ["claude", "mcp", "serve"])
        self.assertEqual(self.box.look(), {})

    def test_a_prompt_that_names_a_helper(self):
        for pid, args in enumerate((["write a daemon", "daemon"], ["-p", "daemon"], ["--model", "haiku", "--print", "mcp"],
                                    ["--model", "mcp"], ["--name", "daemon", "-p", "hello"], ["--", "daemon"]), 50):
            self.box.claude(pid, args=args)
            self.assertEqual(self.one(pid)["state"], "idle", args)
        self.box.claude(60, args=["mcp", "serve"])
        self.box.add(61, 1, "codex", ["codex", "-c", "a=b", "-c", "c=d", "mcp-server"])
        self.box.add(62, 1, "codex", ["codex", '--config=model="x"', "--enable", "y", "mcp-server"])
        self.assertFalse({60, 61, 62} & set(self.box.look()))

    def test_another_config_folder(self):
        self.box.claude(50, env={"CLAUDE_CONFIG_DIR": f"{self.box.home}/other"})
        self.assertEqual(self.one()["state"], "unknown")
        os.rename(f"{self.box.home}/.claude", f"{self.box.home}/other")
        self.assertEqual(self.one()["state"], "idle")

    def test_a_question_needs_esc_first(self):
        self.box.claude(50, "waiting")                                    # a plain terminal
        self.assertEqual(self.one()["noway"], "it waits at a question, and hb can't press Esc there")
        self.box.add(40, 1, "screen", ["SCREEN", "-S", "x"])
        self.box.claude(51, "waiting", ppid=40)
        self.assertEqual((self.one(51)["place"], self.one(51)["noway"]),
                         ("screen", "it waits at a question, and hb can't press Esc in screen"))
        self.box.tmux(41, "/dev/pts/7 %3 main:0.1")
        self.box.add(42, 41, "bash", ["-bash"], tty=pts(7), front=False)
        self.box.claude(52, "waiting", ppid=42, tty=pts(7))
        s = self.one(52)
        self.assertEqual((s["place"], s["pane"], s["route"]), ("tmux", "main:0.1", "Esc at its question, then its inbox"))
        self.box.claude(53, "waiting", ppid=42, tty=pts(7), front=False)  # another program is in front there
        self.assertIn("can't press Esc in tmux", self.one(53)["noway"])
        self.box.claude(54, "waiting", ppid=42, tty=pts(8))               # a pane tmux doesn't list
        self.assertIn("can't press Esc in tmux", self.one(54)["noway"])

    def test_suspended(self):
        self.box.claude(50, state="T")
        self.assertEqual(self.one()["noway"], "it is suspended")

    def test_permission_mode_decides_without_a_setting(self):
        log = f".claude/projects/-w/{SID}.jsonl"
        self.box.claude(50)
        for mode, held in (("default", False), ("auto", False), ("acceptEdits", False), ("plan", False), ("bypassPermissions", True)):
            self.box.write(log, [{"type": "user", "permissionMode": "bypassPermissions" if not held else "default"},
                                 {"type": "permission-mode", "permissionMode": mode}, {"type": "assistant"}])
            self.assertEqual("holds messages" in (self.one()["noway"] or ""), held, mode)
        os.unlink(f"{self.box.home}/{log}")                               # no word yet: how it was started
        self.assertEqual(self.one()["route"], "its inbox")
        self.box.claude(51, args=["--dangerously-skip-permissions"])
        self.assertIn("crossSessionInbound", self.one(51)["noway"])
        for pid, args, held in ((52, ["--permission-mode", "bypassPermissions"], True),
                                (53, ["--permission-mode=bypassPermissions"], True),
                                (54, ["what does bypassPermissions do, and --dangerously-skip-permissions?"], False),
                                (55, ["--permission-mode", "plan"], False),
                                (56, ["--", "--dangerously-skip-permissions"], False),
                                (57, ["--", "--permission-mode=bypassPermissions"], False)):
            self.box.claude(pid, args=args)
            self.assertEqual("crossSessionInbound" in (self.one(pid)["noway"] or ""), held, args)
        self.box.write(log, [{"type": "permission-mode", "permissionMode": "plan"}])    # plan, with the way to skip open
        self.assertIn("crossSessionInbound", self.one(51)["noway"])
        self.assertIn("crossSessionInbound", self.one(52)["noway"])
        self.box.write(log, [{"type": "permission-mode", "permissionMode": "default"}])  # switched back since
        self.assertEqual(self.one(51)["route"], "its inbox")

    def test_the_setting(self):
        """crossSessionInbound: managed settings, then --settings, then the user's; a project may only refuse."""
        self.box.claude(50, args=["--dangerously-skip-permissions"])
        mine, project = ".claude/settings.json", "work/.claude/settings.local.json"
        self.box.write(mine, {"crossSessionInbound": "accept"})
        self.assertEqual(self.one()["route"], "its inbox")
        self.box.write(project, {"crossSessionInbound": "hold"})          # not a project's to say
        self.assertEqual(self.one()["route"], "its inbox")
        self.box.write(project, {"crossSessionInbound": "refuse"})
        self.assertIn("its project's settings refuse", self.one()["noway"])
        os.unlink(f"{self.box.home}/{project}")
        os.makedirs(f"{self.box.d}/etc")
        with open(f"{self.box.d}/etc/managed-settings.json", "w") as f:
            json.dump({"crossSessionInbound": "hold"}, f)
        self.assertEqual(self.one()["noway"], "its settings hold messages (crossSessionInbound)")
        os.makedirs(f"{self.box.d}/etc/managed-settings.d")               # its files come after, the last one wins
        for name, value in (("10.json", "refuse"), ("20.json", "accept")):
            with open(f"{self.box.d}/etc/managed-settings.d/{name}", "w") as f:
                json.dump({"crossSessionInbound": value}, f)
        self.assertEqual(self.one()["route"], "its inbox")
        shutil.rmtree(f"{self.box.d}/etc")
        self.box.claude(51, args=["--settings", '{"crossSessionInbound": "refuse"}'])
        self.assertEqual(self.one(51)["noway"], "its settings refuse messages (crossSessionInbound)")
        self.box.write("work/mine.json", {"crossSessionInbound": "refuse"})
        self.box.claude(52, args=["--settings=mine.json"])
        self.assertEqual(self.one(52)["noway"], "its settings refuse messages (crossSessionInbound)")

    def test_jobs(self):
        self.box.claude(50)
        mine = {"CLAUDE_CODE_SESSION_ID": SID}
        self.box.add(60, 50, "node", ["node", "mcp-server.js"], env=mine, leader=50)       # an MCP server
        self.box.add(59, 60, "sh", ["sh", "-c", "x"], env=mine, leader=50)                 # and its own work
        self.assertEqual(self.one()["jobs"], 0)
        self.box.add(61, 50, "bash", ["/bin/bash", "-c", "make"], env=mine)
        self.box.add(62, 61, "make", ["make"], env=mine)                                   # the same job
        self.box.add(63, 1, "python3", ["python3", "-m", "http.server"], env=mine)         # left its parent
        self.box.add(64, 50, "bash", ["/bin/bash", "-c", "x"], env={"CLAUDE_CODE_SESSION_ID": "another"})
        self.box.add(65, 1, "tmux: server", ["tmux", "new"], env=mine)                     # started from a session:
        self.box.add(66, 65, "bash", ["-bash"], env=mine)                                  # what a person does in it
        self.box.add(67, 66, "vim", ["vim"], env=mine)                                     # isn't the session's
        self.assertEqual(self.one()["jobs"], 2)
        self.box.add(68, 50, "make", ["make"], env=mine)                                   # bash -c 'exec make'
        self.assertEqual(self.one()["jobs"], 3)
        self.box.add(70, 1, "catatonit", ["catatonit", "-P"], env=mine)                    # what a command leaves for the next one
        self.box.add(71, 1, "ssh", ["ssh: /home/alice/.ssh/cm-1 [mux]"], env=mine)
        self.box.add(72, 1, "gpg-agent", ["/usr/bin/gpg-agent", "--homedir", "/home/alice/.gnupg", "--use-standard-socket", "--daemon"], env=mine)
        self.assertEqual(self.one()["jobs"], 3)
        self.box.add(73, 1, "catatonit", ["catatonit", "--", "make"], env=mine)            # a container's first process
        self.box.add(74, 1, "ssh", ["ssh", "box", "make"], env=mine)
        self.box.add(75, 1, "dirmngr", ["dirmngr", "--fetch-crl", "http://x"], env=mine)
        self.assertEqual(self.one()["jobs"], 6)


class CodexTest(unittest.TestCase):
    def setUp(self):
        self.box = Box(self)

    def own(self, pid, *files, args=("-c", "x=y"), **kw):
        return self.box.add(pid, kw.pop("ppid", 1), kw.pop("comm", "codex"), ["codex", *args], tty=kw.pop("tty", pts(1)), files=files, **kw)

    def lock(self, tid=TID):
        return f"{self.box.home}/.codex/thread-writer-locks/{tid}.lock"

    def service(self, threads, pid=30, ppid=1, **kw):
        os.makedirs(f"{self.box.home}/.codex/app-server-control", exist_ok=True)
        path = f"{self.box.home}/.codex/app-server-control/app-server-control.sock"
        server = CodexServer(path, threads, **kw)
        self.addCleanup(server.sock.close)
        self.box.add(pid, ppid, "codex", ["codex", "app-server", "--listen", "unix://"])
        self.box.listens(pid, path)
        return server

    def test_run_by_itself(self):
        for pid, (events, state, route) in enumerate(((("task_started", "task_complete"), "idle", "codex queue"),
                                                      (("task_started", "turn_aborted"), "idle", "codex queue"),
                                                      (("task_complete", "task_started", "item_completed"), "working", None),
                                                      ((), "idle", "codex queue")), 50):
            tid = TID[:-2] + str(pid)
            self.own(pid, self.lock(tid), self.box.rollout(tid, *events))
            s = self.box.look()[pid]
            self.assertEqual((s["state"], s["route"], s["sid"], s["cwd"]), (state, route, tid, "/w/codex"), events)
            if not route:
                self.assertIn("only in herdr", s["noway"])
        self.own(60, self.lock())                                         # before its first turn: no rollout yet
        self.assertEqual((self.box.look()[60]["state"], self.box.look()[60]["route"]), ("idle", "codex queue"))
        self.assertEqual(self.box.look()[60]["cwd"], f"{self.box.home}/work")

    def test_a_turn_longer_than_one_block(self):
        """The last turn's beginning is far back, and a row may be cut by a block's edge anywhere."""
        rows = [{"type": "event_msg", "payload": {"type": "item_completed", "text": "x" * n}} for n in (200_000, 70_001, 400_003)]
        self.own(50, self.lock(), self.box.rollout(TID, more=[{"type": "event_msg", "payload": {"type": "task_started"}}, *rows]))
        self.assertEqual(self.box.look()[50]["state"], "working")

    def test_a_turn_longer_than_hb_reads(self):
        path = self.box.rollout(TID, more=[{"type": "x", "text": "x" * 3000}] * 20)
        self.own(50, self.lock(), path)
        self.assertEqual(self.box.look()[50]["state"], "idle")            # read to its beginning: no turn
        old, agentlook.TAIL_MAX = agentlook.TAIL_MAX, 20_000
        self.addCleanup(setattr, agentlook, "TAIL_MAX", old)
        self.assertEqual(self.box.look()[50]["state"], "working")

    def test_its_helpers_threads(self):
        """A thread another one started isn't a session, but while it works the session does."""
        other = TID[:-2] + "99"
        self.own(50, self.lock(TID), self.lock(other), self.box.rollout(TID, "task_started", "task_complete"),
                 self.box.rollout(other, "task_started", source={"subagent": "review"}))
        s = self.box.look()[50]
        self.assertEqual((s["sid"], s["state"]), (TID, "working"))
        self.box.add(60, 1, "make", ["make"], env={"CODEX_THREAD_ID": other})
        self.assertEqual(self.box.look()[50]["jobs"], 1)
        first = "00" + TID[2:]                                            # its ID sorts before the session's
        self.own(51, self.lock(TID), self.lock(first), self.box.rollout(first, "task_complete", source={"subagent": "x"}))
        self.assertEqual(self.box.look()[51]["sid"], TID)

    def test_exec_takes_no_messages(self):
        self.own(50, self.lock(), self.box.rollout(TID, "task_started", source="exec"), args=["exec", "do it"], tty=0)
        s = self.box.look()[50]
        self.assertEqual((s["state"], s["noway"]), ("working", "a run without a terminal session takes no messages"))

    def test_the_service(self):
        base_ = {"cwd": f"{self.box.home}/work", "ephemeral": False, "parentThreadId": None}
        server = self.service({
            "t-idle": {**base_, "status": {"type": "idle"}, "name": "one"},
            "t-busy": {**base_, "status": {"type": "active", "activeFlags": []}},
            "t-asks": {**base_, "status": {"type": "active", "activeFlags": ["waitingOnApproval"]}},
            "t-input": {**base_, "status": {"type": "active", "activeFlags": ["waitingOnUserInput"]}},
            "t-error": {**base_, "status": {"type": "systemError"}},
            "t-gone": {**base_, "status": {"type": "notLoaded"}},
            "t-title": {**base_, "status": {"type": "idle"}, "ephemeral": True},
            "t-gones": {**base_, "status": {"type": "active"}, "parentThreadId": "t-gone"},
            "t-goner": {**base_, "status": {"type": "idle"}, "parentThreadId": "t-gone"},
            "t-helped": {**base_, "status": {"type": "idle"}},
            "t-help": {**base_, "status": {"type": "idle"}, "parentThreadId": "t-helped"},
            "t-help2": {**base_, "status": {"type": "active"}, "parentThreadId": "t-help"}})
        self.box.add(31, 1, "codex", ["codex", "app-server", "daemon", "pid-update-loop"])
        self.own(50, args=())                                             # its window: the same session
        self.box.add(60, 30, "codex-linux-san", ["codex-linux-sandbox"], env={"CODEX_THREAD_ID": "t-idle"})
        self.box.add(61, 30, "codex-linux-san", ["codex-linux-sandbox"], env={"CODEX_THREAD_ID": "t-help2"})
        self.box.add(62, 61, "make", ["make"], env={"CODEX_THREAD_ID": "t-help2"})
        got = self.box.look()
        self.assertEqual({k: s["state"] for k, s in got.items()},
                         {"t-idle": "idle", "t-busy": "working", "t-asks": "waiting", "t-input": "waiting", "t-error": "idle",
                          "t-helped": "working",                                                           # its helper's helper is
                          "t-gones": "working"})                                                           # whose session isn't there
        self.assertEqual((got["t-gones"]["route"], got.pop("t-gones")["noway"]), (None, "it helps a session that Codex has put away"))
        self.assertEqual({s["route"] for s in got.values()}, {"Codex's background service"})
        self.assertEqual((got["t-idle"]["jobs"], got["t-busy"]["jobs"], got["t-idle"]["name"]), (1, 0, "one"))
        self.assertEqual(got["t-helped"]["jobs"], 1)
        self.assertIn("pong", server.asked)
        self.assertEqual(set(server.asked), {"initialize", "initialized", "thread/loaded/list", "thread/read", "pong"})   # it only looks

    def test_a_window_is_no_session(self):
        """A plain codex shows what the service runs; before that is up, there is nothing in it."""
        self.own(50, args=())
        got = self.box.look()
        self.assertEqual([(s["pid"], s["state"], s["cwd"]) for s in got.values()], [(50, "idle", f"{self.box.home}/work")])
        self.assertIn("nothing to tell", got[50]["route"])
        self.service({})
        self.assertEqual(self.box.look(), {})
        os.symlink(f"{self.box.home}/.codex", f"{self.box.home}/link")                     # the same one, named otherwise
        self.own(51, args=(), env={"CODEX_HOME": f"{self.box.home}/link/"})
        self.own(52, args=(), env={"CODEX_HOME": f"{self.box.home}/.codex/"})
        self.assertEqual(self.box.look(), {})
        self.own(53, args=(), env={"CODEX_HOME": f"{self.box.home}/other"})
        self.assertEqual(list(self.box.look()), [53])

    def test_a_service_below_tmux(self):
        """Started from a pane: it stays the service, and the other sessions are still told of."""
        self.box.tmux(20, "/dev/pts/1 %1 main:0.0")
        self.box.claude(50)
        server = self.service({t: {"status": {"type": "idle"}, "cwd": "/w"} for t in ("t-1", "t-2")}, ppid=20)
        self.assertEqual({k: s["state"] for k, s in self.box.look().items()}, {50: "idle", "t-1": "idle", "t-2": "idle"})
        self.assertTrue(server.asked)

    def test_a_service_that_cant_be_asked(self):
        old, agentlook.ASK_SECONDS = agentlook.ASK_SECONDS, 1
        self.addCleanup(setattr, agentlook, "ASK_SECONDS", old)
        for mode, why in (("http", "protocol"), ("silent", "in time")):
            with self.subTest(mode):
                box = self.box = Box(self)
                init = agentlook.CodexService.__init__.__defaults__
                agentlook.CodexService.__init__.__defaults__ = (1,)
                self.addCleanup(setattr, agentlook.CodexService.__init__, "__defaults__", init)
                self.service({}, mode=mode)
                s = box.look()[30]
                self.assertEqual((s["state"], s["route"]), ("unknown", None))
                self.assertIn("can't be asked", s["noway"])

    def test_an_editors(self):
        """An app-server started by an editor runs its threads itself, and nobody can be told there."""
        self.box.add(50, 1, "codex", ["codex", "app-server"], files=[self.lock(), self.box.rollout(TID, "task_started")])
        self.box.add(51, 1, "codex", ["codex", "app-server"])
        got = self.box.look()
        self.assertEqual(list(got), [50])
        self.assertEqual((got[50]["state"], got[50]["noway"]), ("working", "it runs in an editor, where hb can't reach it"))

    def test_in_herdr(self):
        self.box.add(40, 20, "bash", ["-bash"], tty=pts(1))
        self.own(50, self.lock(), self.box.rollout(TID, "task_started"), ppid=40)
        self.box.herdr(20, {"w1:p1": (40, [50], "working")})
        s = self.box.look()[50]
        self.assertEqual((s["place"], s["pane"], s["state"], s["route"]), ("herdr", "w1:p1", "working", "typed in herdr"))
        shutil.rmtree(f"{self.box.proc}/20")
        self.box.herdr(20, {"w1:p1": (40, [50], "blocked")})              # an approval
        s = self.box.look()[50]
        self.assertEqual((s["state"], s["route"]), ("waiting", "Esc at its question, then typed in herdr"))
        shutil.rmtree(f"{self.box.proc}/20")
        self.box.herdr(20, {"w1:p1": (40, [77], None)})                   # another program is in front of it
        s = self.box.look()[50]
        self.assertEqual((s["pane"], s["state"], s["route"]), ("w1:p1", "working", None))
        self.assertIn("only in herdr", s["noway"])


class AgyAndHerdrTest(unittest.TestCase):
    def setUp(self):
        self.box = Box(self)

    def agy(self, pid, **kw):
        return self.box.add(pid, kw.pop("ppid", 1), "agy", ["agy", *kw.pop("args", [])], tty=pts(3),
                            files=[f"{self.box.home}/.gemini/antigravity-cli/presence/{SID}.lock"], **kw)

    def test_outside_herdr(self):
        self.agy(50)
        s = self.box.look()[50]
        self.assertEqual((s["state"], s["sid"], s["noway"]), ("unknown", SID, "agy takes messages only in herdr"))
        self.agy(51, args=["-p", "do it"])
        s = self.box.look()[51]
        self.assertEqual((s["state"], s["noway"]), ("working", "a run without a terminal session takes no messages"))

    def test_herdrs_words(self):
        panes = {}
        for i, (word, state, route) in enumerate((("idle", "idle", "typed in herdr"), ("done", "idle", "typed in herdr"),
                                                  ("working", "working", "typed in herdr"), ("unknown", "unknown", None),
                                                  ("blocked", "waiting", "Esc at its question, then typed in herdr"))):
            self.box.add(40 + i, 20, "bash", ["-bash"], tty=pts(3))
            self.agy(50 + i, ppid=40 + i)
            panes[f"w1:p{i}"] = (40 + i, [50 + i], word), state, route
        self.box.herdr(20, {k: v[0] for k, v in panes.items()})
        got = self.box.look()
        for i, (pane, (_, state, route)) in enumerate(panes.items()):
            self.assertEqual((got[50 + i]["pane"], got[50 + i]["state"], got[50 + i]["route"]), (pane, state, route))

    def test_in_the_background_of_its_pane(self):
        self.box.add(40, 20, "bash", ["-bash"], tty=pts(3))
        self.agy(50, ppid=40)
        self.box.herdr(20, {"w1:p1": (40, [77], "idle")})
        s = self.box.look()[50]
        self.assertEqual((s["pane"], s["state"], s["route"]), ("w1:p1", "unknown", None))

    def test_a_herdr_that_doesnt_answer(self):
        self.box.add(40, 20, "bash", ["-bash"], tty=pts(3))
        self.agy(50, ppid=40)
        self.box.claude(51, ppid=40)
        self.box.claude(52, "waiting", ppid=40)
        self.box.herdr(20, {})
        for text in ("exit 1", "echo nonsense", "echo '[]'", "echo '{\"result\": 3}'"):
            self.box.script("herdr", f"#!/bin/sh\n{text}\n")
            got = self.box.look()
            self.assertEqual((got[50]["state"], got[50]["route"]), ("unknown", None), text)
            self.assertEqual(got[51]["route"], "its inbox")                # needs no herdr
            self.assertIn("can't press Esc in herdr", got[52]["noway"])

    def test_jobs(self):
        self.agy(50)
        mine = {"ANTIGRAVITY_CONVERSATION_ID": SID}
        self.box.add(60, 50, "node", ["node", "mcp.js"], env=mine)
        self.box.add(61, 50, "sleep", ["sleep", "20"], env={**mine, "ANTIGRAVITY_SOURCE_METADATA": "{}"}, tty=pts(9))
        self.assertEqual(self.box.look()[50]["jobs"], 1)


class TellTest(unittest.TestCase):
    """Sending, each route against a program that behaves as measured, and what counts as read."""

    def setUp(self):
        self.box = Box(self)
        self.addCleanup(setattr, agentlook.time, "sleep", agentlook.time.sleep)
        self.log = f"{self.box.d}/log"

    def tell(self, text="[hb notice T1] hello", cancel=True, to=None, quiet=0, own=None):
        table = agents.processes()
        found, services = agents.candidates(table)
        mine, services = found.get(ME, {}), services.get(ME, [])
        job = {"table": agents.of_user(ME, mine, services, table), "agents": sorted(mine), "services": services, "text": text, "cancel": cancel,
               "quiet": quiet, "own": own or {}}
        job["to"] = to or [agentlook.key(s) for _, s in agentlook.find(job)]
        return agentlook.tell(job)

    def logged(self):
        try:
            with open(self.log) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def inbox(self, pid):
        """Claude's inbox, for real: what arrives in it."""
        got, path = [], f"{self.box.d}/{pid}.sock"
        os.unlink(path)
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(path)
        srv.listen(4)
        self.addCleanup(srv.close)

        def run():
            while True:
                try:
                    c, _ = srv.accept()
                    got.append(c.makefile("rb").read())
                    c.close()
                except OSError:
                    return
        threading.Thread(target=run, daemon=True).start()
        return got

    def arrived(self, got, n=1):
        agentlook.until(lambda: len(got) >= n, 5)
        return [json.loads(x)["message"]["content"] for x in got]

    def test_claudes_inbox(self):
        for pid, word in ((50, "idle"), (51, "busy")):
            self.box.claude(pid, word)
            got = self.inbox(pid)
            self.assertEqual(self.tell(to=[f"claude:{pid}"]), {f"claude:{pid}": {"sent": True}})
            self.assertEqual(self.arrived(got), ["[hb notice T1] hello"])
            self.assertTrue(got[0].endswith(b"\n"))

    def test_claude_at_a_question(self):
        """Esc in its pane, and the text only when the question is gone."""
        self.box.add(42, 41, "bash", ["-bash"], tty=pts(7), front=False)
        self.box.claude(50, "waiting", ppid=42, tty=pts(7))
        record = f"{self.box.home}/.claude/sessions/50.json"
        exe = self.box.script("tmux", f"""#!/bin/sh
case $3 in list-panes) echo '/dev/pts/7 %3 main:0.1';;
send-keys) echo "$@" >> {self.log}; [ -e {self.box.d}/deaf ] || sed -i 's/"waiting"/"idle"/' {record};; esac
""")
        self.box.add(41, 1, "tmux: server", ["tmux", "new"], exe=exe)
        self.box.listens(41, f"{self.box.d}/tmux.sock")
        got = self.inbox(50)
        self.assertEqual(self.tell(cancel=False)["claude:50"], {"sent": True})     # a call-off waits for the answer
        self.assertEqual((self.logged(), self.arrived(got)), ([], ["[hb notice T1] hello"]))
        r = self.tell(text="[hb notice T2] x")["claude:50"]
        self.assertEqual((r["sent"], sorted(r)), (True, ["after", "before", "sent"]))
        self.assertEqual(self.logged(), [f"-S {self.box.d}/tmux.sock send-keys -t %3 Escape"])
        self.assertEqual(self.arrived(got, 2)[1], "[hb notice T2] x")
        with open(record) as f:
            d = json.load(f)
        with open(record, "w") as f:
            json.dump({**d, "status": "waiting"}, f)
        open(f"{self.box.d}/deaf", "w").close()
        until = agentlook.until
        self.addCleanup(setattr, agentlook, "until", until)
        agentlook.until = lambda fine, seconds, step=0.25: until(fine, 0.3, 0.1)
        self.assertEqual((self.tell()["claude:50"]["sent"], self.tell()["claude:50"]["why"]), (False, "its question stayed open"))
        self.assertEqual(len(got), 2)

    def test_claude_that_cant_be_told(self):
        self.box.claude(50, "waiting")                                    # a plain terminal: no Esc there
        got = self.inbox(50)
        self.assertIn("can't press Esc", self.tell()["claude:50"]["why"])
        self.assertEqual(got, [])
        self.assertEqual(self.tell(cancel=False)["claude:50"], {"sent": True})     # but a call-off can wait in its inbox
        self.assertEqual(self.arrived(got), ["[hb notice T1] hello"])
        self.box.claude(53, "waiting", args=["--dangerously-skip-permissions"])
        self.inbox(53)
        self.assertIn("holds messages", self.tell(cancel=False)["claude:53"]["why"])
        self.box.claude(54, "waiting", inbox=False, record={"messagingSocketPath": None})
        self.assertIn("couldn't be reached", self.tell(cancel=False)["claude:54"]["why"])
        self.box.claude(51, args=["--dangerously-skip-permissions"])
        self.inbox(51)
        for cancel in (True, False):
            self.assertIn("holds messages", self.tell(cancel=cancel)["claude:51"]["why"])
        self.box.claude(52, "waiting", inbox=False)
        self.assertFalse(self.tell(cancel=False)["claude:52"]["sent"])

    def service(self, **threads):
        os.makedirs(f"{self.box.home}/.codex/app-server-control", exist_ok=True)
        path = f"{self.box.home}/.codex/app-server-control/app-server-control.sock"
        server = CodexServer(path, {k: {"cwd": "/w", "ephemeral": False, **v} for k, v in threads.items()})
        self.addCleanup(server.sock.close)
        self.box.add(30, 1, "codex", ["codex", "app-server"])
        self.box.listens(30, path)
        return server

    def test_codex_service(self):
        turn = {"type": "event_msg", "payload": {"type": "task_started", "turn_id": "turn-1"}}
        busy_, asks = self.box.rollout(TID, more=[turn]), self.box.rollout(TID[:-1] + "0", more=[turn])
        server = self.service(idle={"status": {"type": "idle"}},
                              busy={"status": {"type": "active"}, "turn": "turn-1", "path": busy_},
                              asks={"status": {"type": "active", "activeFlags": ["waitingOnApproval"]}, "turn": "turn-1", "path": asks},
                              late={"status": {"type": "active"}, "turn": "turn-2", "path": busy_})
        out = self.tell()
        self.assertEqual({k: r["sent"] for k, r in out.items()}, dict.fromkeys(("codex:idle", "codex:busy", "codex:asks", "codex:late"), True))
        text = "[hb notice T1] hello"
        self.assertEqual(sorted(server.turns, key=str), sorted([
            ("turn/start", "idle", None, text), ("turn/steer", "busy", "turn-1", text),
            ("turn/interrupt", "asks", "turn-1", None), ("turn/start", "asks", None, text),
            ("turn/start", "late", None, text)], key=str))                # that turn ended meanwhile: a new one
        ended = self.box.rollout(TID[:-1] + "1", "task_complete", more=[turn])
        self.assertEqual((agentlook.open_turn(busy_), agentlook.open_turn(ended), agentlook.open_turn(None)), ("turn-1", None, None))
        server = self.service_again(server, asks={"status": {"type": "active", "activeFlags": ["waitingOnApproval"]}, "turn": "turn-1", "path": asks})
        self.assertEqual(self.tell(cancel=False), {"codex:asks": {"sent": False, "why": "it waits at a question"}})
        self.assertEqual(server.turns, [])

    def service_again(self, server, **threads):
        server.threads, server.turns = {k: {"cwd": "/w", "ephemeral": False, **v} for k, v in threads.items()}, []
        return server

    def test_codex_queue(self):
        exe = self.box.script("codex", f'#!/bin/sh\nprintf "%s|" "$CODEX_HOME" "$@" >> {self.log}; [ ! -e {self.box.d}/deaf ]\n')
        self.box.add(50, 1, "codex", ["codex", "-c", "x=y"], tty=pts(1), exe=exe, env={"CODEX_HOME": f"{self.box.home}/.codex"},
                     files=[f"{self.box.home}/.codex/thread-writer-locks/{TID}.lock"])
        self.assertEqual(self.tell(), {"codex:50": {"sent": True}})
        self.assertEqual(self.logged(), [f"{self.box.home}/.codex|queue|--thread|{TID}|--message|[hb notice T1] hello|"])
        open(f"{self.box.d}/deaf", "w").close()
        self.assertEqual(self.tell()["codex:50"]["why"], "codex queue didn't take it")

    AGY = "\\033[0m\\033[38;2;60;64;67m──────────────\\033[0m\\r\\n\\033[0m\\033[38;2;138;180;248m>\\033[0m {}\\r\\n\\033[0m──────────────\\r\\n? for shortcuts\\n"

    def typed_in(self, word, line="", kind="agy"):
        """A session in a herdr pane whose agent has that state, and whose input line shows that."""
        shutil.rmtree(self.box.proc)
        os.makedirs(f"{self.box.proc}/net")
        self.box.unix = self.box.unix[:1]
        for f in ("log", "state"):
            with open(f"{self.box.d}/{f}", "w") as h:
                h.write(word if f == "state" else "")
        self.box.add(1, 0, "systemd", ["/sbin/init"])
        self.box.add(40, 20, "bash", ["-bash"], tty=pts(3))
        lock = f"{self.box.home}/g/presence/{SID}.lock" if kind == "agy" else f"{self.box.home}/.codex/thread-writer-locks/{TID}.lock"
        files = [lock] + ([self.box.rollout(TID, "task_started")] if kind == "codex" else [])
        self.box.add(50, 40, kind, [kind, "-c", "x=y"], tty=pts(3), files=files)
        exe = self.box.script("herdr", f"""#!/bin/bash
state=$(cat {self.box.d}/state)
case "$1 $2" in
"pane list") echo '{{"result": {{"panes": [{{"pane_id": "w1:p1"}}]}}}}';;
"agent list") echo '{{"result": {{"agents": [{{"pane_id": "w1:p1", "agent_status": "'$state'"}}]}}}}';;
"pane process-info") echo '{{"result": {{"process_info": {{"shell_pid": 40, "foreground_processes": [{{"pid": 50}}]}}}}}}';;
"pane read") printf '{line if line == "none" else self.AGY.format(line)}';;
*) printf '%s|' "$@" >> {self.log}; echo >> {self.log}
   [ "$2 $4" = "send-keys esc" ] && [ ! -e {self.box.d}/deaf ] && echo -n {"working" if kind == "agy" else "idle"} > {self.box.d}/state
   [ "$1 $2 $state" = "agent prompt blocked" ] && exit 1
   echo '{{"result": {{}}}}';;
esac
""")
        self.box.add(20, 1, "herdr", ["herdr", "server"], exe=exe)
        self.box.listens(20, f"{self.box.d}/herdr.sock")

    def test_typed_in_herdr(self):
        prompt = "agent|prompt|w1:p1|[hb notice T1] hello|"
        hint = "\\033[0m\\033[38;2;154;160;166mAccept-edits mode\\033[0m"
        for word, keys in (("idle", [prompt]), ("done", [prompt]), ("working", [prompt, "pane|send-keys|w1:p1|alt+m|"]),
                           ("blocked", ["pane|send-keys|w1:p1|esc|", prompt, "pane|send-keys|w1:p1|alt+m|"])):   # Esc skips, it goes on
            for line in ("", hint):
                self.typed_in(word, line)
                r = self.tell()["agy:50"]
                self.assertEqual((r["sent"], self.logged(), "after" in r), (True, keys, True), (word, line))

    def test_nothing_is_typed_blind(self):
        for line, why in (("my draft", "its input line has a draft in it"), ("none", "hb can't see its input line")):
            self.typed_in("idle", line)
            self.assertEqual(self.tell()["agy:50"], {"sent": False, "why": why})
            self.assertEqual(self.logged(), [])
        self.typed_in("blocked")
        self.assertEqual(self.tell(cancel=False)["agy:50"]["why"], "it waits at a question")
        self.assertEqual(self.logged(), [])
        open(f"{self.box.d}/deaf", "w").close()
        until = agentlook.until
        self.addCleanup(setattr, agentlook, "until", until)
        agentlook.until = lambda fine, seconds, step=0.25: until(fine, 0.3, 0.1)
        self.assertEqual(self.tell()["agy:50"]["why"], "its question stayed open")
        self.assertEqual(self.logged(), ["pane|send-keys|w1:p1|esc|"])

    def test_no_key_where_somebody_types(self):
        """Neither a text nor Esc, by anyone's input but hb's own; a message that needs no key goes."""
        times, tty = {"at": 0}, "/dev/pts/3"
        self.addCleanup(setattr, agentlook.Keys, "at", agentlook.Keys.at)
        agentlook.Keys.at = lambda self: times["at"]
        now = int(time.time())
        for at, own, fine in ((now - 60, {}, False), (now - 7200, {}, True),
                              (now - 60, {tty: {"person": now - 7200, "own": now - 60}}, True),          # hb's own reminder
                              (now - 60, {tty: {"person": now - 1800, "own": now - 60}}, False),         # a person before it
                              (now - 50, {tty: {"person": now - 7200, "own": now - 60}}, False)):        # and after it
            times["at"] = at
            for word in ("idle", "blocked"):
                self.typed_in(word)
                r = self.tell(quiet=3600, own=own)["agy:50"]
                self.assertEqual((r["sent"], bool(self.logged())), (fine, fine), (at - now, own, word))
        self.assertEqual(r["why"], "someone typed in its terminal a short while ago")
        times["at"] = now
        shutil.rmtree(f"{self.box.proc}/50")
        self.box.claude(50, ppid=40, tty=pts(3))
        got = self.inbox(50)
        self.assertEqual(self.tell(quiet=3600)["claude:50"], {"sent": True})
        self.assertEqual(len(self.arrived(got)), 1)

    def test_somebody_types_between_two_of_hbs_keys(self):
        """Esc, and then the text only when nobody has typed since: an empty input line proves nothing."""
        now, seen = int(time.time()), []
        self.addCleanup(setattr, agentlook.Keys, "at", agentlook.Keys.at)
        # its input time at: the start, before Esc, after it; before the text, after it; before Alt+M, after it
        for times, keys, after in (([now - 7200, now - 7200, now, now, now, now, now], 3, now), ([now - 7200, now - 7200, now, now + 8], 1, now),
                                   ([now - 7200, now - 7200, now, now, now, now + 8], 2, now)):
            seen[:] = times
            agentlook.Keys.at = lambda self: seen.pop(0) if len(seen) > 1 else seen[0]
            self.typed_in("blocked")
            r = self.tell(quiet=3600)["agy:50"]
            self.assertEqual((r["sent"], r["after"]), (keys == 3, after), times)             # the key that stopped hb isn't hb's
            self.assertEqual(len(self.logged()), keys, times)

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_whose_terminal_it_is(self):
        """A user's answer counts for a terminal of theirs, as root's own look at the process names it."""
        self.box.claude(50)
        s, d = agents.sessions()[0], tempfile.mkdtemp()
        mine, at = f"{d}/tty", 5000
        open(mine, "w").close()
        os.utime(mine, (at, at))
        times = [10]                                                      # root's own look before: then the file's time
        self.addCleanup(setattr, agents, "input_at", agents.input_at)
        look = agents.input_at
        agents.input_at = lambda tty, uid: (times.pop() if look(tty, uid) is not None else None) if times else look(tty, uid)
        self.addCleanup(setattr, agents, "BOOT", agents.BOOT)
        self.addCleanup(setattr, agents, "processes", agents.processes)
        real = agents.processes
        for tty, answer, want in ((mine, {"before": 20, "after": 4000}, {"tty": mine, "before": 20, "after": 4000}),
                                  (mine, {"before": 1, "after": 4000}, {"tty": mine, "before": 10, "after": 4000}),   # root saw one later
                                  (mine, {"before": 20, "after": 9000}, {"tty": mine, "before": 20, "after": at}),    # not the future
                                  (mine, {"before": 20, "after": 4000, "tty": "/dev/pts/99"}, {"tty": mine, "before": 20, "after": 4000}),
                                  ("/etc/passwd", {"before": 1, "after": 4000}, {}),                                  # root's
                                  ("", {"before": 1, "after": 4000}, {}), (mine, {"before": "1", "after": 4000}, {}), (mine, {}, {})):
            times[:] = [10]
            agents.processes = lambda t=tty: {k: {**p, "tty": t} if k == 50 else p for k, p in real().items()}
            agents.BOOT = f"print({json.dumps({'told': {'claude:50': {'sent': True, **answer}}})!r})"
            self.assertEqual(agents.tell([s], "x", True, 0)[s["key"]], {"sent": True, "why": "", **want}, (tty, answer))
        agents.processes = lambda: {k: {**p, "tty": mine} if k == 50 else p for k, p in real().items()}
        agents.BOOT = ("import json, sys; j = json.load(sys.stdin); print(json.dumps({'told': {'claude:50': "
                       "{'why': json.dumps([j['own'], j['quiet'], j['cancel'], j['text']])}}}))")
        told = agents.tell([s], "x", False, 60, {mine: {"person": 1, "own": 2}, "/dev/pts/99": {"person": 3, "own": 4}})
        self.assertEqual(json.loads(told[s["key"]]["why"]), [{mine: {"person": 1, "own": 2}}, 60, False, "x"])       # no other user's
        agents.BOOT = "raise SystemExit(1)"
        self.assertIsNone(agents.tell([s], "x", True, 0)[s["key"]]["sent"])                                           # it may have gone out

    def test_codex_typed_while_it_works(self):
        self.typed_in("working", kind="codex")
        self.assertTrue(self.tell()["codex:50"]["sent"])
        self.assertEqual(self.logged(), ["agent|prompt|w1:p1|[hb notice T1] hello|"])                     # no Alt+M for it

    def test_input_line(self):
        rule, dim = "\x1b[0m\x1b[38;2;128;128;128m" + "─" * 40 + "\x1b[0m\r", "\x1b[2m"
        def screen(line, *more):
            return "\n".join(["", "› an earlier prompt", "", rule, line, *more, rule, "  GPT · /tmp", "  ← for agents"])
        for line, want in (("\x1b[0m\x1b[1m› \x1b[0m" + dim + "Ask Codex to do anything\x1b[0m\r", True), ("\x1b[0m\x1b[1m› \x1b[0m", True),
                           ("\x1b[0m\x1b[1m› \x1b[0mmy draft\r", False), ("\x1b[0m\x1b[1m› \x1b[0mmy " + dim + "draft", False),
                           ("\x1b[1m›\x1b[0m " + dim + "\x1b[0mx", False), ("nothing like one", None)):
            self.assertIs(agentlook.input_line(screen(line)), want, line)
        self.assertIsNone(agentlook.input_line(screen("\x1b[1m› \x1b[0m", "  a second line of a draft")))
        self.assertIsNone(agentlook.input_line(""))

    def test_only_who_is_named(self):
        self.box.claude(50)
        self.box.claude(51)
        a, b = self.inbox(50), self.inbox(51)
        self.assertEqual(list(self.tell(to=["claude:51"])), ["claude:51"])
        self.assertEqual((self.arrived(b), a), (["[hb notice T1] hello"], []))

    def heard(self, kind, rows, notice="[hb notice T1]", since=1000):
        return agentlook.heard({"kind": kind, "record": self.box.write("record.jsonl", rows)}, notice, since)

    def test_what_claude_has_read(self):
        def row(at, **kw):
            return {"timestamp": f"1970-01-01T{at // 3600:02}:{at % 3600 // 60:02}:{at % 60:02}Z", **kw}
        text, human, peer = "[hb notice T1] hello", {"kind": "human"}, {"kind": "peer"}
        waits = row(1200, type="queue-operation", operation="enqueue", content=text)
        for rows, want in (([waits], (False, 0)),                                                          # still in its queue
                           ([waits, row(1200, type="attachment", attachment={"type": "queued_command", "prompt": text, "origin": peer})], (True, 0)),
                           ([row(1200, type="user", origin=peer, message={"content": "Another session sent:\n" + text})], (True, 0)),
                           ([row(1200, type="user", origin=peer, message={"content": [{"type": "text", "text": text}]})], (True, 0)),
                           ([row(1200, type="user", message={"content": [{"type": "tool_result", "content": text}]})], (False, 0)),
                           ([row(1200, type="assistant", message={"content": text})], (False, 0)),
                           ([row(1200, type="attachment", attachment={"type": "file", "prompt": text, "origin": peer})], (False, 0)),
                           ([row(1200, type="user", origin=human, message={"content": "x"}),
                             row(1300, type="user", origin=human, message={"content": "y"})], (False, 1300)),
                           ([row(1300, type="user", origin=human, message={"content": "y"}),
                             row(1200, type="user", origin=human, message={"content": "sent before, read after"})], (False, 1300)),
                           ([row(1200, type="user", origin=human, message={"content": "go on"})], (False, 1200)),
                           ([row(1300, type="attachment", attachment={"type": "queued_command", "prompt": "go on", "origin": human}),
                             row(1200, type="user", origin=human, message={"content": "x"})], (False, 1300)),
                           ([row(1200, type="user", origin={"kind": "task-notification"}, message={"content": "x"})], (False, 0)),
                           ([row(100, type="user", origin=peer, message={"content": text})], (False, 0)),                # long before
                           ([row(1200, type="user", origin=human, message={"content": "x"}), row(1201, type="user", origin=peer, message={"content": "[hb notice T0]"})], (False, 1200))):
            self.assertEqual(self.heard("claude", rows), want, rows)

    def test_what_codex_and_agy_have_read(self):
        def item(text, kind="UserMessage"):
            return {"timestamp": "1970-01-01T00:20:00Z", "type": "event_msg", "payload": {"type": "item_completed", "item": {
                "type": kind, "content": [{"type": "text", "text": text}]}}}
        self.assertEqual(self.heard("codex", [item("[hb notice T1] x")]), (True, 0))
        self.assertEqual(self.heard("codex", [item("[hb notice T1] x", "AgentMessage")]), (False, 0))
        self.assertEqual(self.heard("codex", [item("go on")]), (False, 1200))
        agy = {"created_at": "1970-01-01T00:20:00Z", "type": "USER_INPUT", "source": "USER_EXPLICIT"}
        self.assertEqual(self.heard("agy", [{**agy, "content": "<USER_REQUEST>\n[hb notice T1] x"}]), (True, 0))
        self.assertEqual(self.heard("agy", [{**agy, "content": "<USER_REQUEST>\ngo on"}]), (False, 1200))
        self.assertEqual(self.heard("agy", [{**agy, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[hb notice T1]"}]), (False, 0))
        self.assertEqual(agentlook.heard({"kind": "agy", "record": None}, "x", 0), (False, 0))

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_the_whole_way(self):
        """From root's side: told by a process of its own, read by the record, and the key that stays."""
        self.box.claude(50)
        got = self.inbox(50)
        s = agents.sessions()[0]
        self.assertEqual((s["key"], s["told"], s["prompted"]), (f"{ME}:claude:50:500", False, 0))
        self.assertEqual(agents.tell([s], "[hb notice T1] hello", True, 0), {s["key"]: {"sent": True, "why": ""}})
        self.assertEqual(self.arrived(got), ["[hb notice T1] hello"])
        self.box.write(f".claude/projects/-w/{SID}.jsonl", [{"type": "user", "timestamp": "1970-01-01T00:20:00Z", "message": {"content": "[hb notice T1] hello"}}])
        s = agents.sessions(notice=("[hb notice T1]", 1000))[0]
        self.assertTrue(s["told"])
        self.assertFalse(agents.sessions(notice=("[hb notice T2]", 1000))[0]["told"])
        gone = {**s, "start": 7}                                          # the pid is another process's now
        self.assertFalse(agents.tell([gone], "x", True, 0)[s["key"]]["sent"])
        self.assertEqual(len(got), 1)


class FindTest(unittest.TestCase):
    """Which processes are sessions, and the report."""

    def setUp(self):
        self.box = Box(self)

    def test_an_agent_run_by_an_agent_is_its_job(self):
        self.box.claude(50)
        self.box.add(60, 50, "bash", ["bash", "-c", "x"])
        self.box.add(61, 60, "codex", ["codex", "exec", "x"])                         # with or without a
        self.box.add(62, 60, "claude", ["claude", "-p", "x"], tty=pts(5))             # terminal of its own
        self.box.add(63, 60, "tmux: server", ["tmux"])
        self.box.add(64, 63, "agy", ["agy"], tty=pts(6))                              # in a multiplexer: a session
        self.assertEqual(sorted(self.box.look()), [50, 64])

    def test_names(self):
        for pid, comm, argv, exe, want in ((50, "claude", ["claude"], None, "claude"),
                                           (51, "2.1.353", ["/h/.local/share/claude/versions/2.1.353"], "/h/.local/share/claude/versions/2.1.353", "claude"),
                                           (52, "node", ["claude"], None, "claude"),
                                           (53, "codex-x86_64-un", ["codex-x86_64-unknown-linux-musl"], None, "codex"),
                                           (54, "codex-linux-san", ["codex-linux-sandbox"], None, None),
                                           (55, "agy", ["agy"], None, "agy"),
                                           (56, "vim", ["vim", "claude"], None, None),
                                           (57, "claude-desktop", ["/opt/claude-desktop"], None, None)):
            self.box.add(pid, 1, comm, argv, exe=exe)
            self.assertEqual(agents.kind(agents.process(pid)), want, comm)

    def test_a_container_is_not_looked_at(self):
        self.box.add(50, 1, "claude", ["claude"])
        os.makedirs(f"{self.box.proc}/self/ns")
        os.symlink("pid:[1]", f"{self.box.proc}/self/ns/pid")
        os.makedirs(f"{self.box.proc}/50/ns")
        os.symlink("pid:[2]", f"{self.box.proc}/50/ns/pid")
        self.assertEqual(self.box.look(), {})
        os.unlink(f"{self.box.proc}/50/ns/pid")
        os.symlink("pid:[1]", f"{self.box.proc}/50/ns/pid")
        self.assertEqual(list(self.box.look()), [50])

    def test_what_the_look_is_told(self):
        """Of other users only the links above this one's agents, without names or words; and no process
        but an agent's keeps more than its first words."""
        self.box.herdr(20, {"w1:p1": (40, [50], "blocked")}, uid=ME + 1)                  # it would answer
        self.box.add(40, 20, "bash", ["-bash", "a" * 5000, "b", "c", "d"])
        self.box.claude(50, "waiting", ppid=40, args=["x" * 5000])
        self.box.add(60, 1, "psql", ["psql", "--password=secret"], uid=ME + 1)
        table = agents.processes()
        found, services = agents.candidates(table)
        told = {p["pid"]: p for p in agents.of_user(ME, found[ME], [], table)}
        self.assertEqual(sorted(told), [20, 40, 50] if table[1]["uid"] != ME else [1, 20, 40, 50])
        self.assertEqual(told[20], {"pid": 20, "ppid": 1, "mux": "herdr"})
        self.assertEqual([len(a) for a in told[40]["argv"]], [5, 200, 1])
        self.assertEqual(len(told[50]["argv"][1]), 5000)
        s = self.box.look()[50]
        self.assertEqual((s["place"], s["pane"], s["route"]), ("herdr", None, None))

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_too_many(self):
        old, agents.AGENTS_MAX = agents.AGENTS_MAX, 2
        self.addCleanup(setattr, agents, "AGENTS_MAX", old)
        for pid in (50, 51, 52):
            self.box.claude(pid)
        self.assertEqual([(s["pid"], s["state"], s["noway"]) for s in agents.sessions()],
                         [(50, "unknown", "hb doesn't look at more than 2 agents of one user")])

    def test_more_than_hb_reads(self):
        """Never a part of the processes taken for all of them."""
        self.box.claude(50, args=["x" * 9000])
        old, agents.MEMORY_MAX = agents.MEMORY_MAX, 8000
        self.addCleanup(setattr, agents, "MEMORY_MAX", old)
        with self.assertRaises(agents.TooMuch):
            agents.sessions()
        agents.MEMORY_MAX = 20000
        self.assertEqual(len(agents.sessions()), 1)
        self.box.claude(51, args=[""] * 1000)                             # nothing in them, and still a list of them
        with self.assertRaises(agents.TooMuch):
            agents.sessions()

    def test_a_zombie_is_gone(self):
        self.box.add(50, 1, "claude", ["claude"], state="Z")
        self.assertEqual(self.box.look(), {})

    def test_terminal_names(self):
        self.assertEqual([agents.tty_name(n) for n in (0, pts(4), (137 << 8) | 1, (4 << 8) | 2, (4 << 8) | 64)],
                         ["", "/dev/pts/4", "/dev/pts/257", "/dev/tty2", "/dev/ttyS0"])

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_from_the_outside(self):
        """The whole way, the look in a process of its own."""
        self.box.claude(50, record={"name": "evil\x1b[31m\nname " + "x" * 300})
        self.box.claude(51, "busy", inbox=False, tty=0)
        found = agents.sessions()
        self.assertEqual([(s["pid"], s["state"], s["start"], s["uid"]) for s in found], [(50, "idle", 500, ME), (51, "working", 510, ME)])
        self.assertTrue(found[0]["name"].startswith("evil[31m name xxx"))
        self.assertEqual(len(found[0]["name"]), 200)
        lines = agents.report(found, False)
        self.assertEqual(lines[0].split(), "STATE AGENT WHERE FOLDER HB COULD TELL IT BY".split())
        self.assertIn("claude 50", lines[1])
        self.assertIn("pts/1", lines[1])
        self.assertIn("no terminal", lines[2])
        self.assertTrue(lines[1].endswith("its inbox"), lines[1])
        self.assertTrue(lines[2].endswith("NO WAY: it has no inbox for messages"), lines[2])
        self.assertEqual(agents.sessions({ME + 1}), [])

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_a_look_that_fails(self):
        """Nothing known is said as such, and never as "no sessions"."""
        self.box.claude(50)
        real = agents.BOOT
        self.addCleanup(setattr, agents, "BOOT", real)
        old, agents.LOOK_SECONDS = agents.LOOK_SECONDS, 1
        self.addCleanup(setattr, agents, "LOOK_SECONDS", old)
        for boot in ("raise SystemExit(3)", "print('nonsense')", "print('{}')", "print('[]')",
                     "import time; time.sleep(30)", "while True: print('x' * 100000)"):
            agents.BOOT = boot
            found = agents.sessions()
            self.assertEqual([(s["pid"], s["state"], s["route"]) for s in found], [(50, "unknown", "")], boot)
            self.assertTrue(found[0]["noway"])

    @unittest.skipIf(ME == 0, "root's own sessions aren't looked at")
    def test_answers_are_checked(self):
        """A user's own look may say anything: only about their own processes, only in hb's words."""
        self.box.claude(50)
        real = agents.BOOT
        self.addCleanup(setattr, agents, "BOOT", real)
        rows = [{"pid": 1, "state": "idle", "route": "x"}, {"pid": [50], "state": "idle"}, {"pid": 50.0}, "x", None,
                {"pid": 50, "state": "dancing", "kind": "agy", "jobs": -4, "route": ["x"], "start": 1, "uid": 0}]
        agents.BOOT = f"print({json.dumps({'sessions': rows})!r})"
        found = agents.sessions()
        self.assertEqual([(s["pid"], s["state"], s["kind"], s["jobs"], s["start"], s["uid"]) for s in found],
                         [(50, "unknown", "claude", 0, 500, ME)])
        self.assertTrue(found[0]["noway"])

    def test_the_command(self):
        def hb():
            return subprocess.run([os.path.join(REPO, "tools", "hb-upgrade"), "agents"], capture_output=True, text=True, timeout=60)
        r = hb()
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertTrue(r.stdout.startswith("no coding-agent sessions"), r.stdout)
        self.box.claude(50)
        r = hb()
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("1 session: 1 idle; ", r.stdout)


class LimitsTest(unittest.TestCase):
    def test_listening(self):
        """Only the sockets that accept connections: an accepted one carries the same path."""
        box = Box(self)
        box.add(20, 1, "tmux: server", ["tmux"])
        box.listens(20, "/run/accepted.sock", flags="00000000")
        box.listens(20, "/run/a b.sock")
        self.assertEqual(agentlook.listening(20), ["/run/a b.sock"])

    def test_run_limited(self):
        self.assertEqual(agentlook.run_limited(["/bin/sh", "-c", "cat; exit 3"], 5, data=b"in"), (3, b"in"))
        self.assertEqual(agentlook.run_limited(["/nonexistent"], 5), (None, b""))
        self.assertEqual(agentlook.run_limited(["/bin/sh", "-c", "head -c 5000 /dev/zero"], 5, limit=1000), (None, b""))
        at = time.monotonic()
        self.assertEqual(agentlook.run_limited(["/bin/sh", "-c", "sleep 30 & echo x; exec sleep 30"], 0.5), (None, b""))
        self.assertLess(time.monotonic() - at, 5)

    def test_rows_backwards(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "x.jsonl")
        for n in (0, 1, 3, 700):
            rows = [{"n": i, "pad": "y" * (i * 7 % 1500)} for i in range(n)]
            with open(path, "w") as f:
                f.write("".join(json.dumps(r) + "\n" for r in rows) + "not json\n[1]\n")
            self.assertEqual([r["n"] for r in agentlook.rows_backwards(path)], list(range(n))[::-1])
        self.assertLess(len(list(agentlook.rows_backwards(path, limit=2000))), 10)
        self.assertEqual(list(agentlook.rows_backwards(os.path.join(d, "none"))), [])


if __name__ == "__main__":
    unittest.main()
