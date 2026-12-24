"""hb-webshell, root's side: keys added and removed, webshell.json never written over, and what hb says of
the running daemon. A stand-in plays systemd and ss; no root needed."""
import contextlib
import io
import json
import os
import pwd
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import REPO, load_tool, temp_state  # noqa: E402
from hbkit import passkey, util  # noqa: E402

ME = pwd.getpwuid(os.getuid())
HOST = "shell.example.org"
S = {"user": ME.pw_name, "port": 7681, "host": HOST, "iface": "wg0", "addr": "10.77.0.1", "net": "10.77.0.0/24",
     "ingress_from": ["10.1.0.0/16"], "class": "public", "ns": "default", "issuer": "letsencrypt", "middlewares": "",
     "max_hours": 12, "public_login": "both"}
DER = passkey.P256 + b"\x07" * 64


def record(name, n=1, eligible=False):
    return {"name": name, "id": passkey.enc(bytes([n]) * 16), "key": passkey.enc(DER), "eligible": eligible,
            "made": "2026-12-23"}


class Box(unittest.TestCase):
    def setUp(self):
        self.tool = t = load_tool("webshell")
        self.state, self.dir = temp_state(self), tempfile.mkdtemp()
        for name in ("AUTH", "UNIT", "WINDOW", "ENROL", "NOTE"):
            setattr(t, name, os.path.join(self.dir, name.lower()))
        t.STATE_DIR, t.RESTART_WAIT, t.LOOK_EVERY = os.path.join(self.dir, "daemon"), 0, 0.02
        os.mkdir(t.STATE_DIR)
        self.s = dict(S)
        self.active, self.enabled, self.start, self.breaks = False, False, 0, None
        self.calls, self.notices, self.at = [], [], S["addr"]
        for obj, name, new in ((util, "run", self.run_cmd), (util, "notify", lambda *a: self.notices.append(a)),
                               (util, "ask", lambda q: self.answer), (t.sudocheck, "hb_problems", lambda root: []),
                               (t, "chk_firewall", lambda s: (0, "open")), (os, "stat", self.as_root(os.stat))):
            self.patch(obj, name, new)
        t.ITEMS = tuple((n, t.chk_firewall if n == "firewall" else c, f) for n, c, f in t.ITEMS)
        self.answer = True

    def as_root(self, stat):
        """os.stat, with webshell.json root's."""
        def st(path, *a, **kw):
            got = stat(path, *a, **kw)
            return os.stat_result([*got[:4], 0, *got[5:10]]) if path == self.tool.AUTH else got
        return st

    def patch(self, obj, name, new):
        self.addCleanup(setattr, obj, name, getattr(obj, name))
        setattr(obj, name, new)

    # systemd and ss

    def run_cmd(self, *cmd, **kw):
        self.calls.append(cmd)
        if cmd[0] == "ss" and self.breaks == "ss":
            return 127, "", "not found"
        if cmd[0] == "ss":
            who = {None: os.getpid(), "port": 1}.get(self.breaks)
            line = f"LISTEN 0 64 {self.at}:7681 0.0.0.0:*" + (f' users:(("python3",pid={who},fd=6))' if who else "") + "\n"
            return 0, line if self.active or self.breaks == "port" else "", ""
        if cmd[:2] == ("systemctl", "restart"):
            self.start += 1
            self.active, self.at = self.breaks not in ("dead", "port"), self.s["addr"]
            if self.breaks != "note":
                with open(self.tool.UNIT) as f:
                    pre = [line for line in f if line.startswith("ExecStartPre=")][0].split()
                os.environ["INVOCATION_ID"] = f"start{self.start}"
                self.tool.do_started(pre[2:])
        if cmd[:2] == ("systemctl", "show"):
            return 0, (f"ActiveState={'active' if self.active else 'failed'}\nMainPID={os.getpid() if self.active else 0}\n"
                       f"InvocationID={f'start{self.start}' if self.start else ''}\n"), ""
        if cmd[:2] == ("systemctl", "enable"):
            self.enabled = True
        if "kubectl" in cmd and "get" in cmd:
            return 1, "", "not found"
        if cmd[:2] == ("systemctl", "is-enabled"):
            return (0 if self.enabled else 1), "", ""
        return 0, "", ""

    def set_auth(self, **more):
        util.write_json(self.tool.AUTH, {"password": "hash", "secret": "S", "made": "2026-12-01", **more})

    def auth(self):
        with open(self.tool.AUTH) as f:
            return json.load(f)

    def up(self, **auth):
        """A web shell that runs as it should."""
        self.set_auth(**auth)
        util.write_atomic(self.tool.UNIT, self.tool.unit_wanted(self.s))
        self.enabled = True
        self.assertEqual(self.tool.restart(self.s), self.tool.UNSEEN if self.breaks == "ss" else None)

    def out(self, f, *args, **kw):
        """(result, printed) of a call."""
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            rc = f(*args, **kw)
        return rc, text.getvalue()


class RunningTest(Box):
    """Only root's note of this very start says what the daemon runs with."""

    def test_each_reason_and_its_repair(self):
        t = self.tool
        self.set_auth()
        util.write_atomic(t.UNIT, t.unit_wanted(self.s))
        self.assertIn("isn't running", t.running(self.s))
        self.up()
        self.assertEqual(t.chk_service(self.s), (0, "http://10.77.0.1:7681"))

        def broken(words):
            self.assertIn(words, t.running(self.s))
            rc, line = t.chk_service(self.s)
            self.assertEqual(rc, 1)                                        # todo: apply repairs it
            self.assertIn(words, line)

        def repaired():
            rc, text = self.out(t.do_plan, self.s, {}, apply=True, yes=True)
            self.assertEqual((rc, t.running(self.s)), (0, None), text)
        self.set_auth(keys=[record("usb"), record("phone", 2)], host=HOST)
        broken("runs with an older login file")
        repaired()
        self.s["public_login"] = "keys"
        util.write_atomic(t.UNIT, t.unit_wanted(self.s))                   # apply cut off before the restart
        broken("runs with older settings")
        repaired()
        self.assertIn("--keys-only", util.read_json(t.NOTE, {})["args"])
        self.s["addr"] = "10.77.0.2"                                       # the same, with another address
        util.write_atomic(t.UNIT, t.unit_wanted(self.s))
        broken("runs with older settings")
        repaired()
        self.assertEqual(self.at, "10.77.0.2")
        self.s.update(S)
        self.assertEqual(self.out(t.do_plan, self.s, {}, apply=True, yes=True)[0], 0)
        self.assertIsNone(t.running(self.s))
        self.start += 1                                                    # a start whose note failed: the old one is there
        broken("there is no note of its start")
        repaired()
        os.remove(t.NOTE)
        broken("there is no note of its start")
        repaired()
        self.patch(t, "runs_as", lambda pid: (0, 0))
        broken("runs as another user")
        t.runs_as = lambda pid: (ME.pw_uid, ME.pw_gid)
        self.breaks = "port"
        self.assertIn("doesn't listen", t.running(self.s))
        self.breaks = "unseen"                                             # ss doesn't say whose it is
        self.assertEqual(t.chk_service(self.s), (2, t.UNSEEN))              # and no restart could help
        self.breaks = "ss"
        self.assertEqual(t.chk_service(self.s), (2, t.UNSEEN))
        self.breaks, self.at = "port", "0.0.0.0"
        self.assertEqual(t.chk_service(self.s),
                         (2, "something else listens on 0.0.0.0:7681; the web shell belongs on 10.77.0.1:7681 only"))
        self.breaks, self.at = None, S["addr"]
        self.active = False
        broken("isn't running")

    def test_changed_code_whatever_its_date(self):
        t, root = self.tool, tempfile.mkdtemp()
        for rel in t.CODE:
            src, to = os.path.join(REPO, rel), os.path.join(root, rel)
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copytree(src, to) if os.path.isdir(src) else shutil.copy(src, to)
        self.patch(util, "HB_ROOT", root)
        self.up()
        for rel in ("web/key.js", "lib/hbkit/passkey.py", "web/vendor/xterm/xterm.css"):
            path = os.path.join(root, rel)
            with open(path) as f:
                was = f.read()
            with open(path, "a") as f:
                f.write("\n")
            os.utime(path, (1, 1))                                         # older than the daemon's start
            self.assertEqual(t.running(self.s), "runs older code than is installed", rel)
            with open(path, "w") as f:
                f.write(was)
            self.assertIsNone(t.running(self.s))                           # new date, same code: nothing to do
        with open(os.path.join(root, "web", "new.html"), "w"):
            pass
        self.assertEqual(t.running(self.s), "runs older code than is installed")

    def test_what_a_failed_restart_says(self):
        t = self.tool
        for breaks, words in (("dead", "saved, but the web shell isn't running"),
                              ("port", "saved, but the web shell isn't running"),
                              ("note", "saved, but the web shell runs, but there is no note")):
            self.breaks = None
            self.up()
            self.breaks = breaks
            self.set_auth(made="later")
            why = t.after_write(self.s)
            self.assertTrue(why.startswith(words), why)
            self.assertTrue(why.endswith("sudo hb webshell apply"))
            self.breaks = None
            self.assertEqual(self.out(t.do_plan, self.s, {}, apply=True, yes=True)[0], 0)

    def test_a_broken_login_file_never_stops_a_good_daemon(self):
        t = self.tool
        self.up()
        util.write_atomic(t.AUTH, "{")
        self.s["public_login"] = "keys"                                    # and the unit is old too
        self.calls.clear()
        rc, text = self.out(t.do_plan, self.s, {}, apply=True, yes=True)
        self.assertEqual((rc, text.count("not now: first the login")), (2, 2), text)
        self.assertFalse([c for c in self.calls if c[:2] in (("systemctl", "restart"), ("systemctl", "enable"))])
        with open(t.UNIT) as f:
            self.assertEqual(f.read(), t.unit_wanted(S))
        self.set_auth(keys=[record("usb"), record("phone", 2)], host=HOST)
        self.assertEqual(self.out(t.do_plan, self.s, {}, apply=True, yes=True)[0], 0)
        self.assertIsNone(t.running(self.s))

    def test_a_new_password_and_an_older_unit_in_one_apply(self):
        t = self.tool
        self.up()
        util.write_atomic(t.UNIT, "[Service]\nExecStartPre=-+x started an older hb\n")
        self.set_auth(password="")

        def fix_login(s, cfg):
            self.set_auth()
            return t.after_write(s)
        t.ITEMS = tuple((n, c, fix_login if n == "login" else f) for n, c, f in t.ITEMS)
        rc, text = self.out(t.do_plan, self.s, {}, apply=True, yes=True)
        self.assertEqual((rc, t.running(self.s)), (0, None), text)

    def test_a_running_one_is_only_enabled(self):
        t = self.tool
        for self.breaks in (None, "ss"):
            self.up()
            self.enabled, starts = False, self.start
            rc, text = self.out(t.do_plan, self.s, {}, apply=True, yes=True)
            self.assertEqual((rc, self.enabled, self.start), (2 if self.breaks else 0, True, starts), text)

    def test_the_password_before_the_first_apply(self):
        t = self.tool
        self.patch(os, "geteuid", lambda: 0)
        self.patch(t, "settings", lambda cfg: self.s)
        self.patch(t, "fix_login", lambda s, cfg: None)
        self.assertIn("now sudo hb webshell apply", self.out(t.main, ["hb-webshell", "password"])[1])
        self.up()
        self.assertIn("runs with it", self.out(t.main, ["hb-webshell", "password"])[1])

    def test_first_apply(self):
        t = self.tool
        self.set_auth()
        self.assertIsNone(t.after_write(self.s))                           # no unit yet: nothing to restart
        self.assertEqual(self.calls, [])
        rc, text = self.out(t.do_plan, self.s, {}, apply=True, yes=True)
        self.assertEqual(rc, 0, text)
        self.assertEqual(t.verdict(self.s)[0], 0)

    def test_started_needs_no_config_and_no_lock(self):
        t = self.tool
        self.patch(os, "geteuid", lambda: 0)
        os.environ["HB_CONFIG"] = "/nonexistent/hb.toml"
        self.addCleanup(os.environ.pop, "HB_CONFIG")
        os.environ["INVOCATION_ID"] = "abc"
        self.set_auth()
        with util.Lock(os.path.join(util.state_dir("webshell"), "lock")):
            self.assertEqual(t.main(["hb-webshell", "started", "--listen", "x"]), 0)
        note = util.read_json(t.NOTE, {})
        self.assertEqual((note["start"], note["args"], note["login"]), ("abc", ["--listen", "x"], t.file_hash(t.AUTH)))
        self.assertEqual(os.stat(t.NOTE).st_mode & 0o777, 0o600)


class LoginFileTest(Box):
    def test_a_new_password_keeps_the_keys(self):
        from hbkit import otp
        t = self.tool
        self.up(keys=[record("usb")], host=HOST)
        self.patch(t.getpass, "getpass", lambda q: "a long new password")
        self.patch(otp, "enrol", lambda *a: ("NEWSECRET", None))
        for f in ("stdin", "stdout"):
            self.patch(sys, f, type("Tty", (io.StringIO,), {"isatty": lambda self: True})())
        self.assertIsNone(t.fix_login(self.s, {"totp": {"issuer": ""}}))
        auth = self.auth()
        self.assertEqual((auth["keys"], auth["host"], auth["secret"]), ([record("usb")], HOST, "NEWSECRET"))
        self.assertNotEqual(auth["password"], "hash")
        self.assertIsNone(t.running(self.s))

    def test_a_broken_file_is_never_written_over(self):
        from hbkit import otp
        t = self.tool
        self.patch(t.getpass, "getpass", lambda q: self.fail("asked for a password"))
        self.patch(otp, "enrol", lambda *a: self.fail("made a secret"))
        for junk in ("{", "[]", "", '"x"', "\x00"):
            util.write_atomic(t.AUTH, junk)
            os.chmod(t.AUTH, 0o600)
            rc, line = t.chk_login(self.s)
            self.assertEqual(rc, 2, junk)
            self.assertIn("Put it back from the backup", line)
            for f in ("stdin", "stdout"):
                self.patch(sys, f, type("Tty", (io.StringIO,), {"isatty": lambda self: True})())
            self.assertIn("Put it back", t.fix_login(self.s, {"totp": {"issuer": ""}}))
            for args in (["add", "usb"], ["list"], ["remove", "usb"]):
                rc, text = self.out(t.do_key, self.s, args, contextlib.nullcontext)
                self.assertEqual(rc, 2, args)
            with open(t.AUTH) as f:
                self.assertEqual(f.read(), junk)

    def test_keys_item(self):
        t = self.tool
        two = [record("usb"), record("phone", 2)]
        for auth, word, rc, words in (
                ({}, "both", 0, "none; the public address takes password and code"),
                ({"keys": two, "host": HOST}, "both", 0, "usb, phone; the public address takes a key, or password and code"),
                ({"keys": two, "host": HOST}, "keys", 0, "keys only"),
                ({"keys": two[:1], "host": HOST}, "both", 0, "usb;"),
                ({"keys": two[:1], "host": HOST}, "keys", 1, "add a spare"),
                ({}, "keys", 2, "nobody can log in"),
                ({"keys": two, "host": "old.example.org"}, "both", 2, "made for old.example.org"),
                ({"keys": [{**two[0], "id": "??"}], "host": HOST}, "both", 2, "key usb: its id")):
            self.set_auth(**auth)
            got = t.chk_keys({**self.s, "public_login": word})
            self.assertEqual(got[0], rc, got)
            self.assertIn(words, got[1])
        self.set_auth()
        self.assertIn("webshell.host", t.chk_keys({**self.s, "host": ""})[1])

    def test_a_wrong_word_stops_before_anything_changes(self):
        t = self.tool
        self.patch(os, "geteuid", lambda: 0)
        self.up()
        self.s["public_login"] = "key"
        self.patch(t, "settings", lambda cfg: self.s)
        self.patch(t, "do_plan", lambda *a, **k: self.fail("apply went on"))
        self.patch(t, "do_open", lambda *a: self.fail("open went on"))
        self.calls.clear()
        for verb in ("plan", "apply", "open", "password", "key"):
            rc, text = self.out(t.main, ["hb-webshell", verb])
            self.assertEqual((rc, "public_login 'key'" in text), (2, True), verb)
        self.assertEqual(self.calls, [])
        self.assertEqual(t.chk_unit(self.s)[0], 2)
        self.assertIn("closed", self.out(t.main, ["hb-webshell", "close"])[1])

    def test_files_of_the_daemons_user_cant_hold_root_up(self):
        t = self.tool
        self.up()
        for name in ("lock", "status.json"):
            os.mkfifo(os.path.join(t.STATE_DIR, name))
        begun = time.monotonic()
        rc, line = t.extra_checks(self.s)
        self.assertEqual((rc, line), (2, "password logins locked: sudo hb webshell unlock"))
        self.out(t.do_status, self.s)
        self.assertLess(time.monotonic() - begun, 2)
        for name in ("lock", "status.json"):
            os.remove(os.path.join(t.STATE_DIR, name))
        for last in ({"at": 1, "client": "\x1b[2Jevil", "via": "wg"}, {"at": "x"}, 5, {"at": 1e300}):
            util.write_json(os.path.join(t.STATE_DIR, "status.json"),
                            {"sessions": 2, "terminals": "\x1b", "last_login": last})
            text = self.out(t.do_status, self.s)[1]
            self.assertNotIn("\x1b", text)
            self.assertIn("2 sessions, 0 terminals", text)
        util.write_json(os.path.join(t.STATE_DIR, "lock"), {"since": 1, "failures": 20})
        self.assertIn("password logins locked after 20 failures since", t.extra_checks(self.s)[1])


class Tty(io.StringIO):
    def isatty(self):
        return True


class KeyAddTest(Box):
    def setUp(self):
        super().setUp()
        self.up()
        self.window(3600)
        self.said, self.question, self.meanwhile = "y", None, lambda: None
        self.patch(self.tool, "ask_until", self.ask)
        from hbkit import config
        self.patch(config, "load", lambda: {})
        self.patch(self.tool, "settings", lambda cfg: self.s)
        self.id = b"\x05" * 16

    def ask(self, question, end):
        self.question = question
        self.meanwhile()
        return self.said == "y"

    def window(self, secs, host=HOST):
        util.write_json(self.tool.WINDOW, {"until": time.time() + secs, "host": host})

    def lock(self):
        return util.Lock(os.path.join(util.state_dir("webshell"), "lock"))

    def bring(self, **change):
        """What the daemon writes once the page has brought a key."""
        end = time.monotonic() + 5
        while (e := util.read_json(self.tool.ENROL, {})).get("name") is None and time.monotonic() < end:
            time.sleep(0.02)
        self.enrol = e
        util.write_json(os.path.join(self.tool.STATE_DIR, "enrol.json"),
                        {"token": e["token"], "id": passkey.enc(self.id), "key": passkey.enc(DER), "eligible": True,
                         "client": "203.0.113.5", **change})

    def add(self, name="usb", then=None, **change):
        """(exit code, what the terminal showed) of `key add`, with a page that answers."""
        browser = threading.Thread(target=then or self.bring, kwargs=change)
        browser.start()
        out = Tty()
        old = sys.stdin, sys.stdout
        sys.stdin, sys.stdout = Tty(), out
        try:
            rc = self.tool.do_key(self.s, ["add", name], self.lock)
        finally:
            sys.stdin, sys.stdout = old
            browser.join()
        self.assertFalse(os.path.exists(self.tool.ENROL))
        self.assertFalse(os.path.lexists(os.path.join(self.tool.STATE_DIR, "enrol.json")))
        return rc, out.getvalue()

    def test_added(self):
        import hashlib
        rc, text = self.add()
        self.assertEqual(rc, 0, text)
        link = [w for w in text.split() if w.startswith("https://")][0]
        self.assertTrue(link.startswith(f"https://{HOST}/key#"))
        self.assertEqual(hashlib.sha256(link.split("#")[1].encode()).hexdigest(), self.enrol["token"])
        self.assertNotIn(link.split("#")[1], json.dumps(self.enrol))       # the file others may read has only its hash
        self.assertIn(passkey.fingerprint(self.id, DER), text)
        self.assertIn("A key from 203.0.113.5. It can be synced", text)
        auth = self.auth()
        self.assertEqual(auth["host"], HOST)
        self.assertEqual([(k["name"], k["id"], k["eligible"]) for k in auth["keys"]], [("usb", passkey.enc(self.id), True)])
        self.assertEqual((auth["password"], auth["secret"]), ("hash", "S"))
        self.assertEqual(os.stat(self.tool.AUTH).st_mode & 0o777, 0o600)
        self.assertEqual([n[1] for n in self.notices], ["webshell.key"])
        self.assertIsNone(self.tool.running(self.s))                       # the daemon has it
        self.id = b"\x06" * 16
        self.assertEqual(self.add("phone")[0], 0)
        self.assertEqual(self.enrol["known"], [auth["keys"][0]["id"]])
        self.assertEqual([k["name"] for k in self.auth()["keys"]], ["usb", "phone"])
        self.assertIn("there is a key usb", self.add_refused("usb"))
        self.id = b"\x05" * 16
        self.assertIn("registered already; nothing saved", self.add("third")[1])

    def add_refused(self, name="usb"):
        rc, text = self.add(name, then=lambda: None)
        self.assertEqual(rc, 2, text)
        return text

    def test_needs(self):
        for name in ("", "USB", "a b", "x" * 21, "-a"):
            self.assertIn("a name for the key", self.add_refused(name))
        for secs, host in ((-1, HOST), (500, HOST), (3600, "old.example.org")):
            self.window(secs, host)
            self.assertIn("hb webshell open 30m", self.add_refused())
        self.window(3600)
        self.set_auth(made="later")
        self.assertIn("the web shell runs with an older login file: sudo hb webshell apply", self.add_refused())
        words = ["isn't running"]                                           # it comes up between two looks
        was, self.tool.running = self.tool.running, lambda s: words.pop() if words else None
        self.assertIn("the web shell isn't running: sudo hb webshell apply", self.add_refused())
        self.tool.running = was
        self.set_auth(keys=[record("a")], host="old.example.org")
        self.assertIn("made for old.example.org", self.add_refused())
        self.set_auth(keys=[record(f"k{i}", i + 1) for i in range(10)], host=HOST)
        self.assertIn("10 keys are the most", self.add_refused())
        self.s["host"] = ""
        self.assertIn("webshell.host", self.add_refused())

    def test_no_and_time_up_and_ctrl_c(self):
        before = self.auth()
        self.said = "n"
        rc, text = self.add()
        self.assertEqual((rc, "nothing saved" in text), (1, True))
        self.tool.ENROL_TIME = 0.2
        rc, text = self.add(then=lambda: None)
        self.assertEqual((rc, "the time is up; nothing saved" in text), (1, True))

        def stop(*a):
            raise KeyboardInterrupt
        self.patch(self.tool, "new_key", stop)
        rc, text = self.add(then=lambda: None)
        self.assertEqual((rc, "stopped; nothing saved" in text), (1, True))
        self.assertEqual((self.auth(), self.notices), (before, []))

    def test_ctrl_c_after_the_key_was_saved(self):
        def stop(*a):
            raise KeyboardInterrupt
        for obj, name in ((util, "notify"), (self.tool, "restart")):
            self.up()
            was = getattr(obj, name)
            setattr(obj, name, stop)
            rc, text = self.add()
            setattr(obj, name, was)
            self.assertEqual((rc, "stopped, but key usb is saved: sudo hb webshell apply" in text), (2, True), text)
            self.assertNotIn("nothing saved", text)
            self.assertEqual([k["name"] for k in self.auth()["keys"]], ["usb"])
            self.assertEqual(self.tool.running(self.s), "runs with an older login file")
        self.up(keys=[record("old", 5)], host=HOST)                        # this very key, under another name
        self.tool.ask_until = stop
        self.assertIn("stopped; nothing saved", self.add("third")[1])

    def test_the_answer_isnt_believed(self):
        self.tool.ENROL_TIME = 0.4
        path = os.path.join(self.tool.STATE_DIR, "enrol.json")
        self.assertIn("the time is up", self.add(then=lambda: None)[1])
        for change in ({"token": "x"}, {"client": "\x1b[2J1.2.3.4"}, {"client": None}, {"id": "??"}, {"id": 5},
                       {"eligible": "true"}, {"eligible": None},
                       {"key": passkey.enc(DER + b"x")}, {"pad": "x" * 9000}):
            self.assertIn("the time is up", self.add(**change)[1], change)
        for make in (lambda: os.mkfifo(path), lambda: os.symlink(self.tool.AUTH, path)):
            self.assertIn("the time is up", self.add(then=lambda: (time.sleep(0.1), make()))[1])
        self.assertNotIn("keys", self.auth())
        os.mkfifo(path)                                     # left there from before: removed first
        self.assertEqual(self.add()[0], 0)

    def test_the_timer_can_close_while_it_waits(self):
        def close_then_bring():
            self.bring(token="not yet")
            with util.Lock(os.path.join(util.state_dir("webshell"), "lock"), wait=False):
                self.free = True
            self.bring()
        self.free = False
        self.assertEqual(self.add(then=close_then_bring)[0], 0)
        self.assertTrue(self.free)

    def test_one_at_a_time(self):
        with util.Lock(os.path.join(util.state_dir("webshell"), "key")):
            self.assertIn("another hb webshell key add is running", self.add_refused())
        util.write_json(self.tool.ENROL, {"token": "of one that was killed", "until": time.time() + 500})
        self.assertEqual(self.add()[0], 0)

    def test_what_changed_meanwhile(self):
        self.meanwhile = lambda: self.set_auth(keys=[record("usb", 9)], host=HOST)
        self.assertIn("there is a key usb already", self.add()[1])
        self.meanwhile = lambda: None
        self.up()
        now = dict(self.s, host="new.example.org")
        self.tool.settings = lambda cfg: now
        rc, text = self.add()
        self.assertEqual((rc, "webshell.host has changed" in text), (2, True))
        self.assertNotIn("keys", self.auth())

    def test_saved_but_not_running(self):
        self.meanwhile = lambda: setattr(self, "breaks", "dead")
        rc, text = self.add()
        self.assertEqual(rc, 2)
        self.assertIn("saved, but the web shell isn't running", text)
        self.assertEqual(len(self.auth()["keys"]), 1)

    def test_remove(self):
        self.up(keys=[record("usb"), record("phone", 2)], host=HOST)
        key = lambda *a: self.out(self.tool.do_key, self.s, list(a), self.lock)  # noqa: E731
        self.assertEqual(key("remove", "other")[0], 2)
        self.answer = False
        self.assertEqual((key("remove", "usb")[0], len(self.auth()["keys"])), (1, 2))
        self.answer = True
        self.assertEqual(key("remove", "usb"), (0, "removed: key usb\n"))
        self.assertIsNone(self.tool.running(self.s))
        self.assertIn("phone", key("list")[1])
        self.s["public_login"] = "keys"
        self.up(keys=[record("phone", 2)], host=HOST)
        self.assertIn("nobody can log in at the public address", key("remove", "phone")[1])
        auth = self.auth()
        self.assertEqual((auth.get("keys"), auth.get("host"), auth["password"]), (None, None, "hash"))
        self.up(keys=[{"name": "bad"}, record("usb")], host=HOST)          # a broken entry can go
        self.assertEqual(key("remove", "bad")[0], 0)
        self.assertEqual(self.auth()["keys"], [record("usb")])
        for args in ([], ["add"], ["list", "x"], ["remove"], ["bogus", "x"]):
            self.assertEqual(key(*args)[0], 2)


class AskTest(unittest.TestCase):
    def test_until(self):
        tool = load_tool("webshell")
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        tty = os.fdopen(slave, "r")
        self.addCleanup(tty.close)
        self.addCleanup(setattr, sys, "stdin", sys.stdin)
        sys.stdin = tty

        def ask(typed, secs=5, early=b""):
            os.write(master, early)
            time.sleep(0.05)
            t = threading.Timer(0.2, os.write, (master, typed))
            t.start()
            with contextlib.redirect_stdout(io.StringIO()):
                got = tool.ask_until("Save?", time.time() + secs)
            t.join()
            return got
        self.assertTrue(ask(b"y\n"))
        self.assertFalse(ask(b"n\n"))
        self.assertFalse(ask(b"\n"))
        self.assertFalse(ask(b"n\n", early=b"y\n"))                        # typed before the question
        begun = time.monotonic()
        self.assertFalse(ask(b"", secs=0.5))
        self.assertLess(time.monotonic() - begun, 3)


if __name__ == "__main__":
    unittest.main()
