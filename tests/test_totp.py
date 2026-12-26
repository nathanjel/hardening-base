"""hb-totp: RFC 6238 vectors, the PAM verdict, replay and recovery codes."""
import base64
import contextlib
import fcntl
import io
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool  # noqa: E402

totp = load_tool("totp")
KEY = b"12345678901234567890"
# one wrong answer from a process of its own, counting each answer the check evaluates in a file
PARALLEL_TRY = """import sys
sys.path.insert(0, sys.argv[1])
from tools import load_tool
totp = load_tool("totp")
totp.DIR, tried = sys.argv[2], sys.argv[3]
real = totp.answer
def counted(data, text, now):
    with open(tried, "a") as f:
        f.write("x")
    return real(data, text, now)
totp.answer, totp.locked, totp.tell = counted, lambda user: None, lambda env, why: None
totp.verify({"PAM_TYPE": "auth", "PAM_USER": "alice"}, b"000000")
"""
RFC_SECRET = base64.b32encode(KEY).decode()


class TotpTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        old = (totp.DIR, totp.announce, totp.locked)
        self.addCleanup(lambda: setattr(totp, "DIR", old[0]) or setattr(totp, "announce", old[1])
                        or setattr(totp, "locked", old[2]))
        totp.DIR = d
        self.notes, self.locks = [], []
        # the journal's end of the log socket: a test run leaves no line in this machine's
        self.journal = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.journal.close)
        self.journal.bind(os.path.join(d, ".log"))
        self.journal.setblocking(False)
        self.addCleanup(setattr, totp, "LOG_SOCKET", totp.LOG_SOCKET)
        totp.LOG_SOCKET = os.path.join(d, ".log")
        totp.announce = lambda user, left: self.notes.append((user, left))
        totp.locked = self.locks.append
        self.now = 1111111111
        totp.save("alice", {"secret": RFC_SECRET, "codes": [], "last_step": 0})

    def pam(self, code, user="alice", now=None, kind="auth"):
        env = {"PAM_TYPE": kind, "PAM_USER": user}
        return totp.verify(env, code.encode() + b"\0", now=self.now if now is None else now)

    def test_admins_count_as_needing_codes(self):
        # hb harden's admins answer sudo with their code, so a missing enrolment is worth a warning
        self.addCleanup(setattr, totp, "clock_synced", totp.clock_synced)
        totp.clock_synced = lambda: True
        cfg = {"ssh": {"keys": [], "codes": False}, "harden": {"admins": ["bob"]}}
        self.assertIn("bob not enrolled", totp.verdict(cfg)[1])
        cfg["harden"]["admins"] = ["alice"]
        self.assertNotIn("not enrolled", totp.verdict(cfg)[1])

    def test_wrong_codes_lock_the_account_for_a_while(self):
        # Codex round 1: sudo has no attempt limit of its own, so the check keeps one per account
        for i in range(totp.FAIL_LIMIT):
            self.assertEqual(self.pam("000000", now=self.now + i), 1)
        self.assertEqual(self.locks, ["alice"])
        self.assertEqual(self.pam("050471", now=self.now + 10), 1)          # the right code too, while locked
        self.assertEqual(self.pam("000000", now=self.now + 11), 1)
        self.assertEqual(self.locks, ["alice"])                              # one SMS, not one per try
        self.assertEqual(len(totp.load("alice")["fails"]), totp.FAIL_LIMIT)  # tries while locked don't count
        t = self.now + totp.FAIL_WINDOW                                      # the oldest is now that old
        self.assertEqual(self.pam(totp.hotp(KEY, t // 30), now=t), 0)
        self.assertEqual(totp.load("alice")["fails"], [])

    def test_parallel_attempts_share_one_budget(self):
        # Codex round 3: the time was read before the lock, so attempts holding it out of order
        # dropped each other's failures; now at most FAIL_LIMIT answers are ever checked. Separate
        # processes, as sshd and sudo are (not forks of this one, which may hold other threads' locks).
        tried = os.path.join(totp.DIR, "tried")
        procs = [subprocess.Popen([sys.executable, "-I", "-B", "-c", PARALLEL_TRY, os.path.dirname(__file__), totp.DIR, tried],
                                  stdin=subprocess.DEVNULL) for _ in range(24)]
        for p in procs:
            self.assertEqual(p.wait(timeout=120), 0)
        with open(tried) as f:
            self.assertEqual(len(f.read()), totp.FAIL_LIMIT)

    def test_the_clock_is_read_under_the_lock(self):
        # Codex round 3: read before the lock, attempts could be judged out of order
        order, real_lock, real_time = [], totp.lock, totp.time

        class Clock:
            @staticmethod
            def time():
                order.append("clock")
                return real_time.time()

        class Held:
            def __enter__(self):
                self.inner = real_lock()
                self.inner.__enter__()
                order.append("lock")

            def __exit__(self, *exc):
                return self.inner.__exit__(*exc)
        self.addCleanup(setattr, totp, "lock", real_lock)
        self.addCleanup(setattr, totp, "time", real_time)
        totp.lock, totp.time = Held, Clock
        totp.verify({"PAM_TYPE": "auth", "PAM_USER": "alice"}, b"000000")
        self.assertEqual(order[:2], ["lock", "clock"])

    def test_a_clock_gone_back_keeps_the_count(self):
        # a failure stamped in the future counts as now, rather than as expired
        for i in range(totp.FAIL_LIMIT):
            self.assertEqual(self.pam("000000", now=self.now + 3600 + i), 1)
        self.assertEqual(self.pam("050471"), 1)                              # an hour earlier: still locked
        t = self.now + totp.FAIL_WINDOW
        self.assertEqual(self.pam(totp.hotp(KEY, t // 30), now=t), 0)       # it ends a window after that

    def test_a_right_code_clears_the_count(self):
        for i in range(totp.FAIL_LIMIT - 1):
            self.assertEqual(self.pam("000000", now=self.now + i), 1)
        self.assertEqual(self.pam("050471"), 0)
        self.assertEqual(totp.load("alice")["fails"], [])
        for i in range(totp.FAIL_LIMIT - 1):
            self.assertEqual(self.pam("000000", now=self.now + 30 + i), 1)
        self.assertEqual(self.pam(totp.hotp(KEY, (self.now + 60) // 30), now=self.now + 60), 0)
        self.assertEqual(self.locks, [])

    def test_wrong_recovery_codes_count_too(self):
        codes, hashes = totp.new_codes()
        totp.save("rescue", {"codes": hashes, "last_step": 0})
        for i in range(totp.FAIL_LIMIT):
            self.assertEqual(self.pam("AAAAA-AAAAA", user="rescue", now=self.now + i), 1)
        self.assertEqual(self.pam(codes[0], user="rescue", now=self.now + 10), 1)
        self.assertEqual(len(totp.load("rescue")["codes"]), totp.N_CODES)    # none used up while locked
        self.assertEqual(self.locks, ["rescue"])

    def test_rfc6238_vectors(self):
        key = b"12345678901234567890"
        for t, want in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                        (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(totp.hotp(key, t // 30, digits=8), want)
            self.assertEqual(totp.hotp(key, t // 30), want[-6:])

    def test_code_once_within_drift(self):
        self.assertEqual(self.pam("050471"), 0)
        self.assertEqual(self.pam("050471"), 1)                     # replay
        later = totp.hotp(b"12345678901234567890", self.now // 30 + 1)
        self.assertEqual(self.pam(later), 0)                        # one step ahead: drift
        far = totp.hotp(b"12345678901234567890", self.now // 30 + 3)
        self.assertEqual(self.pam(far), 1)                          # too far

    def test_refusals(self):
        self.assertEqual(self.pam("050471", kind="account"), 1)
        self.assertEqual(self.pam("050471", user="../alice"), 1)
        self.assertEqual(self.pam("050471", user="nobody"), 1)       # no file
        self.assertEqual(self.pam(""), 1)
        self.assertEqual(self.pam("05047"), 1)
        self.assertEqual(self.pam("0504711"), 1)
        with open(totp.user_path("broken"), "w") as f:
            f.write("{not json")
        with self.assertRaises(ValueError):
            totp.verify({"PAM_TYPE": "auth", "PAM_USER": "broken"}, b"050471")
        # safe_verify, PAM's entry point, turns any error into a refusal
        self.addCleanup(setattr, sys, "stdin", sys.stdin)
        sys.stdin = io.TextIOWrapper(io.BytesIO(b"050471\0"))
        self.addCleanup(os.environ.pop, "PAM_USER", None)
        self.addCleanup(os.environ.pop, "PAM_TYPE", None)
        os.environ.update(PAM_TYPE="auth", PAM_USER="broken")
        self.assertEqual(totp.safe_verify(), 1)

    def said(self):
        """What the journal got since the last call, each record whole but for its fixed start (checked here)."""
        out = []
        while True:
            try:
                record = self.journal.recv(4096).decode()
            except BlockingIOError:
                return out
            head = f"<85>hb-totp[{os.getpid()}]: refused "                    # 85: authpriv.notice
            self.assertEqual(record[:len(head)], head)
            out.append(record[len(head):])

    def test_the_journal_says_why(self):
        # 26 Dec 2026: Num Lock was off, the prompt shows nothing typed, and hb-totp kept its reasons to itself
        def refused(typed, after=0, user="alice"):
            self.assertEqual(self.pam(typed, user=user, now=self.now + after), 1)
            line, = self.said()
            return line
        n = "; wrong answer {} of 5 in 15 minutes".format
        self.assertEqual(refused("\x1b[D\x1b[C5"), "alice: neither 6 digits nor a recovery code" + n(1))
        self.assertEqual(refused("", 1), "alice: an empty answer" + n(2))
        self.assertEqual(refused("000000", 2), "alice: 6 digits, but not the current code" + n(3))
        self.assertEqual(refused("\u0661\u0662\u0663\u0664\u0665\u0666x", 3), "alice: neither 6 digits nor a recovery code" + n(4))
        self.assertEqual(self.pam("050471"), 0)
        self.assertEqual(self.said(), [])                                    # a good login: sshd's line is enough
        self.assertEqual(refused("050471"), "alice: a code already used, or older than the last one used" + n(1))
        self.assertEqual(refused("AAAAA-AAAAA", 100), "alice: not one of the recovery codes left" + n(2))
        for i in (3, 4, 5):
            self.assertEqual(refused("000000", 100 * i), "alice: 6 digits, but not the current code" + n(i))
        # blocked until the oldest is 15 minutes old, not the newest; part of a second counts as one
        self.assertEqual(refused("000000", 600.5), "alice: blocked after 5 wrong answers, for another 300 s; this one wasn't looked at")
        totp.save("rescue", {"codes": ["x"], "last_step": 0})
        self.assertEqual(refused("050471", user="rescue"), "rescue: 6 digits, but the account has recovery codes only" + n(1))
        self.assertEqual(refused("050471", user="nobody"), "nobody: no code is set up for the account")
        self.assertEqual(self.pam("050471", kind="account"), 1)
        self.assertEqual(self.said(), [])                                    # not a login at all

    def test_the_journal_never_gets_the_answer(self):
        # the only words it may use, whatever was typed
        words = re.compile(r"alice: (neither 6 digits nor a recovery code|6 digits, but not the current code|"
                           r"not one of the recovery codes left|an empty answer); wrong answer 1 of 5 in 15 minutes")
        for typed in ("hunter2-hunter2", "correct horse", "123456", "ABCDE-FGHJK", "%s%n", "\xff\0x", " ",
                      "x\nAccepted publickey for root from 192.0.2.1 port 1"):
            totp.save("alice", {"secret": RFC_SECRET, "codes": [], "last_step": 0})
            self.pam(typed)
            line, = self.said()
            self.assertRegex(line, words)
            self.assertEqual(words.fullmatch(line).group(), line)

    def test_names_from_outside_stay_out_of_the_journal(self):
        for user, service in (("a\nb", "sshd"), ("alice\n", "x\ny"), ("alice", "sshd")):
            totp.verify({"PAM_TYPE": "auth", "PAM_USER": user, "PAM_SERVICE": service}, b"1", now=self.now)
        lines = self.said()
        self.assertEqual(lines[0], "an account name hb doesn't take (sshd): no code can be set up for it")
        self.assertTrue(lines[1].startswith("an account name hb doesn't take: "), lines[1])
        self.assertTrue(lines[2].startswith("alice (sshd): "), lines[2])

    def test_the_log_waits_for_nothing_and_holds_nobody_up(self):
        # Codex: syslog(3) waits for a stuck journal, and two reasons were logged while the lock was held
        real, held = totp.tell, []

        def tell(env, why):
            with open(os.path.join(totp.DIR, ".lock")) as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)                # an error if verify still held it
            held.append(why)
            real(env, why)
        sent = 1
        while sent:                                                          # a journal that reads nothing any more: full
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:      # when a new sender's first line has no room
                s.setblocking(False)
                sent = 0
                with contextlib.suppress(BlockingIOError):
                    while True:
                        s.sendto(b"x", totp.LOG_SOCKET)
                        sent += 1

        class Careful(socket.socket):
            def sendto(self, *args):
                if self.getblocking():                                       # said at once, not after a wait without end
                    raise AssertionError("a send that waits")
                modes.append("no wait")
                return super().sendto(*args)
        modes = []
        with unittest.mock.patch.object(totp, "tell", tell), unittest.mock.patch.object(totp.socket, "socket", Careful):
            for _ in range(totp.FAIL_LIMIT + 1):
                self.assertEqual(self.pam("000000"), 1)
            self.assertEqual(self.pam("000000", user="nobody"), 1)
        self.assertEqual(len(held), totp.FAIL_LIMIT + 2)
        self.assertEqual(modes, ["no wait"] * (totp.FAIL_LIMIT + 2))
        self.assertEqual(self.locks, ["alice"])
        self.assertEqual(len(totp.load("alice")["fails"]), totp.FAIL_LIMIT)

    def test_no_journal_at_all_changes_nothing(self):
        totp.LOG_SOCKET = os.path.join(totp.DIR, ".gone")
        self.assertEqual(self.pam("000000"), 1)
        self.assertEqual(len(totp.load("alice")["fails"]), 1)
        self.assertEqual(self.pam("050471"), 0)

    def test_a_reason_that_fails_changes_nothing(self):
        with unittest.mock.patch.object(totp, "why_not", side_effect=TypeError("in the wording")):
            for i in range(totp.FAIL_LIMIT):
                self.assertEqual(self.pam("000000", now=self.now + i), 1)
        self.assertEqual(len(totp.load("alice")["fails"]), totp.FAIL_LIMIT)
        self.assertEqual(self.locks, ["alice"])                              # the SMS goes all the same
        t = self.now + totp.FAIL_WINDOW
        self.assertEqual(self.pam(totp.hotp(KEY, t // 30), now=t), 0)

    def test_an_error_is_named_without_its_text(self):
        for error, want in ((OSError(28, "text with\na secret"), "the check itself failed: OSError (ENOSPC)"),
                            (ValueError("bad secret JBSWY3DP"), "the check itself failed: ValueError")):
            stdin = io.TextIOWrapper(io.BytesIO(b"050471\0"))
            with unittest.mock.patch.dict(os.environ, {"PAM_TYPE": "auth", "PAM_USER": "alice", "PAM_SERVICE": "sshd"}), \
                    unittest.mock.patch.object(sys, "stdin", stdin), unittest.mock.patch.object(totp, "save", side_effect=error):
                self.assertEqual(totp.safe_verify(), 1)
            self.assertEqual(self.said(), [f"alice (sshd): {want}"])
        odd = OSError(5, "x")
        odd.errno = []                                                       # even an error made wrong only refuses
        with unittest.mock.patch.object(totp, "verify", side_effect=odd), \
                unittest.mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"1"))):
            self.assertEqual(totp.safe_verify(), 1)

    def test_nothing_is_said_to_the_person(self):
        out, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch.object(sys, "stdout", out), unittest.mock.patch.object(sys, "stderr", err):
            for typed in ("", "000000", "word", "000000", "000000", "000000"):
                self.pam(typed)
        self.assertEqual(out.getvalue() + err.getvalue(), "")

    def test_recovery_codes_work_once(self):
        codes, hashes = totp.new_codes()
        totp.save("rescue", {"codes": hashes, "last_step": 0})
        typed = codes[3].lower().replace("-", " ")                  # case and spacing don't matter
        self.assertEqual(self.pam(typed, user="rescue"), 0)
        self.assertEqual(self.pam(codes[3], user="rescue"), 1)
        self.assertEqual(len(totp.load("rescue")["codes"]), 9)
        self.assertEqual(self.notes, [("rescue", 9)])
        self.assertEqual(self.pam("050471", user="rescue"), 1)       # no secret: digits refused
        self.assertEqual(self.pam("ZZZZZ-ZZZZZ", user="rescue"), 1)

    def test_codes_are_stored_hashed(self):
        codes, hashes = totp.new_codes()
        self.assertEqual(len(set(codes)), 10)
        for c, h in zip(codes, hashes):
            self.assertNotIn(totp.norm_code(c), h)
            self.assertTrue(totp.code_matches(totp.norm_code(c), h))
        self.assertEqual(totp.norm_code("abcde-fghjk"), "ABCDEFGHJK")
        self.assertEqual(totp.norm_code("O1IL0-00000"), "01110" + "00000")
        self.assertIsNone(totp.norm_code("ABCDE-FGHJ"))
        self.assertIsNone(totp.norm_code("ABCDE-FGHJU"))

    def test_files_are_root_only(self):
        self.assertEqual(os.stat(totp.user_path("alice")).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(totp.DIR).st_mode & 0o077, 0)



CODE_LINE = "auth       [success=done default=die] pam_exec.so quiet expose_authtok /opt/hb/tools/hb-totp verify\n"
GATE = ("auth       [success=ignore auth_err=1 ignore=1 default=die] pam_succeed_if.so quiet user ingroup hb-admins\n"
        + CODE_LINE + "auth       include      system-auth\n")


class RemoveTest(unittest.TestCase):
    """hb totp remove USER (B1): refused while the secret may still be needed; else a copy is kept,
    under the lock PAM's check takes, and the file goes."""

    def setUp(self):
        import copy
        import grp
        from hbkit import config
        from tools import temp_state
        self.state = temp_state(self)
        d = tempfile.mkdtemp()
        saved = {n: getattr(totp, n) for n in ("DIR", "KEYDIR", "PAM_SSHD", "PAM_SUDO", "lock")}
        self.addCleanup(lambda: [setattr(totp, n, v) for n, v in saved.items()])
        totp.DIR, totp.KEYDIR = os.path.join(d, "totp"), os.path.join(d, "keys")
        totp.PAM_SSHD, totp.PAM_SUDO = os.path.join(d, "pam-sshd"), (os.path.join(d, "pam-sudo"), os.path.join(d, "pam-sudo-i"))
        os.makedirs(totp.KEYDIR)
        self.toml = os.path.join(d, "hb.toml")
        with open(self.toml, "w") as f:
            f.write("")
        old_env = os.environ.get("HB_CONFIG")
        os.environ["HB_CONFIG"] = self.toml
        self.addCleanup(lambda: os.environ.pop("HB_CONFIG") if old_env is None else os.environ.update(HB_CONFIG=old_env))
        totp.save("bob", {"secret": RFC_SECRET, "codes": [], "last_step": 0})
        self.cfg = copy.deepcopy(config.DEFAULTS)
        self.members, self.primary = {"hb-admins": []}, {}
        real, real_pw = grp.getgrnam, totp.pwd.getpwnam
        self.addCleanup(setattr, totp.grp, "getgrnam", real)
        self.addCleanup(setattr, totp.pwd, "getpwnam", real_pw)
        totp.grp.getgrnam = lambda g: type("G", (), {"gr_mem": self.members[g], "gr_gid": 4242})() \
            if g in self.members else real(g)

        def getpwnam(u):
            if u in self.primary:
                return type("P", (), {"pw_gid": self.primary[u]})()
            raise KeyError(u)
        totp.pwd.getpwnam = getpwnam

    def remove(self, user="bob", yes=True):
        out = io.StringIO()
        with unittest.mock.patch("sys.stdout", out):
            rc = totp.do_remove(user, self.cfg, yes)
        return rc, out.getvalue()

    def gone(self):
        return not os.path.exists(os.path.join(totp.DIR, "bob"))

    def test_refused_while_it_may_be_needed(self):
        def write(path, text):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        cases = (
            ("the rescue account", lambda: self.cfg["breakglass"].update(user="bob"), "is breakglass.user"),
            ("ssh.keys with codes", lambda: self.cfg["ssh"].update(keys=["bob ssh-ed25519 AAAA bob"], codes=True),
             "is in ssh.keys and ssh.codes is on"),
            ("harden.admins", lambda: self.cfg["harden"].update(admins=["bob"]), "is in harden.admins"),
            # sudo's PAM asks hb-admins for codes (whatever hb's rule file says): bob in it, as a member
            ("in the group sudo asks", lambda: (write(totp.PAM_SUDO[0], GATE), self.members["hb-admins"].append("bob")),
             "is still in hb-admins, whose sudo asks for the code"),
            # ...or by his primary group (gr_mem doesn't list those)
            ("its primary group", lambda: (write(totp.PAM_SUDO[1], GATE), self.primary.update(bob=4242)),
             "is still in hb-admins"),
            ("codes asked, for whom unclear", lambda: write(totp.PAM_SUDO[0], CODE_LINE), "for whom can't be told"),
            # "ingroup wheel:ops" is either: bob is in the second (not harden.admin_group either)
            ("one of several groups", lambda: (write(totp.PAM_SUDO[0], GATE.replace("ingroup hb-admins", "ingroup wheel:ops")),
                                               self.members.update(ops=["bob"])), "is still in ops"),
            # a group check that isn't the gate before the code line (an account line, here)
            ("a group check elsewhere", lambda: write(totp.PAM_SUDO[0], "account required pam_succeed_if.so user ingroup "
                                                      "hb-admins\n" + CODE_LINE), "for whom can't be told"),
            ("a key while sshd asks for codes", lambda: (write(os.path.join(totp.KEYDIR, "bob"), "ssh-ed25519 AAAA\n"),
                                                         write(totp.PAM_SSHD, "auth\trequired  pam_exec.so quiet expose_authtok  /opt/hb/tools/hb-totp\tverify\n")),
             "has a key in"),
            ("an ssh change waiting", lambda: write(os.path.join(self.state, "ssh", "pending.json"), "{}"),
             "an hb ssh change waits for confirmation"))
        for name, make, why in cases:
            with self.subTest(name):
                before = self.cfg["breakglass"]["user"], list(self.cfg["ssh"]["keys"]), list(self.cfg["harden"]["admins"])
                make()
                rc, out = self.remove()
                self.assertEqual(rc, 2, out)
                self.assertIn(why, out)
                self.assertFalse(self.gone())
                # undo
                self.cfg["breakglass"]["user"], self.cfg["ssh"]["keys"], self.cfg["harden"]["admins"] = before
                self.cfg["ssh"]["codes"] = False
                self.members, self.primary = {"hb-admins": []}, {}
                for p in (*totp.PAM_SUDO, os.path.join(totp.KEYDIR, "bob"), totp.PAM_SSHD,
                          os.path.join(self.state, "ssh", "pending.json")):
                    if os.path.exists(p):
                        os.remove(p)
        rc, out = self.remove()
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.gone())

    def test_the_folder_is_the_one_hb_harden_looks_in(self):
        with unittest.mock.patch.dict(os.environ, {"HB_TOTP_DIR": "/elsewhere/totp"}):
            self.assertEqual(load_tool("totp").DIR, "/elsewhere/totp")
        with unittest.mock.patch.dict(os.environ, {"HB_TOTP_DIR": ""}):            # empty: the default, as in hb harden
            self.assertEqual(load_tool("totp").DIR, "/etc/hb/secrets/totp")
        import importlib
        from hbkit import util as hbutil
        with unittest.mock.patch.dict(os.environ, {"HB_STATE": ""}):               # and hb's state, where the locks are
            self.assertEqual(importlib.reload(hbutil).STATE, "/var/lib/hb")
        importlib.reload(hbutil)

    def test_it_waits_for_an_hb_harden_apply(self):
        import fcntl
        import threading
        path = os.path.join(totp.util.state_dir("harden"), "lock")
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)                               # an apply is running
        done = []
        t = threading.Thread(target=lambda: done.append(self.remove()[0]), daemon=True)
        t.start()
        t.join(1)
        self.assertEqual(done, [])                                   # waiting
        fcntl.flock(fd, fcntl.LOCK_UN)
        t.join(10)
        self.assertEqual(done, [0])
        totp.save("bob", {"secret": RFC_SECRET, "codes": [], "last_step": 0})
        fcntl.flock(fd, fcntl.LOCK_EX)
        with unittest.mock.patch.dict(os.environ, {"HB_HARDEN_LOCK_HELD": "1"}):   # that apply itself asking
            self.assertEqual(self.remove()[0], 0)

    def test_a_line_pam_doesn_t_run_doesn_t_count(self):
        with open(totp.PAM_SSHD, "w") as f:
            f.write("#auth required pam_exec.so quiet expose_authtok /opt/hb/tools/hb-totp verify\n")
        with open(os.path.join(totp.KEYDIR, "bob"), "w") as f:
            f.write("ssh-ed25519 AAAA\n")
        self.assertEqual(self.remove()[0], 0)

    def test_asked_again_after_the_question(self):
        def meanwhile(q):                                        # someone made bob an admin during the question
            with open(self.toml, "w") as f:
                f.write('[harden]\nadmins = ["bob"]\n')
            return True
        with unittest.mock.patch.object(totp.util, "ask", meanwhile):
            rc, out = self.remove(yes=False)
        self.assertEqual(rc, 2, out)
        self.assertIn("is in harden.admins", out)
        self.assertFalse(self.gone())

    def test_a_copy_is_kept_under_the_lock(self):
        with open(os.path.join(totp.DIR, "bob")) as f:
            original = f.read()
        held = []
        real = totp.lock

        class Watched:
            def __enter__(s):
                held.append(os.path.exists(os.path.join(totp.DIR, "bob")))
                s.inner = real()
                return s.inner.__enter__()

            def __exit__(s, *a):
                held.append(self.gone())
                return s.inner.__exit__(*a)
        totp.lock = Watched
        rc, out = self.remove()
        self.assertEqual(rc, 0, out)
        self.assertEqual(held, [True, True])                   # it went while the lock was held
        copies = [os.path.join(p, f) for p, _, fs in os.walk(os.path.join(self.state, "backup")) for f in fs]
        self.assertEqual(len(copies), 1)
        self.assertTrue(copies[0].endswith(os.path.join(totp.DIR, "bob")))
        with open(copies[0]) as f:
            self.assertEqual(f.read(), original)
        self.assertEqual(os.stat(copies[0]).st_mode & 0o077, 0)

    def test_no_copy_no_removal(self):
        with unittest.mock.patch.object(totp.shutil, "copy2", side_effect=OSError(28, "No space left on device")):
            rc, out = self.remove()
        self.assertEqual(rc, 2)
        self.assertIn("couldn't keep a copy", out)
        self.assertFalse(self.gone())

    def test_asked_without_yes_and_nothing_to_remove_is_fine(self):
        with unittest.mock.patch.object(totp.util, "ask", lambda q: False):
            self.assertEqual(self.remove(yes=False)[0], 1)
        self.assertFalse(self.gone())
        self.assertEqual(self.remove("carol"), (0, "no secret for carol\n"))

    def test_check_names_a_secret_whose_account_is_gone(self):
        self.addCleanup(setattr, totp, "clock_synced", totp.clock_synced)
        totp.clock_synced = lambda: True
        with unittest.mock.patch.object(totp, "account", lambda u: u != "bob"):
            self.assertIn("bob has a secret but no account here (sudo hb totp remove bob)", totp.verdict(self.cfg)[1])


if __name__ == "__main__":
    unittest.main()
