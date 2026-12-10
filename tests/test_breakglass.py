"""hb-breakglass: passphrases, the kit key and page, a whole kit run (commands faked), the verdicts."""
import contextlib
import fcntl
import io
import threading
import json
import os
import stat
import pwd
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402

bg = load_tool("breakglass")
ME = pwd.getpwuid(os.getuid()).pw_name


def cfg(**over):
    c = {"breakglass": {"user": "rescue", "uid": 4700, "host": "server.example", "note": "", "test_days": 180},
         "backup": {"repo": "/mnt/backup/restic", "password_file": "/dev/null"}, "probe": {"host": ""}}
    c["breakglass"].update(over)
    return c


class PiecesTest(unittest.TestCase):
    def test_passphrase(self):
        wl = bg.words()
        self.assertEqual(len(wl), 7772)
        p = bg.passphrase(wl).split("-")
        self.assertEqual(len(p), 6)
        self.assertTrue(all(w in wl for w in p))

    def test_ssh_key_needs_the_passphrase(self):
        d = tempfile.mkdtemp()
        pub = bg.make_ssh_key(os.path.join(d, "k"), "correct-horse-battery", "rescue kit")
        self.assertTrue(pub.startswith("ssh-ed25519 ") and pub.endswith("rescue kit"))
        ok = subprocess.run(["ssh-keygen", "-y", "-P", "correct-horse-battery", "-f", os.path.join(d, "k")],
                            capture_output=True)
        bad = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", os.path.join(d, "k")], capture_output=True)
        self.assertEqual((ok.returncode, bad.returncode != 0), (0, True))

    def test_ssh_key_from_a_terminal(self):
        # found on a box: run from a terminal, ssh-keygen asked the person for the passphrase
        # (readpassphrase opens /dev/tty first), and the page printed one the key didn't have
        d = tempfile.mkdtemp()
        key, child = os.path.join(d, "k"), os.path.join(d, "child.py")
        with open(child, "w") as f:
            f.write("import os, sys, importlib.machinery, importlib.util\n"
                    "os.setsid()\n"
                    "fd = os.open(sys.argv[1], os.O_RDWR)   # a session leader's first terminal is its own\n"
                    "for n in (0, 1, 2):\n    os.dup2(fd, n)\n"
                    "loader = importlib.machinery.SourceFileLoader('bg', sys.argv[2])\n"
                    "bg = importlib.util.module_from_spec(importlib.util.spec_from_loader('bg', loader))\n"
                    "loader.exec_module(bg)\n"
                    "bg.make_ssh_key(sys.argv[3], 'correct-horse-battery', 'c')\n")
        master, slave = os.openpty()
        p = subprocess.Popen([sys.executable, "-IB", child, os.ttyname(slave), bg.__file__, key],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(slave)
        out, answered, deadline = b"", 0, time.time() + 60
        try:
            while p.poll() is None and time.time() < deadline:
                r, _, _ = select.select([master], [], [], 0.2)
                if r:
                    try:
                        out += os.read(master, 4096)
                    except OSError:
                        break
                for _ in range(out.lower().count(b"passphrase") - answered):    # as the person did: Enter
                    os.write(master, b"\n")
                    answered += 1
            rc = p.wait(timeout=10)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            os.close(master)
        self.assertNotIn(b"passphrase", out.lower())
        self.assertEqual(rc, 0, out)
        ok = subprocess.run(["ssh-keygen", "-y", "-P", "correct-horse-battery", "-f", key], capture_output=True)
        self.assertEqual(ok.returncode, 0)

    def test_ssh_key_asks_no_helper_program(self):
        # with DISPLAY (sudo keeps it on Amazon Linux) ssh-keygen would ask SSH_ASKPASS instead
        d = tempfile.mkdtemp()
        helper = os.path.join(d, "askpass")
        with open(helper, "w") as f:
            f.write("#!/bin/sh\necho wrong-answer\n")
        os.chmod(helper, 0o755)
        with mock.patch.dict(os.environ, {"DISPLAY": ":0", "SSH_ASKPASS": helper, "SSH_ASKPASS_REQUIRE": "force"}):
            bg.make_ssh_key(os.path.join(d, "k"), "correct-horse-battery", "c")
        ok = subprocess.run(["ssh-keygen", "-y", "-P", "correct-horse-battery", "-f", os.path.join(d, "k")],
                            capture_output=True)
        self.assertEqual(ok.returncode, 0)

    def test_a_key_without_the_kits_passphrase_makes_no_kit(self):
        d = tempfile.mkdtemp()
        fake = os.path.join(d, "ssh-keygen")
        with open(fake, "w") as f:      # makes keys with no passphrase, whatever it is given
            f.write(f'#!/bin/sh\ncase " $* " in *" -t "*) exec {shutil.which("ssh-keygen")} -N "" "$@" ;; esac\n'
                    f'exec {shutil.which("ssh-keygen")} "$@"\n')
        os.chmod(fake, 0o755)
        with mock.patch.object(bg, "KEYGEN", fake):
            with self.assertRaisesRegex(RuntimeError, "didn't lock the key with the kit's passphrase"):
                bg.make_ssh_key(os.path.join(d, "k"), "correct-horse-battery", "c")

    def kit(self, **over):
        k = {"host": "server.example", "user": "rescue", "made": "2026-11-01", "note": "OVH login: <in the safe>",
             "fingerprint": "SHA256:abc", "repo": "/mnt/backup/restic", "restic_password": "r-e-s-t-i-c",
             "phrase": "p-h-r-a-s-e", "password": "p-a-s-s", "codes": [f"AAAA{i}-BBBBB" for i in range(10)]}
        k.update(over)
        return k

    def test_page_has_everything(self):
        k = self.kit()
        for text in (bg.kit_txt(k), bg.kit_html(k)):
            for want in ("p-h-r-a-s-e", "p-a-s-s", "r-e-s-t-i-c", "AAAA0-BBBBB", "AAAA9-BBBBB", "SHA256:abc",
                         "ssh -o IdentitiesOnly=yes -i $env:USERPROFILE\\rescue.key rescue@server.example", "restic -r /mnt/backup/restic"):
                self.assertIn(want, text)
        self.assertIn("&lt;in the safe&gt;", bg.kit_html(k))
        no_repo = bg.kit_txt(self.kit(repo="", restic_password=""))
        self.assertNotIn("BACKUP PASSWORD", no_repo)
        self.assertNotIn("restic", no_repo)

    def test_page_says_what_connection_refused_means(self):
        line = bg.refused_text()
        self.assertIn("sudo hb fail2ban unban", line)
        # Fable review: a printed kit outlives [fail2ban] (turned on later, another bantime), so
        # the line is on every kit and names no length
        self.assertNotRegex(line, r"\d+ minutes")
        for text in (bg.kit_txt(self.kit(refused=line)), bg.kit_html(self.kit(refused=line))):
            self.assertIn("Connection refused", text)
        self.assertNotIn("Connection refused", bg.kit_txt(self.kit()))

    def test_sessions_text(self):
        answers = {("show-user",): "4 7\n",
                   ("show-session", "4"): "Service=sshd\nRemoteHost=203.0.113.7\nTTY=pts/1\n",
                   ("show-session", "7"): "Service=systemd-user\nRemoteHost=\nTTY=\n"}
        old = bg.util.run
        self.addCleanup(setattr, bg.util, "run", old)
        bg.util.run = lambda *cmd, **kw: (0, answers[(cmd[1],) if cmd[1] == "show-user" else cmd[1:3]], "")
        self.assertEqual(bg.sessions_text(4700), "sshd from 203.0.113.7")

    def test_the_admin_group_is_the_family_s(self):
        # Ubuntu's sudo rules let the group sudo in, not wheel (which it doesn't have)
        self.addCleanup(setattr, bg.distro, "family", bg.distro.family)
        calls = []
        self.addCleanup(setattr, bg.util, "run", bg.util.run)
        bg.util.run = lambda *cmd, **kw: (calls.append(cmd), (0, "", ""))[1]
        for fam, group in ((bg.distro.DEBIAN, "sudo"), (bg.distro.REDHAT, "wheel")):
            bg.distro.family = lambda fam=fam: fam
            rc, line = bg.chk_account(cfg(user="hb-no-such-user", uid=4791))
            self.assertEqual((rc, line), (1, f"will create hb-no-such-user (uid 4791, in {group}, password locked until the kit)"))
            self.assertIsNone(bg.fix_account(cfg(user="hb-no-such-user", uid=4791)))
            self.assertIn(("useradd", "-u", "4791", "-m", "-s", "/bin/bash", "-G", group), [c[:8] for c in calls])

    def test_uid_of_another_user_is_refused(self):
        rc, line = bg.chk_account(cfg(user="hb-no-such-user", uid=os.getuid()))
        self.assertEqual(rc, 2)
        self.assertIn(ME, line)


class FakeRepo:
    """restic as hb-breakglass runs it: one repository (its id), its keys (each opened by its
    password; the one the password file opens is "current"), and failures to put in:
      add       "fails" (no key, exit 1), "saved, then fails" (the key made, exit 1, no ID said),
                "says nothing" (the key made, exit 0, no output), "drops --user" (made as root)
      list      "fails", "skips a key" (exit 0, a key left out, a warning on stderr)
      remove    "fails"
      config    "fails" (a read error, exit 1)"""

    def __init__(self, rid="f" * 64):
        self.id = rid
        self.keys = [{"id": "0" * 64, "hostName": "agent", "userName": "root", "created": "2026-01-01 00:00:00",
                      "password": ""}]          # the repository's own key: cfg()'s password file is /dev/null
        self.fail = {}
        self.made = 0

    @staticmethod
    def password(path):
        with open(path) as f:
            return f.read().strip()

    def current(self, env):
        pw = self.password(env["RESTIC_PASSWORD_FILE"])
        return next((k for k in self.keys if k["password"] == pw), None)

    def run(self, cmd, env):
        verb = cmd[1:3] if cmd[1] == "key" else cmd[1:2]
        me = self.current(env)
        if me is None:
            return 12, "", "Fatal: wrong password or no key found\n"
        if verb == ("cat",):
            return (1, "", "Fatal: unable to read config\n") if self.fail.get("config") == "fails" \
                else (0, json.dumps({"version": 2, "id": self.id}), "")
        if verb == ("key", "list"):
            if self.fail.get("list") == "fails":
                return 1, "", "Fatal: listing keys failed\n"
            keys = [{"current": k is me, **{n: v for n, v in k.items() if n != "password"}} for k in self.keys]
            if self.fail.get("list") == "skips a key":
                return 0, json.dumps(keys[:-1]), "LoadKey() failed: unexpected EOF\n"
            return 0, json.dumps(keys), ""
        if verb == ("key", "add"):
            how = self.fail.get("add")
            if how == "fails":
                return 1, "", "Fatal: the share went away\n"
            self.made += 1
            new = {"id": f"{self.made:064x}", "hostName": cmd[cmd.index("--host") + 1],
                   "userName": "root" if how == "drops --user" else cmd[cmd.index("--user") + 1],
                   "created": f"2026-12-10 10:00:{self.made:02}",
                   "password": self.password(cmd[cmd.index("--new-password-file") + 1])}
            self.keys.append(new)
            if how == "saved, then fails":
                return 1, "", "Fatal: timeout\n"
            if how == "says nothing":
                return 0, "", ""
            return 0, f"saved new key with ID {new['id']}\n", ""
        if verb == ("key", "remove"):
            if self.fail.get("remove") == "fails":
                return 1, "", "Fatal: the share went away\n"
            gone = [k for k in self.keys if k["id"] == cmd[3]]
            if not gone:
                return 1, "", "Fatal: key not found\n"
            self.keys.remove(gone[0])
            return 0, f"removed key {cmd[3]}\n", ""
        return 1, "", f"fake restic: {cmd}\n"

    def ids(self):
        return [k["id"] for k in self.keys]


class KitTest(unittest.TestCase):
    """A whole kit run: system commands answered by a fake run(), files in temp dirs."""

    def setUp(self):
        temp_state(self)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.keydir = tempfile.mkdtemp()
        self.out = os.path.join(tempfile.mkdtemp(), "kit")
        self.calls, self.notes = [], []
        saved = {n: getattr(bg, n) for n in ("KEYDIR", "ITEMS")}
        self.addCleanup(lambda: [setattr(bg, n, v) for n, v in saved.items()])
        for name, val in (("run", self.fake_run), ("ask", lambda q: True),
                          ("notify", lambda *a: self.notes.append(a)), ("sudo_user", lambda: None)):
            self.addCleanup(setattr, bg.util, name, getattr(bg.util, name))
            setattr(bg.util, name, val)
        bg.KEYDIR = self.keydir
        bg.ITEMS = (("account", lambda c: (0, "ok"), None),)
        self.repo = FakeRepo()
        self.repos = {"/mnt/backup/restic": self.repo}
        self.kws = []

    def fake_run(self, *cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ("sshd", "-T"):
            return 0, f"authorizedkeysfile {self.keydir}/%u\n", ""
        if cmd[0] == "restic":
            self.kws.append((cmd, kw))
            repo = self.repos.get(kw["env"]["RESTIC_REPOSITORY"])
            return repo.run(cmd, kw["env"]) if repo else (1, "", "Fatal: repository does not exist\n")
        if cmd[0].endswith("/hb") and cmd[1:3] == ("totp", "codes"):
            return 0, "\n".join(f"CODE{i}-XXXXX" for i in range(10)), ""
        if cmd[0] == "ssh-keygen":
            return 0, "256 SHA256:hostkey root@x (ED25519)", ""
        return 0, "", ""

    def test_kit_then_rotate(self):
        c = cfg()
        self.assertEqual(bg.do_kit(c, self.out), 0)
        self.assertEqual(sorted(os.listdir(self.out)), ["kit.html", "kit.txt", "rescue.key", "rescue.key.pub"])
        with open(os.path.join(self.out, "kit.txt")) as f:
            page = f.read()
        self.assertIn("CODE9-XXXXX", page)
        self.assertIn("SHA256:hostkey", page)
        self.assertIn("\"Connection refused\"", page)                   # with hb fail2ban off too
        with open(os.path.join(self.keydir, "rescue")) as f, open(os.path.join(self.out, "rescue.key.pub")) as g:
            self.assertIn(g.read().strip(), f.read())
        chpasswd = [cmd for cmd in self.calls if cmd[0] == "chpasswd"]
        self.assertEqual(len(chpasswd), 1)                               # password via stdin, not argv
        first = f"{1:064x}"
        self.assertEqual(bg.load_state()["restic_kit"], {"repository_id": "f" * 64, "key_id": first})
        self.assertEqual(bg.kit_verdict(c)[0], 1)                         # files still on the server
        # rotate: the old backup key goes
        self.assertEqual(bg.do_kit(c, self.out + "2"), 0)
        self.assertIn(("restic", "key", "remove", first), self.calls)
        self.assertEqual(bg.load_state()["restic_kit"], {"repository_id": "f" * 64, "key_id": f"{2:064x}"})
        self.assertEqual(self.repo.ids(), ["0" * 64, f"{2:064x}"])
        self.assertEqual(bg.load_state().get("restic_keys_to_remove"), [])

    def test_kit_states(self):
        c = cfg()
        self.assertEqual(bg.kit_verdict(c)[0], 1)                         # no kit
        bg.save_state({"kit_made": "2026-11-01", "kit_made_ts": time.time() - 60, "kit_dir": "/nonexistent"})
        self.assertIn("not used yet", bg.kit_verdict(c)[1])
        bg.save_state({**bg.load_state(), "last_login": time.time()})
        self.assertEqual(bg.kit_verdict(c)[0], 0)
        bg.save_state({**bg.load_state(), "last_login": time.time() - 200 * 86400,
                       "kit_made_ts": time.time() - 300 * 86400})
        self.assertIn("test it again", bg.kit_verdict(c)[1])

    def test_every_login_texts(self):
        self.assertEqual(bg.do_login(cfg()), 0)
        alerts = [c for c in self.calls if c[0] == "systemd-run"]
        self.assertEqual(len(alerts), 1)
        # past notify.repeat_hours: a login the day after a test texts too
        self.assertEqual(alerts[0][-6:], ("notify", "send", "--every-time", "fail", "breakglass.login",
                                          "rescue logged in (unknown session)"))
        self.assertLess(time.time() - bg.last_login(bg.load_state())[0], 60)
        self.assertNotIn("last_login", bg.load_state())                 # its own file, not the kit's state

    def test_earlier_kits_folders_are_named_until_deleted(self):
        c = cfg()
        self.assertEqual(bg.do_kit(c, self.out), 0)
        self.assertEqual(bg.do_kit(c, self.out + "2"), 0)
        rc, line = bg.kit_verdict(c)
        self.assertEqual(rc, 1)
        self.assertIn(f"kit files still on the server: {self.out}2 ", line)
        self.assertIn(f"earlier kits' files still on the server: {self.out} ", line)
        shutil.rmtree(self.out + "2")
        rc, line = bg.kit_verdict(c)
        self.assertEqual(rc, 1)
        self.assertNotIn(self.out + "2", line)
        self.assertIn(f"earlier kits' files still on the server: {self.out} ", line)
        shutil.rmtree(self.out)
        self.assertIn("not used yet", bg.kit_verdict(c)[1])
        self.assertEqual(bg.do_kit(c, self.out + "3"), 0)               # folders already gone are forgotten
        self.assertEqual(bg.load_state()["old_kit_dirs"], [])

    def test_a_kit_folder_from_before_old_kit_dirs_is_still_named(self):
        old = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, old, True)
        bg.save_state({"kit_made": "2026-11-01", "kit_made_ts": time.time() - 86400, "kit_dir": old})
        self.assertEqual(bg.do_kit(cfg(), self.out), 0)
        self.assertIn(f"earlier kits' files still on the server: {old} ", bg.kit_verdict(cfg())[1])

    def rotations(self):
        return [c for c in self.calls if c[0] == "chpasswd" or c[:3] == ("restic", "key", "add")
                or (c[0].endswith("/hb") and c[1:3] == ("totp", "codes"))]

    def test_a_destination_that_cant_take_the_kit_changes_nothing(self):
        old_key = "# the kit made 2026-11-01\nssh-ed25519 AAAAold rescue kit\n"
        with open(os.path.join(self.keydir, "rescue"), "w") as f:
            f.write(old_key)
        bg.save_state({"kit_made": "2026-11-01", "restic_key": "old"})
        before = bg.load_state()
        d = tempfile.mkdtemp()
        os.mkdir(os.path.join(d, "real"))
        os.symlink(os.path.join(d, "real"), os.path.join(d, "link"))
        with open(os.path.join(d, "file"), "w"):
            pass
        for to in (f"{d}/link/kit", f"{d}/no/such/kit", f"{d}/file/kit"):
            self.assertEqual(bg.do_kit(cfg(), to), 2, to)
            self.assertEqual(self.rotations(), [], to)                  # no key, password, codes or backup key
            with open(os.path.join(self.keydir, "rescue")) as f:
                self.assertEqual(f.read(), old_key, to)
            self.assertEqual(bg.load_state(), before, to)
        self.assertEqual(os.listdir(os.path.join(d, "real")), [])
        self.assertFalse([x for x in os.listdir(bg.util.state_dir("breakglass")) if x.startswith("kit-")])

    def test_a_failed_delivery_keeps_the_new_kit(self):
        real = bg.kit_put
        self.addCleanup(setattr, bg, "kit_put", real)

        def full(dfd, name, *a, **kw):
            if name == "kit.html":
                raise OSError(28, "No space left on device")
            real(dfd, name, *a, **kw)
        bg.kit_put = full
        self.assertEqual(bg.do_kit(cfg(), self.out), 2)
        self.assertFalse(os.path.exists(self.out))                       # nothing half-written left there
        staged = bg.load_state()["kit_dir"]
        self.assertTrue(staged.startswith(bg.util.state_dir("breakglass")), staged)
        self.assertEqual(sorted(os.listdir(staged)),
                         ["kit.html", "kit.txt", "rescue.key", "rescue.key.pub", "secrets.json"])
        self.assertEqual(stat.S_IMODE(os.stat(staged).st_mode), 0o700)
        self.assertIn(f"kit files still on the server: {staged}", bg.kit_verdict(cfg())[1])
        self.assertNotIn("rotation", bg.load_state())                     # the kit is whole, just not delivered
        self.assertEqual(self.notes[-1][:2], ("warn", "breakglass.kit"))

    def failing_write(self, suffix):
        """util.write_atomic, refusing paths that end in suffix with a full disk."""
        real = bg.util.write_atomic
        self.addCleanup(setattr, bg.util, "write_atomic", real)

        def write(path, *a, **kw):
            if path.endswith(suffix):
                raise OSError(28, "No space left on device")
            return real(path, *a, **kw)
        bg.util.write_atomic = write
        return lambda: setattr(bg.util, "write_atomic", real)

    def test_a_failed_write_while_staging_keeps_what_was_made(self):
        undo = self.failing_write("/kit.html")
        self.assertEqual(bg.do_kit(cfg(), self.out), 2)
        self.assertTrue(self.rotations())                                 # the credentials did change
        rot = bg.load_state()["rotation"]
        staged = rot["staging"]
        self.assertTrue(set(os.listdir(staged)) >= {"rescue.key", "rescue.key.pub", "secrets.json", "kit.txt"})
        with open(os.path.join(staged, "secrets.json")) as f:
            secrets = json.load(f)
        self.assertEqual(len(secrets["codes"]), 10)
        self.assertTrue(secrets["password"] and secrets["phrase"] and secrets["restic_password"])
        rc, line = bg.kit_verdict(cfg())
        self.assertEqual(rc, 2)                                           # never "ok" after a half rotation
        self.assertIn(f"didn't finish; what was made is in {staged}", line)
        self.assertEqual(self.notes[-1][:2], ("fail", "breakglass.kit"))
        self.assertFalse(os.path.exists(self.out))
        # the next run makes a whole kit, clears the record and the earlier try's secrets
        undo()
        self.assertEqual(bg.do_kit(cfg(), self.out + "2"), 0)
        self.assertNotIn("rotation", bg.load_state())
        self.assertFalse(os.path.exists(staged))
        self.assertNotEqual(bg.kit_verdict(cfg())[0], 2)

    def test_two_unfinished_runs_are_both_named(self):
        undo = self.failing_write("/kit.html")
        self.assertEqual(bg.do_kit(cfg(), self.out), 2)
        first = bg.load_state()["rotation"]["staging"]
        self.assertEqual(bg.do_kit(cfg(), self.out + "2"), 2)
        rc, line = bg.kit_verdict(cfg())
        self.assertIn(first, line)
        undo()
        self.assertEqual(bg.do_kit(cfg(), self.out + "3"), 0)
        self.assertFalse(os.path.exists(first))

    def test_nothing_changes_if_the_secrets_cant_be_written_down(self):
        bg.save_state({"kit_made": "2026-11-01", "restic_key": "old"})
        before = bg.load_state()
        self.failing_write("/secrets.json")
        self.assertEqual(bg.do_kit(cfg(), self.out), 2)
        self.assertEqual(self.rotations(), [])
        self.assertEqual(bg.load_state(), before)
        self.assertFalse([x for x in os.listdir(bg.util.state_dir("breakglass")) if x.startswith("kit-")])
        self.assertFalse(os.path.exists(self.out))

    def test_kit_refused_before_hb_ssh(self):
        bg.KEYDIR = "/elsewhere"
        self.assertEqual(bg.do_kit(cfg(), self.out), 2)
        self.assertFalse(os.path.exists(self.out))



class KitKeyTest(unittest.TestCase):
    """The kit's backup key, kept track of exactly (A5): which key, in which repository, and what is
    still to remove; an add whose result isn't known is found out later, never guessed."""
    RID = "f" * 64
    setUp, fake_run = KitTest.setUp, KitTest.fake_run                 # KitTest's stand-ins, not its tests

    def kit(self, n=None):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = bg.do_kit(cfg(), self.out + str(n if n is not None else len(os.listdir(os.path.dirname(self.out)))))
        return rc, out.getvalue()

    def status(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            bg.do_status(cfg())
        return out.getvalue()

    rotations = KitTest.rotations

    def restic_calls(self):
        return [c for c in self.calls if c[0] == "restic"]

    def test_the_key_is_the_one_add_names(self):
        # another host's kit key, newer, appears meanwhile: it isn't ours
        self.repo.keys.append({"id": "e" * 64, "hostName": "hb-kit", "userName": "rescue",
                               "created": "2027-01-01 00:00:00", "password": "elsewhere"})
        self.assertEqual(self.kit()[0], 0)
        self.assertEqual(bg.load_state()["restic_kit"], {"repository_id": self.RID, "key_id": f"{1:064x}"})
        self.assertIn("e" * 64, self.repo.ids())                       # left alone

    def test_an_add_whose_result_isn_t_known_is_found_out_later(self):
        self.assertEqual(self.kit()[0], 0)
        issued = bg.load_state()["restic_kit"]
        for how in ("saved, then fails", "says nothing"):
            with self.subTest(how):
                self.repo.fail["add"] = how
                rc, out = self.kit()
                self.assertEqual(rc, 2, out)
                self.assertIn("the previous kit still works", out)
                st = bg.load_state()
                self.assertEqual(st["restic_kit"], issued)             # the kit handed out keeps its key
                self.assertTrue(os.path.isfile(st["restic_adding"]["password_file"]))
                self.assertEqual(bg.keys_verdict(st)[0], 1)
                made = f"{self.repo.made:064x}"
                self.repo.fail.pop("add")
                out = self.status()                                    # found out: made, never handed out
                self.assertIn(f"never handed out: queued for removal", out)
                st = bg.load_state()
                self.assertNotIn("restic_adding", st)
                self.assertIn({"repository_id": self.RID, "key_id": made}, st["restic_keys_to_remove"])
                self.assertIn(issued["key_id"], self.repo.ids())       # still working
                self.assertEqual(self.kit()[0], 0)                     # the next kit removes it, and the old one
                self.assertNotIn(made, self.repo.ids())
                self.assertNotIn(issued["key_id"], self.repo.ids())
                issued = bg.load_state()["restic_kit"]
                self.assertEqual(bg.load_state()["restic_keys_to_remove"], [])

    def test_a_key_that_isn_t_the_kit_s_is_never_taken_for_it(self):
        self.repo.fail["add"] = "drops --user"
        rc, out = self.kit()
        self.assertEqual(rc, 2, out)
        self.assertIn("isn't listed as the kit's", out)
        self.assertNotIn("restic_kit", bg.load_state())
        self.repo.fail = {}
        self.assertIn("which isn't the kit's", self.status())          # a person looks at it
        self.assertIn("restic_adding", bg.load_state())

    def test_an_unsettled_add_isn_t_judged_by_another_repository(self):
        self.repo.fail["add"] = "saved, then fails"
        self.assertEqual(self.kit()[0], 2)
        self.repo.fail = {}
        made = f"{self.repo.made:064x}"
        c = cfg()
        c["backup"]["repo"] = "/mnt/other"                             # backup.repo changed meanwhile
        self.repos["/mnt/other"] = FakeRepo(rid="e" * 64)              # where the staged password opens nothing
        with contextlib.redirect_stdout(io.StringIO()) as out:
            bg.do_status(c)
        self.assertIn("isn't the repository it was added to", out.getvalue())
        self.assertIn("restic_adding", bg.load_state())
        self.assertIn(made, self.repo.ids())
        self.assertIn("never handed out", self.status())               # back in its repository: settled

    def test_restic_key_add_holds_the_kit_lock_while_it_runs(self):
        with bg.util.Lock(bg.kit_lock_path()) as held:
            self.addCleanup(setattr, bg, "KIT_LOCK", None)
            bg.KIT_LOCK = held
            self.assertEqual(self.kit()[0], 0)
            adds = [kw for cmd, kw in self.kws if cmd[1:3] == ("key", "add")]
            self.assertEqual(adds[0].get("pass_fds"), (held.fd,))
        # and that keeps it: a child with the descriptor holds the lock after the parent lets go
        fd = os.open(bg.kit_lock_path(), os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX)
        child = subprocess.Popen(["sleep", "30"], pass_fds=(fd,))
        self.addCleanup(child.kill)
        os.close(fd)
        self.assertIsNone(bg.try_kit_lock())
        child.kill()
        child.wait()
        got = bg.try_kit_lock()
        self.assertIsNotNone(got)
        os.close(got)

    def test_without_a_backup_now_an_unsettled_add_stops_the_kit(self):
        self.repo.fail["add"] = "saved, then fails"
        self.assertEqual(self.kit()[0], 2)
        self.repo.fail = {}
        c = cfg()
        c["backup"]["repo"] = ""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(bg.do_kit(c, self.out + "x"), 2)
        self.assertIn("isn't settled, and backup.repo is empty", out.getvalue())
        self.assertEqual([c for c in self.calls if c[0] == "chpasswd"], [])          # credentials untouched

    def test_without_a_backup_now_a_kit_from_before_is_left_to_a_person(self):
        bg.save_state({"kit_made": "2026-12-01", "restic_key": "b" * 64})
        c = cfg()
        c["backup"]["repo"] = ""
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bg.do_kit(c, self.out + "x"), 0)
        st = bg.load_state()
        self.assertNotIn("restic_key", st)
        self.assertEqual(st["restic_unknown"]["keys"], [{"key_id": "b" * 64, "repository_id": None}])
        self.assertNotIn("repository_id", st["restic_unknown"])
        self.assertIn("may still work", bg.verdict(c)[1])              # check says so, without the repository
        with contextlib.redirect_stdout(io.StringIO()) as out:
            bg.do_status(c)
        self.assertIn("bbbbbbbb (unverified)", out.getvalue())
        self.assertIn("backup.repo is empty now", out.getvalue())

    def test_a_state_file_that_can_t_be_read_sweeps_nothing(self):
        staged = os.path.join(bg.util.state_dir("breakglass"), "restic-adding-20261210-101010.pw")
        bg.util.write_atomic(staged, "the add's password\n", mode=0o600)
        with open(bg.state_path(), "w") as f:
            f.write('{"restic_adding": {"password_file": "' + staged + '"')   # cut short
        self.status()
        self.assertTrue(os.path.exists(staged))

    def test_a_staged_password_no_record_points_to_is_swept(self):
        stray = os.path.join(bg.util.state_dir("breakglass"), "restic-adding-20261210-101010.pw")
        bg.util.write_atomic(stray, "a working password\n", mode=0o600)
        self.status()
        self.assertFalse(os.path.exists(stray))
        bg.util.write_atomic(stray, "a working password\n", mode=0o600)
        self.assertEqual(self.kit()[0], 0)
        self.assertFalse(os.path.exists(stray))

    def test_an_add_that_made_nothing_is_forgotten(self):
        self.repo.fail["add"] = "fails"
        self.assertEqual(self.kit()[0], 2)
        pw = bg.load_state()["restic_adding"]["password_file"]
        self.repo.fail.pop("add")
        self.assertIn("didn't happen", self.status())
        self.assertNotIn("restic_adding", bg.load_state())
        self.assertFalse(os.path.exists(pw))

    def test_a_read_error_keeps_the_add_unsettled(self):
        self.repo.fail["add"] = "saved, then fails"
        self.assertEqual(self.kit()[0], 2)
        self.repo.fail = {"config": "fails"}
        self.assertIn("can't be checked yet", self.status())
        self.assertIn("restic_adding", bg.load_state())
        self.repo.fail = {}
        rc, out = self.kit()                                           # the kit settles it first, then goes on
        self.assertEqual(rc, 0, out)
        self.assertEqual(len([k for k in self.repo.keys if k["hostName"] == "hb-kit"]), 1)

    def test_a_queued_key_stays_until_removed_or_seen_gone_in_a_whole_list(self):
        self.assertEqual(self.kit()[0], 0)
        first = bg.load_state()["restic_kit"]
        self.repo.fail["remove"] = "fails"
        self.assertEqual(self.kit()[0], 0)
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [first])    # written before the removal was tried
        self.assertIn("previous kits' backup keys still to remove", bg.verdict(cfg())[1])
        self.repo.fail = {}
        self.repo.keys = [k for k in self.repo.keys if k["id"] != first["key_id"]]   # removed by hand
        self.repo.fail["list"] = "skips a key"                         # restic: exit 0, a warning
        self.status()
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [first])
        self.repo.fail = {}
        self.assertIn("is gone: no longer queued", self.status())
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [])

    def test_a_stop_between_queueing_and_removing_keeps_the_entry(self):
        self.assertEqual(self.kit()[0], 0)
        first = bg.load_state()["restic_kit"]
        real = bg.remove_queued
        self.addCleanup(setattr, bg, "remove_queued", real)

        def stopped(*a):
            raise KeyboardInterrupt
        bg.remove_queued = stopped
        with self.assertRaises(KeyboardInterrupt):
            self.kit()
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [first])
        bg.remove_queued = real
        self.assertEqual(self.kit()[0], 0)
        self.assertNotIn(first["key_id"], self.repo.ids())

    def test_another_repository_never_clears_an_entry(self):
        other = {"repository_id": "e" * 64, "key_id": "1" * 64}
        bg.save_state({"restic_keys_to_remove": [other]})
        self.assertNotIn("no longer queued", self.status())            # its key isn't in this list: says nothing
        self.assertEqual(self.kit()[0], 0)
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [other])
        self.assertNotIn(("restic", "key", "remove", "1" * 64), self.calls)

    def legacy(self, recorded="b" * 64):
        """A kit from before hb kept track: two kit keys in the repository, one recorded as its."""
        self.repo.keys += [{"id": "a" * 64, "hostName": "hb-kit", "userName": "rescue", "created": "2026-11-01 00:00:00",
                            "password": "older"},
                           {"id": "b" * 64, "hostName": "hb-kit", "userName": "rescue", "created": "2026-12-01 00:00:00",
                            "password": "newer"}]
        bg.save_state({"kit_made": "2026-12-01", "restic_key": recorded})

    def drop(self, *ids):
        self.repo.keys = [k for k in self.repo.keys if k["id"] not in ids]

    def test_keys_of_kits_from_before_are_shown_never_removed(self):
        self.legacy()
        out = self.status()
        self.assertIn("from before hb kept track", out)
        self.assertIn("aaaaaaaa made 2026-11-01", out)
        self.assertIn("bbbbbbbb made 2026-12-01 00:00:00 (recorded then as the kit's)", out)   # unverified: shown too
        self.assertEqual(bg.verdict(cfg())[0], 1)                      # (not used yet; nothing about keys)
        self.assertNotIn("kept track", bg.verdict(cfg())[1])
        self.assertEqual(self.kit()[0], 0)                             # a new kit: neither removed
        self.assertEqual([c for c in self.calls if c[:3] == ("restic", "key", "remove")], [])
        self.assertIn("may still work", bg.verdict(cfg())[1])          # check warns now
        out = self.status()
        self.assertIn("aaaaaaaa", out)
        self.assertIn("bbbbbbbb", out)
        self.assertNotIn(f"{1:064x}"[:8] + " made", out)               # the new kit's own key isn't a candidate
        self.repo.keys.append({"id": "c" * 64, "hostName": "hb-kit", "userName": "rescue",   # another box's, newer
                               "created": "2027-01-01 00:00:00", "password": "another box"})
        self.assertNotIn("cccccccc", self.status())
        self.drop("a" * 64, "b" * 64)                                  # a person did
        self.assertIn("no backup key of kits from before hb kept track is left", self.status())
        self.assertNotIn("restic_unknown", bg.load_state())
        self.assertNotIn("kept track", bg.verdict(cfg())[1])

    def test_a_recorded_key_that_was_another_box_s_doesn_t_end_the_review(self):
        self.legacy()                                                  # b: really another box's; a: this kit's
        self.assertEqual(self.kit()[0], 0)
        self.status()                                                  # b seen here: its repository known
        self.drop("b" * 64)                                            # the other box rotates its kit
        out = self.status()
        self.assertIn("aaaaaaaa made 2026-11-01", out)
        self.assertIn("restic_unknown", bg.load_state())
        self.assertIn("may still work", bg.verdict(cfg())[1])
        self.drop("a" * 64)
        self.status()
        self.assertNotIn("restic_unknown", bg.load_state())

    def test_another_repository_doesn_t_finish_the_review(self):
        self.legacy()
        self.assertEqual(self.kit()[0], 0)
        self.drop("b" * 64)
        self.status()                                                  # b gone here; a still a candidate
        c = cfg()
        c["backup"]["repo"] = "/mnt/other"
        self.repos["/mnt/other"] = FakeRepo(rid="e" * 64)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            bg.do_status(c)
        self.assertIn("point backup.repo there", out.getvalue())
        self.assertIn("restic_unknown", bg.load_state())
        self.assertIn("may still work", bg.verdict(c)[1])

    def test_a_review_s_repository_is_where_its_key_was_seen(self):
        self.legacy()                                                  # the old kit's key: in this repository
        c = cfg()
        c["backup"]["repo"] = "/mnt/other"                             # the new kit: another repository
        self.repos["/mnt/other"] = FakeRepo(rid="e" * 64)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bg.do_kit(c, self.out + "x"), 0)
        self.assertNotIn("repository_id", bg.load_state()["restic_unknown"])
        self.status()                                                  # back on the old one: seen there
        self.assertEqual(bg.load_state()["restic_unknown"]["repository_id"], self.RID)
        self.drop("a" * 64, "b" * 64)
        self.status()
        self.assertNotIn("restic_unknown", bg.load_state())

    def test_the_kit_uses_the_state_it_read(self):
        self.repo.fail["add"] = "saved, then fails"
        self.assertEqual(self.kit()[0], 2)
        made = f"{self.repo.made:064x}"
        self.repo.fail = {}
        self.addCleanup(setattr, bg, "load_state", bg.load_state)
        bg.load_state = lambda: {}                                     # a second read that failed
        self.assertEqual(self.kit()[0], 0)
        self.assertNotIn(made, self.repo.ids())                        # found out, queued and removed: not lost

    def test_a_later_rotation_keeps_the_cutoff(self):
        self.legacy()
        self.assertEqual(self.kit()[0], 0)
        self.repo.keys.append({"id": "c" * 64, "hostName": "hb-kit", "userName": "rescue",   # another box's, after
                               "created": "2026-12-10 10:00:01.5", "password": "another box"})
        self.assertNotIn("cccccccc", self.status())
        self.assertEqual(self.kit()[0], 0)                             # this box's next kit, later still
        self.assertNotIn("cccccccc", self.status())

    def test_an_unreadable_state_file_stops_the_kit(self):
        staged = os.path.join(bg.util.state_dir("breakglass"), "restic-adding-20261210-101010.pw")
        bg.util.write_atomic(staged, "the add's password\n", mode=0o600)
        with open(bg.state_path(), "w") as f:
            f.write('{"restic_adding": {"password_file": "' + staged + '"')   # cut short
        rc, out = self.kit()
        self.assertEqual(rc, 2)
        self.assertIn("can't be read", out)
        self.assertTrue(os.path.exists(staged))
        self.assertEqual(self.rotations(), [])

    def test_a_kit_from_before_is_never_taken_as_tracked(self):
        # the old way recorded the newest hb-kit key, which could be another box's: not adopted, so
        # no rotation removes it
        self.repo.keys.append({"id": "b" * 64, "hostName": "hb-kit", "userName": "rescue",
                               "created": "2026-12-01 00:00:00", "password": "another box's kit"})
        bg.save_state({"kit_made": "2026-12-01", "restic_key": "b" * 64})
        self.status()
        self.assertNotIn("restic_kit", bg.load_state())
        self.assertEqual(self.kit()[0], 0)
        self.assertIn("b" * 64, self.repo.ids())
        review = bg.load_state()["restic_unknown"]
        self.assertEqual((review["keys"], review["repository_id"]), ([{"key_id": "b" * 64, "repository_id": self.RID}], self.RID))
        self.assertEqual(review["before"], self.repo.keys[-1]["created"])   # the new kit's key: the cutoff
        self.status()                                                  # seen here: this is its repository
        self.assertEqual(bg.load_state()["restic_unknown"]["keys"], [{"key_id": "b" * 64, "repository_id": self.RID}])

    def test_a_list_of_another_repository_keeps_the_reminder(self):
        review = {"keys": [{"key_id": "b" * 64, "repository_id": "e" * 64}]}
        bg.save_state({"kit_made": "2026-12-01", "restic_unknown": review})
        self.assertIn("isn't in this repository", self.status())
        self.assertEqual(bg.load_state()["restic_unknown"], review)

    def test_without_a_backup_now_the_old_key_is_queued(self):
        self.assertEqual(self.kit()[0], 0)
        first = bg.load_state()["restic_kit"]
        c = cfg()
        c["backup"]["repo"] = ""
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bg.do_kit(c, self.out + "x"), 0)
        self.assertEqual(bg.load_state()["restic_keys_to_remove"], [first])
        self.assertNotIn("restic_kit", bg.load_state())

    def test_check_reads_state_only(self):
        bg.save_state({"kit_made": "2026-12-01", "restic_keys_to_remove": [{"repository_id": self.RID, "key_id": "1" * 64}],
                       "restic_adding": {"repository_id": self.RID, "password_file": "/nonexistent", "since": 0}})
        rc, line = bg.verdict(cfg())
        self.assertEqual(rc, 1)
        self.assertIn("isn't settled", line)
        self.assertIn("11111111", line)
        self.assertEqual(self.restic_calls(), [])

    def test_status_doesn_t_wait_for_a_kit_being_made(self):
        bg.save_state({"kit_made": "2026-12-01", "restic_keys_to_remove": [{"repository_id": self.RID, "key_id": "1" * 64}]})
        fd = os.open(bg.kit_lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)                                 # a kit, waiting at its question
        out = self.status()
        self.assertIn("a kit is being made right now", out)
        self.assertIn("11111111", out)
        self.assertEqual(self.restic_calls(), [])

    def test_a_kit_tested_before_the_upgrade_stays_tested(self):
        bg.save_state({"kit_made": "2026-12-01", "kit_made_ts": time.time() - 86400, "last_login": time.time() - 3600,
                       "last_login_via": "ssh from 192.0.2.4"})
        self.assertEqual(bg.kit_verdict(cfg())[0], 0)
        self.assertIn("last login", self.status())

    def test_a_login_doesn_t_wait_for_a_kit(self):
        fd = os.open(bg.kit_lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        done = []
        t = threading.Thread(target=lambda: done.append(bg.do_login(cfg())), daemon=True)
        t.start()
        t.join(10)
        self.assertEqual(done, [0])
        self.assertTrue(os.path.exists(bg.logins_path()))


class AlertTest(unittest.TestCase):
    """The drop-in runs hb as root at every login of the account: hb's tree and hb.toml must be root's
    alone, whether the drop-in is still to be written or already there (Codex review of hb fail2ban:
    the dispatcher alone was looked at, and only before the drop-in was written)."""

    def setUp(self):
        temp_state(self)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(mock.patch.object(bg, "DROPIN_DIR", os.path.join(tempfile.mkdtemp(), "user@{uid}.service.d")))
        self.calls = []
        self.enterContext(mock.patch.object(bg.util, "run", lambda *a, **k: (self.calls.append(a), (0, "", ""))[1]))
        # ITEMS holds the functions themselves; the account is stood in for (the host running the
        # tests may have a real one, made by hb breakglass, or none)
        self.enterContext(mock.patch.object(bg, "ITEMS", (("account", lambda c: (0, "rescue, in wheel"), None),
                                                          ("alert", bg.chk_alert, bg.fix_alert))))
        self.bad = None
        self.enterContext(mock.patch.object(bg, "unsafe_tree", lambda: self.bad))

    def test_written_then_checked(self):
        self.assertEqual(bg.chk_alert(cfg()), (1, f"will write {bg.dropin_path(4700)}"))
        self.bad = "/home/you is you's"
        self.assertEqual(bg.chk_alert(cfg()), (2, f"the alert would run {bg.util.HB} as root, but /home/you is "
                                                  "you's: use the copy in /opt/hb that hb install makes (sudo hb ...)"))
        self.assertEqual(bg.do_plan(cfg(), apply=True, yes=True), 2)
        self.assertFalse(os.path.exists(bg.dropin_path(4700)))            # refused: nothing written
        self.bad = None
        self.assertEqual(bg.do_plan(cfg(), apply=True, yes=True), 0)
        self.assertEqual(bg.chk_alert(cfg()), (0, f"logins alert via {bg.dropin_path(4700)}"))
        self.assertIn(("systemctl", "daemon-reload"), self.calls)
        self.bad = "/opt/hb/tools/hb-notify can be written by anyone"   # once it's in place too
        rc, line = bg.chk_alert(cfg())
        self.assertEqual(rc, 2)
        self.assertTrue(line.startswith(f"the alert runs {bg.util.HB} as root, but /opt/hb/tools/hb-notify"), line)
        rc, line = bg.verdict(cfg())
        self.assertEqual(rc, 2)
        self.assertIn("fail: alert: the alert runs", line)



class TreeTest(unittest.TestCase):
    def test_its_own_tree_and_host_file(self):
        # Codex review: the hooks run without HB_CONFIG, so the file it names isn't the one to judge
        with mock.patch.object(bg.sudocheck, "hb_problems", return_value=["a", "b"]) as hb, \
             mock.patch.dict(os.environ, HB_CONFIG="/srv/safe.toml"):
            self.assertEqual(bg.unsafe_tree(), "a")
        hb.assert_called_once_with(bg.util.HB_ROOT, ["/etc/hb/hb.toml"])
        with mock.patch.object(bg.sudocheck, "hb_problems", return_value=[]):
            self.assertIsNone(bg.unsafe_tree())


if __name__ == "__main__":
    unittest.main()
