"""hb-integrity: rpm's and dpkg's verify reports read, judged and kept (the commands faked), and
hbkit.distro's choice of package database (a folder standing in for /)."""
import copy
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config, distro, util  # noqa: E402

integ = load_tool("integrity")

# rpm -Va as it writes on Fedora 44 (missing lines pad differently from flag lines)
RPM = """\
.M.......    /boot/efi
.M.......    /boot/efi/EFI/fedora
S.5....T.  c /etc/samba/smb.conf
.M.......  g /var/lib/snapd/state.json
..?......    /usr/libexec/utempter/utempter
missing   n /etc/nftables/osf (Permission denied)
S.5......    /usr/bin/sudo
.....UG..    /usr/lib64/libfoo.so.1
missing     /usr/share/locale/xx/LC_MESSAGES/foo.mo
missing   d /usr/share/doc/foo/README
.......T.    /usr/bin/touched
error: rpmdbNextIterator: skipping h#     123 blob size(4): BAD
"""
# dpkg --verify as it writes on Ubuntu (one space between the columns)
DPKG = """\
??5?????? c /etc/apache2/apache2.conf
??5??????   /usr/sbin/sshd
missing     /usr/share/man/man1/foo.1.gz
"""


def cfg(**keys):
    c = copy.deepcopy(config.DEFAULTS)
    c["integrity"].update(enabled=True, **keys)
    return c


class ParseTest(unittest.TestCase):
    def test_rpm(self):
        found, other = integ.parse(RPM, cfg())
        self.assertEqual([(f["path"], f["kind"], f["what"]) for f in found], [
            ("/boot/efi", "changed", ["mode"]), ("/boot/efi/EFI/fedora", "changed", ["mode"]),
            ("/usr/bin/sudo", "changed", ["size", "content"]), ("/usr/lib64/libfoo.so.1", "changed", ["owner", "group"]),
            ("/usr/share/locale/xx/LC_MESSAGES/foo.mo", "missing", [])])
        self.assertEqual(other, 2)                        # the unreadable one, and rpm's error line
        self.assertEqual([f["path"] for f in integ.counted({"findings": found}, cfg())],
                         ["/usr/bin/sudo", "/usr/lib64/libfoo.so.1", "/usr/share/locale/xx/LC_MESSAGES/foo.mo"])

    def test_config_files_count_when_asked(self):
        found, _ = integ.parse(RPM, cfg(config_files=True))
        self.assertIn(("/etc/samba/smb.conf", True), [(f["path"], f["config"]) for f in found])

    def test_dpkg(self):
        found, other = integ.parse(DPKG, cfg())
        self.assertEqual([(f["path"], f["kind"], f["what"]) for f in found],
                         [("/usr/sbin/sshd", "changed", ["content"]), ("/usr/share/man/man1/foo.1.gz", "missing", [])])
        self.assertEqual(other, 0)


class ScanTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.calls, self.busy_for, self.out, self.rc, self.lists, self.changes = [], 0, RPM, 1, 0, False
        self.packaged, self.now = {}, {}
        self.addCleanup(setattr, integ, "mode_now", integ.mode_now)
        integ.mode_now = lambda path: self.now.get(path)
        for name, value in (("busy", lambda: "dnf" if self.consume() else None),):
            self.addCleanup(setattr, integ, name, getattr(integ, name))
            setattr(integ, name, value)
        self.addCleanup(setattr, integ.distro, "package_db", integ.distro.package_db)
        integ.distro.package_db = lambda: "rpm"
        self.addCleanup(setattr, integ.time, "sleep", integ.time.sleep)
        integ.time.sleep = lambda s: None

        class P:
            pass

        def run(cmd, **kw):
            self.calls.append(cmd)
            p = P()
            p.returncode, p.stdout, p.stderr = self.rc, self.out, ""
            return p
        self.addCleanup(setattr, integ.subprocess, "run", integ.subprocess.run)
        integ.subprocess.run = run

        def urun(*cmd, **kw):
            if cmd[:4] == ("rpm", "-qf", "--qf", "[%{FILEMODES} %{FILENAMES}\n]"):
                return 0, "".join(f"{0o40000 | m} {p}\n" for p, m in self.packaged.items()) + "16877 /other\n", ""
            if cmd[:2] == ("rpm", "-qf"):
                return 0, {"/usr/bin/sudo": "sudo\n"}.get(cmd[-1], "libfoo\n"), ""
            if cmd[:2] == ("rpm", "-qa"):
                self.lists += 1
                return 0, "sudo-1.9\nlibfoo-1\nbash-5\n" + ("dnf-5\n" if self.lists > 1 and self.changes else ""), ""
            return 1, "", ""
        self.addCleanup(setattr, integ.util, "run", integ.util.run)
        integ.util.run = urun

    def consume(self):
        if self.busy_for > 0:
            self.busy_for -= 1
            return True
        return False

    def test_a_scan_kept_and_judged(self):
        c = cfg()
        rc = integ.do_scan(c, quiet=True)
        self.assertEqual(rc, 2)
        self.assertEqual(self.calls[0], ["ionice", "-c", "3", "rpm", "-Va", "--nodeps", "--noscripts", "--nomtime"])
        st = util.read_json(integ.state_path(), {})
        good = st["good"]
        self.assertEqual(good["packages"], 3)
        sudo = next(f for f in good["findings"] if f["path"] == "/usr/bin/sudo")
        self.assertEqual(sudo["package"], "sudo")
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 2)
        self.assertTrue(line.startswith("fail: changed since installed: /usr/bin/sudo (sudo), /usr/lib64/libfoo.so.1 (libfoo)"), line)

    def test_missing_only_warns_and_allow_quiets(self):
        self.out = "missing     /usr/share/locale/xx/LC_MESSAGES/foo.mo\n"
        c = cfg()
        integ.do_scan(c, quiet=True)
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 1)
        self.assertIn("1 package file missing", line)
        c["integrity"]["allow"].append("/usr/share/locale/*")
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 0, line)
        self.assertRegex(line, r"^ok: every program and library as installed \(checked \d\d \w{3}, 3 packages\)$")

    def test_a_transaction_running_is_waited_for(self):
        self.busy_for = 3
        integ.do_scan(cfg(), quiet=True)
        self.assertEqual(len(self.calls), 1)                # it ran, after the transaction ended

    def test_one_that_never_ends_keeps_the_last_good_result(self):
        c = cfg()
        self.out = ""
        self.rc = 0
        integ.do_scan(c, quiet=True)                        # a clean night first
        self.addCleanup(setattr, integ, "WAIT_SECONDS", integ.WAIT_SECONDS)
        integ.WAIT_SECONDS = 0
        self.busy_for = 10 ** 6
        integ.scan.__defaults__ = (0,)
        self.addCleanup(setattr, integ.scan, "__defaults__", (integ.WAIT_SECONDS,))
        integ.do_scan(c, quiet=True)
        st = util.read_json(integ.state_path(), {})
        self.assertIn("dnf was running all along", st["last"]["skipped"])
        self.assertEqual(integ.verdict(c)[0], 0)            # the good result of a moment ago stands
        st["good"]["ts"] -= 3 * 86400
        util.write_json(integ.state_path(), st)
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 1)
        self.assertIn("dnf was running all along", line)

    def test_a_mode_is_judged_against_the_packaged_one(self):
        # 2 Dec, the sandbox's first scan: docker, containerd and cloud-init set their own folders' modes
        self.out = (".M.......    /var/lib/docker\n.M.......    /run/cloud-init\n.M.......    /usr/bin/newgrp\n"
                    ".M....G..    /usr/bin/chage\n")
        self.packaged = {"/var/lib/docker": 0o711, "/run/cloud-init": 0o700, "/usr/bin/newgrp": 0o4755,
                         "/usr/bin/chage": 0o755}
        self.now = {"/var/lib/docker": 0o710, "/run/cloud-init": 0o755, "/usr/bin/newgrp": 0o6755,
                    "/usr/bin/chage": 0o750}
        c = cfg()
        integ.do_scan(c, quiet=True)
        st = util.read_json(integ.state_path(), {})
        self.assertEqual([f["path"] for f in integ.counted(st["good"], c)], ["/run/cloud-init", "/usr/bin/newgrp",
                                                                            "/usr/bin/chage"])
        self.assertEqual([f["path"] for f in integ.tighter(st["good"], c)], ["/var/lib/docker"])
        lines = integ.report(st["good"], None, c)
        self.assertIn("      mode 0755, packaged 0700; package libfoo", lines)
        self.assertIn("      mode 6755, packaged 4755; package libfoo", lines)       # setgid added
        self.assertIn("      mode, group changed; package libfoo", lines)         # not mode alone: as rpm says
        self.assertIn("note  /var/lib/docker", lines)
        self.assertIn("      mode 0710, packaged 0711; tighter, not counted; package libfoo", lines)
        self.out = ".M.......    /var/lib/docker\n"
        integ.do_scan(c, quiet=True)
        self.assertEqual(integ.verdict(c)[0], 0)

    def test_packages_that_change_during_the_scan_void_it(self):
        self.changes = True
        integ.do_scan(cfg(), quiet=True)
        st = util.read_json(integ.state_path(), {})
        self.assertEqual(st["last"]["skipped"], "a package transaction changed packages during the check")
        self.assertNotIn("good", st)

    def test_a_failed_verify_is_no_result(self):
        self.rc, self.out = 2, ""
        integ.do_scan(cfg(), quiet=True)
        st = util.read_json(integ.state_path(), {})
        self.assertIn("exit 2", st["last"]["skipped"])
        self.assertEqual(integ.verdict(cfg())[0], 1)

    def test_new_since_the_scan_before(self):
        self.out = "S.5......    /usr/bin/sudo\n"
        integ.do_scan(cfg(), quiet=True)
        self.out = RPM
        st_before = util.read_json(integ.state_path(), {})
        integ.do_scan(cfg(), quiet=True)
        st = util.read_json(integ.state_path(), {})
        lines = integ.report(st["good"], st["prev"], cfg())
        self.assertTrue(any(l.startswith("FAIL  /usr/lib64/libfoo.so.1  (new)") for l in lines), lines)
        self.assertTrue(any(l == "FAIL  /usr/bin/sudo" for l in lines), lines)

    def test_not_configured_and_settings(self):
        self.assertEqual(integ.verdict(copy.deepcopy(config.DEFAULTS)), (0, "ok: not configured"))
        self.assertIn("allow", integ.settings_problem(cfg(allow=["usr/bin/*"])))
        self.assertIn("config_files", integ.settings_problem(cfg(config_files="yes")))
        self.assertIsNone(integ.settings_problem(cfg()))


class DistroTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(setattr, distro, "ROOT", distro.ROOT)
        distro.ROOT = self.root

    def touch(self, path, data=b"x"):
        os.makedirs(os.path.dirname(self.root + path), exist_ok=True)
        with open(self.root + path, "wb") as f:
            f.write(data)

    def test_package_db(self):
        self.assertIsNone(distro.package_db())
        self.touch("/usr/lib/sysimage/rpm/rpmdb.sqlite")
        self.assertEqual(distro.package_db(), "rpm")
        self.touch("/var/lib/dpkg/status", b"")                 # an empty dpkg status: not a dpkg box
        self.assertEqual(distro.package_db(), "rpm")
        self.touch("/var/lib/dpkg/status", b"Package: dpkg\n")
        self.assertEqual(distro.package_db(), "dpkg")
        self.assertEqual(distro.verify_command("dpkg"), ["dpkg", "--verify"])


if __name__ == "__main__":
    unittest.main()
