"""hb-integrity: rpm's and dpkg's verify reports read, judged and kept (the commands faked), and
hbkit.distro's choice of package database (a folder standing in for /)."""
import copy
import hashlib
import os
import shutil
import subprocess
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
        # the system folders: a stand-in / with nothing in it (SystemTest fills one), the tester's
        # own uid counted as root's
        for name in ("ROOT_UIDS",):
            self.addCleanup(setattr, integ.sudocheck, name, getattr(integ.sudocheck, name))
        integ.sudocheck.ROOT_UIDS = frozenset({0, os.getuid()})
        self.addCleanup(setattr, integ, "SYSTEM_TOP", integ.SYSTEM_TOP)
        integ.SYSTEM_TOP = self.top = tempfile.mkdtemp()
        os.chmod(self.top, 0o755)
        self.calls, self.busy_for, self.out, self.rc, self.lists, self.changes = [], 0, RPM, 1, 0, False
        self.packaged, self.now = {}, {}
        self.addCleanup(setattr, integ, "mode_now", integ.mode_now)
        integ.mode_now = lambda path: self.now.get(path)
        for name, value in (("busy", lambda: "dnf" if self.consume() else None),):
            self.addCleanup(setattr, integ, name, getattr(integ, name))
            setattr(integ, name, value)
        for name in ("package_db", "family", "SHIPPED_OPEN"):
            self.addCleanup(setattr, integ.distro, name, getattr(integ.distro, name))
        integ.distro.package_db = lambda: "rpm"
        integ.distro.family = lambda: distro.REDHAT
        self.recorded = ""                                # rpm's record of its files' owners and modes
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
            if list(cmd) == distro.owners_command("rpm"):
                self.calls.append(list(cmd))
                return 0, self.recorded, ""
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

    def test_config_an_upgrade_left_beside_the_one_in_use_warns(self):
        # a real box after 22.04 -> 26.04: the package's newer files beside changed ones, and old copies
        for rel in ("etc/apache2/apache2.conf.dpkg-dist", "etc/default/grub.ucf-dist", "etc/ca-certificates.conf.dpkg-old",
                    "etc/yum.repos.d/fedora.repo.rpmnew", "etc/apache2/apache2.conf"):
            os.makedirs(os.path.dirname(os.path.join(self.top, rel)), exist_ok=True)
            open(os.path.join(self.top, rel), "w").close()
        self.out, self.rc = "", 0                                          # every package file as installed
        c = cfg()
        self.assertEqual(integ.do_scan(c, quiet=True), 1)
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 1)
        self.assertRegex(line, r"^warn: 3 package config files waiting to be merged, e\.g\. /etc/apache2/apache2\.conf\.dpkg-dist "
                               r"beside /etc/apache2/apache2\.conf \(checked .*; sudo hb integrity\)$")
        lines = integ.report(util.read_json(integ.state_path(), {})["good"], None, c)
        self.assertIn("warn  /etc/default/grub.ucf-dist", lines)
        self.assertIn("      the package's newer config, beside /etc/default/grub (changed, so not replaced): "
                      "diff them, keep what you want, then remove it", lines)
        self.assertIn("note  /etc/ca-certificates.conf.dpkg-old", lines)               # an old copy: not counted
        c["integrity"]["allow"] = ["/etc/apache2/*.dpkg-dist", "/etc/default/grub.ucf-dist", "/etc/yum.repos.d/*"]
        self.assertTrue(integ.verdict(c)[1].startswith("ok: "), integ.verdict(c))
        for rel in ("etc/apache2/apache2.conf.dpkg-dist", "etc/default/grub.ucf-dist", "etc/yum.repos.d/fedora.repo.rpmnew",
                    "etc/ca-certificates.conf.dpkg-old"):
            os.unlink(os.path.join(self.top, rel))
        c["integrity"]["allow"] = []
        integ.do_scan(c, quiet=True)
        self.assertTrue(integ.verdict(c)[1].startswith("ok: "), integ.verdict(c))      # merged and removed
        for i in range(60):                                                 # Codex 10 Dec: 50 allowed ones kept,
            open(os.path.join(self.top, f"etc/a{i:02d}.conf.rpmnew"), "w").close()   # the 51st mustn't be lost
        c["integrity"]["allow"] = [f"/etc/a{i:02d}.conf.rpmnew" for i in range(50)]
        integ.do_scan(c, quiet=True)
        self.assertIn("10 package config files waiting", integ.verdict(c)[1])
        self.assertEqual(util.read_json(integ.state_path(), {})["good"]["web"]["served"], [])   # looked: no web server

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
        self.assertRegex(line, r"^ok: every program and library as installed, system folders root's alone "
                               r"\(checked \d\d \w{3}, 3 packages\)$")

    def test_what_dpkg_was_told_to_leave_out_isnt_missing(self):
        # Ubuntu's minimized images (docker's, the cloud's minimal) keep man pages and docs out
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        self.addCleanup(setattr, integ.distro, "ROOT", integ.distro.ROOT)
        integ.distro.ROOT = root
        os.makedirs(f"{root}/etc/dpkg/dpkg.cfg.d")
        with open(f"{root}/etc/dpkg/dpkg.cfg.d/excludes", "w") as f:
            f.write("# Drop all man pages\npath-exclude=/usr/share/man/*\npath-exclude=/usr/share/doc/*\n"
                    "path-include=/usr/share/doc/*/copyright\n")
        integ.distro.package_db = lambda: "dpkg"
        self.out = DPKG + "missing     /usr/share/doc/foo/copyright\nmissing     /usr/share/doc/foo/NEWS.gz\n"
        r = integ.scan(cfg(), wait=0)
        self.assertEqual(self.calls[0], ["ionice", "-c", "3", "dpkg", "--verify"])
        self.assertEqual([(f["path"], f["kind"]) for f in r["findings"]],
                         [("/usr/sbin/sshd", "changed"), ("/usr/share/doc/foo/copyright", "missing")])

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
        integ.scan.__defaults__ = (0, None)
        self.addCleanup(setattr, integ.scan, "__defaults__", (integ.WAIT_SECONDS, None))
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


class SumsTest(unittest.TestCase):
    """integrity.sums: files no package has, against a list of their hashes (rpm faked as clean)."""
    consume = ScanTest.consume

    def setUp(self):
        ScanTest.setUp(self)
        self.out, self.rc = "", 0
        saved = integ.sudocheck.ROOT_UIDS
        integ.sudocheck.ROOT_UIDS = frozenset({0, os.getuid()})
        self.addCleanup(setattr, integ.sudocheck, "ROOT_UIDS", saved)
        self.d = tempfile.mkdtemp()
        self.bin = os.path.join(self.d, "opt", "buildkit", "bin")
        os.makedirs(self.bin)
        os.makedirs(os.path.join(self.d, "etc", "buildkit"))
        self.list = os.path.join(self.d, "etc", "buildkit", "bin.sha256")
        for name, body in (("buildkitd", b"daemon\n"), ("buildctl", b"client\n")):
            self.put(name, body)
        self.write_list()

    def put(self, name, body):
        with open(os.path.join(self.bin, name), "wb") as f:
            f.write(body)

    def write_list(self, extra=""):
        def digest(n):
            with open(os.path.join(self.bin, n), "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        lines = [f"{digest(n)}  {os.path.join(self.bin, n)}"
                 for n in sorted(os.listdir(self.bin)) if os.path.isfile(os.path.join(self.bin, n))]
        with open(self.list, "w") as f:
            f.write("\n".join(lines) + "\n" + extra)

    def scan(self):
        c = cfg(sums=[self.list])
        rc = integ.do_scan(c, quiet=True)
        st = util.read_json(integ.state_path(), {})
        return rc, integ.verdict(c)[1], st["good"], integ.report(st["good"], st.get("prev"), c)

    def test_all_as_listed(self):
        rc, line, r, rep = self.scan()
        self.assertEqual(rc, 0, line)
        self.assertEqual((r["listed"], list(r["sums"])), (2, [self.list]))
        self.assertIn("2 listed files", line)
        self.assertIn(", every listed file as its list says, and every system folder", "\n".join(rep))

    def test_a_changed_program_fails(self):
        self.put("buildctl", b"something else\n")
        rc, line, _, rep = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn(f"fail: {self.bin}/buildctl (content changed; listed in {self.list})", line)
        self.assertIn(f"FAIL  {self.bin}/buildctl", rep)

    def test_a_file_not_in_the_list_fails_a_missing_one_warns(self):
        self.put("extra", b"x\n")
        self.assertIn(f"{self.bin}/extra (a file, not in the list; {self.list})", self.scan()[1])
        os.unlink(os.path.join(self.bin, "extra"))
        os.unlink(os.path.join(self.bin, "buildkitd"))
        rc, line, _, _ = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn(f"warn: 1 file missing, e.g. {self.bin}/buildkitd", line)
        os.symlink("/bin/true", os.path.join(self.bin, "buildkitd"))      # a link where the file was
        self.assertIn(f"{self.bin}/buildkitd (a link, not a file; listed in {self.list})", self.scan()[1])

    def test_a_folder_others_can_write_fails(self):
        os.chmod(self.bin, 0o777)
        rc, line, _, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn(f"fail: {self.bin} (can be written by anyone; checked for {self.list})", line)
        os.chmod(self.bin, 0o755)
        os.chmod(self.list, 0o666)
        rc, line, r, _ = self.scan()
        self.assertIn(f"{self.list} (can be written by anyone)", line)
        self.assertEqual({f["kind"] for f in r["findings"]}, {"unsafe"})   # what it names isn't even read
        self.assertEqual(r["listed"], 0)

    def test_a_rewritten_list_warns_once(self):
        self.assertEqual(self.scan()[0], 0)
        self.put("buildkitd", b"daemon 0.36\n")
        self.write_list()
        rc, line, _, _ = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn(f"warn: {self.list}: the list changed since", line)
        self.assertEqual(self.scan()[0], 0)

    def test_a_line_hb_cant_read_fails(self):
        self.write_list(extra=f"{'0' * 64}  relative/path\nnot a hash line\n")
        rc, line, r, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn("line 3 isn't 'SHA256  /full/path'", line)
        self.assertEqual(len([f for f in r["findings"] if f["kind"] == "bad list"]), 2)

    def test_a_fifo_or_a_folder_is_never_read(self):
        os.unlink(os.path.join(self.bin, "buildctl"))
        os.mkfifo(os.path.join(self.bin, "buildctl"))                     # would block an open() forever
        rc, line, _, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn(f"{self.bin}/buildctl (not a regular file; listed in {self.list})", line)
        os.unlink(self.list)
        os.mkfifo(self.list)
        self.assertIn(f"{self.list} (can't be read: not a regular file)", self.scan()[1])

    def test_only_plain_full_paths(self):
        os.makedirs(os.path.join(self.d, "x"))
        h = "0" * 64
        self.write_list(extra=f"{h}  {self.d}/x/../opt/buildkit/bin/buildctl\n{h}  {self.bin}//buildkitd\n"
                              f"{h}  {self.bin}/./buildctl\n")
        rc, line, r, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertEqual(len([f for f in r["findings"] if f["kind"] == "bad list"]), 3)

    def test_a_list_that_breaks_the_check_is_a_finding_not_a_crash(self):
        self.write_list(extra=f"{'0' * 64}  {self.bin}/a\0b\n")         # a NUL in a path
        rc, line, r, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn("line 3 isn't 'SHA256  /full/path'", line)
        self.addCleanup(setattr, integ, "check_list", integ.check_list)
        integ.check_list = lambda lst, prev: 1 / 0
        rc, line, r, _ = self.scan()                                       # kept, and judged
        self.assertEqual(rc, 2)
        self.assertIn("couldn't be checked: ZeroDivisionError", line)

    def test_allow_never_quiets_a_list(self):
        self.put("buildctl", b"changed\n")
        c = cfg(sums=[self.list], allow=[self.bin + "/*"])
        integ.do_scan(c, quiet=True)
        self.assertEqual(integ.verdict(c)[0], 2)

    def test_nothing_is_read_through_a_path_someone_else_could_change(self):
        calls = []
        real = integ.sha256
        self.addCleanup(setattr, integ, "sha256", real)
        integ.sha256 = lambda path: calls.append(path) or real(path)
        os.chmod(self.bin, 0o777)
        self.put("stray", b"x")
        rc, line, r, _ = self.scan()
        self.assertEqual((rc, calls), (2, []))                            # no file hashed, the folder not listed
        self.assertEqual({f["kind"] for f in r["findings"]}, {"unsafe"})
        os.chmod(self.bin, 0o755)
        os.chmod(os.path.join(self.bin, "buildctl"), 0o666)                # one file: that one isn't read
        rc, line, r, _ = self.scan()
        self.assertEqual(calls, [os.path.join(self.bin, "buildkitd")])
        self.assertIn(f"{self.bin}/buildctl (can be written by anyone", line)
        self.assertIn(f"{self.bin}/stray", [f["path"] for f in r["findings"] if f["kind"] == "unlisted"])

    def test_a_folder_anyone_can_add_to_fails_sticky_or_not(self):
        os.chmod(self.bin, 0o1757)                                         # root's, but open to new files
        rc, line, r, _ = self.scan()
        self.assertEqual(rc, 2, line)
        self.assertIn(f"{self.bin} (can be written by anyone", line)
        self.assertFalse([f for f in r["findings"] if f["kind"] == "unlisted"])   # not read
        os.chmod(self.bin, 0o755)

    def test_many_ways_to_one_folder_are_one_look(self):
        for i in range(30):                                                # links to the same folder
            os.symlink(self.bin, os.path.join(self.d, f"alias{i}"))
        h = "0" * 64
        self.write_list(extra="".join(f"{h}  {self.d}/alias{i}/buildctl\n" for i in range(30)))
        self.put("stray", b"x")
        r = self.scan()[2]
        self.assertEqual(len([f for f in r["findings"] if f["kind"] == "unlisted"]), 1)

    def test_settings(self):
        self.assertIn("integrity.sums must be a list of full paths", integ.settings_problem(cfg(sums=["bin.sha256"])))
        self.assertIsNone(integ.settings_problem(cfg(sums=[self.list])))


class SystemTest(unittest.TestCase):
    """System folders root's alone, walked in a stand-in / whose files are the tester's, who counts as
    root here (rpm faked as clean)."""
    consume = ScanTest.consume

    def setUp(self):
        ScanTest.setUp(self)
        self.out, self.rc = "", 0
        for d in ("etc/apache2", "etc/cron.d", "usr/bin", "usr/local/share/fonts", "boot/efi", "var/lib/dpkg/info",
                  "var/lib/rpm", "root", "opt/app"):
            os.makedirs(self.p(d))
        for f in ("etc/passwd", "usr/bin/tool", "var/lib/dpkg/info/x.postinst", "var/lib/rpm/rpmdb.sqlite"):
            with open(self.p(f), "w") as fh:
                fh.write("x\n")
        for folder, dirs, files in os.walk(self.top):
            os.chmod(folder, 0o755)
            for f in files:
                os.chmod(os.path.join(folder, f), 0o644)
        os.chmod(self.p("root"), 0o700)
        os.symlink("usr/bin", self.p("bin"))                     # a merged /usr: walked as /usr's
        self.me, self.group = integ.sudocheck.name_of(uid=os.getuid()), integ.sudocheck.name_of(gid=os.getgid())
        for name in ("SYSTEM_AT_MOST", "nobody_in"):
            self.addCleanup(setattr, integ, name, getattr(integ, name))

    def p(self, rel):
        return os.path.join(self.top, rel)

    def scan(self, **keys):
        c = cfg(**keys)
        rc = integ.do_scan(c, quiet=True)
        st = util.read_json(integ.state_path(), {})
        return rc, integ.verdict(c)[1], st["good"], integ.report(st["good"], st.get("prev"), c)

    def test_root_s_alone_passes(self):
        rc, line, r, lines = self.scan()
        self.assertEqual(rc, 0, line)
        self.assertTrue(line.startswith("ok: every program and library as installed, system folders root's alone ("), line)
        # /, /var, /var/lib, /root; then /etc, /usr, /boot and rpm's /var/lib/rpm whole; not /opt,
        # nor dpkg's folder on an rpm box
        self.assertEqual(r["system"], {"entries": 18, "more": 0})
        self.assertIn("and every system folder and file root's alone", lines[1])
        self.assertNotIn(distro.owners_command("rpm"), self.calls)   # nothing to ask rpm about

    def test_a_group_or_anyone_that_can_write_fails_sticky_or_not(self):
        if os.getgid() == 0:
            self.skipTest("the tester's group is root's")
        os.chmod(self.p("etc/apache2"), 0o775)
        os.chmod(self.p("etc/cron.d"), 0o1757)                   # sticky: anyone still adds a cron job
        os.chmod(self.p("usr/bin/tool"), 0o646)
        rc, line, r, lines = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn(f"fail: not root's alone: /etc/apache2 can be written by group {self.group}, /etc/cron.d can "
                      "be written by anyone, /usr/bin/tool can be written by anyone (checked ", line)
        self.assertIn("FAIL  /etc/cron.d", lines)
        self.assertIn("      can be written by anyone (a system folder: root's alone)", lines)
        self.assertIn("      can be written by anyone (a system file: root's alone)", lines)

    def test_someone_else_s_and_the_first_ones_kept(self):
        integ.sudocheck.ROOT_UIDS = frozenset({0})               # now every file here is someone else's
        integ.SYSTEM_AT_MOST = 5
        rc, line, r, lines = self.scan()
        self.assertEqual((rc, r["system"]), (2, {"entries": 18, "more": 13}))
        # the folders on the way come first, then /etc
        self.assertEqual([f["path"] for f in r["findings"]], ["/", "/etc", "/root", "/var", "/var/lib"])
        self.assertIn(f"fail: not root's alone: / is {self.me}'s, /etc is {self.me}'s, /root is {self.me}'s "
                      "and 15 more (", line)
        self.assertIn("FAIL  and 13 more in system folders that aren't root's alone (the first 5 are kept)", lines)
        rc, line, r, lines = self.scan(system_allow=["/*", "/"])  # the ones kept, allowed: the rest still fail
        self.assertEqual(rc, 2)
        self.assertIn("fail: 13 files and folders in system folders aren't root's alone (", line)
        self.assertIn("allowed (integrity.system_allow): 5", lines)

    def test_debians_list_passes_only_exactly_as_shipped_and_only_there(self):
        distro.SHIPPED_OPEN = {distro.DEBIAN: ((("/etc/apache2",), self.me, self.group, 0o775, True, False),
                                               (("/usr/local", "/usr/local/*"), self.me, self.group, 0o2775, True, True))}
        os.chmod(self.p("etc/apache2"), 0o775)
        os.chmod(self.p("usr/local/share/fonts"), 0o2775)
        r = self.scan()[2]                                        # a Red Hat box: rpm's record decides, not Debian's list
        self.assertEqual([f["path"] for f in r["findings"]], ["/etc/apache2", "/usr/local/share/fonts"])
        integ.distro.package_db, integ.distro.family = (lambda: "dpkg"), (lambda: distro.DEBIAN)
        rc, line, r, _ = self.scan()
        self.assertEqual([f["path"] for f in r["findings"]], ["/usr/local/share/fonts"])   # its group has the tester
        integ.nobody_in = lambda gid: True
        self.assertEqual(self.scan()[0], 0)
        os.chmod(self.p("etc/apache2"), 0o777)
        self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/etc/apache2"])

    def test_rpms_record_decides_on_red_hat(self):
        os.chmod(self.p("etc/apache2"), 0o775)
        self.assertEqual(self.scan()[0], 2)
        self.recorded = f"/etc/passwd\troot\troot\t{0o100644}\n/etc/apache2\t{self.me}\t{self.group}\t{0o40775}\n"
        self.assertEqual(self.scan()[0], 0)                       # as its package made it
        for other in (0o40755, 0o100775):                         # another mode, or packaged as a file
            self.recorded = f"/etc/apache2\t{self.me}\t{self.group}\t{other}\n"
            self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/etc/apache2"])
        self.recorded = f"/etc/apache2\t{self.me}\t{self.group}\t{0o40775}\n"
        integ.distro.package_db = lambda: "dpkg"                  # dpkg keeps no record to ask
        self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/etc/apache2"])

    def test_the_package_database_is_walked_where_the_box_keeps_it(self):
        os.chmod(self.p("var/lib/dpkg/info"), 0o777)
        os.chmod(self.p("var/lib/rpm"), 0o777)
        self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/var/lib/rpm"])        # Amazon Linux
        integ.distro.package_db, integ.distro.family = (lambda: "dpkg"), (lambda: distro.DEBIAN)
        self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/var/lib/dpkg/info"])  # Debian, Ubuntu
        integ.distro.package_db, integ.distro.family = (lambda: "rpm"), (lambda: distro.REDHAT)
        shutil.rmtree(self.p("var/lib/rpm"))                       # Fedora: in /usr, /var/lib/rpm a link to it
        os.makedirs(self.p("usr/lib/sysimage/rpm"), mode=0o777)
        os.chmod(self.p("usr/lib/sysimage/rpm"), 0o777)
        os.symlink("../../usr/lib/sysimage/rpm", self.p("var/lib/rpm"))
        rc, line, r, _ = self.scan()
        self.assertEqual([f["path"] for f in r["findings"]], ["/usr/lib/sysimage/rpm"])
        self.assertEqual(r["system"]["entries"], 19)               # /usr/lib, sysimage, rpm: walked once

    def test_a_group_with_someone_in_it(self):
        self.assertFalse(integ.nobody_in(os.getgid()))           # the tester's own group
        self.assertFalse(integ.nobody_in(2 ** 31 - 3))           # a group no one knows: can't tell

    def test_allow_doesnt_quiet_a_system_folder_system_allow_does(self):
        os.chmod(self.p("boot/efi"), 0o777)                      # integrity.allow names /boot/efi by default
        rc, line, _, _ = self.scan()
        self.assertEqual(rc, 2)
        self.assertIn("/boot/efi can be written by anyone", line)
        rc, line, _, lines = self.scan(system_allow=["/boot/efi"])
        self.assertEqual(rc, 0, line)
        self.assertIn("allowed (integrity.system_allow): 1", lines)

    def test_what_is_walked(self):
        with open(self.p("root/.bashrc"), "w") as f:            # /root alone, not what it holds
            f.write("x\n")
        os.chmod(self.p("root/.bashrc"), 0o666)
        os.chmod(self.p("opt/app"), 0o777)                        # /opt isn't a system folder
        os.symlink(self.p("opt/app"), self.p("etc/app"))          # a link isn't followed
        self.assertEqual(self.scan()[0], 0)
        os.chmod(self.p("root"), 0o777)
        self.assertEqual([f["path"] for f in self.scan()[2]["findings"]], ["/root"])

    def test_settings(self):
        self.assertIn("integrity.system_allow must be a list of full paths (globs)",
                      integ.settings_problem(cfg(system_allow=["boot/efi"])))


class WebTest(unittest.TestCase):
    """What a running web server serves, that its own accounts could change."""

    def setUp(self):
        temp_state(self)
        self.top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.top, True)
        self.active = True
        self.me, self.my_gid = os.getuid(), os.getgid()
        self.web_ids = (set(), set())

    def write(self, rel, text="", mode=None):
        path = os.path.join(self.top, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        if mode is not None:
            os.chmod(path, mode)
        return path

    def folder(self, rel, mode):
        path = os.path.join(self.top, rel)
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)

    def run_(self, *cmd, timeout=30):
        return (0, "active\n" if self.active else "inactive\n", "") if cmd[:2] == ("systemctl", "is-active") else (1, "", "")

    def walk(self):
        self.asked = []

        def ids(accounts, groups):
            self.asked.append((set(accounts), set(groups)))
            return self.web_ids
        return integ.web_writable(top=self.top, run=self.run_, ids=ids)

    def site(self):
        # Ubuntu's layout: envvars names the account, a site serves a folder and an alias
        self.write("etc/apache2/envvars", "export APACHE_RUN_USER=www-data\nexport APACHE_RUN_GROUP=www-data\n")
        self.write("etc/apache2/apache2.conf", "User ${APACHE_RUN_USER}\nGroup ${APACHE_RUN_GROUP}\n"
                                               "# DocumentRoot /not/this\nIncludeOptional sites-enabled/*.conf\n")
        self.write("etc/apache2/sites-enabled/site.conf", '<VirtualHost *:443>\n\tDocumentRoot /srv/site\n'
                                                          '\tAlias /pma "/srv/pma"\n</VirtualHost>\n')
        for rel in ("srv", "srv/site", "srv/site/lib", "srv/pma"):
            self.folder(rel, 0o755)

    def test_nothing_runs_nothing_is_served(self):
        self.site()
        self.active = False
        self.assertEqual(self.walk(), {"served": [], "accounts": [], "found": [], "more": 0, "partial": False,
                                       "config_cut": ""})

    def test_a_tree_the_web_account_owns_is_one_finding(self):
        self.site()
        self.web_ids = ({self.me}, {self.my_gid})                       # everything here is the "web account's"
        r = self.walk()
        self.assertEqual(r["served"], [["/srv/site", "DocumentRoot"], ["/srv/pma", "Alias /pma"]])
        self.assertEqual(r["accounts"], ["www-data"])
        me = integ.pwd.getpwuid(self.me).pw_name
        self.assertEqual(r["found"], [{"path": "/srv/site", "kind": "folder", "why": f"{me} owns it", "via": "DocumentRoot"},
                                      {"path": "/srv/pma", "kind": "folder", "why": f"{me} owns it", "via": "Alias /pma"}])

    def test_inside_a_safe_folder_the_writable_parts_and_code(self):
        self.site()
        self.web_ids = ({65534}, {self.my_gid})                          # nobody's, in the tester's group
        self.folder("srv/site/cache", 0o775)                            # its group may write: a folder, whole
        self.write("srv/site/cache/page.php", "<?php", 0o644)            # inside it: not walked
        self.write("srv/site/index.php", "<?php", 0o664)                 # code its group may rewrite
        self.write("srv/site/lib/.htaccess", "Require all denied", 0o646)   # anyone may
        self.write("srv/site/data.json", "{}", 0o666)                    # not code: what it hands out
        self.write("srv/site/lib/safe.php", "<?php", 0o644)
        os.symlink(os.path.join(self.top, "srv/site/cache"), os.path.join(self.top, "srv/site/lib/link.php"))   # not followed
        group = integ.grp_name(self.my_gid)
        found = {f["path"]: (f["kind"], f["why"]) for f in self.walk()["found"]}
        self.assertEqual(found, {"/srv/site/cache": ("folder", f"its group {group} can write it"),
                                 "/srv/site/index.php": ("code", f"its group {group} can write it"),
                                 "/srv/site/lib/.htaccess": ("code", "anyone can write it")})
        self.web_ids = ({65534}, {65534})                                # a group the web account isn't in
        self.assertEqual([f["path"] for f in self.walk()["found"]], ["/srv/site/lib/.htaccess"])

    def test_nginx_and_php_fpm(self):
        self.write("etc/nginx/nginx.conf", "user nginx;\nhttp {\n  include /etc/nginx/conf.d/*.conf;\n}\n")
        self.write("etc/nginx/conf.d/app.conf", "server {\n  root /srv/app;  # was: alias; root /srv/old;\n"
                                                "  location /files/ { alias /srv/files/; }\n}\n")
        self.write("etc/php-fpm.d/www.conf", "[www]\nuser = apache\ngroup = apache\n")
        self.folder("srv/app", 0o757)
        self.folder("srv/files", 0o755)
        r = self.walk()
        self.assertEqual(r["served"], [["/srv/app", "nginx root"], ["/srv/files/", "nginx alias"]])
        self.assertEqual(r["accounts"], ["apache", "nginx"])                # PHP-FPM runs the PHP nginx serves
        self.assertEqual([(f["path"], f["why"]) for f in r["found"]], [("/srv/app", "anyone can write it")])
        # Codex 10 Dec: a pool's group needn't be its user's; and what a site includes is read too
        self.write("etc/php-fpm.d/www.conf", "[www]\nuser = apache\ngroup = sitewriters\n")
        self.write("etc/nginx/conf.d/app.conf", "server {\n  root /srv/app;\n  include snippets/dl.conf;\n}\n")
        self.write("etc/nginx/snippets/dl.conf", 'location /dl/ { alias "/srv/down loads/"; }\n')
        self.folder("srv/down loads", 0o757)
        r = self.walk()
        self.assertEqual(self.asked[-1][1], {"sitewriters"})
        self.assertEqual(r["served"], [["/srv/app", "nginx root"], ["/srv/down loads/", "nginx alias"]])
        self.assertIn("/srv/down loads", [f["path"] for f in r["found"]])

    def test_quoted_paths_and_apache_s_group(self):
        self.write("etc/apache2/envvars", "export APACHE_RUN_USER=www-data\nexport APACHE_RUN_GROUP=webgroup\n")
        self.write("etc/apache2/apache2.conf", 'User ${APACHE_RUN_USER}\nGroup ${APACHE_RUN_GROUP}\n'
                                               'DocumentRoot "/srv/Team Site"\nInclude extra/*.conf\n')
        self.write("etc/apache2/extra/pma.conf", 'Alias /pma "/srv/php my admin"\n')
        self.folder("srv/Team Site", 0o755)
        self.folder("srv/php my admin", 0o755)
        r = self.walk()
        self.assertEqual(r["served"], [["/srv/Team Site", "DocumentRoot"], ["/srv/php my admin", "Alias /pma"]])
        self.assertEqual(self.asked[-1], ({"www-data"}, {"webgroup"}))

    def test_paths_are_split_as_each_server_splits_them(self):
        # Codex review 10 Dec, round 2: Apache keeps a backslash outside quotes; nginx's # inside
        # quotes is no comment; numeric Group; a file included twice is read twice, a loop isn't
        self.write("etc/apache2/apache2.conf", "User www-data\nGroup #1234\nDocumentRoot /srv/team\\archive\n"
                                               "Include a.conf\nInclude a.conf\nInclude loop.conf\n")
        self.write("etc/apache2/a.conf", 'Alias /x "/srv/say \\"hi\\""\n')
        self.write("etc/apache2/loop.conf", "Include loop.conf\nAlias /l /srv/l\n")
        r = self.walk()
        self.assertEqual(r["served"], [["/srv/team\\archive", "DocumentRoot"], ['/srv/say "hi"', "Alias /x"],
                                       ["/srv/l", "Alias /l"]])
        self.assertEqual(self.asked[-1][1], {"#1234"})
        self.assertEqual(integ.web.ids([], ["#1234"]), (set(), {1234}))
        self.write("etc/apache2/apache2.conf", "DocumentRoot /srv/two\\\\back\n")   # round 3: \\\\ is one backslash
        self.assertEqual(self.walk()["served"], [["/srv/two\\back", "DocumentRoot"]])
        os.unlink(f"{self.top}/etc/apache2/apache2.conf")
        self.write("etc/nginx/nginx.conf", 'http {\n server { root "/srv/Team #2"; } # root /nope;\n'
                                           ' server { root /srv/a#b; }\n server { root "/srv/team\\archive"; }\n'
                                           ' server { root "/srv/say \\"hi\\""; }\n}\n')   # round 3: nginx keeps \a
        self.assertEqual(self.walk()["served"], [["/srv/Team #2", "nginx root"], ["/srv/a#b", "nginx root"],
                                                 ["/srv/team\\archive", "nginx root"], ['/srv/say "hi"', "nginx root"]])

    def test_a_numeric_user_with_no_name_still_counts(self):
        # round 3: User #345678 with no passwd entry yet: its uid, not a crash
        self.write("etc/apache2/apache2.conf", "User #345678\nDocumentRoot /srv/n\n")
        self.folder("srv/n", 0o755)
        r = integ.web_writable(top=self.top, run=self.run_)                 # the real lookup this time
        self.assertEqual(r["accounts"], ["#345678"])
        self.assertEqual(integ.web.ids(["#345678"]), ({345678}, set()))
        self.web_ids = ({os.getuid()}, set())
        self.assertIn("owns it", self.walk()["found"][0]["why"])
        self.assertEqual(integ.account_name(345678), "uid 345678")

    @unittest.skipIf(os.geteuid() == 0, "root reads a file of mode 000")
    def test_a_main_file_it_couldn_t_read_is_said(self):
        # Codex review 10 Dec, round 4: an nginx running whose nginx.conf it may not read
        self.write("etc/nginx/nginx.conf", "http {}\n")
        main = os.path.join(self.top, "etc/nginx/nginx.conf")
        os.chmod(main, 0)
        self.addCleanup(os.chmod, main, 0o644)
        self.assertEqual(self.walk()["config_cut"], "nginx's config: couldn't read /etc/nginx/nginx.conf (run with sudo)")

    def test_a_config_read_only_in_part_warns(self):
        self.addCleanup(setattr, integ.web, "FILES_AT_MOST", integ.web.FILES_AT_MOST)
        integ.web.FILES_AT_MOST = 2
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
        for i in range(4):
            self.write(f"etc/nginx/sites-enabled/s{i}", "server {\n root /srv;\n}\n")
        r = {"ts": time.time(), "db": "dpkg", "packages": 3, "findings": [], "other": 0, "web": self.walk()}
        self.assertEqual(r["web"]["config_cut"], "nginx's config: more than 2 files")
        util.write_json(integ.state_path(), {"last": r, "good": r})
        rc, line = integ.verdict(cfg())
        self.assertEqual(rc, 1)
        self.assertIn("not all of the web servers' config was read (nginx's config: more than 2 files)", line)

    def test_an_acl_is_said_not_judged(self):
        # Codex 10 Dec: a named ACL entry can let the web account write what the mode doesn't show
        self.site()
        self.web_ids = ({65534}, {65534})
        code = self.write("srv/site/index.php", "<?php", 0o644)
        self.write("srv/site/plain.php", "<?php", 0o644)
        real = integ.os.listxattr
        self.addCleanup(setattr, integ.os, "listxattr", real)
        integ.os.listxattr = lambda path, follow_symlinks=True: (["system.posix_acl_access"] if path == code
                                                                 else real(path, follow_symlinks=follow_symlinks))
        self.assertEqual([(f["path"], f["why"]) for f in self.walk()["found"]],
                         [("/srv/site/index.php", "it has an ACL, so who may write it can't be told from its mode (getfacl)")])

    def test_allowed_on_purpose_and_the_verdict(self):
        self.site()
        self.web_ids = ({65534}, {self.my_gid})
        self.folder("srv/site/cache", 0o775)
        self.folder("srv/site/upload", 0o775)
        self.write("srv/site/config.php", "<?php", 0o664)                # a settings page saves it
        c = cfg()
        r = {"ts": time.time(), "db": "dpkg", "packages": 3, "findings": [], "other": 0, "web": self.walk()}
        lines = integ.report(r, None, c)
        self.assertIn("warn  /srv/site/cache", lines)
        self.assertTrue(any(ln.startswith("      a folder: its group ") and "served by DocumentRoot" in ln for ln in lines), lines)
        st = {"last": r, "good": r}
        util.write_json(integ.state_path(), st)
        rc, line = integ.verdict(c)
        self.assertEqual(rc, 1)
        self.assertRegex(line, r"^warn: the web server can change what it serves: /srv/site/\S+ \(its group \S+ can write "
                               r"it\) and 2 more \(checked .*; sudo hb integrity; integrity.web_writable_allowed for what "
                               r"it writes on purpose\)$")
        c["integrity"]["web_writable_allowed"] = ["/srv/site/cache", "/srv/site/upload", "/srv/site/config.php"]
        self.assertTrue(integ.verdict(c)[1].startswith("ok: "), integ.verdict(c))
        c["integrity"]["web_writable_allowed"] = ["/srv/site"]              # a folder covers what's in it
        self.assertTrue(integ.verdict(c)[1].startswith("ok: "), integ.verdict(c))
        self.assertFalse(any(ln.startswith("warn") for ln in integ.report(r, None, c)))
        r["web"]["more"] = 7                                                # past those kept: counted, unjudged
        util.write_json(integ.state_path(), {"last": r, "good": r})
        self.assertEqual(integ.verdict(c)[0], 1)
        self.assertIn("7 things past the 1000 kept", integ.verdict(c)[1])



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

    def test_family(self):
        for ident, like, fam in (("ubuntu", "debian", "debian"), ("debian", "", "debian"), ("linuxmint", "ubuntu debian", "debian"),
                                 ("fedora", "", "redhat"), ("amzn", "fedora", "redhat"), ("rocky", "rhel centos fedora", "redhat"),
                                 ("arch", "", None)):
            self.assertEqual(distro.family_of(ident, like), fam, ident)
        self.assertIsNone(distro.family())
        self.touch("/var/lib/dpkg/status", b"Package: dpkg\n")           # no os-release: the package database says
        self.assertEqual(distro.family(), "debian")
        self.touch("/etc/os-release", b'NAME="Amazon Linux"\nID="amzn"\nID_LIKE="fedora"\n')
        self.assertEqual(distro.family(), "redhat")
        self.assertEqual((distro.admin_group("redhat"), distro.admin_group("debian")), ("wheel", "sudo"))
        self.assertEqual(distro.install_command("debian"), ["apt-get", "install", "-y"])

    def test_dpkg_filters_the_last_match_decides(self):
        self.touch("/etc/dpkg/dpkg.cfg.d/b", b"path-include=/usr/share/doc/*/copyright\n")
        self.touch("/etc/dpkg/dpkg.cfg.d/a", b"path-exclude=/usr/share/doc/*\n# path-exclude=/usr/bin/*\n")
        self.touch("/etc/dpkg/dpkg.cfg", b"--path-exclude /usr/share/doc/keep/copyright\n")
        f = distro.dpkg_filters()
        self.assertEqual(f, [(False, "/usr/share/doc/*"), (True, "/usr/share/doc/*/copyright"),
                             (False, "/usr/share/doc/keep/copyright")])
        self.assertTrue(distro.dpkg_excluded("/usr/share/doc/foo/README", f))
        self.assertTrue(distro.dpkg_excluded("/usr/share/doc/foo/sub/dir/x", f))       # * crosses /
        self.assertFalse(distro.dpkg_excluded("/usr/share/doc/foo/copyright", f))
        self.assertTrue(distro.dpkg_excluded("/usr/share/doc/keep/copyright", f))
        self.assertFalse(distro.dpkg_excluded("/usr/bin/x", f))

    def test_sshd_ready_makes_run_sshd_as_the_packages_declare_it(self):
        calls = []

        def run(*cmd, **kw):
            calls.append(cmd)
            return 0, "", ""
        self.addCleanup(setattr, distro.os, "geteuid", os.geteuid)
        distro.os.geteuid = lambda: 1000
        distro.sshd_ready(run)                              # sshd run by anyone else asks for no folder
        self.assertEqual(calls, [])
        distro.os.geteuid = lambda: 0
        distro.sshd_ready(run)
        self.assertEqual(calls, [("systemd-tmpfiles", "--create", "--prefix=/run/sshd")])
        os.makedirs(self.root + "/run/sshd")
        distro.sshd_ready(run)
        self.assertEqual(len(calls), 1)

    def test_ssh_socket_ports(self):
        answers = {}

        def run(*cmd, **kw):
            return answers.get(cmd, (4, "", "Unit ssh.socket could not be found.\n"))
        self.assertIsNone(distro.ssh_socket_ports(run))                    # Fedora: no ssh.socket
        answers[("systemctl", "is-active", "ssh.socket")] = (3, "inactive\n", "")
        self.assertIsNone(distro.ssh_socket_ports(run))
        answers[("systemctl", "is-active", "ssh.socket")] = (0, "active\n", "")
        answers[("systemctl", "show", "ssh.socket", "-P", "Listen")] = (
            0, "0.0.0.0:2222 (Stream)\n[::]:2222 (Stream)\n0.0.0.0:22 (Stream)\n[::]:22 (Stream)\n", "")
        self.assertEqual(distro.ssh_socket_ports(run), ["22", "2222"])


if __name__ == "__main__":
    unittest.main()
