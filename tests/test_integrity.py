"""hb-integrity: rpm's and dpkg's verify reports read, judged and kept (the commands faked), and
hbkit.distro's choice of package database (a folder standing in for /)."""
import copy
import hashlib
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
        self.assertIn("and every listed file as its list says", "\n".join(rep))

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


if __name__ == "__main__":
    unittest.main()
