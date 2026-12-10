"""hb-ssh: key lines, the PAM edit, sshd's view of the drop-in, apply → revert → confirm."""
import contextlib
import ctypes
import ctypes.util
import getpass
import io
import os
import shutil
import stat
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import LISTENER, FakeProc, load_tool, ssh_session, temp_state  # noqa: E402
from hbkit import guard as guard_mod  # noqa: E402

ssh = load_tool("ssh")
real_getpwnam = ssh.pwd.getpwnam
SSHD = shutil.which("sshd") or "/usr/sbin/sshd"
ME = getpass.getuser()

FEDORA_PAM = """#%PAM-1.0
auth       substack     password-auth
auth       include      postlogin
account    required     pam_sepermit.so
account    include      password-auth
session    include      postlogin
"""

# /etc/pam.d/sshd as Ubuntu 26.04 ships it, without its comments
DEBIAN_PAM = """@include common-auth
account    required     pam_nologin.so
@include common-account
session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so close
session    required     pam_loginuid.so
session    optional     pam_keyinit.so force revoke
@include common-session
session    optional     pam_motd.so  motd=/run/motd.dynamic
session    optional     pam_motd.so noupdate
session    optional     pam_mail.so standard noenv # [1]
session    required     pam_limits.so
session    required     pam_env.so # [1]
session    required     pam_env.so envfile=/etc/default/locale
session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so open
@include common-password
"""

FAKE = """#!/bin/sh
echo "$(basename "$0") $*" >> {log}
[ "$(basename "$0")" = sshd ] && [ -e {fail} ] && {{ echo "bad config"; exit 1; }}
[ -e "{fail}.$(basename "$0")" ] && {{ echo "refused" >&2; exit 1; }}
exit 0
"""


def make_key(d, name):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", os.path.join(d, name)],
                   check=True)
    with open(os.path.join(d, name + ".pub")) as f:
        return f.read().strip()


class KeysTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.pub = make_key(self.d, "desk")

    def test_parse(self):
        keys, errors = ssh.parse_keys([f"{ME} {self.pub}"])
        self.assertEqual(errors, [])
        self.assertEqual(keys[ME][0][0], "ssh-ed25519")
        self.assertEqual(keys[ME][0][2], "desk")

    def test_errors_are_all_named(self):
        typ, blob, _ = self.pub.split()
        _, errors = ssh.parse_keys([
            f"{ME} ssh-rsa {blob} lies about its type",
            f"no-such-user-hb {self.pub}",
            f"{ME} {typ} bm90IGEga2V5",
            f"{ME}",
            f"{ME} {self.pub}", f"{ME} {self.pub}",
        ])
        self.assertEqual(len(errors), 5, errors)
        self.assertTrue(any("twice" in e for e in errors))

    def test_home_keys_skip_options(self):
        _, blob, _ = self.pub.split()
        home = tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".ssh"))
        with open(os.path.join(home, ".ssh", "authorized_keys"), "w") as f:
            f.write(f'# comment\nfrom="10.0.0.0/8",no-pty {self.pub}\n')
        old = ssh.pwd.getpwnam
        self.addCleanup(setattr, ssh.pwd, "getpwnam", old)
        ssh.pwd.getpwnam = lambda u: type("P", (), {"pw_dir": home})()
        self.assertEqual([k[1] for k in ssh.home_keys("x")], [blob])


class PamTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, ssh, "totp_path", ssh.totp_path)
        ssh.totp_path = lambda: "/opt/hb/tools/hb-totp"
        self.addCleanup(setattr, ssh.distro, "family", ssh.distro.family)
        ssh.distro.family = lambda: ssh.distro.REDHAT

    def test_on_debian_the_code_takes_common_auths_place(self):
        ssh.distro.family = lambda: ssh.distro.DEBIAN
        on, err = ssh.pam_want(DEBIAN_PAM, codes=True)
        self.assertIsNone(err)
        lines = on.splitlines()
        self.assertTrue(lines[0].startswith(ssh.PAM_NOTE))
        self.assertRegex(lines[1], r"^auth\s+requisite\s+pam_exec\.so quiet expose_authtok /opt/hb/tools/hb-totp verify$")
        self.assertRegex(lines[2], r"^auth\s+required\s+pam_permit\.so$")
        self.assertNotIn("@include common-auth", on)
        self.assertEqual(lines[3:], DEBIAN_PAM.splitlines()[1:])               # the rest as it was
        self.assertEqual(ssh.pam_want(on, codes=True)[0], on)
        self.assertEqual(ssh.pam_want(on, codes=False)[0], DEBIAN_PAM)
        self.assertEqual(ssh.pam_want(DEBIAN_PAM, codes=False)[0], DEBIAN_PAM)
        self.assertIn("exactly one password step", ssh.pam_want(DEBIAN_PAM + "@include common-auth\n", True)[1])

    def test_swap_and_back(self):
        on, err = ssh.pam_want(FEDORA_PAM, codes=True)
        self.assertIsNone(err)
        auth = [l for l in on.splitlines() if l.startswith("auth")]
        self.assertRegex(auth[0], r"^auth\s+requisite\s+pam_exec\.so quiet expose_authtok /opt/hb/tools/hb-totp verify$")
        self.assertRegex(auth[1], r"^auth\s+required\s+pam_permit\.so$")     # after the code, never before
        self.assertNotIn("password-auth", "\n".join(auth))
        self.assertIn("account    include      password-auth", on)
        self.assertEqual(ssh.pam_want(on, codes=True)[0], on)
        self.assertEqual(ssh.pam_want(on, codes=False)[0], FEDORA_PAM)
        self.assertEqual(ssh.pam_want(FEDORA_PAM, codes=False)[0], FEDORA_PAM)

    def test_older_versions_are_replaced(self):
        exe = "pam_exec.so quiet expose_authtok /opt/hb/tools/hb-totp verify"
        for old in (f"auth       required     {exe}",
                    f"{ssh.PAM_NOTE}older note\nauth       [success=ok default=die] {exe}\nauth       required     pam_permit.so"):
            text = FEDORA_PAM.replace(ssh.PAM_STOCKS[ssh.distro.REDHAT], old)
            self.assertEqual(ssh.pam_want(text, True)[0], ssh.pam_want(FEDORA_PAM, True)[0])
            self.assertEqual(ssh.pam_want(text, False)[0], FEDORA_PAM)

    def test_changed_code_line_is_refused(self):
        # e.g. type=, which would make pam_exec answer "ignore" and let pam_permit decide: hb check fails
        on = ssh.pam_want(FEDORA_PAM, True)[0]
        self.assertIsNone(ssh.pam_want(on.replace("pam_exec.so quiet", "pam_exec.so type=account quiet"), True)[0])

    def test_unexpected_layout_is_refused(self):
        self.assertIsNone(ssh.pam_want(FEDORA_PAM.replace("substack", "include"), True)[0])
        self.assertIsNone(ssh.pam_want(FEDORA_PAM + "auth substack password-auth\n", True)[0])

    def test_nothing_may_decide_before_the_code(self):
        # C3 (30 Nov): every auth line is judged, as sudo's are; PAM reads all of these as auth lines
        on = ssh.pam_want(FEDORA_PAM, True)[0]
        for line in ("auth       sufficient   pam_unix.so nullok", "AUTH sufficient pam_permit.so",
                     "[auth] sufficient pam_permit.so", "-auth     optional     pam_gnome_keyring.so",
                     "auth [success=2 default=ignore] pam_succeed_if.so user = root", "@include other-auth",
                     "auth       include      password-auth", "  auth sufficient pam_rootok.so"):
            for text in (FEDORA_PAM, on):                      # before the stock line, or before hb's block
                bad = text.replace("#%PAM-1.0\n", f"#%PAM-1.0\n{line}\n")
                new, why = ssh.pam_want(bad, True)
                self.assertIsNone(new, line)
                self.assertIn("could decide first", why)
                self.assertIn(line.strip(), why)
                self.assertIsNotNone(ssh.pam_want(bad, False)[0], line)     # keys only: no PAM question

    def test_after_the_code_is_harmless(self):
        on = ssh.pam_want(FEDORA_PAM, True)[0]
        later = on.replace("auth       include      postlogin", "auth       include      postlogin\nauth sufficient pam_permit.so")
        self.assertEqual(ssh.pam_want(later, True)[0], later)

    def test_a_comment_or_another_stack_before_is_fine(self):
        text = FEDORA_PAM.replace("#%PAM-1.0\n", "#%PAM-1.0\n# auth sufficient pam_permit.so (a comment)\n"
                                                    "account required pam_nologin.so\n")
        self.assertIsNotNone(ssh.pam_want(text, True)[0])

    def test_a_line_that_goes_on_is_refused(self):
        bad = FEDORA_PAM.replace("#%PAM-1.0\n", "#%PAM-1.0\nauth \\\n")
        new, why = ssh.pam_want(bad, True)
        self.assertIsNone(new)
        self.assertIn("goes on in the next one", why)

    def test_a_lookalike_of_hbs_line_is_refused(self):
        on = ssh.pam_want(FEDORA_PAM, True)[0]
        bad = on + "auth optional pam_exec.so quiet expose_authtok /opt/hb/tools/hb-totp verify\n"
        new, why = ssh.pam_want(bad, True)
        self.assertIsNone(new)
        self.assertIn("looks like hb's but isn't its own", why)


LIBPAM = ctypes.util.find_library("pam")


@unittest.skipUnless(LIBPAM and hasattr(ctypes.CDLL(LIBPAM), "pam_start_confdir"), "no libpam >= 1.4")
class PamStackTest(unittest.TestCase):
    """The auth stack hb writes, run by the real libpam. For keyboard-interactive, sshd calls
    pam_authenticate in a forked child and pam_setcred in the parent, and drops the session when setcred
    fails; both that and the one-handle order are checked. The verifier is faked by true/false. In
    Fedora's file, and on a Debian box (whose libpam reads @include, a Debian patch) in Ubuntu's."""

    def setUp(self):
        self.addCleanup(setattr, ssh, "totp_path", ssh.totp_path)

    def run_stack(self, verifier, forked, stock=FEDORA_PAM):
        ssh.totp_path = lambda: verifier
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for name in ("postlogin", "password-auth", "common-account", "common-session", "common-password"):
            open(os.path.join(d, name), "w").close()
        with open(os.path.join(d, "hbtest"), "w") as f:
            f.write(ssh.pam_want(stock, True)[0])
        lib = ctypes.CDLL(LIBPAM)

        class Msg(ctypes.Structure):
            _fields_ = [("style", ctypes.c_int), ("msg", ctypes.c_char_p)]

        class Resp(ctypes.Structure):
            _fields_ = [("resp", ctypes.c_void_p), ("retcode", ctypes.c_int)]

        conv_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Msg)),
                                  ctypes.POINTER(ctypes.POINTER(Resp)), ctypes.c_void_p)

        class Conv(ctypes.Structure):
            _fields_ = [("conv", conv_t), ("appdata", ctypes.c_void_p)]

        libc = ctypes.CDLL(None)
        libc.calloc.restype = libc.strdup.restype = ctypes.c_void_p

        def answer(n, _msgs, resp, _data):     # libpam frees what we hand back, so it comes from malloc
            arr = ctypes.cast(libc.calloc(n, ctypes.sizeof(Resp)), ctypes.POINTER(Resp))
            for i in range(n):
                arr[i].resp = libc.strdup(b"123456")
            resp[0] = arr
            return 0

        conv, handle = Conv(conv_t(answer), None), ctypes.c_void_p()
        self.assertEqual(lib.pam_start_confdir(b"hbtest", ME.encode(), ctypes.byref(conv), d.encode(),
                                               ctypes.byref(handle)), 0)
        if forked:
            pid = os.fork()
            if pid == 0:
                os._exit(lib.pam_authenticate(handle, 0))
            auth = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        else:
            auth = lib.pam_authenticate(handle, 0)
        cred = lib.pam_setcred(handle, 0x2) if auth == 0 else None       # PAM_ESTABLISH_CRED
        lib.pam_end(handle, auth)
        return auth, cred

    def test_code_accepted_and_session_allowed(self):
        self.assertEqual(self.run_stack("/bin/true", forked=True), (0, 0))      # as sshd does it
        self.assertEqual(self.run_stack("/bin/true", forked=False), (0, 0))

    def test_code_refused(self):
        self.assertNotEqual(self.run_stack("/bin/false", forked=True)[0], 0)
        self.assertNotEqual(self.run_stack("/bin/false", forked=False)[0], 0)

    @unittest.skipUnless(ssh.distro.family() == ssh.distro.DEBIAN, "libpam reads @include on Debian boxes only")
    def test_in_ubuntus_file(self):
        for forked in (True, False):
            self.assertEqual(self.run_stack("/bin/true", forked, DEBIAN_PAM), (0, 0))
            self.assertNotEqual(self.run_stack("/bin/false", forked, DEBIAN_PAM)[0], 0)


@unittest.skipUnless(os.path.exists(SSHD), "no sshd")
class SshdTest(unittest.TestCase):
    """What sshd itself makes of the drop-in, per client address, and hb's check of that (real sshd -T)."""

    def setUp(self):
        self.d = d = tempfile.mkdtemp()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/hostkey"], check=True)
        os.makedirs(f"{d}/conf.d")
        with open(f"{d}/conf.d/50-redhat.conf", "w") as f:
            f.write("X11Forwarding yes\nGSSAPIAuthentication yes\nUsePAM yes\n")
        with open(f"{d}/main", "w") as f:
            f.write(f"Include {d}/conf.d/*.conf\nAuthorizedKeysFile .ssh/authorized_keys\n"
                    "Subsystem sftp /usr/libexec/openssh/sftp-server\n")
        saved = {n: getattr(ssh, n) for n in ("SSHD", "SSHD_CONFIG", "DROPIN", "local_addr")}
        self.addCleanup(lambda: [setattr(ssh, n, v) for n, v in saved.items()])
        self.real_local_addr = saved["local_addr"]
        ssh.SSHD = [SSHD, "-f", f"{d}/main", "-h", f"{d}/hostkey"]
        ssh.SSHD_CONFIG, ssh.DROPIN = f"{d}/main", f"{d}/conf.d/10-hb-ssh.conf"
        # the box answers the internet on 198.51.100.7 / 2001:db8:1::7 and the tunnel on 10.77.0.1
        self.routes = {"10.77.": ("10.77.0.1", None), ":": ("2001:db8:1::7", None), "": ("198.51.100.7", None)}
        ssh.local_addr = lambda peer: next(v for k, v in self.routes.items() if k in peer)

    def write(self, name, text):
        with open(f"{self.d}/conf.d/{name}", "w") as f:
            f.write(text)

    def effective(self, dropin, addr):
        self.write("10-hb-ssh.conf", dropin)
        out = subprocess.run([SSHD, "-T", "-f", f"{self.d}/main", "-h", f"{self.d}/hostkey", "-C",
                              f"user={ME},host=x,addr={addr},laddr=192.0.2.1,lport=22"],
                             capture_output=True, text=True, check=True).stdout
        return dict(line.split(" ", 1) for line in out.splitlines() if " " in line)

    def mismatches(self, codes=True, dropin=None, files=None, forwarding=True, reporting=False, main=""):
        self.write("10-hb-ssh.conf", dropin or ssh.render_dropin(codes, ["10.77.0.0/24"], forwarding,
                                                                  reporting=reporting))
        for name, text in (files or {}).items():
            self.write(name, text)
        if main:
            with open(f"{self.d}/main", "a") as f:
                f.write(main)
        cfg = {"ssh": {"codes": codes, "forwarding": forwarding}, "breakglass": {"user": ""}}
        sv = {"users": [ME], "nets": ["10.77.0.0/24"], "group": (None, {ME}),
              "report": ["198.51.100.10/32"] if reporting else []}
        return ssh.sshd_mismatches(cfg, sv)

    def test_the_dropin_holds(self):
        self.assertEqual(self.mismatches(codes=True), [])
        self.assertEqual(self.mismatches(codes=False), [])

    def test_later_globals_lose_to_the_pins(self):
        later = ("AuthorizedKeysCommand /usr/bin/true\nAuthorizedKeysCommandUser nobody\n"
                 "TrustedUserCAKeys /etc/ssh/ca.pub\nAuthorizedPrincipalsFile /etc/ssh/p/%u\n"
                 "HostbasedAuthentication yes\n")
        self.assertEqual(self.mismatches(files={"60-later.conf": later}), [])
        # without the pins, the later file would have added those ways in
        old = "\n".join(l for l in ssh.render_dropin(True, ["10.77.0.0/24"]).splitlines()
                        if not l.startswith(("AuthorizedKeysCommand", "AuthorizedPrincipals", "TrustedUserCAKeys",
                                             "HostbasedAuthentication"))) + "\n"
        bad = " ".join(self.mismatches(dropin=old, files={"60-later.conf": later}))
        for key in ("authorizedkeyscommand", "trustedusercakeys", "authorizedprincipalsfile", "hostbased"):
            self.assertIn(key, bad)

    def test_a_later_match_block_is_caught(self):
        bad = self.mismatches(files={"60-later.conf": f"Match User {ME}\n    AuthorizedKeysCommand /usr/bin/true\n"
                                                      "    AuthorizedKeysCommandUser nobody\n"})
        self.assertEqual(len(bad), 2, bad)                       # what sshd -T says, and the block itself
        self.assertTrue(bad[1].endswith("60-later.conf line 2: authorizedkeyscommand inside a Match block can undo "
                                        "hb's for some connections (hb pins it for everyone: set it outside Match "
                                        "blocks, or not at all)"), bad)
        self.assertIn("authorizedkeyscommand is '/usr/bin/true'", bad[0])
        self.assertIn("the internet (IPv4)", bad[0])
        self.assertIn("10.77.0.0/24", bad[0])
        self.assertIn("60-later.conf", bad[0])

    def test_a_match_on_the_tunnel_address_is_caught_there_only(self):
        bad = self.mismatches(files={"60-later.conf": "Match LocalAddress 10.77.0.1\n    PasswordAuthentication yes\n"})
        self.assertEqual(len(bad), 2, bad)
        self.assertIn(f"{ME} from 10.77.0.0/24", bad[0])
        self.assertNotIn("internet", bad[0])

    def test_an_earlier_file_is_caught(self):
        bad = self.mismatches(files={"05-early.conf": "TrustedUserCAKeys /etc/ssh/ca.pub\n"})
        self.assertEqual(len(bad), 1, bad)
        self.assertIn("trustedusercakeys", bad[0])
        self.assertIn("05-early.conf", bad[0])

    def test_allow_groups_add_up_and_are_caught(self):
        bad = self.mismatches(files={"60-later.conf": "AllowGroups wheel\n"})
        self.assertEqual(len(bad), 1, bad)
        self.assertIn("allowgroups is 'hb-ssh wheel'", bad[0])

    BROKEN = {"60-later.conf": f"Match User {ME}\n    AuthorizedKeysCommand /usr/bin/true\n"
                                "    AuthorizedKeysCommandUser nobody\n"}

    def test_no_route_for_one_family_is_fine(self):
        self.routes[":"] = (None, ssh.NO_ROUTE)                          # no IPv6 at all
        self.assertEqual(self.mismatches(), [])
        bad = self.mismatches(files=self.BROKEN)
        self.assertEqual(len(bad), 2, bad)
        self.assertNotIn("IPv6", bad[0])

    def test_nothing_checked_is_a_failure_not_a_pass(self):
        self.routes = {"": (None, ssh.NO_ROUTE)}                        # no route anywhere, a wrong setting
        bad = self.mismatches(files=self.BROKEN)
        self.assertEqual(len(bad), 1, bad)
        self.assertTrue(bad[0].startswith("nothing checked: no route to the internet (IPv4), the internet (IPv6), "
                                          "10.77.0.0/24"), bad)

    def test_a_failed_probe_is_a_failure(self):
        self.routes = {"": (None, "ip: command not found")}
        bad = self.mismatches()
        self.assertEqual(bad, ["cannot check the internet (IPv4): ip route get 192.0.2.1: ip: command not found"])

    def test_local_addr_tells_no_route_from_failure(self):
        old = ssh.util.run
        self.addCleanup(setattr, ssh.util, "run", old)
        for answer, want in (((0, "192.0.2.1 via 51.0.0.1 dev eth0 src 51.0.0.2 uid 0\n", ""), ("51.0.0.2", None)),
                             ((2, "", "RTNETLINK answers: Network is unreachable\n"), (None, ssh.NO_ROUTE)),
                             ((127, "", ""), (None, "exit 127")),
                             ((2, "", "RTNETLINK answers: Permission denied\n"),
                              (None, "RTNETLINK answers: Permission denied"))):
            ssh.util.run = lambda *cmd, **kw: answer
            self.assertEqual(self.real_local_addr("192.0.2.1"), want)

    def test_sshd_errors_are_reported(self):
        bad = self.mismatches(files={"60-later.conf": "NoSuchOption yes\n"})
        self.assertEqual(len(bad), 1, bad)
        self.assertTrue(bad[0].startswith("sshd -T: "), bad)

    def test_codes_except_from_wireguard(self):
        dropin = ssh.render_dropin(True, ["10.77.0.0/24"])
        net = self.effective(dropin, "203.0.113.9")
        wg = self.effective(dropin, "10.77.0.2")
        self.assertEqual(net["authenticationmethods"], "publickey,keyboard-interactive:pam")
        self.assertEqual(wg["authenticationmethods"], "publickey")
        for eff in (net, wg):
            self.assertEqual(eff["authorizedkeysfile"], "/etc/ssh/authorized_keys/%u")
            self.assertEqual(eff["allowgroups"], "hb-ssh")
            self.assertEqual(eff["x11forwarding"], "no")
            self.assertEqual(eff["gssapiauthentication"], "no")
            self.assertEqual(eff["kbdinteractiveauthentication"], "yes")
            self.assertEqual(eff["maxauthtries"], "3")
            self.assertIn("sftp", eff["subsystem"])

    def test_no_forwarding(self):
        dropin = ssh.render_dropin(True, ["10.77.0.0/24"], forwarding=False)
        for addr in ("203.0.113.9", "10.77.0.2"):
            eff = self.effective(dropin, addr)
            # each kind by itself too: before OpenSSH 10.0 DisableForwarding let agents and X11 through
            self.assertEqual([eff[k] for k in ("disableforwarding", "allowagentforwarding", "allowtcpforwarding",
                                               "allowstreamlocalforwarding", "permittunnel", "x11forwarding")],
                             ["yes", "no", "no", "no", "no", "no"])
        self.assertEqual(self.mismatches(forwarding=False), [])
        self.assertEqual(self.mismatches(codes=False, forwarding=False), [])
        # forwarding stays as sshd has it by default: the drop-in says nothing, and nothing is checked
        self.assertNotIn("DisableForwarding", ssh.render_dropin(True, ["10.77.0.0/24"]))
        self.assertEqual(self.effective(ssh.render_dropin(True, []), "203.0.113.9")["disableforwarding"], "no")
        # a drop-in from before, or a later Match block that lets it back in, is caught
        bad = self.mismatches(forwarding=False, dropin=ssh.render_dropin(True, ["10.77.0.0/24"]))
        self.assertEqual(sorted(b.split()[0] for b in bad), ["allowagentforwarding", "allowstreamlocalforwarding",
                                                             "allowtcpforwarding", "disableforwarding"])
        bad = self.mismatches(forwarding=False, files={"60-later.conf": f"Match User {ME}\n    DisableForwarding no\n"})
        self.assertEqual(len(bad), 2, bad)
        self.assertIn("60-later.conf", bad[0])

    def test_the_report_account(self):
        dropin = ssh.render_dropin(True, ["10.77.0.0/24"], reporting=True)
        self.assertEqual(self.mismatches(reporting=True), [])                  # the block changes no one else
        self.write("10-hb-ssh.conf", dropin)
        out = subprocess.run([SSHD, "-T", "-f", f"{self.d}/main", "-h", f"{self.d}/hostkey", "-C",
                              "user=hb-report,host=x,addr=198.51.100.10,laddr=192.0.2.1,lport=22"],
                             capture_output=True, text=True, check=True).stdout
        eff = dict(line.split(" ", 1) for line in out.splitlines() if " " in line)
        self.assertEqual(eff["forcecommand"], "/usr/bin/cat /var/lib/hb-report/status.json")
        self.assertEqual((eff["authenticationmethods"], eff["permittty"], eff["disableforwarding"]),
                         ("publickey", "no", "yes"))
        # everyone else: as before, no forced command, the code from the internet
        mine = self.effective(dropin, "203.0.113.9")
        self.assertEqual(mine["forcecommand"], "none")
        self.assertEqual(mine["authenticationmethods"], "publickey,keyboard-interactive:pam")

    def test_a_match_block_sshd_t_isn_t_asked_about_is_caught_from_its_text(self):
        # another port or local address than the ones asked about: sshd -T can't see it, the text can
        block = "Match LocalAddress 10.77.0.9 LocalPort 2222\n    AllowAgentForwarding yes\n"
        bad = self.mismatches(forwarding=False, files={"05-early.conf": block})
        self.assertEqual(len(bad), 1, bad)
        self.assertIn("05-early.conf line 2: allowagentforwarding inside a Match block", bad[0])
        os.unlink(f"{self.d}/conf.d/05-early.conf")
        # a keyword hb doesn't pin is the block's own business; an old name for one it pins isn't
        self.assertEqual(self.mismatches(files={"60-x.conf": "Match Group sftp\n    ChrootDirectory /srv/%u\n"}), [])
        bad = self.mismatches(files={"60-x.conf": "Match Address 192.0.2.0/24\n    ChallengeResponseAuthentication=no\n"})
        self.assertTrue(any("60-x.conf line 2: kbdinteractiveauthentication inside a Match block" in b for b in bad), bad)
        os.unlink(f"{self.d}/conf.d/60-x.conf")
        # an Include inside a Match block brings its lines into the block; a Match in an included file ends there
        with open(f"{self.d}/inc.conf", "w") as f:
            f.write("PubkeyAuthentication no\n")
        bad = self.mismatches(main=f"Match User nobody\n    Include {self.d}/inc.conf\n")
        self.assertTrue(any(b.startswith(f"{self.d}/inc.conf line 1: pubkeyauthentication inside a Match block")
                            for b in bad), bad)

    def test_quoted_includes_and_bytes_sshd_takes(self):
        os.makedirs(f"{self.d}/extra dir")
        with open(f"{self.d}/extra dir/x.conf", "w") as f:
            f.write("Match LocalPort 2222\n    AuthenticationMethods publickey\n")
        with open(f"{self.d}/conf.d/00-latin.conf", "wb") as f:
            f.write(b"# caf\xe9\n")                                   # not UTF-8: sshd doesn't mind
        bad = self.mismatches(main=f'Include "{self.d}/extra dir/*.conf"\n')
        self.assertTrue(any(f"{self.d}/extra dir/x.conf line 2: authenticationmethods inside a Match block" in b
                            for b in bad), bad)

    def test_a_chroot_would_look_for_the_report_shell_inside_it(self):
        files = {"60-x.conf": "Match Group hb-ssh\n    ChrootDirectory /srv/jail\n"}
        bad = self.mismatches(reporting=True, files=files)
        self.assertTrue(any("60-x.conf line 2: ChrootDirectory: for hb-report" in b for b in bad), bad)
        self.assertFalse(self.mismatches(reporting=False, files=files))
        self.assertFalse(self.mismatches(reporting=True, files={"60-x.conf": "Match Group x\n    ChrootDirectory none\n"}))

    def test_sftp_forced_by_another_block_would_bypass_the_report_shell(self):
        files = {"05-early.conf": "Match Group hb-*\n    ForceCommand internal-sftp -d /tmp\n"}
        bad = self.mismatches(reporting=True, files=files)
        self.assertTrue(any("05-early.conf line 2: ForceCommand internal-sftp: for hb-report" in b for b in bad), bad)
        self.assertFalse(self.mismatches(reporting=False, files=files))     # no report account: not hb's business
        self.assertFalse(self.mismatches(reporting=True, files={"05-early.conf": "Match Group x\n    ForceCommand /bin/menu\n"}))

    def test_key_only(self):
        eff = self.effective(ssh.render_dropin(False, ["10.77.0.0/24"]), "203.0.113.9")
        self.assertEqual(eff["authenticationmethods"], "publickey")
        self.assertEqual(eff["kbdinteractiveauthentication"], "no")


class TreeTest(unittest.TestCase):
    def test_its_own_tree_and_host_file(self):
        # Codex review: the hooks run without HB_CONFIG, so the file it names isn't the one to judge
        with mock.patch.object(ssh.sudocheck, "hb_problems", return_value=["a", "b"]) as hb, \
             mock.patch.dict(os.environ, HB_CONFIG="/srv/safe.toml"):
            self.assertEqual(ssh.unsafe_tree(), "a")
        hb.assert_called_once_with(ssh.util.HB_ROOT, ["/etc/hb/hb.toml"])
        with mock.patch.object(ssh.sudocheck, "hb_problems", return_value=[]):
            self.assertIsNone(ssh.unsafe_tree())


class SocketTest(unittest.TestCase):
    """Ubuntu's ssh.socket: sshd takes its connections on the socket's ports, made from sshd_config
    at boot and daemon-reload only."""

    def setUp(self):
        saved = (ssh.distro.ssh_socket_ports, ssh.sshd_view)
        self.addCleanup(lambda: setattr(ssh.distro, "ssh_socket_ports", saved[0]) or setattr(ssh, "sshd_view", saved[1]))
        self.socket = None
        ssh.distro.ssh_socket_ports = lambda run: self.socket
        self.view = {"port": ["22"], "listenaddress": ["[::]:22", "0.0.0.0:22"]}
        ssh.sshd_view = lambda spec=None: (self.view, None)

    def test_the_socket_and_the_config_agree_or_it_is_said(self):
        self.assertIsNone(ssh.socket_drift())                              # no socket (Fedora)
        self.socket = ["22"]
        self.assertIsNone(ssh.socket_drift())
        self.view = {"port": ["22", "2222"], "listenaddress": ["[::]:22", "[::]:2222", "0.0.0.0:22", "0.0.0.0:2222"]}
        self.assertEqual(ssh.socket_drift(), "ssh.socket listens on 22, sshd's config says 22, 2222, which the next "
                         "boot takes up (sudo systemctl daemon-reload; sudo systemctl restart ssh.socket)")
        self.socket = ["22", "2222"]
        self.assertIsNone(ssh.socket_drift())
        self.view = {"port": ["22"], "listenaddress": ["0.0.0.0:2200 rdomain x"]}   # a ListenAddress with its port
        self.assertEqual(ssh.listening(self.view), ["2200"])


class ApplyTest(unittest.TestCase):
    """apply → revert → apply → confirm, with systemd, sshd and the group tools faked."""

    def setUp(self):
        temp_state(self)
        self.proc = FakeProc(self, ssh_session(200.0))   # confirms come from a new connection (A3)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        root = tempfile.mkdtemp()
        bin_dir = os.path.join(root, "bin")
        os.makedirs(bin_dir)
        os.makedirs(os.path.join(root, "sshd_config.d"))
        self.log, self.flag = os.path.join(root, "calls.log"), os.path.join(root, "fail")
        for cmd in ("systemd-run", "systemctl", "sshd", "groupadd", "gpasswd", "groupdel"):
            p = os.path.join(bin_dir, cmd)
            with open(p, "w") as f:
                f.write(FAKE.format(log=self.log, fail=self.flag))
            os.chmod(p, stat.S_IRWXU)
        self.addCleanup(os.environ.__setitem__, "PATH", os.environ["PATH"])
        os.environ["PATH"] = bin_dir + os.pathsep + os.environ["PATH"]
        self.addCleanup(os.environ.pop, "SUDO_USER", None)
        os.environ["SUDO_USER"] = ME
        self.pam = os.path.join(root, "pam-sshd")
        with open(self.pam, "w") as f:
            f.write(FEDORA_PAM)
        self.addCleanup(setattr, ssh.sudocheck, "ROOT_UIDS", ssh.sudocheck.ROOT_UIDS)
        ssh.sudocheck.ROOT_UIDS = frozenset({0, os.getuid()})            # the test's files stand in for root's
        saved = {n: getattr(ssh, n) for n in ("KEYDIR", "KEY_TOP", "DROPIN", "PAM", "totp_missing", "unsafe_tree",
                                               "group_members", "sshd_mismatches")}
        self.addCleanup(lambda: [setattr(ssh, n, v) for n, v in saved.items()])
        self.addCleanup(setattr, ssh.util, "notify", ssh.util.notify)
        self.notes = []
        ssh.util.notify = lambda *a: self.notes.append(a)
        self.group = None                                                # no hb-ssh group yet
        ssh.group_members = lambda: None if self.group is None else set(self.group)
        self.mismatch = []                                               # sshd -T agrees (SshdTest checks it)
        ssh.sshd_mismatches = lambda cfg, sv: list(self.mismatch)
        ssh.KEYDIR, ssh.DROPIN, ssh.PAM = (os.path.join(root, "authorized_keys"),
                                           os.path.join(root, "sshd_config.d", "10-hb-ssh.conf"), self.pam)
        ssh.KEY_TOP = self.root = root                                   # stands in for /
        os.chmod(root, 0o755)                                            # as / is: everyone may enter
        self.missing = ""
        ssh.totp_missing = lambda users: self.missing
        ssh.unsafe_tree = lambda: None
        self.pub = make_key(root, "desk")
        self.cfg = {"ssh": {"keys": [f"{ME} {self.pub}"], "codes": True, "key_only_from": ["10.77.0.0/24"],
                            "revert_minutes": 5},
                    "breakglass": {"user": ""}}

    def calls(self):
        with open(self.log) as f:
            return f.read()

    def read(self, path):
        with open(path) as f:
            return f.read()

    def test_a_folder_above_the_keys_that_sshd_would_refuse_stops_it(self):
        # a real box: /etc was www-data's, and sshd (StrictModes) refused every key in /etc/ssh/authorized_keys
        ssh.KEYDIR = os.path.join(self.root, "etc", "ssh", "authorized_keys")
        os.makedirs(os.path.dirname(ssh.KEYDIR))
        etc = os.path.join(self.root, "etc")
        os.chmod(etc, 0o775)
        self.assertEqual(ssh.do_plan(self.cfg), 2)
        self.assertIn(f"sshd would refuse every key in {ssh.KEYDIR}: {etc} can be written by its group", ssh.verdict(self.cfg)[1])
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertFalse(os.path.exists(self.log) and "gpasswd" in self.calls())   # nothing done
        os.chmod(etc, 0o755)
        self.assertIsNone(ssh.strict_modes_problem())
        sshdir = os.path.dirname(ssh.KEYDIR)
        # Codex 10 Dec, rounds 2-3: each login is judged as itself. alice, in the folder's group: its bits
        with mock.patch.object(ssh, "identities", lambda users, new=(): [("alice", 65534, {os.getgid()})]):
            os.chmod(sshdir, 0o701)                                       # the group gets no x: shut out
            self.assertEqual(ssh.strict_modes_problem(["alice"]), f"{sshdir} (mode 0701) keeps out alice, as whom "
                                                                   "sshd reads their keys")
            os.chmod(sshdir, 0o750)                                       # root:admins 0750, alice in admins: in
            self.assertIsNone(ssh.strict_modes_problem(["alice"]))
        with mock.patch.object(ssh, "identities", lambda users, new=(): [("bob", 65534, {65534})]):
            self.assertIn("keeps out bob", ssh.strict_modes_problem(["bob"]))   # bob isn't in that group
        os.chmod(sshdir, 0o755)
        # a 0755 folder whose ACL says user:alice:--- (round 3): read off the folder itself
        A, U, GO, M, O = ssh.ACL_USER_OBJ, ssh.ACL_USER, ssh.ACL_GROUP_OBJ, ssh.ACL_MASK, ssh.ACL_OTHER
        blob = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, q, i) for t, q, i in
                                                 [(A, 7, 0xffffffff), (U, 0, 65534), (GO, 5, 0xffffffff),
                                                  (M, 5, 0xffffffff), (O, 5, 0xffffffff)])

        def getxattr(path, name, follow_symlinks=True):
            if path == sshdir and name == "system.posix_acl_access":
                return blob
            raise OSError(61, "No data available")
        with mock.patch.object(ssh, "identities", lambda users, new=(): [("alice", 65534, {65534})]), \
                mock.patch.object(ssh.os, "getxattr", getxattr):
            self.assertEqual(ssh.strict_modes_problem(["alice"]), f"{sshdir} (mode 0755, an ACL) keeps out alice, as "
                                                                   "whom sshd reads their keys")
        # the survey judges the logins it manages
        asked = []
        with mock.patch.object(ssh, "identities", lambda users, new=(): asked.append((list(users), set(new))) or []):
            ssh.survey(self.cfg)
        self.assertIn(ME, asked[-1][0])
        # round 4: the rescue login and a report account apply will make are judged too
        self.cfg["breakglass"]["user"] = "rescue1"
        self.cfg["report"] = {"key": self.pub, "from": ["198.51.100.10/32"]}
        real_exists = ssh.user_exists
        with mock.patch.object(ssh, "identities", lambda users, new=(): asked.append((list(users), set(new))) or []), \
                mock.patch.object(ssh, "user_exists", lambda n: n == "rescue1" or (n != "hb-report" and real_exists(n))):
            ssh.survey(self.cfg)
        self.assertEqual(asked[-1], (sorted([ME, "rescue1", "hb-report"]), {"hb-report"}))
        self.cfg["breakglass"]["user"] = ""
        del self.cfg["report"]
        # round 4: the group apply puts them in counts, as hb-ssh's: alice isn't in it yet
        Gr = type("Gr", (), {"gr_gid": os.getgid()})
        Pw = type("Pw", (), {"pw_uid": 65534, "pw_gid": 65534})
        with mock.patch.object(ssh.grp, "getgrnam", lambda n: Gr() if n == ssh.GROUP else (_ for _ in ()).throw(KeyError(n))), \
                mock.patch.object(ssh.pwd, "getpwnam", lambda n: Pw() if n == "alice" else (_ for _ in ()).throw(KeyError(n))), \
                mock.patch.object(ssh.os, "getgrouplist", lambda user, gid: [65534]):
            self.assertEqual(ssh.identities(["alice", "hb-report", "gone"], new={"hb-report"}),
                             [("alice", 65534, {65534, os.getgid()}), ("hb-report", -1, {os.getgid()})])
            os.chmod(sshdir, 0o750)                                       # root:hb-ssh 0750: in, once apply adds her
            self.assertIsNone(ssh.strict_modes_problem(["alice"]))
            os.chmod(sshdir, 0o701)                                       # ...and 0701 shuts her out, once added
            self.assertIn("keeps out alice", ssh.strict_modes_problem(["alice"]))
        os.chmod(sshdir, 0o755)
        os.makedirs(ssh.KEYDIR)                                           # the key folder: apply sets it
        os.chmod(ssh.KEYDIR, 0o700)
        self.assertIsNone(ssh.strict_modes_problem())
        with mock.patch.object(ssh.os, "chown", lambda *a, **k: None):   # root's, as apply makes it
            self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(os.stat(ssh.KEYDIR).st_mode & 0o777, 0o755)
        self.assertEqual(ssh.do_confirm(), 0)
        # round 4: an ACL on the key folder (user:alice:---, a default one) or a key file: apply takes it off
        mine = os.path.join(ssh.KEYDIR, ME)
        have = {ssh.KEYDIR: ["system.posix_acl_access", "system.posix_acl_default"], mine: ["system.posix_acl_access"]}
        dropped = []

        def removexattr(path, n, follow_symlinks=True):
            dropped.append((path, n))
            have[path].remove(n)
        with mock.patch.object(ssh.os, "listxattr", lambda path, follow_symlinks=True: list(have.get(path, []))), \
                mock.patch.object(ssh.os, "removexattr", removexattr), \
                mock.patch.object(ssh.os, "chown", lambda *a, **k: None):
            self.assertIn("it has an ACL", ssh.loose(ssh.KEYDIR, 0o755))
            self.assertIn("it has an ACL", ssh.loose(mine))
            self.assertEqual(ssh.do_plan(self.cfg), 1)
            self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
            self.assertIsNone(ssh.loose(ssh.KEYDIR, 0o755))
        self.assertEqual(dropped[:2], [(ssh.KEYDIR, "system.posix_acl_access"), (ssh.KEYDIR, "system.posix_acl_default")])
        self.assertEqual({p for p, _ in dropped}, {ssh.KEYDIR, mine})
        self.assertEqual(ssh.do_confirm(), 0)
        # an account removed, its line left in ssh.keys: the message says what to do (B2)
        keys, real = self.cfg["ssh"]["keys"], ssh.pwd.getpwnam

        def getpwnam(name):                                           # gone, whatever this host has
            if name == "hb-test-gone-7c1":
                raise KeyError(name)
            return real(name)
        self.cfg["ssh"]["keys"] = keys + ["hb-test-gone-7c1 " + keys[0].split(None, 1)[1]]
        with mock.patch.object(ssh.pwd, "getpwnam", getpwnam):
            self.assertIn("ssh.keys: no user hb-test-gone-7c1 here (an account removed? take its lines out of ssh.keys)",
                          ssh.survey(self.cfg)["errors"])
        self.cfg["ssh"]["keys"] = keys
        # round 7: the rescue login in ssh.keys too: its kit's key would be written over
        self.cfg["breakglass"]["user"] = ME
        self.assertIn(f"breakglass.user {ME} is in ssh.keys too", " ".join(ssh.survey(self.cfg)["errors"]))
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.cfg["breakglass"]["user"] = ""
        # rounds 5-6: the rescue login's key is hb breakglass's: mode and ACL left as they are, and said
        # when they keep its user out (an ACL may be what lets it in, on a 0640 file)
        self.cfg["breakglass"]["user"] = "rescue1"
        rescue = os.path.join(ssh.KEYDIR, "rescue1")
        with open(rescue, "w") as f:
            f.write("ssh-ed25519 AAAA rescue\n")
        A, U, GO, M, O = ssh.ACL_USER_OBJ, ssh.ACL_USER, ssh.ACL_GROUP_OBJ, ssh.ACL_MASK, ssh.ACL_OTHER
        grant = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, q, i) for t, q, i in
                                                  [(A, 6, 0xffffffff), (U, 4, 65534), (GO, 4, 0xffffffff),
                                                   (M, 4, 0xffffffff), (O, 0, 0xffffffff)])
        real_exists, dropped[:] = ssh.user_exists, []
        for mode, acl, shut in ((0o644, None, False), (0o640, None, True), (0o640, grant, False)):
            with self.subTest(mode=oct(mode), acl=bool(acl)):
                os.chmod(rescue, mode)
                have = {rescue: ["system.posix_acl_access"]} if acl else {}

                def getxattr(path, n, follow_symlinks=True):
                    if path == rescue and acl and n == "system.posix_acl_access":
                        return acl
                    raise OSError(61, "No data available")
                with mock.patch.object(ssh.os, "listxattr", lambda path, follow_symlinks=True: list(have.get(path, []))), \
                        mock.patch.object(ssh.os, "getxattr", getxattr), \
                        mock.patch.object(ssh.os, "removexattr", removexattr), \
                        mock.patch.object(ssh.os, "chown", lambda *a, **k: None), \
                        mock.patch.object(ssh, "user_exists", lambda n: n == "rescue1" or real_exists(n)), \
                        mock.patch.object(ssh, "identities", lambda users, new=(): [("rescue1", 65534, {65534})]):
                    notes = [n for n in ssh.survey(self.cfg)["notes"] if "rescue1 can't read its key" in n]
                    self.assertEqual(bool(notes), shut, notes)
                    self.assertIsNone(ssh.survey(self.cfg)["keydir"])
                    self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
                    ssh.do_confirm()
        self.assertEqual(dropped, [])                                    # its ACL: left as it was
        self.assertEqual(os.stat(rescue).st_mode & 0o777, 0o640)
        self.cfg["breakglass"]["user"] = ""
        with mock.patch.object(ssh.sudocheck, "ROOT_UIDS", frozenset({0})):       # the test's own folders: not root's
            self.assertIn(f"{sshdir} is ", ssh.strict_modes_problem())
        self.assertEqual(ssh.do_plan(self.cfg), 1)

    def test_who_may_enter_a_folder(self):
        # the kernel's rule, mode and ACL (acl(5)); Codex review 10 Dec, round 3
        A, U, G, M, O, GO = ssh.ACL_USER_OBJ, ssh.ACL_USER, ssh.ACL_GROUP, ssh.ACL_MASK, ssh.ACL_OTHER, ssh.ACL_GROUP_OBJ
        self.assertTrue(ssh.may_enter(0o700, 0, 0, 0, set()))                    # root, always
        self.assertTrue(ssh.may_enter(0o750, 0, 50, 1001, {50}))                 # by its group
        self.assertFalse(ssh.may_enter(0o701, 0, 50, 1001, {50}))                # its group's bits, not others'
        self.assertTrue(ssh.may_enter(0o701, 0, 50, 1001, {60}))                 # not in it: others'
        acl = [(A, 7, 0), (U, 0, 1001), (GO, 5, 0), (M, 7, 0), (O, 5, 0)]       # user:alice:---
        self.assertFalse(ssh.may_enter(0o755, 0, 0, 1001, {1001}, acl))
        self.assertTrue(ssh.may_enter(0o755, 0, 0, 1002, {1002}, acl))
        acl = [(A, 7, 0), (G, 7, 50), (GO, 0, 0), (M, 6, 0), (O, 0, 0)]         # the mask takes x from group:50
        self.assertFalse(ssh.may_enter(0o770, 0, 0, 1001, {50}, acl))
        acl[3] = (M, 7, 0)
        self.assertTrue(ssh.may_enter(0o770, 0, 0, 1001, {50}, acl))
        self.assertFalse(ssh.may_enter(0o775, 0, 0, 1001, {0}, [(A, 7, 0), (GO, 7, 0), (M, 6, 0), (O, 5, 0)]))  # masked
        blob = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in
                                                 [(A, 7, 0xffffffff), (U, 0, 1001), (GO, 5, 0xffffffff), (M, 7, 0xffffffff),
                                                  (O, 5, 0xffffffff)])
        with mock.patch.object(ssh.os, "getxattr", lambda path, name, follow_symlinks=True: blob):
            self.assertEqual(ssh.acl_entries("/x")[1], (U, 0, 1001))

    def confirm_from(self, parents, now=400.0, **kw):
        """Apply at 100 s since boot, then confirm at `now` from a session with these parents."""
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(ssh.GUARD.pending()["applied"]["uptime"], 100.0)
        self.proc.parents(parents)
        self.proc.set(uptime=now)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = ssh.do_confirm(**kw)
        self.proc.set(uptime=100.0)
        return rc, out.getvalue()

    def refused(self, parents, why, setup=None):
        rc, out = self.confirm_from(parents) if setup is None else setup()
        self.assertEqual(rc, 2, out)
        self.assertIn(why, out)
        self.assertIn("sudo hb ssh confirm --without-new-login", out)
        self.assertIsNotNone(ssh.GUARD.pending())             # still waiting: the timer puts it back
        self.assertEqual(ssh.do_revert(by_timer=False), 0)

    def test_confirm_comes_only_from_a_connection_opened_after_the_change(self):
        tick = 1 / FakeProc.TCK
        tmux = [("bash", 300.0, "-bash"), ("tmux: server", 50.0, "tmux")]
        # tmux -D: the server stays below the login that started it, a new one; who attaches can be anyone
        tmux_fg = [("bash", 300.0, "-bash"), ("tmux: server", 260.0, "tmux -D")] + ssh_session(250.0)[1:]
        console = [("bash", 300.0, "-bash"), ("login", 10.0, "login -- alice")]
        not_listener = [("bash", 300.0, "-bash"), ("sshd-session", 299.0, "sshd-session: alice@pts/0"),
                        ("sshd", 298.0, "sshd: alice [priv]")]          # sshd -i, started per connection
        no_listener = [("bash", 300.0, "-bash"), ("sshd-session", 299.0, "sshd-session: alice@pts/0"),
                       ("sshd-session", 298.0, "sshd-session: alice [priv]"), ("containerd-shim", 1.0, "shim")]
        reused = [("bash", 300.0, "-bash"), ("sshd-session", 299.0, "x@pts/0"),
                  ("sshd-session", 350.0, "x [priv]"), LISTENER]        # a parent younger than its child
        for name, parents, why in (
                ("an older connection", ssh_session(50.0), "opened before the change"),
                ("one opened in the same tick", ssh_session(100.0), "opened before the change"),
                # waiting at the code prompt during apply: its session child is new, the connection isn't (R3.1)
                ("logged in after, connected before", [("bash", 152.0, "-bash"), ("sshd-session", 150.0, "x@pts/0"),
                                                       ("sshd-session", 99.0, "x [priv]"), LISTENER],
                 "opened before the change"),
                ("tmux", tmux, "runs in tmux"),
                ("tmux in the foreground", tmux_fg, "runs in tmux"),
                ("a console login", console, "no SSH connection above this shell"),
                ("not a listener", not_listener, "isn't the listener"),
                ("no listener", no_listener, "doesn't lead to the listener"),
                ("a reused pid", reused, "changed while they were read")):
            with self.subTest(name):
                self.refused(parents, why)
        with self.subTest("another sshd service's listener"):
            def other():
                self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
                self.proc.parents(ssh_session(150.0))
                self.proc.service = 4242                               # the sshd hb reloads is another
                self.proc.set(uptime=400.0)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    rc = ssh.do_confirm()
                self.proc.set(uptime=100.0)
                return rc, out.getvalue()
            self.refused(None, "isn't the sshd service's listener (4242)", setup=other)
        for queue in (3, None):                                        # waiting, or sshd's sockets not seen
            with self.subTest(f"connections waiting when the change was made: {queue}"):
                def queued():
                    self.proc.queue = queue
                    rc_out = self.confirm_from(ssh_session(150.0))
                    self.proc.queue = 0
                    return rc_out
                self.refused(None, "connections were still waiting for sshd", setup=queued)
        with self.subTest("no sshd service to check against"):
            def no_service():
                self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
                self.proc.parents(ssh_session(150.0))
                self.proc.service = 0
                self.proc.set(uptime=400.0)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    rc = ssh.do_confirm()
                self.proc.set(uptime=100.0)
                return rc, out.getvalue()
            self.refused(None, "has no main process to check the connection against", setup=no_service)
        # the next tick, OpenSSH 8.7's layout (sshd all the way), a name with spaces and brackets
        for parents in (ssh_session(100.0 + tick),
                        [("bash", 152.0, "-bash"), ("sshd", 151.0, "sshd: alice@pts/0"), ("sshd", 150.0, "sshd: alice [priv]"),
                         ("sshd", 1.0, "/usr/sbin/sshd -D [listener] 0 of 10-100 startups")],
                        [("my (odd) shell", 152.0, "x")] + ssh_session(150.0)[1:]):
            with self.subTest(parents[1][2]):
                rc, out = self.confirm_from(parents)
                self.assertEqual(rc, 0, out)
                self.assertIsNone(ssh.GUARD.pending())
        self.assertEqual(self.notes[-1][:3], ("info", "ssh.change", "sshd change confirmed"))

    def test_the_moment_is_recorded_once_sshd_has_settled(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(ssh.GUARD.pending()["applied"], {"boot_id": "boot-1", "uptime": 100.0, "ns": " ", "waiting": 0})

    def test_what_waits_for_sshd_is_read_from_ss(self):
        listen = ('LISTEN 2 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1659,fd=6),("systemd",pid=1,fd=50))\n'
                  'LISTEN 0 128 10.0.0.5:443 0.0.0.0:* users:(("sshd",pid=1659,fd=7))\n'
                  'LISTEN 0 128 [::]:8443 [::]:* users:(("sshd",pid=1659,fd=8))\n'                # IPv6 alone
                  'LISTEN 1 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=3001,fd=3))\n'          # a rescue sshd
                  'LISTEN 9 4096 203.0.113.1:443 0.0.0.0:* users:(("nginx",pid=77,fd=3))\n')
        halfopen = ("0 0 192.0.2.4:22 203.0.113.9:51000\n"         # any address: :22 listens on all
                    "0 0 10.0.0.5:443 203.0.113.9:51001\n"         # sshd's own address
                    "0 0 203.0.113.1:443 203.0.113.9:51002\n"      # nginx's, the same port
                    "0 0 192.0.2.4:2222 203.0.113.9:51003\n"       # the rescue sshd's
                    "0 0 [2001:db8::1]:22 [2001:db8::9]:51004\n"   # IPv6: sshd's :22 is 0.0.0.0, IPv4 only
                    "0 0 192.0.2.4:8443 203.0.113.9:51005\n"       # IPv4: sshd's :8443 is [::], IPv6 only
                    "0 0 [2001:db8::1]:8443 [2001:db8::9]:51006\n")  # ...and this one is its
        answers = {("ss", "-Hltnp"): (0, listen, ""), ("ss", "-Htn", "state", "syn-recv"): (0, halfopen, ""),
                   ("systemctl", "show", "-p", "MainPID", "--value", "sshd"): (0, "1659\n", "")}
        run = lambda *a, **k: answers[a]                                 # noqa: E731
        with mock.patch.object(guard_mod.util, "run", run), \
                mock.patch.object(guard_mod, "service_pid", self.proc.real["service_pid"]):
            self.assertEqual(self.proc.real["listen_queue"](), 5)      # 2 queued, 3 half open: the service's only
            answers[("ss", "-Hltnp")] = (0, 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("systemd",pid=1,fd=50))\n'
                                            'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=3001,fd=3))\n', "")
            self.assertIsNone(self.proc.real["listen_queue"]())        # socket activation, the service not running
            answers[("systemctl", "show", "-p", "MainPID", "--value", "sshd")] = (0, "0\n", "")
            self.assertIsNone(self.proc.real["listen_queue"]())

    def test_a_change_from_another_boot_or_an_older_hb_is_unproven(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.proc.namespaces("time:[4026532001]", "pid:[4026532002]")   # a container's, not the box's
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ssh.do_confirm(), 2)
        self.assertIn("another time or PID namespace", out.getvalue())
        shutil.rmtree(os.path.join(self.proc.d, "self", "ns"))
        self.proc.set(boot="boot-2")                                  # rebooted since (the timer would've gone too)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ssh.do_confirm(), 2)
        self.assertIn("before the box last started", out.getvalue())
        self.proc.set(boot="boot-1")
        pend = ssh.GUARD.pending()
        del pend["applied"]                                           # written by an hb before A3
        ssh.util.write_json(ssh.GUARD.path, pend)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ssh.do_confirm(), 2)
        self.assertIn("didn't record when", out.getvalue())
        # the way past it, which says what it skipped
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ssh.do_confirm(without_new_login=True), 0)
        self.assertIn("confirmed without a new login (this change was made by an hb that didn't record when", out.getvalue())
        self.assertIn("without a new login", self.notes[-1][2])
        self.assertIsNone(ssh.GUARD.pending())

    def test_cycle(self):
        self.assertEqual(ssh.do_plan(self.cfg), 1)
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        calls = self.calls()
        self.assertIn("groupadd -r hb-ssh", calls)
        self.assertIn(f"gpasswd -M {ME} hb-ssh", calls)
        self.assertIn("systemd-run --unit=hb-ssh-revert --on-active=5min", calls)
        self.assertIn("sshd -t", calls)
        self.assertIn("systemctl try-reload-or-restart sshd", calls)
        keyfile = os.path.join(ssh.KEYDIR, ME)
        self.assertEqual(os.stat(keyfile).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(ssh.KEYDIR).st_mode & 0o777, 0o755)
        self.assertIn(self.pub.split()[1], self.read(keyfile))
        self.assertIn("hb-totp verify", self.read(self.pam))
        self.assertEqual(ssh.verdict(self.cfg)[0], 1)                   # waiting for confirmation
        # the timer fires: everything is as before
        self.assertEqual(ssh.do_revert(by_timer=True), 0)
        self.assertEqual(self.read(self.pam), FEDORA_PAM)
        self.assertFalse(os.path.exists(keyfile))
        self.assertFalse(os.path.exists(ssh.DROPIN))
        self.assertEqual(self.notes[-1][:2], ("warn", "ssh.revert"))
        # again, confirmed this time
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(ssh.do_confirm(), 0)
        self.assertIn("systemctl stop hb-ssh-revert.timer", self.calls())
        self.assertEqual(ssh.do_revert(by_timer=True), 0)                # too late: nothing to revert
        self.assertIn("hb-totp verify", self.read(self.pam))

    def test_report_account(self):
        watch = make_key(tempfile.mkdtemp(), "hb-watch@hub")
        self.cfg["report"] = {"key": watch, "from": ["198.51.100.10/32", "2001:db8::/64"]}
        sv = ssh.survey(self.cfg)
        self.assertEqual(sv["errors"], [])
        self.assertTrue(sv["account"])
        self.assertIn("hb-report", sv["group"][1])
        files = {f[0]: f for f in sv["files"]}
        keyfile = files[os.path.join(ssh.KEYDIR, "hb-report")]
        self.assertTrue(keyfile[2].splitlines()[1].startswith(
            'from="198.51.100.10/32,2001:db8::/64",restrict,command="/usr/bin/cat /var/lib/hb-report/status.json" '
            'ssh-ed25519 '))
        self.assertIn("Match User hb-report\n    AuthenticationMethods publickey\n", files[ssh.DROPIN][2])
        self.assertTrue(files[ssh.DROPIN][2].index("Match User hb-report") < files[ssh.DROPIN][2].index("Match Address"))
        # apply makes the account first, with hb's shell, then the group with it
        p = os.path.join(os.path.dirname(self.log), "bin", "useradd")
        with open(p, "w") as f:
            f.write(FAKE.format(log=self.log, fail=self.flag))
        os.chmod(p, stat.S_IRWXU)
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        calls = self.calls()
        self.assertLess(calls.index(f"useradd -r -U -M -d /var/lib/hb-report -s {ssh.report_shell()} -p *"),
                        calls.index("gpasswd -M"))
        made = next(line for line in calls.splitlines() if line.startswith("useradd "))
        comment = made.split(" -c ", 1)[1].rsplit(" ", 1)[0]
        self.assertTrue(comment and not set(comment) & set(":\n"), comment)   # useradd refuses those (4 Dec, AL2023)
        self.assertIn("hb-report", calls[calls.index("gpasswd -M"):].splitlines()[0])
        # the key file and the block go with report.key; the account stays
        self.group = sorted(sv["group"][1])                            # as apply left it
        del self.cfg["report"]
        sv = ssh.survey(self.cfg)
        files = {f[0]: f for f in sv["files"]}
        self.assertEqual(files[os.path.join(ssh.KEYDIR, "hb-report")][4], ["remove: not in ssh.keys"])
        self.assertNotIn("hb-report", files[ssh.DROPIN][2])
        self.assertNotIn("hb-report", sv["group"][1])

    def test_the_report_shell_prints_the_checks_whatever_it_is_asked(self):
        shell = ssh.report_shell()
        self.assertEqual(os.path.dirname(os.path.dirname(shell)), ssh.util.HB_ROOT)
        with open(shell) as f:
            self.assertIn(f'"{ssh.report.FILE}"', f.read())
        for args in (["-c", "echo asked"], ["-c", "/usr/bin/cat /var/lib/hb-report/status.json"], []):
            r = subprocess.run([shell, *args], capture_output=True, text=True,
                               env={"PYTHONSTARTUP": "/nonexistent", "PYTHONPATH": "/tmp", "PATH": "/usr/bin"})
            self.assertNotIn("asked", r.stdout + r.stderr)
            if not os.path.exists(ssh.report.FILE):                   # not on a test box: cat says which file
                self.assertIn(ssh.report.FILE, r.stderr)

    def test_a_key_file_that_isn_t_root_s_alone_is_rewritten(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.group = [ME]                                         # as the (faked) gpasswd would have left it
        path = os.path.join(ssh.KEYDIR, ME)
        self.assertFalse(ssh.pending_changes(ssh.survey(self.cfg)))
        os.chmod(path, 0o666)                                     # the same keys, but anyone may add one
        sv = ssh.survey(self.cfg)
        self.assertIn((path, "mode 666, writable by others: rewritten as root's, 644"),
                      [(f[0], f[4][0]) for f in sv["files"]])
        os.chmod(path, 0o600)                                     # root's alone, but sshd reads it as the user
        self.assertIn((path, "mode 600, not 644 (sshd reads it as the user logging in): rewritten as root's, 644"),
                      [(f[0], f[4][0]) for f in ssh.survey(self.cfg)["files"]])
        os.chmod(path, 0o644)
        ssh.sudocheck.ROOT_UIDS = frozenset({0})                  # now the test user isn't root: its files aren't
        sv = ssh.survey(self.cfg)
        self.assertTrue(any(f[0] == path and f[4][0].startswith(f"owned by {ME}") for f in sv["files"]))
        self.assertTrue(sv["keydir"].startswith(f"owned by {ME}"))

    def test_a_key_file_that_is_a_link_is_an_error_not_rewritten(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.group = [ME]
        path = os.path.join(ssh.KEYDIR, ME)
        target = os.path.join(tempfile.mkdtemp(), "keys")
        os.rename(path, target)
        os.symlink(target, path)                                  # the same keys, through a link
        sv = ssh.survey(self.cfg)
        self.assertIn(f"{path} is a link: make it a file of root's, or remove it, by hand", sv["errors"])
        self.assertNotIn(path, [f[0] for f in sv["files"]])
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertTrue(os.path.islink(path))

    def test_new_options_without_ssh_keys_are_an_error_not_a_no_op(self):
        self.cfg["ssh"]["keys"] = []
        self.cfg["ssh"]["forwarding"] = False
        self.cfg["report"] = {"key": self.pub, "from": ["198.51.100.10/32"]}
        rc, line = ssh.verdict(self.cfg)
        self.assertEqual((rc, line), (2, "fail: report.key and ssh.forwarding = false need ssh.keys: "
                                         "without them hb ssh manages nothing"))
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)

    def test_an_account_made_by_someone_else(self):
        self.cfg["report"] = {"key": self.pub, "from": ["198.51.100.10/32"]}
        real = ssh.user_exists
        self.addCleanup(setattr, ssh, "user_exists", real)
        ssh.user_exists = lambda name: True if name == "hb-report" else real(name)
        Pw = type("Pw", (), {"pw_uid": 65534, "pw_gid": 65534, "pw_shell": "/bin/bash"})
        Gr = type("Gr", (), {"gr_name": "nogroup"})
        with mock.patch.object(ssh.pwd, "getpwnam", lambda n: Pw() if n == "hb-report" else real_getpwnam(n)), \
                mock.patch.object(ssh.grp, "getgrgid", lambda g: Gr()):
            sv = ssh.survey(self.cfg)
        self.assertTrue(any(e.startswith("the account hb-report exists with primary group nogroup")
                            for e in sv["errors"]), sv["errors"])
        # a shell other than hb's: apply sets hb's
        self.assertEqual(sv["shell"], "/bin/bash")
        self.assertTrue(ssh.pending_changes(sv))
        Gr.gr_name = "hb-report"
        with mock.patch.object(ssh.pwd, "getpwnam", lambda n: Pw() if n == "hb-report" else real_getpwnam(n)), \
                mock.patch.object(ssh.grp, "getgrgid", lambda g: Gr()):
            self.assertTrue(ssh.verdict(self.cfg)[1].startswith("pending: account hb-report"), ssh.verdict(self.cfg))
        Pw.pw_shell, Gr.gr_name = ssh.report_shell(), "hb-report"
        p = os.path.join(os.path.dirname(self.log), "bin", "usermod")
        with open(p, "w") as f:
            f.write(FAKE.format(log=self.log, fail=self.flag))
        os.chmod(p, stat.S_IRWXU)
        with mock.patch.object(ssh.pwd, "getpwnam", lambda n: Pw() if n == "hb-report" else real_getpwnam(n)), \
                mock.patch.object(ssh.grp, "getgrgid", lambda g: Gr()):
            sv = ssh.survey(self.cfg)
            self.assertEqual((sv["errors"], sv["shell"]), ([], None))
            Pw.pw_shell = "/bin/sh"
            self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertIn(f"usermod -s {ssh.report_shell()} hb-report", self.calls())

    def test_the_report_shell_needs_a_tree_of_root_s(self):
        self.cfg["report"] = {"key": self.pub, "from": ["198.51.100.10/32"]}
        ssh.unsafe_tree = lambda: "the folder /home/x is the user x's"
        errors = ssh.survey(self.cfg)["errors"]
        self.assertIn(f"hb-report's shell would be {ssh.report_shell()}, but the folder /home/x is the user x's: "
                      "use the copy in /opt/hb that hb install makes (sudo hb ...)", errors)

    def test_a_key_line_is_one_line(self):
        second = make_key(tempfile.mkdtemp(), "second")
        self.cfg["report"] = {"key": f"{self.pub}\n{second}", "from": ["198.51.100.10/32"]}
        self.assertTrue(any(e.startswith("report.key: not a public key line") for e in ssh.survey(self.cfg)["errors"]))
        _, errors = ssh.parse_keys([f"{ME} {self.pub}\n{second}"])
        self.assertEqual(len(errors), 1, errors)

    def test_report_settings(self):
        for rep, want in (({"key": "ssh-ed25519 nope", "from": ["1.2.3.4/32"]}, "report.key: not a public key line"),
                          ({"key": f"{self.pub}", "from": []}, "report.from: the watching box's address"),
                          ({"key": f"{self.pub}", "from": ["1.2.3.4/24"]}, "report.from: '1.2.3.4/24' is not a network")):
            self.cfg["report"] = rep
            self.assertTrue(any(e.startswith(want) for e in ssh.survey(self.cfg)["errors"]), (rep, want))

    def test_forwarding_setting(self):
        self.cfg["ssh"]["forwarding"] = "no"
        self.assertIn("ssh.forwarding: 'no' is not true or false", ssh.survey(self.cfg)["errors"])
        self.cfg["ssh"]["forwarding"] = False
        dropin = next(f for f in ssh.survey(self.cfg)["files"] if f[0] == ssh.DROPIN)
        self.assertIn("DisableForwarding yes\n", dropin[2])
        self.assertIn("no forwarding of any kind: agent, TCP (no ssh -J through this box), X11, sockets", dropin[4])

    def test_rejected_config_is_put_back_at_once(self):
        open(self.flag, "w").close()
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertEqual(self.read(self.pam), FEDORA_PAM)
        self.assertFalse(os.path.exists(ssh.DROPIN))
        self.assertIsNone(ssh.GUARD.pending())

    def test_refuses_to_lock_you_out(self):
        os.environ["SUDO_USER"] = "someone-else"
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        os.environ["SUDO_USER"] = ME
        self.missing = ME
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        ssh.unsafe_tree = lambda: "/home/x is x's"
        self.missing = ""
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertFalse(os.path.exists(self.log))                       # nothing ran at all

    def lines(self):
        return self.calls().splitlines()

    def test_the_timer_comes_before_any_change(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        names = [l.split()[0] for l in self.lines()]
        self.assertLess(names.index("systemd-run"), names.index("groupadd"))

    def test_no_timer_no_change(self):
        open(self.flag + ".systemd-run", "w").close()
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertNotIn("groupadd", self.calls())
        self.assertNotIn("gpasswd", self.calls())
        self.assertEqual(self.read(self.pam), FEDORA_PAM)
        self.assertFalse(os.path.exists(ssh.DROPIN))
        self.assertIsNone(ssh.GUARD.pending())

    def settled(self):
        """Files as hb.toml wants them, confirmed; the group then has the members given."""
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(ssh.do_confirm(), 0)
        self.group = {ME}
        os.unlink(self.log)

    def test_a_group_change_alone_waits_for_confirm_and_reverts(self):
        self.settled()
        self.group = {ME, "olduser"}                                     # someone added by hand
        self.assertEqual(ssh.do_plan(self.cfg), 1)
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertIn("systemd-run --unit=hb-ssh-revert", self.calls())
        self.assertIn(f"gpasswd -M {ME} hb-ssh", self.calls())
        self.assertNotIn("reload", self.calls())                         # sshd reads groups at each login
        self.assertEqual(ssh.GUARD.pending()["applied"]["uptime"], 100.0)   # a confirm must come from later (A3)
        self.assertEqual(ssh.verdict(self.cfg)[0], 1)                   # waiting for confirmation
        self.assertEqual(ssh.do_revert(by_timer=True), 0)
        self.assertEqual(self.lines()[-1], f"gpasswd -M {','.join(sorted([ME, 'olduser']))} hb-ssh")
        self.assertIsNone(ssh.GUARD.pending())

    def test_revert_puts_back_a_file_s_mode_and_owner(self):
        self.settled()
        path = os.path.join(ssh.KEYDIR, ME)
        os.chmod(path, 0o600)                       # someone's own setting, which hb now rewrites as 644
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertEqual(ssh.do_revert(by_timer=True), 0)
        self.assertEqual((os.stat(path).st_mode & 0o777, os.stat(path).st_uid), (0o600, os.getuid()))

    def test_revert_removes_a_group_it_made(self):
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.group = {ME}                                                # what groupadd + gpasswd did
        self.assertEqual(ssh.do_revert(by_timer=False), 0)
        self.assertIn("groupdel hb-ssh", self.calls())
        self.assertFalse(os.path.exists(ssh.DROPIN))

    def test_a_failed_group_change_puts_back(self):
        open(self.flag + ".gpasswd", "w").close()
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertIn("systemctl stop hb-ssh-revert.timer", self.calls())
        self.assertFalse(os.path.exists(ssh.DROPIN))                    # never written
        self.assertIsNone(ssh.GUARD.pending())

    def test_what_sshd_would_do_decides_before_the_reload(self):
        self.mismatch = ["authorizedkeyscommand is '/usr/bin/x' for you from the internet, hb wants 'none'"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertIn("authorizedkeyscommand", out.getvalue())
        self.assertEqual(self.read(self.pam), FEDORA_PAM)
        self.assertFalse(os.path.exists(ssh.DROPIN))
        self.assertIsNone(ssh.GUARD.pending())
        self.assertEqual(self.calls().count("systemctl try-reload-or-restart sshd"), 1)   # only the one after putting back

    def test_check_asks_sshd_once_settled(self):
        self.settled()
        self.assertEqual(ssh.verdict(self.cfg)[0], 0)
        self.mismatch = ["allowgroups is 'hb-ssh wheel' for you from the internet, hb wants 'hb-ssh'", "x"]
        rc, line = ssh.verdict(self.cfg)
        self.assertEqual(rc, 2)
        self.assertTrue(line.startswith("fail: sshd: allowgroups"), line)
        self.assertIn("1 more", line)

    def test_the_code_check_runs_from_a_tree_of_roots(self):
        # Codex review of hb fail2ban: the code check runs hb-totp, its libraries, the dispatcher and
        # hb notify as root, and hb.toml names the SMS command; apply alone used to look, at hb-totp
        ssh.unsafe_tree = lambda: "/home/x is x's"
        want = (f"fail: sshd would run {ssh.totp_path()} as root, but /home/x is x's: "
                "use the copy in /opt/hb that hb install makes (sudo hb ...)")
        self.assertEqual(ssh.verdict(self.cfg), (2, want))
        self.assertEqual(ssh.do_plan(self.cfg), 2)
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 2)
        self.assertFalse(os.path.exists(self.log))                       # nothing ran at all
        ssh.unsafe_tree = lambda: None
        self.settled()
        ssh.unsafe_tree = lambda: "/opt/hb/lib/hbkit/util.py can be written by anyone"
        self.assertEqual(ssh.verdict(self.cfg), (2, f"fail: sshd runs {ssh.totp_path()} as root, but "
                                                    "/opt/hb/lib/hbkit/util.py can be written by anyone: "
                                                    "use the copy in /opt/hb that hb install makes (sudo hb ...)"))
        self.cfg["ssh"]["codes"] = False                                  # without codes it runs nothing
        self.assertEqual(ssh.verdict(self.cfg)[0], 1)                     # (the PAM file is to go back)

    def test_stray_key_file_goes(self):
        os.makedirs(ssh.KEYDIR)
        with open(os.path.join(ssh.KEYDIR, "olduser"), "w") as f:
            f.write(self.pub + "\n")
        self.assertEqual(ssh.do_apply(self.cfg, yes=True), 0)
        self.assertFalse(os.path.exists(os.path.join(ssh.KEYDIR, "olduser")))


if __name__ == "__main__":
    unittest.main()
