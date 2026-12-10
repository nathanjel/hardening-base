"""hb-harden's sshd drop-in (root_login and x11 share it), its journal item, its admins item and its
NOPASSWD audit, as (namespace) root with sshd, systemctl, systemd-analyze, journalctl and the
account tools faked; the other items not managed."""
import fcntl
import json
import os
import re
import select
import shutil
import struct
import zlib
import subprocess
import sys
import tempfile
import termios
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import REPO  # noqa: E402

# sshd -T: the drop-in's values (read first, so they win), else the distribution's; -t fails on a flag
SSHD = """#!/bin/sh
echo "sshd $*" >> {log}
if [ "$1" = -t ]; then [ -e {d}/bad ] && {{ echo "bad config" >&2; exit 1; }}; exit 0; fi
v() {{ awk -v k="$1" 'tolower($1) == k {{print $2; exit}}' {sshd}/10-hb-harden.conf 2>/dev/null; }}
echo "permitrootlogin $(v permitrootlogin | grep . || echo without-password)"
echo "x11forwarding $(v x11forwarding | grep . || echo yes)"
"""
# journald: started when the test says (the "started" file holds the time, to the microsecond, as
# systemctl show --timestamp=us+utc prints it), or now when restarted
SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> {log}
case "$1 $2" in
  "show systemd-journald.service") cat {d}/started 2>/dev/null ;;
  "restart systemd-journald") date -u '+%a %Y-%m-%d %H:%M:%S.%6N UTC' > {d}/started ;;
esac
exit 0
"""
# what systemd-analyze cat-config prints: journald.conf, then the drop-ins of both folders (hb's,
# and one standing in for /run/systemd/journald.conf.d) in the order of their names
ANALYZE = """#!/bin/sh
[ "$*" = "cat-config systemd/journald.conf" ] || exit 1
# a line for each line of a file, its last too when it has no newline (systemd reads it line by line)
# no journald.conf: a note in its place, and no blank line before the first drop-in (systemd 259)
if [ -e "{d}/journald.conf" ]; then printf '# %s\\n' "{d}/journald.conf"; awk 1 "{d}/journald.conf"; sep='\\n'
else echo "# Main configuration file systemd/journald.conf not found"; sep=; fi
tab="$(printf '\\t')"
for f in {journald}/*.conf {d}/run/journald.conf.d/*.conf; do [ -f "$f" ] && printf '%s\\t%s\\n' "${{f##*/}}" "$f"; done | LC_ALL=C sort |
  while IFS="$tab" read -r name f; do printf "$sep# %s\\n" "$f"; sep='\\n'; awk 1 "$f"; done
"""
JOURNALCTL = """#!/bin/sh
echo "Archived and active journals take up 514.6M in the file system."
"""
def systemd_time(ns):
    """A time as systemctl show --timestamp=us+utc prints it."""
    return time.strftime("%a %Y-%m-%d %H:%M:%S", time.gmtime(ns // 10**9)) + f".{ns % 10**9 // 1000:06d} UTC"


HEADER = ("# Managed by hb-harden. Files here are read in name order and the first\n"
          "# value wins, so this one sorts before the distribution defaults.\n")


def can_fake_root():
    return shutil.which("unshare") is not None and subprocess.run(
        ["unshare", "-r", "true"], capture_output=True).returncode == 0


@unittest.skipUnless(can_fake_root(), "needs unprivileged user namespaces (unshare -r)")
class HardenTest(unittest.TestCase):
    def setUp(self):
        d = self.d = tempfile.mkdtemp()
        self.bin, self.log = f"{d}/bin", f"{d}/calls.log"
        self.sshd, self.journald = f"{d}/sshd_config.d", f"{d}/journald.conf.d"
        os.makedirs(self.bin)
        os.makedirs(self.sshd)
        for name, text in (("sshd", SSHD), ("systemctl", SYSTEMCTL), ("systemd-analyze", ANALYZE),
                           ("journalctl", JOURNALCTL)):
            with open(f"{self.bin}/{name}", "w") as f:
                f.write(text.format(log=self.log, d=d, sshd=self.sshd, journald=self.journald))
            os.chmod(f"{self.bin}/{name}", 0o755)
        os.makedirs(f"{d}/sudoers.d")                 # the host's /etc/sudoers is root's alone (0440)
        with open(f"{d}/sudoers", "w") as f:
            f.write("root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n")
        self.toml = f"{d}/hb.toml"
        with open(f"{d}/journald.conf", "w") as f:            # the distribution's, its own comment included
            f.write(f"# {d}/etc/ if the original file is shipped in /usr/), or by creating\n[Journal]\n#SystemMaxUse=\n")
        self.dropin = f"{self.sshd}/10-hb-harden.conf"
        self.ours = f"{self.journald}/90-hb.conf"

    def config(self, *lines):
        with open(self.toml, "w") as f:
            f.write("[harden]\n" + "".join(f"{line}\n" for line in lines))

    def tool(self, *args):
        env = {**os.environ, "HB_CONFIG": self.toml, "HB_SSHD_DIR": self.sshd, "HB_JOURNALD_DIR": self.journald,
               "HB_STATE": f"{self.d}/state", "HB_SUDOERS": f"{self.d}/sudoers", "HB_SUDOERS_DIR": f"{self.d}/sudoers.d",
               "PATH": self.bin + os.pathsep + os.environ["PATH"]}
        return subprocess.run(["unshare", "-r", os.path.join(REPO, "tools", "hb-harden"), *args], env=env,
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              start_new_session=True)

    def line(self, item):
        return next(l for l in self.tool("status").stdout.splitlines() if l.split()[1:2] == [item])

    def calls(self):
        try:
            with open(self.log) as f:
                return [l.strip() for l in f]
        except OSError:
            return []

    def read(self, path):
        with open(path) as f:
            return f.read()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    # --- sshd ---

    def test_x11_pending_then_applied(self):
        self.config('x11_forwarding = "no"')
        self.assertIn(f"X11Forwarding yes → no (via {self.dropin})", self.line("x11"))
        self.assertEqual(self.tool("check").returncode, 1)
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read(self.dropin), HEADER + "X11Forwarding no\n")
        self.assertEqual(os.stat(self.dropin).st_mode & 0o777, 0o600)
        self.assertIn("sshd -t", self.calls())
        self.assertIn("systemctl try-reload-or-restart sshd", self.calls())
        self.assertIn("ok    x11            X11Forwarding no", self.line("x11"))
        self.assertEqual(self.tool("check").returncode, 0)

    def test_x11_keeps_the_root_login_line(self):
        self.write(self.dropin, HEADER + "PermitRootLogin no\n")     # as root_login wrote it before x11 existed
        self.config('permit_root_login = "no"', 'x11_forwarding = "no"')
        self.assertIn("PermitRootLogin no", self.line("root_login"))
        self.tool("apply", "--yes")
        self.assertEqual(self.read(self.dropin), HEADER + "PermitRootLogin no\nX11Forwarding no\n")
        self.assertEqual(self.tool("check").returncode, 0)

    def test_root_login_alone_writes_what_it_always_did(self):
        self.config('permit_root_login = "no"')
        self.tool("apply", "--yes")
        self.assertEqual(self.read(self.dropin), HEADER + "PermitRootLogin no\n")
        self.assertIn("not managed", self.line("x11"))

    def test_a_rejected_config_is_put_back(self):
        self.write(self.dropin, HEADER + "PermitRootLogin no\n")
        self.config('permit_root_login = "no"', 'x11_forwarding = "no"')
        open(f"{self.d}/bad", "w").close()
        self.tool("apply", "--yes")
        self.assertEqual(self.read(self.dropin), HEADER + "PermitRootLogin no\n")
        self.assertNotIn("systemctl try-reload-or-restart sshd", self.calls())
        self.assertEqual(self.tool("check").returncode, 1)

    def test_x11_takes_yes_or_no(self):
        self.config('x11_forwarding = "off"')
        self.assertEqual(self.tool("check").returncode, 2)

    # --- journal ---

    def test_journal_pending_then_applied(self):
        self.config('journal_max_use = "2G"')
        self.assertIn(f"SystemMaxUse=(journald's default) → 2G via {self.ours}; the journal now takes 514.6M",
                      self.line("journal"))
        self.assertEqual(self.tool("check").returncode, 1)
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.read(self.ours),
                         "# Managed by hb-harden from hb.toml (harden.journal_max_use).\n[Journal]\nSystemMaxUse=2G\n")
        self.assertEqual(os.stat(self.ours).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(self.journald).st_mode & 0o777, 0o755)
        self.assertIn("systemctl restart systemd-journald", self.calls())
        self.assertIn("ok    journal        SystemMaxUse=2G (the journal now takes 514.6M)", self.line("journal"))
        self.assertEqual(self.tool("check").returncode, 0)

    def test_a_comment_naming_another_file_is_no_head(self):
        # Codex review 10 Dec, rounds 2-3: "# /etc/os-release" in journald.conf before a setting there;
        # one naming a real drop-in; a later drop-in whose comment names hb's own, then overrides it
        other = f"{self.d}/os-release"
        open(other, "w").close()
        self.config('journal_max_use = "2G"')
        with open(f"{self.d}/journald.conf", "a") as f:
            f.write(f"# {other}\nSystemMaxUse=300M\n")
        self.assertIn(f"SystemMaxUse=300M ({self.d}/journald.conf) → 2G", self.line("journal"))
        drop = f"{self.journald}/10-other.conf"
        self.write(drop, "[Journal]")                                 # no newline at its end
        with open(f"{self.d}/journald.conf", "w") as f:
            f.write(f"[Journal]\n# {drop}\nSystemMaxUse=300M\n")
        self.assertIn(f"SystemMaxUse=300M ({self.d}/journald.conf) → 2G", self.line("journal"))
        os.unlink(f"{self.d}/journald.conf")
        open(f"{self.d}/journald.conf", "w").close()
        r = self.tool("apply", "--yes")                                 # hb's 90-hb.conf: 2G
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.write(f"{self.journald}/95-later.conf", f"[Journal]\n# {self.ours}\nSystemMaxUse=300M\n")
        self.assertIn(f"{self.journald}/95-later.conf sets SystemMaxUse after hb's 90-hb.conf, so it would win",
                      self.line("journal"))

    def test_no_journald_conf_at_all(self):
        os.unlink(f"{self.d}/journald.conf")
        self.config('journal_max_use = "2G"')
        self.write(f"{self.journald}/10-other.conf", "[Journal]\nSystemMaxUse=300M\n")
        self.assertIn(f"SystemMaxUse=300M ({self.journald}/10-other.conf) → 2G", self.line("journal"))

    def test_a_drop_in_whose_name_has_a_space_is_read(self):
        # Codex review 10 Dec: the head "# .../99-local limits.conf" wasn't one, so its setting went
        # to the file before it, hb's own
        self.config('journal_max_use = "2G"')
        self.tool("apply", "--yes")
        later = f"{self.journald}/99-local limits.conf"
        self.write(later, "[Journal]\nSystemMaxUse=10G\n")
        self.assertIn(f"{later} sets SystemMaxUse after hb's 90-hb.conf, so it would win", self.line("journal"))
        self.assertEqual(self.tool("check").returncode, 2)

    def test_a_drop_in_read_after_ours_has_to_go(self):
        size = f"{self.journald}/size.conf"                   # sorts after 90-hb.conf, so it would win
        self.write(size, "[Journal]\nSystemMaxUse=500M\n")
        self.config('journal_max_use = "2G"')
        self.assertIn(f"{size} sets SystemMaxUse after hb's 90-hb.conf, so it would win: list it in harden.remove_files",
                      self.line("journal"))
        self.assertEqual(self.tool("check").returncode, 2)
        self.tool("apply", "--yes")
        self.assertFalse(os.path.exists(self.ours))
        self.config('journal_max_use = "2G"', f'remove_files = ["{size}"]')
        self.assertIn(f"SystemMaxUse=500M ({size}) → 2G", self.line("journal"))
        self.tool("apply", "--yes")                            # files (first) takes size.conf away, then journal
        self.assertFalse(os.path.exists(size))
        self.assertEqual(self.tool("check").returncode, 0)

    def test_a_drop_in_read_before_ours_is_overruled(self):
        self.write(f"{self.journald}/10-size.conf", "[Journal]\nSystemMaxUse=500M\n")
        self.config('journal_max_use = "2G"')
        self.assertEqual(self.tool("check").returncode, 1)
        self.tool("apply", "--yes")
        self.assertEqual(self.tool("check").returncode, 0)

    def restarts(self):
        return self.calls().count("systemctl restart systemd-journald")

    def changed_ns(self):
        return max(os.stat(p).st_ctime_ns for p in (self.ours, self.journald))

    def test_journald_has_to_restart_to_read_it(self):
        self.config('journal_max_use = "2G"')
        self.tool("apply", "--yes")
        self.write(f"{self.d}/started", systemd_time(time.time_ns() - 3600 * 10**9))
        self.assertIn("journald started before its settings last changed", self.line("journal"))
        self.tool("apply", "--yes")
        self.assertEqual(self.restarts(), 2)
        self.assertEqual(self.tool("check").returncode, 0)

    def test_a_comment_that_starts_with_a_path_is_no_file_journald_reads(self):
        # journald.conf's own comment: "# /etc/ if the original file is shipped in /usr/)". /etc's
        # time moves with every file added to it or removed (a package purged), and read as a
        # file of journald's, it had the item pending and journald restarted for nothing
        os.makedirs(f"{self.d}/etc")
        self.config('journal_max_use = "2G"')
        self.tool("apply", "--yes")
        open(f"{self.d}/etc/mime.types", "w").close()                       # after journald started
        self.assertEqual(self.tool("check").returncode, 0, self.line("journal"))
        self.assertIn("SystemMaxUse=2G", self.line("journal"))
        os.unlink(self.ours)                                                 # set in journald.conf, after that comment
        with open(f"{self.d}/journald.conf", "a") as f:
            f.write("SystemMaxUse=300M\n")
        self.assertIn(f"SystemMaxUse=300M ({self.d}/journald.conf) → 2G", self.line("journal"))

    def test_a_change_in_the_same_second_counts(self):
        self.config('journal_max_use = "2G"')
        self.tool("apply", "--yes")
        changed = self.changed_ns()
        self.write(f"{self.d}/started", systemd_time(changed - 1000))          # a microsecond before
        self.assertEqual(self.tool("check").returncode, 1)
        self.write(f"{self.d}/started", systemd_time(changed + 1000))          # a microsecond after
        self.assertEqual(self.tool("check").returncode, 0)

    def test_removing_a_folder_of_overrides_restarts_journald(self):
        """The same with a whole drop-in folder elsewhere (as /run/systemd/journald.conf.d) taken away:
        its own time goes with it, so the files item marks journald's settings as changed."""
        run = f"{self.d}/run/journald.conf.d"
        self.write(self.ours, "# Managed by hb-harden from hb.toml (harden.journal_max_use).\n[Journal]\nSystemMaxUse=2G\n")
        self.write(f"{run}/99-size.conf", "[Journal]\nSystemMaxUse=500M\n")   # sorts after 90-hb.conf
        self.write(f"{self.d}/started", systemd_time(time.time_ns() + 10**6))
        self.config('journal_max_use = "2G"', f'remove_files = ["{run}"]')
        self.assertIn(f"SystemMaxUse=500M ({run}/99-size.conf) → 2G", self.line("journal"))
        r = self.tool("apply", "--yes")
        self.assertFalse(os.path.exists(run), r.stdout + r.stderr)
        self.assertEqual(self.restarts(), 1)
        self.assertEqual(self.tool("check").returncode, 0)

    def test_removing_an_override_restarts_journald(self):
        """hb's file already says 2G, but journald started while a later size.conf said 500M:
        taking size.conf away has to restart journald, though hb's own file doesn't change."""
        size = f"{self.journald}/size.conf"
        self.write(self.ours, "# Managed by hb-harden from hb.toml (harden.journal_max_use).\n[Journal]\nSystemMaxUse=2G\n")
        self.write(size, "[Journal]\nSystemMaxUse=500M\n")
        self.write(f"{self.d}/started", systemd_time(time.time_ns() + 10**6))  # after both were written
        self.config('journal_max_use = "2G"', f'remove_files = ["{size}"]')
        r = self.tool("apply", "--yes")
        self.assertFalse(os.path.exists(size), r.stdout + r.stderr)
        self.assertEqual(self.restarts(), 1)
        self.assertEqual(self.tool("check").returncode, 0)

    def test_journal_takes_a_size(self):
        self.config('journal_max_use = "lots"')
        self.assertEqual(self.tool("check").returncode, 2)
        self.config("")
        self.assertIn("not managed", self.line("journal"))


# Accounts and groups for the admins item: one script plays getent, id, useradd, groupadd, usermod,
# gpasswd, visudo, sudo -l -U and hb-totp, keeping users and groups in {d}/db.json (a user's primary
# group is its "primary", else its own; group ids are stable hashes of the names). visudo refuses a
# file that says BROKEN, or every single file while {d}/visudo-refuses-files exists; sudo -l -U reads
# the sudoers files as sudo does (in name order, skipping names with a dot; later Defaults print
# later); hb-totp ready says yes for users with a file in {d}/enrolled. While {d}/sudo-rs exists the
# box's sudo is sudo-rs: sudo --version says so, visudo refuses timestamp_type and passprompt, and
# sudo -l -U skips those lines (saying so on stderr) and lists the commands only.
ACCOUNTS = """#!/usr/bin/env python3
import fnmatch, json, os, re, shutil, sys, zlib
d = {d!r}
me, a = os.path.basename(sys.argv[0]), sys.argv[1:]
with open(d + "/calls.log", "a") as f:
    f.write(me + " " + " ".join(a) + "\\n")
db = json.load(open(d + "/db.json"))
def save(): json.dump(db, open(d + "/db.json", "w"))
U, G = db["users"], db["groups"]
def gid(g): return 2000 + zlib.crc32(g.encode()) % 50000
def primary(u): return U[u].get("primary", u)
RS = os.path.exists(d + "/sudo-rs")                    # this box's sudo is sudo-rs
def uid(u): return U[u].get("uid", 1000)
def pw(u): return f"{{u}}:x:{{uid(u)}}:{{gid(primary(u))}}::{{U[u].get('dir', '/home/' + u)}}:{{U[u]['shell']}}"
if me == "getent":
    kind, name = (a + [None])[:2]
    if kind == "passwd" and name is None:
        print("\\n".join(pw(u) for u in U)); sys.exit(0)
    if kind == "shadow" and name in U:
        print(f"{{name}}:{{U[name].get('pw', '!')}}:19000:0:99999:7:::"); sys.exit(0)
    if kind == "passwd" and name is not None and name.isdigit():
        name = next((u for u in U if str(uid(u)) == name), name)
    if kind == "passwd" and name in U:
        print(pw(name)); sys.exit(0)
    if kind == "group":
        name = next((g for g in G if str(gid(g)) == name), name)
        if name in G:
            print(f"{{name}}:x:{{gid(name)}}:{{','.join(G[name])}}"); sys.exit(0)
    sys.exit(2)
if me == "id" and a[:1] != ["-nG"]:
    os.execv("/usr/bin/id", ["id"] + a)                # hb's own `id -u`
if me == "id":
    name = a[-1]
    if name not in U: sys.exit(1)
    print(" ".join(dict.fromkeys([primary(name)] + [g for g in G if name in G[g]])))
elif me == "useradd":
    if a[:1] == ["-D"]:
        print("HOME=/home"); sys.exit(0)
    name = a[-1]
    if name in U: sys.exit(9)
    U[name] = {{"shell": a[a.index("-s") + 1], "home": "-m" in a}}; G.setdefault(name, []); save()
    if os.path.exists(d + "/useradd-fails-home"): sys.exit(12)      # as useradd: the account first, then the home
    if "-m" in a: os.makedirs(os.path.join(os.environ["HB_HOME_BASE"], name), exist_ok=True)
elif me == "userdel":
    name = a[-1]
    if name not in U: sys.exit(6)
    if "-r" in a: shutil.rmtree(os.path.join(os.environ["HB_HOME_BASE"], name), ignore_errors=True)
    del U[name]
    for g in list(G):
        if name in G[g]: G[g].remove(name)
    if G.get(name) == []: del G[name]
    save()
elif me == "groupadd":
    if a[-1] in G: sys.exit(9)
    G[a[-1]] = []; save()
elif me == "usermod":
    g, name = a[a.index("-aG") + 1], a[-1]
    if g not in G or name not in U: sys.exit(6)
    if os.path.exists(f"{{d}}/usermod-fails-for-{{name}}"): sys.exit(10)
    G[g].append(name); save()
elif me == "gpasswd":
    name, g = a[a.index("-d") + 1], a[-1]
    if name not in G.get(g, []): sys.exit(3)
    G[g].remove(name); save()
elif me == "visudo":
    if "-cqf" in a and os.path.exists(d + "/visudo-refuses-files"): sys.exit(1)
    files = [a[a.index("-cqf") + 1]] if "-cqf" in a else [os.environ["HB_SUDOERS"]] + [
        os.path.join(os.environ["HB_SUDOERS_DIR"], f) for f in os.listdir(os.environ["HB_SUDOERS_DIR"])]
    bad = ["BROKEN"] + (["timestamp_type", "passprompt"] if RS else [])     # sudo-rs's visudo: unknown settings
    sys.exit(1 if any(b in open(f).read() for f in files if os.path.isfile(f) for b in bad) else 0)
elif me in ("sudo", "sudo.ws", "sudo-rs") and a == ["-K"]:      # as runuser's user: its open sudo closed
    who = os.environ.get("HB_FAKE_AS", "")
    outside = who not in G.get("hb-admins", [])
    sys.exit(1 if os.path.exists(f"{{d}}/{{me}}-K-fails") or (outside and os.path.exists(f"{{d}}/K-fails-outside")) else 0)
elif me in ("sudo.ws", "sudo-rs") and a == ["--version"]:
    print("Sudo version 1.9.17p2" if me == "sudo.ws" else "sudo-rs 0.2.13-0ubuntu1.2")
elif me == "sudo" and a == ["--version"]:
    print("sudo-rs 0.2.13-0ubuntu1.2" if RS else "Sudo version 1.9.17p2")
elif me == "sudo" and "-k" in a and "--" in a:          # as runuser's user: CMD as root, as sudo judges it
    who, cmd = os.environ.get("HB_FAKE_AS", ""), a[a.index("--") + 1]
    mine = {{primary(who)}} | {{g for g in G if who in G[g]}}
    sdir = os.environ["HB_SUDOERS_DIR"]
    nopasswd = None                                     # the last rule matching CMD decides
    for f in [os.environ["HB_SUDOERS"]] + [os.path.join(sdir, f) for f in sorted(os.listdir(sdir)) if "." not in f]:
        for line in open(f).read().splitlines():
            m = re.match(r"\\s*(\\S+)\\s+ALL\\s*=\\s*\\((ALL|root)(?:\\s*:\\s*ALL)?\\)\\s+(.*)$", line)
            if not m or line.lstrip().startswith("Defaults"): continue
            if not (m.group(1) == who or (m.group(1).startswith("%") and m.group(1)[1:] in mine)): continue
            tags = re.match(r"((?:(?:NO)?(?:PASSWD|SETENV|EXEC):\\s*)*)(.*)", m.group(3))
            if tags.group(2).strip() == "ALL" or fnmatch.fnmatchcase(cmd, tags.group(2).strip()):
                nopasswd = "NOPASSWD:" in tags.group(1)
    if nopasswd is None:
        print(f"Sorry, user {{who}} is not allowed to execute '{{cmd}}' as root on box.", file=sys.stderr); sys.exit(1)
    if nopasswd: sys.exit(0)
    if "-n" in a:
        print("sudo: a password is required", file=sys.stderr); sys.exit(1)
    with open("/dev/tty", "w") as out:                  # a terminal can't be opened r+ (it doesn't seek)
        out.write(f"[sudo] password for {{who}}: "); out.flush()
    with open("/dev/tty") as tty:
        typed = tty.readline().strip()
    sys.exit(0 if typed and typed == U.get(who, {{}}).get("typed") else 1)
elif me == "sudo":
    if a[:2] != ["-l", "-U"]: sys.exit(1)
    u = a[2]
    # a Polish sudo translates its headings unless it runs in C
    may = "may run the following commands" if os.environ.get("LC_ALL") == "C" or not os.environ.get("HB_FAKE_POLISH") \\
        else "może uruchamiać następujące polecenia"
    if os.path.exists(f"{{d}}/sudo-l-{{u}}.txt"):      # what a real sudo printed, given by the test
        print(open(f"{{d}}/sudo-l-{{u}}.txt").read().replace("may run the following commands", may), end=""); sys.exit(0)
    mine = {{primary(u)}} | {{g for g in G if u in G[g]}}
    def applies(who): return who == u or (who.startswith("%") and who[1:] in mine)
    sdir = os.environ["HB_SUDOERS_DIR"]
    files = [os.environ["HB_SUDOERS"]] + [os.path.join(sdir, f) for f in sorted(os.listdir(sdir)) if "." not in f and not f.endswith("~")]
    defaults, bound, cmds = [], [], []
    for f in files:
        for line in open(f).read().splitlines():
            line = line.strip()
            if not line or line.startswith("#"): continue
            if RS and re.search(r"timestamp_type|passprompt", line):   # sudo-rs skips the line, and says so
                print(f"{{f}}: unknown setting\\n{{line}}", file=sys.stderr); continue
            if re.match(r"Defaults[>!]", line):
                bound.append(line); continue
            m = re.match(r"Defaults(?::(\\S+))?\\s+(.*)", line)
            if m:
                if m.group(1) is None or applies(m.group(1)): defaults += [e.strip() for e in m.group(2).split(", ")]
                continue
            if line.startswith("Cmnd_Alias"): continue
            who, rest = line.split(None, 1)
            if applies(who): cmds.append(rest.split("=", 1)[1].strip())
    if not RS:                                          # sudo-rs lists the commands only
        print(f"Matching Defaults entries for {{u}} on box:\\n    " + ", ".join(defaults) + "\\n")
    if bound and not RS:
        print(f"Runas and Command-specific defaults for {{u}}:\\n" + "\\n".join("    " + b for b in bound) + "\\n")
    print(f"User {{u}} {{may}} on box:\\n" + "\\n".join("    " + c for c in cmds))
elif me == "runuser":                                  # runuser -u NAME -- CMD...: CMD as NAME (logged as such)
    who, cmd = a[a.index("-u") + 1], a[a.index("--") + 1:]
    with open(d + "/calls.log", "a") as f:
        f.write("as " + who + ": " + os.path.basename(cmd[0]) + " " + " ".join(cmd[1:]) + "\\n")
    os.execve(cmd[0], cmd, {{**os.environ, "HB_FAKE_AS": who}})
elif me == "loginctl":
    if a[:1] == ["show-session"]:
        prop = a[a.index("-p") + 1]
        owners = json.load(open(d + "/sessions.json")) if os.path.exists(d + "/sessions.json") else {{}}
        print({{"Timestamp": "Thu 2026-12-10 09:00:00 UTC", "RemoteHost": "203.0.113.7",
               "User": owners.get(a[1], "")}}.get(prop, ""))
    elif a[:1] == ["terminate-session"]:
        sys.exit(1 if os.path.exists(d + "/terminate-fails") else 0)
elif me == "hb-totp" and a[:1] == ["remove"]:               # hb totp remove USER --yes
    import fcntl
    try:                                                    # hb harden's apply holds its lock, and says so
        fd = os.open(os.environ["HB_STATE"] + "/harden/lock", os.O_RDWR)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held = "free"
    except (BlockingIOError, FileNotFoundError):
        held = "held"
    with open(d + "/calls.log", "a") as log:
        log.write(f"harden lock {{held}}, told {{os.environ.get('HB_HARDEN_LOCK_HELD')}}\\n")
    f = os.path.join(os.environ["HB_TOTP_DIR"], a[1])
    if os.path.exists(d + "/totp-refuses"):
        print(f"not removed: {{a[1]}} is in ssh.keys and ssh.codes is on: take the line out and apply hb ssh first")
        sys.exit(2)
    os.path.exists(f) and os.unlink(f)
    print(f"removed {{a[1]}}'s secret (a copy is in /var/lib/hb/backup, root's only)")
elif me == "hb-totp":
    sys.exit(0 if a[:1] == ["ready"] and all(os.path.exists(f"{{d}}/enrolled/{{u}}") for u in a[1:]) else 1)
"""
PAM_SUDO = """#%PAM-1.0
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    optional     pam_keyinit.so revoke
session    required     pam_limits.so
session    include      system-auth
"""
# /etc/pam.d/sudo and sudo-i as Ubuntu 26.04 ships them: each includes common-auth itself
PAM_SUDO_DEBIAN = """#%PAM-1.0
session    required   pam_limits.so
session    required   pam_env.so readenv=1 user_readenv=0
@include common-auth
@include common-account
@include common-session-noninteractive
"""
PAM_SUDO_I_DEBIAN = PAM_SUDO_DEBIAN.replace("common-session-noninteractive", "common-session")
# /etc/pam.d/sudo-i as Fedora and AL2023 ship it
PAM_SUDO_I = """#%PAM-1.0
auth       include      sudo
account    include      sudo
password   include      sudo
session    optional     pam_keyinit.so force revoke
session    include      sudo
"""
# sudopam.py with its write failing, as a full disk or a read-only /etc would
FAILING_SUDOPAM = """import runpy, sys
if sys.argv[1:2] == ["write"]:
    print("write: no space left on device"); sys.exit(2)
sys.argv[0] = {real!r}
runpy.run_path({real!r}, run_name="__main__")
"""


class Accounts(unittest.TestCase):
    """hb-harden with the account tools faked (no tests of its own)."""
    def setUp(self):
        d = self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.bin, self.sudoers_d, self.pam = f"{d}/bin", f"{d}/sudoers.d", f"{d}/pam-sudo"
        for sub in ("bin", "sudoers.d", "enrolled", "libexec", "home", "proc", "probe", "totp"):
            os.makedirs(f"{d}/{sub}")
            os.chmod(f"{d}/{sub}", 0o755)
        with open(f"{self.bin}/accounts", "w") as f:
            f.write(ACCOUNTS.format(d=d))
        os.chmod(f"{self.bin}/accounts", 0o755)
        for name in ("getent", "id", "useradd", "userdel", "groupadd", "usermod", "gpasswd", "visudo", "sudo", "hb-totp",
                     "runuser", "loginctl"):
            os.symlink("accounts", f"{self.bin}/{name}")
        self.tree = f"{d}/opt/hb"                     # stands in for /opt/hb: hb-totp is a file there, not a link
        os.makedirs(f"{self.tree}/tools")
        for p in (f"{d}/opt", self.tree, f"{self.tree}/tools"):
            os.chmod(p, 0o755)
        self.totp = f"{self.tree}/tools/hb-totp"
        shutil.copy(f"{self.bin}/accounts", self.totp)
        self.db({"mallory": {"shell": "/bin/bash"}}, {"systemd-journal": [], "docker": [], "microk8s": ["mallory"]})
        with open(f"{d}/sudoers", "w") as f:
            f.write("root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n")
        with open(self.pam, "w") as f:
            f.write(PAM_SUDO)
        os.chmod(self.pam, 0o644)
        self.pam_i = f"{d}/pam-sudo-i"
        with open(self.pam_i, "w") as f:
            f.write(PAM_SUDO_I)
        self.toml = f"{d}/hb.toml"
        self.config('admins = ["alice"]', 'admin_groups = ["systemd-journal"]', 'admin_not_in = ["docker", "microk8s"]')

    def db(self, users, groups):
        with open(f"{self.d}/db.json", "w") as f:
            json.dump({"users": users, "groups": groups}, f)

    def read_db(self):
        with open(f"{self.d}/db.json") as f:
            return json.load(f)

    def config(self, *lines, extra=""):
        with open(self.toml, "w") as f:
            f.write("[harden]\n" + "".join(f"{line}\n" for line in lines) + extra)

    def tool(self, *args, env=None, noexec=None):
        """hb-harden as (namespace) root; noexec: a folder mounted noexec first (its own mount namespace)."""
        env = {**os.environ, "HB_CONFIG": self.toml, "HB_HOST_FILE": self.toml, "HB_STATE": f"{self.d}/state",
               "HB_SUDOERS": f"{self.d}/sudoers", "HB_SUDOERS_DIR": self.sudoers_d, "HB_PAM_SUDO": self.pam, "HB_PAM_SUDO_I": self.pam_i,
               "HB_TOTP": self.totp, "HB_PROC": f"{self.d}/proc", "HB_PROBE_DIR": f"{self.d}/probe",
               "HB_TOTP_DIR": f"{self.d}/totp",
               "HB_ROOT_ONLY_TOP": self.d, "HB_HOME_BASE": f"{self.d}/home", "PATH": self.bin + os.pathsep + os.environ["PATH"],
               **(env or {})}
        cmd = ["unshare", "-r", os.path.join(REPO, "tools", "hb-harden"), *args]
        if noexec:
            cmd = ["unshare", "-rm", "sh", "-c", 'mount -t tmpfs -o noexec none "$0" && exec "$@"', noexec, *cmd[2:]]
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              start_new_session=True)

    def line(self, item, env=None):
        return next(l for l in self.tool("status", env=env).stdout.splitlines() if l.split()[1:2] == [item])

    def rule(self):
        with open(f"{self.sudoers_d}/10-hb-admins") as f:
            return f.read()

    def pam_text(self):
        with open(self.pam) as f:
            return f.read()

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)


@unittest.skipUnless(can_fake_root(), "needs unprivileged user namespaces (unshare -r)")
class AdminsTest(Accounts):
    def test_not_managed_by_default(self):
        self.config()
        self.assertIn("not managed", self.line("admins"))
        calls = ""
        if os.path.exists(f"{self.d}/calls.log"):
            with open(f"{self.d}/calls.log") as f:
                calls = f.read()
        self.assertNotIn("useradd", calls)

    def test_made_then_ready_once_enrolled(self):
        self.assertIn("todo  admins         group hb-admins; create alice; the sudo rule", self.line("admins"))
        r = self.tool("apply", "--yes")
        db = self.read_db()
        self.assertEqual(db["users"]["alice"], {"shell": "/bin/bash", "home": True})
        self.assertEqual(sorted(g for g, m in db["groups"].items() if "alice" in m), ["hb-admins", "systemd-journal"])
        self.assertIn("alice", db["groups"])                            # their own group (useradd -U)
        self.assertIn("alice can't sudo until enrolled: sudo hb totp enrol alice", r.stdout + r.stderr)
        self.assertEqual(self.rule(), (
            "# Managed by hb harden (harden.admins); changes made here are overwritten.\n"
            f"# Members of hb-admins answer sudo with their code (hb totp, through {self.pam}). After one,\n"
            "# sudo asks again once 60 minutes pass without a sudo, for all of their sessions (sudo -K: at once).\n"
            'Defaults:%hb-admins timestamp_type=global, timestamp_timeout=60, passprompt="[sudo] code for %p: "\n'
            "%hb-admins ALL=(ALL) ALL\n"))
        self.assertEqual(os.stat(f"{self.sudoers_d}/10-hb-admins").st_mode & 0o777, 0o440)
        self.assertEqual([f for f in os.listdir(self.sudoers_d)], ["10-hb-admins"])        # no temp file left
        self.assertIn(f"pam_exec.so quiet expose_authtok {self.totp} verify\nauth       include      system-auth",
                      self.pam_text())
        self.assertIn("[success=ignore auth_err=1 ignore=1 default=die] pam_succeed_if.so quiet user ingroup hb-admins",
                      self.pam_text())
        self.assertEqual(os.stat(self.pam).st_mode & 0o777, 0o644)
        backups = [os.path.join(p, f) for p, _, fs in os.walk(f"{self.d}/state/backup") for f in fs]
        self.assertTrue(any(b.endswith("pam-sudo") for b in backups), backups)
        self.assertIn("todo  admins         alice can't sudo until enrolled in hb totp: sudo hb totp enrol alice",
                      self.line("admins"))
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertEqual(self.line("admins"), "ok    admins         alice: in hb-admins and systemd-journal, out of docker "
                         "microk8s; sudo takes their code, then stays open 60 idle minutes for all of their sessions")
        before = (self.rule(), self.pam_text())
        self.tool("apply", "--yes")                                     # again: nothing changes
        self.assertEqual((self.rule(), self.pam_text()), before)

    def test_a_bootstrap_rule_goes_only_once_the_code_can_take_over(self):
        # 4 Dec, the build box: files ran before admins and took the launch's NOPASSWD rule; admins
        # was then skipped, and nobody could become root. Now admins comes first, and files keeps a
        # sudo rule until sudo by code is there for the person running it.
        boot = f"{self.sudoers_d}/05-bootstrap"
        self.write(boot, "alice ALL=(ALL) NOPASSWD: ALL\n")
        self.db({"alice": {"shell": "/bin/bash"}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        self.config('admins = ["alice"]', 'admin_groups = ["systemd-journal"]', 'admin_not_in = ["docker", "microk8s"]',
                    f'remove_files = ["{boot}"]')
        me = {"SUDO_USER": "alice"}
        plan = self.tool("plan", env=me).stdout
        self.assertIn("would change  admins", plan)
        self.assertIn(f"cannot        files          {boot} stays until sudo by code can take over", plan)
        self.assertIn("there's no group hb-admins yet", plan)
        self.assertNotIn("nothing to change", plan)
        self.assertLess(plan.index("admins"), plan.index("files"))            # asked in that order too
        r = self.tool("apply", "--yes", env=me)
        self.assertTrue(os.path.exists(boot), r.stdout + r.stderr)             # not enrolled yet: it stays
        self.assertTrue(os.path.exists(f"{self.sudoers_d}/10-hb-admins"), r.stdout + r.stderr)
        self.assertIn("files: CANNOT:", r.stdout)
        self.assertIn("alice can't sudo by code until enrolled", self.line("admins", env=me))
        self.assertIn("no admin is both in hb-admins and enrolled in hb totp", self.line("files", env=me))
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertIn(f"todo  admins         in place; {boot} goes next (files): first, in a NEW session, "
                      "sudo -k; sudo true must take your code", self.line("admins", env=me))
        self.assertIn(f"will move away: {boot}", self.line("files", env=me))
        # someone else, who couldn't sudo by code, mustn't remove what may be their way in
        self.assertIn("you (bob) couldn't sudo by code yourself", self.line("files", env={"SUDO_USER": "bob"}))
        self.tool("apply", "--yes", env=me)
        self.assertFalse(os.path.exists(boot))
        self.assertTrue(self.line("admins", env=me).startswith("ok "), self.line("admins", env=me))

    def test_without_admins_a_sudo_rule_is_never_removed(self):
        boot = f"{self.sudoers_d}/05-bootstrap"
        self.write(boot, "alice ALL=(ALL) NOPASSWD: ALL\n")
        self.config(f'remove_files = ["{boot}"]')
        self.assertIn("harden.admins is empty, so nothing takes over", self.line("files"))
        self.tool("apply", "--yes")
        self.assertTrue(os.path.exists(boot))

    def test_the_account_running_it_is_never_removed(self):
        self.db({"alice": {"shell": "/bin/bash"}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        self.config('remove_accounts = ["alice"]')
        self.assertIn("lists alice, the account you're running this from", self.line("accounts", env={"SUDO_USER": "alice"}))
        self.tool("apply", "--yes", env={"SUDO_USER": "alice"})
        self.assertIn("alice", self.read_db()["users"])

    def test_a_deleted_account_s_code_secret_goes_too(self):
        self.db({"olduser": {"shell": "/bin/bash"}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        self.config('remove_accounts = ["olduser"]')
        secret = f"{self.d}/totp/olduser"
        self.write(secret, "{}")
        self.write(f"{self.d}/totp/keeper", "{}")                      # someone not listed: untouched
        open(f"{self.d}/totp-refuses", "w").close()                    # hb totp remove refuses (still in ssh.keys)
        r = self.tool("apply", "--yes")
        self.assertNotIn("olduser", self.read_db()["users"])           # the account went
        self.assertTrue(os.path.exists(secret))
        self.assertIn("olduser's code secret stays: olduser is in ssh.keys", r.stdout + r.stderr)
        self.assertIn("todo  accounts       code secrets of deleted accounts still there: olduser (hb totp remove)",
                      self.line("accounts"))
        os.remove(f"{self.d}/totp-refuses")                            # the line taken out: the next apply finishes
        self.tool("apply", "--yes")
        self.assertFalse(os.path.exists(secret))
        with open(f"{self.d}/calls.log") as f:
            self.assertIn("harden lock held, told 1", f.read())
        self.assertTrue(os.path.exists(f"{self.d}/totp/keeper"))
        self.assertIn("ok    accounts", self.line("accounts"))

    def test_an_account_whose_home_couldn_t_be_kept_isn_t_deleted(self):
        # Codex docs review, 10 Dec: tar's failure (a full disk) went unchecked before userdel -r
        home = f"{self.d}/home/olduser"
        os.makedirs(home)
        self.db({"olduser": {"shell": "/bin/bash", "dir": home}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        self.write(f"{self.bin}/tar", "#!/bin/sh\necho 'tar: no space left on device' >&2\nexit 2\n")
        os.chmod(f"{self.bin}/tar", 0o755)
        self.config('remove_accounts = ["olduser"]')
        r = self.tool("apply", "--yes")
        self.assertIn("olduser", self.read_db()["users"])
        self.assertIn("couldn't keep olduser's home", r.stdout + r.stderr)
        self.assertTrue(os.path.isdir(home))

    def test_root_without_sudo_and_strangers_are_taken_out(self):
        self.db({"alice": {"shell": "/bin/bash"}, "mallory": {"shell": "/bin/bash"}},
                {"systemd-journal": ["alice"], "docker": ["alice"], "microk8s": [], "hb-admins": ["alice", "mallory"]})
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertIn("alice out of docker (root without sudo); mallory out of hb-admins (not in harden.admins)",
                      self.line("admins"))
        self.tool("apply", "--yes")
        g = self.read_db()["groups"]
        self.assertEqual((g["docker"], g["hb-admins"]), ([], ["alice"]))
        self.assertTrue(self.line("admins").startswith("ok "))

    def test_primary_groups_count_and_are_refused(self):
        # Codex round 1: getent group lists only the others; gpasswd can't take a primary group away
        self.db({"alice": {"shell": "/bin/bash", "primary": "docker"}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("alice's primary group is docker (root without sudo); hb doesn't change primary groups", self.line("admins"))
        self.db({"mallory": {"shell": "/bin/bash", "primary": "hb-admins"}},
                {"systemd-journal": [], "docker": [], "microk8s": [], "hb-admins": []})
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("mallory has hb-admins as their primary group but isn't in harden.admins", self.line("admins"))
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        self.assertEqual(self.pam_text(), PAM_SUDO)

    def test_settings_elsewhere_that_could_undo_the_gate_are_refused_first(self):
        # Codex rounds 1-2: Defaults outside hb's rule can change the timeout, switch authentication
        # off, exempt the group, or route around the gate (another PAM stack, another account's
        # password); they are refused before anything changes, and found again after
        for line in ("Defaults:%hb-admins timestamp_timeout=-1, !authenticate",
                     "Defaults>root timestamp_timeout=-1",
                     "Defaults:%hb-admins exempt_group=hb-admins",
                     "Defaults:%hb-admins pam_service=system-auth",
                     "Defaults pam_login_service=system-auth",
                     "Defaults:%hb-admins rootpw",
                     "Defaults targetpw"):
            with self.subTest(line):
                self.write(f"{self.sudoers_d}/20-local", line + "\n")
                r = self.tool("apply", "--yes")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f"sudo settings outside hb's rule could undo its gate (how long it stays open, whether "
                              f"or how it asks): {self.sudoers_d}/20-local:1:{line}", self.line("admins"))
                self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
                self.assertEqual(self.pam_text(), PAM_SUDO)
        self.write(f"{self.sudoers_d}/20-local", "Defaults:%hb-admins exempt_group=hb-admins\n")
        self.assertIn(f"{self.sudoers_d}/20-local: Defaults:%hb-admins exempt_group=hb-admins", self.line("nopasswd"))

    def test_what_sudo_reports_decides(self):
        # Codex round 2: the Runas and command-specific Defaults sudo prints between the sections
        self.tool("apply", "--yes")
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertTrue(self.line("admins").startswith("ok "))
        listing = ("Matching Defaults entries for alice on box:\n    env_reset, timestamp_type=global, timestamp_timeout=60\n\n"
                   "Runas and Command-specific defaults for alice:\n    Defaults>root timestamp_timeout=-1, rootpw\n"
                   "    Defaults!/usr/bin/x pam_service=other, exempt_group=hb-admins\n\n"
                   "User alice may run the following commands on box:\n    (ALL) ALL\n")
        self.write(f"{self.d}/sudo-l-alice.txt", listing)
        line = self.line("admins")
        self.assertTrue(line.startswith("FAIL"), line)
        for want in ("timestamp_timeout=-1, not 60", "rootpw (sudo would ask for another account's password",
                     "pam_service=other (another PAM stack", "exempt_group=hb-admins (sudo asks its members nothing)"):
            self.assertIn(want, line)
        self.write(f"{self.d}/sudo-l-alice.txt", listing.split("Runas")[0] +
                   "User alice may run the following commands on box:\n    (ALL) ALL\n    (ALL) NOPASSWD: ALL\n")
        self.assertIn("a rule lets them in without the code: (ALL) NOPASSWD: ALL", self.line("admins"))

    def test_rules_naming_the_groups_are_refused_before_anyone_joins(self):
        # Codex round 3: joining a group brings its rules; refused before any membership changes
        journal_gid = 2000 + zlib.crc32(b"systemd-journal") % 50000          # the fake's group ids
        for line in ("%hb-admins ALL=(ALL) NOPASSWD: ALL", "%:systemd-journal ALL=(ALL) ALL",
                     f"%#{journal_gid} ALL=(ALL) NOPASSWD: ALL",                  # Codex round 4: by number
                     "alice ALL=(ALL) NOPASSWD: ALL", "%alice ALL=(ALL) ALL",       # the account and its own group
                     "User_Alias OPS = bob, alice"):
            with self.subTest(line):
                self.write(f"{self.sudoers_d}/20-local", line + "\n")
                r = self.tool("apply", "--yes")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f"sudo rules outside hb's name an admin, their own group or a group they would be in, "
                              f"and would apply to them: {self.sudoers_d}/20-local:1:{line}", self.line("admins"))
                self.assertNotIn("alice", self.read_db()["users"])
        self.write(f"{self.sudoers_d}/20-local", "%hb-adminsX ALL=(ALL) ALL\nmalice ALL=(ALL) ALL\n")   # other names
        self.assertNotIn("sudo rules outside hb's", self.line("admins"))

    def test_sudoers_is_read_as_sudo_reads_it(self):
        # Codex round 6: a '#' before digits is a uid, not a comment, and a line ending in a
        # backslash goes on in the next: the one-line greps missed what came after either
        for text, kind, found in (
                ("#1002, alice ALL=(ALL) NOPASSWD: ALL", "rules", "1:#1002, alice ALL=(ALL) NOPASSWD: ALL"),
                ("Defaults:#1002 timestamp_timeout=-1", "settings", "1:Defaults:#1002 timestamp_timeout=-1"),
                ("Defaults:%hb-admins \\\n  timestamp_timeout=-1", "settings", "1:Defaults:%hb-admins timestamp_timeout=-1"),
                ("@include /etc/sudoers.local", "settings",
                 "1: @include /etc/sudoers.local has sudo read rules hb doesn't check: review by hand")):
            with self.subTest(text):
                self.write(f"{self.sudoers_d}/20-local", text + "\n")
                r = self.tool("apply", "--yes")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f"sudo {kind} outside hb's", self.line("admins"))
                self.assertIn(f"{self.sudoers_d}/20-local:{found}", self.line("admins"))
                self.assertNotIn("alice", self.read_db()["users"])
        self.write(f"{self.sudoers_d}/20-local", "# alice may \\\nmalice ALL=(ALL) ALL\n")     # a comment never goes on
        self.assertNotIn("outside hb's", self.line("admins"))

    def test_a_failure_after_joining_takes_the_memberships_back(self):
        # Codex round 3: taking hb's rule out isn't enough when membership brings other rules
        self.write(f"{self.d}/sudo-l-alice.txt",
                   "Matching Defaults entries for alice on box:\n    timestamp_type=global, timestamp_timeout=60\n\n"
                   "User alice may run the following commands on box:\n    (ALL) ALL\n    (ALL) NOPASSWD: ALL\n")
        r = self.tool("apply", "--yes")
        self.assertIn("a rule lets them in without the code: (ALL) NOPASSWD: ALL: taking", r.stdout + r.stderr)
        self.assertIn("took back the memberships this apply added: alice:hb-admins alice:systemd-journal", r.stdout + r.stderr)
        self.assertIn("deleted alice again, made by this apply", r.stdout + r.stderr)    # Codex round 4
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        db = self.read_db()
        self.assertEqual((db["groups"]["hb-admins"], db["groups"]["systemd-journal"]), ([], []))
        self.assertNotIn("alice", db["users"])

    def test_a_half_made_account_goes_again(self):
        # Codex round 5: useradd writes the account, then fails on the home (exit 12)
        open(f"{self.d}/useradd-fails-home", "w").close()
        r = self.tool("apply", "--yes")
        self.assertIn("useradd alice failed", r.stdout + r.stderr)
        self.assertIn("deleted alice again, made by this apply", r.stdout + r.stderr)
        self.assertNotIn("alice", self.read_db()["users"])

    def test_a_home_without_its_account_is_left_alone(self):
        # Codex round 5: useradd -m adopts it, and a rollback's userdel -r would remove it
        os.makedirs(f"{self.d}/home/alice")
        self.write(f"{self.d}/home/alice/notes", "kept\n")
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(f"{self.d}/home/alice exists, but there's no account alice: move it away first", self.line("admins"))
        self.assertNotIn("alice", self.read_db()["users"])
        self.assertTrue(os.path.exists(f"{self.d}/home/alice/notes"))

    def test_the_timestamp_records_have_to_stay_roots(self):
        # Codex round 5: a timestamp owner other than root could write an unlock
        line = "Defaults timestampowner=nobody, timestampdir=/var/tmp/nobody-ts"
        self.write(f"{self.sudoers_d}/20-local", line + "\n")
        self.assertIn(f"{self.sudoers_d}/20-local:1:{line}", self.line("admins"))
        os.unlink(f"{self.sudoers_d}/20-local")
        self.tool("apply", "--yes")
        open(f"{self.d}/enrolled/alice", "w").close()
        self.write(f"{self.d}/sudo-l-alice.txt",
                   "Matching Defaults entries for alice on box:\n    timestamp_type=global, timestamp_timeout=60, "
                   "timestampowner=nobody\n\nUser alice may run the following commands on box:\n    (ALL) ALL\n")
        self.assertIn("timestampowner=nobody (whoever owns the records could write an unlock)", self.line("admins"))

    def test_the_check_runs_even_with_the_rule_unchanged(self):
        # Codex round 4: a new admin group changes what applies while hb's rule stays the same
        self.tool("apply", "--yes")
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertTrue(self.line("admins").startswith("ok "))
        db = self.read_db()
        db["groups"]["ops-readers"] = []
        self.db(db["users"], db["groups"])
        self.config('admins = ["alice"]', 'admin_groups = ["systemd-journal", "ops-readers"]', 'admin_not_in = ["docker", "microk8s"]')
        self.write(f"{self.d}/sudo-l-alice.txt",
                   "Matching Defaults entries for alice on box:\n    timestamp_type=global, timestamp_timeout=60\n\n"
                   "User alice may run the following commands on box:\n    (ALL) ALL\n    (ALL) NOPASSWD: ALL\n")
        rule = self.rule()
        r = self.tool("apply", "--yes")
        self.assertIn("took back the memberships this apply added: alice:ops-readers", r.stdout + r.stderr)
        self.assertEqual(self.read_db()["groups"]["ops-readers"], [])
        self.assertEqual(self.rule(), rule)                                 # hb's rule was there before: it stays
        self.assertIn("alice", self.read_db()["users"])                     # and so does the account

    def test_tty_tickets_counts(self):
        # Codex round 4: !tty_tickets turns a per-terminal unlock into a shared one
        self.config('admins = ["alice"]', "admin_sudo_shared = false")
        self.write(f"{self.sudoers_d}/20-local", "Defaults>root !tty_tickets\n")
        self.assertIn(f"{self.sudoers_d}/20-local:1:Defaults>root !tty_tickets", self.line("admins"))
        os.unlink(f"{self.sudoers_d}/20-local")
        self.tool("apply", "--yes")
        open(f"{self.d}/enrolled/alice", "w").close()
        self.write(f"{self.d}/sudo-l-alice.txt",
                   "Matching Defaults entries for alice on box:\n    timestamp_type=tty, timestamp_timeout=60\n\n"
                   "Runas and Command-specific defaults for alice:\n    Defaults>root !tty_tickets\n\n"
                   "User alice may run the following commands on box:\n    (ALL) ALL\n")
        self.assertIn("tty_tickets set (it changes timestamp_type)", self.line("admins"))

    def test_sudo_i_has_to_reach_the_gate(self):
        # Codex round 3: sudo -i asks with its own service, whatever the Defaults say
        for text in ("auth sufficient pam_unix.so\n" + PAM_SUDO_I, ""):
            with self.subTest(text):
                self.write(self.pam_i, text)
                r = self.tool("apply", "--yes")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("(what sudo -i asks with) neither includes sudo's file alone nor can take hb's lines",
                              self.line("admins"))
                self.assertEqual(self.pam_text(), PAM_SUDO)
        os.unlink(self.pam_i)
        self.assertIn("which sudo -i uses", self.line("admins"))

    def test_on_debian_sudo_i_gets_the_lines_too(self):
        # Ubuntu's sudo-i includes common-auth itself, not sudo's file: the gate goes in both
        self.write(self.pam, PAM_SUDO_DEBIAN)
        self.write(self.pam_i, PAM_SUDO_I_DEBIAN)
        self.assertIn(f"sudo to ask hb-admins's members for their code ({self.pam}); sudo -i to ask them too ({self.pam_i})",
                      self.line("admins"))
        self.tool("apply", "--yes")
        for path in (self.pam, self.pam_i):
            with open(path) as f:
                text = f.read()
            self.assertIn(f"pam_exec.so quiet expose_authtok {self.totp} verify\n@include common-auth\n", text, path)
        backups = [f for p, _, fs in os.walk(f"{self.d}/state/backup") for f in fs]
        self.assertIn("pam-sudo-i", backups)
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertTrue(self.line("admins").startswith("ok    admins "), self.line("admins"))

    def test_sudo_rs_keeps_sudo_open_per_terminal_only(self):
        # Ubuntu 26.04's sudo: no timestamp_type (so no sharing across sessions), no passprompt
        open(f"{self.d}/sudo-rs", "w").close()
        r = self.tool("apply", "--yes")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("harden.admin_sudo_shared is true, but this box's sudo is sudo-rs, which keeps sudo open only in "
                      "the terminal the code was typed in: set admin_sudo_shared = false, or switch to classic sudo "
                      "(update-alternatives --set sudo /usr/bin/sudo.ws)", self.line("admins"))
        self.assertEqual(self.pam_text(), PAM_SUDO)
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        self.config('admins = ["alice"]', 'admin_sudo_minutes = 0')        # asked every time: nothing to share
        self.assertIn("todo  admins ", self.line("admins"))
        self.config('admins = ["alice"]', 'admin_sudo_shared = false')
        r = self.tool("apply", "--yes")
        self.assertEqual(self.rule(), (
            "# Managed by hb harden (harden.admins); changes made here are overwritten.\n"
            f"# Members of hb-admins answer sudo with their code (hb totp, through {self.pam}). After one,\n"
            "# sudo asks again once 60 minutes pass without a sudo, in the terminal it was typed in (sudo -K: at once) "
            "(sudo-rs: its prompt says Password).\n"
            "Defaults:%hb-admins timestamp_timeout=60\n"
            "%hb-admins ALL=(ALL) ALL\n"), r.stdout + r.stderr)
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertEqual(self.line("admins"), "ok    admins         alice: in hb-admins; sudo takes their code, then stays "
                         "open 60 idle minutes in that terminal")

    def test_a_switch_between_sudo_and_sudo_rs_rewrites_the_rule(self):
        self.config('admins = ["alice"]', 'admin_sudo_shared = false')
        open(f"{self.d}/enrolled/alice", "w").close()
        self.tool("apply", "--yes")
        self.assertIn("timestamp_type=tty", self.rule())
        open(f"{self.d}/sudo-rs", "w").close()                           # update-alternatives --set sudo .../sudo-rs
        self.assertIn(f"todo  admins         the sudo rule ({self.sudoers_d}/10-hb-admins)", self.line("admins"))
        self.tool("apply", "--yes")
        self.assertIn("Defaults:%hb-admins timestamp_timeout=60\n", self.rule())
        self.assertTrue(self.line("admins").startswith("ok    admins "), self.line("admins"))
        os.unlink(f"{self.d}/sudo-rs")                                    # and back
        self.assertIn("todo  admins         the sudo rule", self.line("admins"))

    def test_sudo_rs_settings_are_judged_from_the_files(self):
        # sudo-rs's sudo -l lists no Defaults, and warns on stderr about lines it can't read
        open(f"{self.d}/sudo-rs", "w").close()
        open(f"{self.d}/enrolled/alice", "w").close()
        self.config('admins = ["alice"]', 'admin_sudo_shared = false')
        self.tool("apply", "--yes")
        self.assertTrue(self.line("admins").startswith("ok    admins "), self.line("admins"))
        self.write(f"{self.sudoers_d}/50-other", "Defaults timestamp_type=global, timestamp_timeout=600\n")
        self.assertIn("sudo settings outside hb's rule could undo its gate", self.line("admins"))
        self.write(f"{self.sudoers_d}/50-other", "alice ALL=(ALL) NOPASSWD: ALL\n")
        self.assertIn("would apply to them", self.line("admins"))
        os.unlink(f"{self.sudoers_d}/50-other")
        self.assertTrue(self.line("admins").startswith("ok    admins "), self.line("admins"))

    def test_sudos_listing_is_read_in_c(self):
        # Codex round 3: a translated heading hid the commands
        self.tool("apply", "--yes", env={"HB_FAKE_POLISH": "1", "LANG": "pl_PL.UTF-8"})
        open(f"{self.d}/enrolled/alice", "w").close()
        r = self.tool("status", env={"HB_FAKE_POLISH": "1", "LANG": "pl_PL.UTF-8"})
        self.assertIn("ok    admins ", r.stdout)

    def test_changing_the_group_never_leaves_a_grant_without_its_gate(self):
        # Codex round 2: the gate moved to the new group while the old rule still granted the old one
        open(f"{self.d}/enrolled/alice", "w").close()
        open(f"{self.d}/enrolled/mallory", "w").close()
        self.db({"mallory": {"shell": "/bin/bash"}}, {"systemd-journal": [], "docker": [], "microk8s": []})
        self.config('admins = ["alice", "mallory"]')
        self.tool("apply", "--yes")
        self.assertIn("%hb-admins ALL=(ALL) ALL", self.rule())
        self.config('admins = ["alice"]', 'admin_group = "ops"')
        open(f"{self.d}/visudo-refuses-files", "w").close()
        self.tool("apply", "--yes")                                        # the new rule refused: nothing moves
        self.assertIn("%hb-admins ALL=(ALL) ALL", self.rule())
        self.assertIn("ingroup hb-admins", self.pam_text())
        os.unlink(f"{self.d}/visudo-refuses-files")
        fake = f"{self.d}/sudopam-failing.py"
        self.write(fake, FAILING_SUDOPAM.format(real=os.path.join(REPO, "lib", "hbkit", "sudopam.py")))
        r = self.tool("apply", "--yes", env={"HB_SUDOPAM": fake})          # the gate can't move: no grant left
        self.assertIn("took hb-admins's sudo away first: the code gate moves to ops", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        self.assertIn("ingroup hb-admins", self.pam_text())
        self.tool("apply", "--yes")
        self.assertIn("%ops ALL=(ALL) ALL", self.rule())
        self.assertIn("ingroup ops", self.pam_text())
        self.assertNotIn("ingroup hb-admins", self.pam_text())

    def test_per_terminal_and_every_time(self):
        self.config('admins = ["alice"]', "admin_sudo_shared = false", 'admin_group = "ops"', 'admin_shell = "/bin/sh"')
        self.tool("apply", "--yes")
        self.assertIn("Defaults:%ops timestamp_type=tty, timestamp_timeout=60,", self.rule())
        self.assertIn("in the terminal it was typed in", self.rule())
        self.assertIn("ingroup ops", self.pam_text())
        self.assertEqual(self.read_db()["users"]["alice"]["shell"], "/bin/sh")
        open(f"{self.d}/enrolled/alice", "w").close()
        self.assertIn("stays open 60 idle minutes in that terminal", self.line("admins"))
        self.config('admins = ["alice"]', "admin_sudo_minutes = 0", 'admin_group = "ops"', 'admin_shell = "/bin/sh"')
        self.tool("apply", "--yes")
        self.assertIn("timestamp_type=global, timestamp_timeout=0,", self.rule())
        self.assertIn("sudo asks for one every time", self.rule())
        self.assertEqual(self.pam_text().count("pam_succeed_if"), 1)
        self.assertIn("sudo takes their code every time", self.line("admins"))

    def test_refusals_change_nothing(self):
        cases = (('admins = ["root"]', "root can't be one"),
                 ('admins = ["rescue"]', "break-glass account"),
                 ('admins = ["Alice!"]', "isn't a login name"),
                 ('admins = ["alice"]\nadmin_groups = ["nosuch"]', "there's no group nosuch"),
                 ('admins = ["alice"]\nadmin_groups = ["docker"]\nadmin_not_in = ["docker"]', "in both"),
                 ('admins = ["alice"]\nadmin_not_in = ["hb-admins"]', "names hb-admins itself"),
                 ('admins = ["alice"]\nadmin_sudo_minutes = -5', "whole number"),
                 ('admins = ["alice"]\nadmin_shell = "/nonexistent/sh"', "isn't a program"))
        for conf, want in cases:
            with self.subTest(conf):
                self.config(conf, extra='[breakglass]\nuser = "rescue"\n')
                r = self.tool("apply", "--yes")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(want, self.line("admins"))
                self.assertEqual(self.pam_text(), PAM_SUDO)
                self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
                self.assertNotIn("alice", self.read_db()["users"])
        for pam, want in (("@include common-auth\nauth include system-auth\n", "exactly one password step"),
                          ("account include system-auth\n", "exactly one password step"),
                          ("auth sufficient pam_unix.so\n" + PAM_SUDO, "an auth line comes before"),
                          ("AUTH sufficient pam_unix.so\n" + PAM_SUDO, "an auth line comes before")):
            self.write(self.pam, pam)
            self.config('admins = ["alice"]')
            self.assertIn(want, self.line("admins"))

    def test_the_code_checker_has_to_be_roots_alone(self):
        # Codex round 1: applied from a checkout, sudo's PAM file would run a user's program as root
        os.chmod(f"{self.bin}/accounts", 0o777)
        env = {"HB_TOTP": f"{self.bin}/hb-totp"}                          # a link to it
        r = self.tool("apply", "--yes", env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(f"the code checker {self.bin}/hb-totp can be changed by others ({self.bin}/accounts can be written "
                      "by anyone): apply with the installed hb", self.line("admins", env))
        self.assertEqual(self.pam_text(), PAM_SUDO)
        self.assertNotIn("alice", self.read_db()["users"])

    def test_what_the_code_checker_runs_has_to_be_roots_alone_too(self):
        # Codex review of hb fail2ban: hb-totp runs hb's libraries, the dispatcher and hb notify from
        # its tree, and hb notify reads hb.toml; only hb-totp's own path was looked at
        tree, env = self.tree, {}                                          # hb.toml is outside the tree
        os.makedirs(f"{tree}/lib", mode=0o755)

        def admins():
            return self.line("admins", env)
        self.assertNotIn("others can change", admins())
        os.chmod(f"{tree}/lib", 0o757)
        r = self.tool("apply", "--yes", env=env)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn(f"the code checker {tree}/tools/hb-totp runs hb from {tree}, which others can change "
                      f"({tree}/lib can be written by anyone): apply with the installed hb", admins())
        self.assertEqual(self.pam_text(), PAM_SUDO)
        self.assertNotIn("alice", self.read_db()["users"])
        os.chmod(f"{tree}/lib", 0o755)
        os.chmod(self.toml, 0o646)
        self.assertIn(f"which others can change ({self.toml} can be written by anyone)", admins())
        os.chmod(self.toml, 0o644)
        self.assertNotIn("others can change", admins())
        # Codex review: hb-totp's hb notify reads the system file (no HB_CONFIG there), made or not
        os.makedirs(f"{self.d}/etc-hb")
        os.chmod(f"{self.d}/etc-hb", 0o1757)
        env["HB_HOST_FILE"] = f"{self.d}/etc-hb/hb.toml"
        self.assertIn(f"which others can change ({self.d}/etc-hb can be written by anyone)", admins())
        os.chmod(f"{self.d}/etc-hb", 0o755)
        self.assertNotIn("others can change", admins())
        # Codex round 2: a link in the tree moves what the tool imports; hb's tree has none
        os.symlink("../lib", f"{tree}/tools/lib")
        self.assertIn(f"which others can change ({tree}/tools/lib is a link", admins())

    def test_a_failed_pam_write_installs_no_rule(self):
        # Codex round 1: the rule goes in only after the code check, so a password never gets a chance
        fake = f"{self.d}/sudopam-failing.py"
        self.write(fake, FAILING_SUDOPAM.format(real=os.path.join(REPO, "lib", "hbkit", "sudopam.py")))
        r = self.tool("apply", "--yes", env={"HB_SUDOPAM": fake})
        self.assertIn("sudo's PAM file not changed, so neither is the rule", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        self.assertEqual(self.pam_text(), PAM_SUDO)
        self.assertNotIn("alice", self.read_db()["groups"]["hb-admins"])       # and the membership back out

    def test_a_rule_visudo_refuses_isnt_installed(self):
        open(f"{self.d}/visudo-refuses-files", "w").close()
        r = self.tool("apply", "--yes")
        self.assertIn("visudo rejects the rule; nothing changed", r.stdout + r.stderr)
        self.assertEqual(os.listdir(self.sudoers_d), [])                   # neither the rule nor its temp file
        self.assertEqual(self.pam_text(), PAM_SUDO)                          # the rule is checked before anything moves

    def test_a_set_visudo_refuses_takes_hbs_rule_back_out(self):
        self.config('admins = ["alice"]', 'admin_group = "BROKEN"')       # visudo here refuses "BROKEN"
        self.assertIn("isn't a group name", self.line("admins"))           # caught before visudo
        self.config('admins = ["alice"]', 'admin_shell = "/bin/sh"')
        with open(f"{self.d}/sudoers", "a") as f:
            f.write("# BROKEN\n")                                          # the whole set then fails visudo -cq
        r = self.tool("apply", "--yes")
        self.assertIn("visudo reports an error in the sudo rules with hb's: taking", r.stdout + r.stderr)
        self.assertIn("admins: not applied", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        with open(f"{self.d}/sudoers") as f:                               # a rule that was there comes back as it was
            text = f.read()
        self.write(f"{self.d}/sudoers", text.replace("# BROKEN\n", ""))
        self.tool("apply", "--yes")
        good = self.rule()
        self.config('admins = ["alice"]', 'admin_shell = "/bin/sh"', "admin_sudo_minutes = 30")
        self.write(f"{self.d}/sudoers", text)
        r = self.tool("apply", "--yes")
        self.assertIn("putting", r.stdout + r.stderr)
        self.assertEqual(self.rule(), good)


@unittest.skipUnless(can_fake_root(), "needs unprivileged user namespaces (unshare -r)")
class NopasswdTest(Accounts):
    def setUp(self):
        super().setUp()
        self.helper = f"{self.d}/libexec/net-helper"
        self.write(self.helper, "#!/bin/sh\n")
        os.chmod(self.helper, 0o755)
        self.write(f"{self.sudoers_d}/90-cloud-init-users", "ec2-user ALL=(ALL) NOPASSWD:ALL\n")
        self.write(f"{self.sudoers_d}/svc", f"Defaults:svc !pam_session\nsvc ALL=(root) NOPASSWD: {self.helper}\n")

    def allow(self, *rules):
        self.config("nopasswd_allowed = [" + ", ".join(json.dumps(r) for r in rules) + "]")

    def only_svc(self, rule_line, allowed=None):
        if os.path.exists(f"{self.sudoers_d}/90-cloud-init-users"):
            os.unlink(f"{self.sudoers_d}/90-cloud-init-users")
        self.write(f"{self.sudoers_d}/svc", rule_line + "\n")
        self.allow(allowed or rule_line)
        return self.line("nopasswd")

    def test_only_rules_written_out_pass(self):
        self.allow(f"svc   ALL=(root)  NOPASSWD:   {self.helper}")                    # spaces don't count
        line = self.line("nopasswd")
        self.assertTrue(line.startswith("FAIL"), line)
        self.assertIn(f"{self.sudoers_d}/90-cloud-init-users: ec2-user ALL=(ALL) NOPASSWD:ALL", line)
        self.assertNotIn("svc ALL", line)
        os.unlink(f"{self.sudoers_d}/90-cloud-init-users")
        self.assertEqual(self.line("nopasswd"),
                         "ok    nopasswd       no NOPASSWD rules beyond files listed for removal and 1 allowed in harden.nopasswd_allowed")
        self.config()
        self.assertIn(f"rules that skip the password: {self.sudoers_d}/svc: svc ALL=(root) NOPASSWD: {self.helper}",
                      self.line("nopasswd"))

    def test_an_allowed_rule_fails_when_others_can_change_what_it_runs(self):
        rule = f"svc ALL=(root) NOPASSWD: {self.helper}"
        os.chmod(self.helper, 0o777)
        self.assertIn(f"{self.helper} can be written by anyone, and an allowed rule runs it", self.only_svc(rule))
        os.chmod(self.helper, 0o1777)                     # Codex round 1: a sticky bit doesn't protect a file
        self.assertIn(f"{self.helper} can be written by anyone", self.line("nopasswd"))
        os.chmod(self.helper, 0o755)
        os.chmod(f"{self.d}/libexec", 0o777)
        self.assertIn(f"{self.d}/libexec can be written by anyone", self.line("nopasswd"))
        os.chmod(f"{self.d}/libexec", 0o1777)             # a sticky folder keeps root's entries in it root's
        self.assertTrue(self.line("nopasswd").startswith("ok "))

    def test_a_link_counts_with_the_folder_it_sits_in(self):
        # Codex round 1: resolving the link first hid who can replace it
        os.makedirs(f"{self.d}/open")
        os.chmod(f"{self.d}/open", 0o777)
        os.symlink(self.helper, f"{self.d}/open/helper")
        self.assertIn(f"{self.d}/open can be written by anyone", self.only_svc(f"svc ALL=(root) NOPASSWD: {self.d}/open/helper"))
        os.chmod(f"{self.d}/open", 0o755)
        self.assertTrue(self.line("nopasswd").startswith("ok "))         # a link in root's folder to root's program

    def test_aliases_and_other_forms_are_refused(self):
        # Codex round 1: an alias names no path, so nothing was checked
        for rule, want in ((f"svc ALL=(root) NOPASSWD: NET_HELPER", "isn't a program's full path"),
                           ("svc ALL=(root) NOPASSWD: ALL", "isn't a program's full path"),
                           (f"svc ALL=(root) NOPASSWD: {self.d}/libexec/*", "is a pattern"),
                           (f"svc ALL=(root) NOPASSWD:SETENV: {self.helper}", "':', '=' or")):
            with self.subTest(rule):
                self.assertIn(want, self.only_svc(rule))

    def test_what_an_argument_names_counts_and_interpreters_are_refused(self):
        # Codex round 4: /usr/bin/bash /home/svc/job.sh checked only bash
        data = f"{self.d}/libexec/job.conf"
        self.write(data, "x\n")
        os.chmod(data, 0o666)
        self.assertIn(f"{data} can be written by anyone, and an allowed rule runs it",
                      self.only_svc(f"svc ALL=(root) NOPASSWD: {self.helper} {data}"))
        os.chmod(data, 0o644)
        self.assertTrue(self.line("nopasswd").startswith("ok "))
        self.assertIn("runs whatever it is given", self.only_svc(f"svc ALL=(root) NOPASSWD: /usr/bin/bash {data}"))

    def test_switching_authentication_off_counts(self):
        os.unlink(f"{self.sudoers_d}/90-cloud-init-users")
        self.allow(f"svc ALL=(root) NOPASSWD: {self.helper}")
        self.write(f"{self.sudoers_d}/20-quiet", "Defaults:svc !authenticate\n")
        self.assertIn(f"{self.sudoers_d}/20-quiet: Defaults:svc !authenticate", self.line("nopasswd"))
        self.allow(f"svc ALL=(root) NOPASSWD: {self.helper}", "Defaults:svc !authenticate")
        self.assertIn("hb checks allowed rules of one form only", self.line("nopasswd"))

    def test_a_rule_for_root_alone_grants_nothing(self):
        # cloud-init on Ubuntu writes "root ALL=(ALL) NOPASSWD:ALL": sudo never asks root anyway
        os.unlink(f"{self.sudoers_d}/90-cloud-init-users")
        os.unlink(f"{self.sudoers_d}/svc")
        for text in ("root ALL=(ALL) NOPASSWD:ALL", "#0 ALL=(ALL) NOPASSWD: ALL", "Defaults:root !authenticate"):
            with self.subTest(text):
                self.write(f"{self.sudoers_d}/90-cloud-init-users", text + "\n")
                self.assertEqual(self.line("nopasswd"), "ok    nopasswd       no NOPASSWD rules beyond files listed for "
                                                        "removal; 1 for root alone, whom sudo never asks")
        for text in ("root,bob ALL=(ALL) NOPASSWD: ALL", "rootkit ALL=(ALL) NOPASSWD: ALL", "Defaults:root,bob !authenticate",
                     "#00 ALL=(ALL) NOPASSWD: ALL", "root , bob ALL=(ALL) NOPASSWD: ALL",     # Codex 10 Dec: visudo reads
                     "Defaults:root , bob !authenticate"):                                  # a list there too
            with self.subTest(text):                                       # someone else too: still theirs to review
                self.write(f"{self.sudoers_d}/90-cloud-init-users", text + "\n")
                self.assertIn(f"rules that skip the password: {self.sudoers_d}/90-cloud-init-users: {text}",
                              self.line("nopasswd"))

    def test_sudoers_is_read_as_sudo_reads_it(self):
        # Codex round 6: "#1000" is a uid (not a comment), a backslash goes on in the next line,
        # a comment never does; the one-line grep missed the first three
        os.unlink(f"{self.sudoers_d}/90-cloud-init-users")
        self.allow(f"svc ALL=(root) NOPASSWD: {self.helper}")
        for text, found in (("#1000 ALL=(ALL) NOPASSWD: ALL", "#1000 ALL=(ALL) NOPASSWD: ALL"),
                            ("bob ALL=(#0) NOPASSWD: ALL", "bob ALL=(#0) NOPASSWD: ALL"),
                            ("Defaults:bob !\\\n   authenticate", "Defaults:bob ! authenticate"),
                            ("# bob may \\\nbob ALL=(ALL) NOPASSWD: ALL", "bob ALL=(ALL) NOPASSWD: ALL")):
            with self.subTest(text):
                self.write(f"{self.sudoers_d}/20-local", text + "\n")
                self.assertIn(f"rules that skip the password: {self.sudoers_d}/20-local: {found}", self.line("nopasswd"))
        self.write(f"{self.sudoers_d}/20-local", "@include /etc/sudoers.local\n")
        self.assertIn(f"{self.sudoers_d}/20-local:1: @include /etc/sudoers.local has sudo read rules hb doesn't check",
                      self.line("nopasswd"))
        os.unlink(f"{self.sudoers_d}/20-local")
        # the allowed rule, continued and with a comment: as sudo reads it, it's the one written out
        self.write(f"{self.sudoers_d}/svc", f"svc ALL=(root) \\\n    NOPASSWD: {self.helper}   # the net helper\n")
        self.assertTrue(self.line("nopasswd").startswith("ok "), self.line("nopasswd"))

    def test_a_sudoers_hb_cant_read_fails(self):
        # it passed as "ok", with grep's "Permission denied" in the line
        if not os.path.exists("/etc/shadow") or os.access("/etc/shadow", os.R_OK):
            self.skipTest("needs a file only the real root can read")
        out = self.tool("status", env={"HB_SUDOERS": "/etc/shadow"}).stdout
        line = next(l for l in out.splitlines() if l.split()[1:2] == ["nopasswd"])
        self.assertTrue(line.startswith("FAIL") and "/etc/shadow: Permission denied" in line, line)

    def test_the_program_sudo_runs_is_the_one_checked(self):
        # Codex round 6: sudo runs net-helper for "net-helper#x" ('#' starts its comment), and hb
        # checked the file net-helper#x, which can be root's while net-helper isn't
        self.write(f"{self.helper}#x", "#!/bin/sh\n")
        os.chmod(f"{self.helper}#x", 0o755)
        os.chmod(self.helper, 0o777)
        rule = f"svc ALL=(root) NOPASSWD: {self.helper}#x"
        self.assertIn(f"rules that skip the password: {self.sudoers_d}/svc: svc ALL=(root) NOPASSWD: {self.helper}",
                      self.only_svc(rule))
        self.assertIn(f"{self.helper} can be written by anyone, and an allowed rule runs it",
                      self.only_svc(rule, allowed=f"svc ALL=(root) NOPASSWD: {self.helper}"))

    def test_an_acl_counts(self):
        # Codex round 1: the group bits of a file with an ACL are its mask, so they hide named writers
        rule = f"svc ALL=(root) NOPASSWD: {self.helper}"
        self.assertTrue(self.only_svc(rule).startswith("ok "))
        # what setfacl -m u:65534:rwx writes: owner rwx, user 65534 rwx, group r-x, mask rwx, other r-x
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", tag, perm, uid) for tag, perm, uid in (
            (0x01, 7, 0xFFFFFFFF), (0x02, 7, 65534), (0x04, 5, 0xFFFFFFFF), (0x10, 7, 0xFFFFFFFF), (0x20, 5, 0xFFFFFFFF)))
        try:
            os.setxattr(self.helper, "system.posix_acl_access", acl)
        except OSError as e:
            self.skipTest(f"the file system takes no ACLs: {e}")
        self.assertEqual(os.stat(self.helper).st_mode & 0o777, 0o775)       # the mask shows as the group bits
        self.assertIn(f"{self.helper} has an access ACL", self.line("nopasswd"))

    def test_files_listed_for_removal_dont_count(self):
        self.config(f'remove_files = ["{self.sudoers_d}/90-cloud-init-users"]',
                    f'nopasswd_allowed = ["svc ALL=(root) NOPASSWD: {self.helper}"]')
        self.assertTrue(self.line("nopasswd").startswith("ok "))



HB_RULE = ("# Managed by hb harden (harden.admins); changes made here are overwritten.\n"
           "%hb-admins ALL=(ALL) ALL\n")


def gid_of(group):
    """The fake group database's gid for a group (as ACCOUNTS computes it)."""
    return 2000 + zlib.crc32(group.encode()) % 50000


@unittest.skipUnless(can_fake_root(), "needs unprivileged user namespaces (unshare -r)")
class TakingSudoAway(Accounts):
    """Taking someone out of hb's group takes their sudo (A4): their open sudo is closed before and
    after, the last ones go only through sudo from outside the group, and sessions opened while
    in it are found and, when someone says so at a terminal, ended."""
    USERS = {"alice": {"shell": "/bin/bash", "uid": 1001}, "bob": {"shell": "/bin/bash", "uid": 1002},
             "carol": {"shell": "/bin/bash", "uid": 1003, "pw": "$6$salt$hash"}, "dave": {"shell": "/bin/bash", "uid": 1004}}

    def setUp(self):
        super().setUp()
        self.db(dict(self.USERS), {"hb-admins": ["alice", "bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        self.write(f"{self.sudoers_d}/10-hb-admins", HB_RULE)

    def process(self, pid, uid, gids, cgroup="/user.slice/user-1000.slice/session-3.scope", ppid=1, name="bash"):
        """A process in the fake /proc: uid (real; or 4 of them), gids (its Gid, then its Groups)."""
        uids = uid if isinstance(uid, (list, tuple)) else [uid] * 4
        os.makedirs(f"{self.d}/proc/{pid}", exist_ok=True)
        self.write(f"{self.d}/proc/{pid}/status",
                   f"Name:\t{name}\nPPid:\t{ppid}\nUid:\t" + "\t".join(map(str, uids)) +
                   f"\nGid:\t{gids[0]}\t{gids[0]}\t{gids[0]}\t{gids[0]}\nGroups:\t" + " ".join(map(str, gids[1:])) + "\n")
        self.write(f"{self.d}/proc/{pid}/cgroup", f"0::{cgroup}\n")

    def ran_sudo(self, uid, gids):
        """This run came through sudo from a session of uid with these groups: hb-harden (self) ←
        sudo (real uid uid, root otherwise) ← the person's shell."""
        self.process(400, uid, gids, name="bash")
        self.process(500, [uid, 0, 0, 0], gids, ppid=400, name="sudo")
        os.makedirs(f"{self.d}/proc/self", exist_ok=True)
        self.write(f"{self.d}/proc/self/status", "Name:\tpython3\nPPid:\t500\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n")

    def calls(self):
        with open(f"{self.d}/calls.log") as f:
            return [l.strip() for l in f if l.startswith(("as ", "gpasswd", "loginctl terminate", "systemctl"))]

    def members(self):
        return self.read_db()["groups"]["hb-admins"]

    def carol_may_sudo(self, rule="carol ALL=(ALL) NOPASSWD: ALL"):
        self.write(f"{self.sudoers_d}/20-carol", rule + "\n")

    def test_the_last_ones_go_then_the_rule(self):
        self.carol_may_sudo()
        self.config("admins = []")
        self.assertIn("harden.admins = []: alice bob out of hb-admins (their open sudo closed), then hb's sudo rule",
                      self.line("admins"))
        self.ran_sudo(1003, [1003, 1003])                              # carol: never in hb-admins
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), [], r.stdout + r.stderr)
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))
        calls = [re.sub(r"-- \S*/\.hb-probe\.\w+/ok", "-- PROBE", c) for c in self.calls()]
        self.assertEqual(calls, ["as carol: sudo -n -k -- PROBE",
                                        "as alice: sudo -K", "gpasswd -d alice hb-admins", "as alice: sudo -K",
                                        "as bob: sudo -K", "gpasswd -d bob hb-admins", "as bob: sudo -K"])
        self.assertIn("not managed", self.line("admins"))
        backups = [os.path.join(p, f) for p, _, fs in os.walk(f"{self.d}/state/backup") for f in fs]
        self.assertTrue(any(b.endswith("10-hb-admins") for b in backups), backups)
        self.assertIn("not needed (no sudo rule of hb's)", self.line("admin_sessions"))

    def test_the_last_ones_go_only_through_sudo_from_outside_the_group(self):
        self.carol_may_sudo()
        self.config("admins = []")
        gid = gid_of("hb-admins")
        for name, env, caller, why in (
                ("root, no sudo", {}, None, "didn't come through sudo from a person's account"),
                ("a member", {"SUDO_USER": "alice"}, (1001, [1001, gid]), "you (alice) are in hb-admins yourself"),
                # out of the group in the database, but this login began while in it (R3.2)
                ("an old session", {"SUDO_USER": "carol"}, (1003, [1003, gid]), "still has hb-admins's group"),
                ("someone else's session", {"SUDO_USER": "carol"}, (1004, [1004]), "isn't carol's"),
                # carol may run hb harden apply, and nothing else: nobody could put it back
                ("no full sudo", {"SUDO_USER": "carol"}, (1003, [1003]), "can't run everything with sudo")):
            with self.subTest(name):
                shutil.rmtree(f"{self.d}/proc")
                os.makedirs(f"{self.d}/proc")
                if caller:
                    self.ran_sudo(*caller)
                self.carol_may_sudo("carol ALL=(ALL) /usr/local/bin/hb harden apply" if name == "no full sudo"
                                    else "carol ALL=(ALL) ALL")
                r = self.tool("apply", "--yes", env=env)
                self.assertIn(why, r.stdout + r.stderr)
                self.assertEqual(self.members(), ["alice", "bob"])
                self.assertEqual(self.rule(), HB_RULE)
                self.assertFalse(any(c.startswith("gpasswd") for c in self.calls()))

    def test_a_run_cut_short_after_the_members_ends_with_the_rule(self):
        self.carol_may_sudo()
        self.db(dict(self.USERS), {"hb-admins": [], "systemd-journal": [], "docker": [], "microk8s": []})
        self.config("admins = []")
        self.ran_sudo(1003, [1003])
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertFalse(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))

    def test_one_taken_out_while_others_stay_and_their_open_sudo_with_every_sudo(self):
        for name in ("sudo.ws", "sudo-rs"):                            # Ubuntu: both beside sudo
            shutil.copy(f"{self.bin}/accounts", f"{self.bin}/{name}")
        self.tool("apply", "--yes")                                    # alice listed, bob not
        self.assertEqual(self.members(), ["alice"])
        self.assertEqual(self.calls()[:7], ["as bob: sudo -K", "as bob: sudo.ws -K", "as bob: sudo-rs -K",
                                            "gpasswd -d bob hb-admins",
                                            "as bob: sudo -K", "as bob: sudo.ws -K", "as bob: sudo-rs -K"])

    def test_an_open_sudo_that_can_t_be_closed_keeps_the_membership(self):
        open(f"{self.d}/sudo-K-fails", "w").close()
        r = self.tool("apply", "--yes")
        self.assertEqual(self.members(), ["alice", "bob"])
        self.assertIn("couldn't close bob's open sudo", r.stdout + r.stderr)
        self.assertIn("bob stays in hb-admins for now", r.stdout + r.stderr)

    def test_the_person_running_it_is_never_taken_out(self):
        r = self.tool("apply", "--yes", env={"SUDO_USER": "bob"})
        self.assertIn("bob", self.members())
        self.assertIn("you (bob) stay in hb-admins: take yourself out from another admin's sudo", r.stdout + r.stderr)
        self.assertIn("you (bob) out of hb-admins (not in harden.admins): not from your own sudo",
                      self.line("admins", env={"SUDO_USER": "bob"}))

    def test_admins_left_out_of_hb_toml_take_nothing_apart(self):
        self.carol_may_sudo()
        self.ran_sudo(1003, [1003])
        self.config("")                                                # [harden] without admins: the default []
        self.assertIn("not managed", self.line("admins"))
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        os.remove(self.toml)                                           # no hb.toml at all
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), ["alice", "bob"])
        self.assertEqual(self.rule(), HB_RULE)

    def test_a_rule_that_isn_t_hbs_shape_or_a_group_granted_elsewhere_is_left_alone(self):
        self.carol_may_sudo()
        self.ran_sudo(1003, [1003])
        self.config("admins = []")
        header = HB_RULE.splitlines()[0] + "\n"
        for rule in (header + "%wheel ALL=(ALL) ALL\n",                 # a distribution's group
                     HB_RULE + "bob ALL=(ALL) NOPASSWD: ALL\n",          # edited
                     header + "%hb-admins ALL=(ALL) ALL\n%hb-admins ALL=(ALL) ALL\n"):
            with self.subTest(rule=rule):
                self.write(f"{self.sudoers_d}/10-hb-admins", rule)
                self.assertIn("not managed", self.line("admins"))
                self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
                self.assertEqual(self.members(), ["alice", "bob"])
        self.write(f"{self.sudoers_d}/10-hb-admins", HB_RULE)
        self.write(f"{self.sudoers_d}/30-also", "%hb-admins ALL=(ALL) /usr/bin/systemctl\n")   # granted elsewhere too
        self.assertIn("FAIL  admins         sudo rules outside hb's grant hb-admins too", self.line("admins"))
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), ["alice", "bob"])

    def test_a_rule_file_with_more_in_it_than_sudo_shows_as_comments_is_left_alone(self):
        self.carol_may_sudo()
        self.ran_sudo(1003, [1003])
        self.config("admins = []")
        for extra in ("#1003 ALL=(ALL) ALL\n", "#includedir /etc/sudoers.local\n"):   # sudo reads both
            with self.subTest(extra=extra):
                self.write(f"{self.sudoers_d}/10-hb-admins", HB_RULE + extra)
                self.assertIn("not managed", self.line("admins"))
                self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
                self.assertEqual(self.members(), ["alice", "bob"])
                self.assertTrue(os.path.exists(f"{self.sudoers_d}/10-hb-admins"))

    def test_a_full_rule_the_caller_can_t_use_doesn_t_count(self):
        # Codex round 3: sudo goes by the last rule that matches, and a key-only account has no
        # password to give: NOPASSWD: ALL listed first, PASSWD: ALL after it, and NOPASSWD only for hb
        self.carol_may_sudo("carol ALL=(ALL) NOPASSWD: ALL\ncarol ALL=(ALL) PASSWD: ALL\n"
                            "carol ALL=(ALL) NOPASSWD: /usr/local/bin/hb harden apply")
        self.ran_sudo(1003, [1003])
        self.config("admins = []")
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertIn("sudo doesn't let you (carol) run everything as root without a password", r.stdout + r.stderr)
        self.assertEqual(self.members(), ["alice", "bob"])
        self.assertFalse(any(c.startswith("gpasswd") for c in self.calls()))
        self.carol_may_sudo("carol ALL=(ALL) PASSWD: ALL\ncarol ALL=(ALL) NOPASSWD: /usr/bin/true\n"   # round 4: a
                            "carol ALL=(ALL) NOPASSWD: /usr/local/bin/hb harden apply")             # harmless one
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})                                  # isn't enough
        self.assertIn("sudo doesn't let you (carol) run everything as root without a password", r.stdout + r.stderr)
        self.assertEqual(self.members(), ["alice", "bob"])
        self.assertEqual(os.listdir(self.d + "/probe"), [])                                         # cleaned up
        self.carol_may_sudo("carol ALL=(ALL) PASSWD: ALL\ncarol ALL=(ALL) NOPASSWD: ALL")   # the last one wins
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), [])

    def test_at_a_terminal_the_caller_shows_their_password(self):
        users = dict(self.USERS)
        users["carol"] = {**users["carol"], "typed": "carols-password"}
        self.db(users, {"hb-admins": ["alice", "bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        self.carol_may_sudo("carol ALL=(ALL) ALL")
        self.ran_sudo(1003, [1003])
        self.config("admins = []")
        out = self.tool_tty("apply", env={"SUDO_USER": "carol"}, script=[
            ("apply admins?", None, "y"), ("[sudo] password for carol:", None, "not-it")])
        self.assertIn("it asked for your password", out)
        self.assertEqual(self.members(), ["alice", "bob"])
        out = self.tool_tty("apply", env={"SUDO_USER": "carol"}, script=[
            ("apply admins?", None, "y"), ("[sudo] password for carol:", None, "carols-password")])
        self.assertEqual(self.members(), [], out)
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})              # nothing asks with --yes
        self.assertEqual(self.members(), [])

    def test_a_probe_that_can_t_run_says_so(self):
        # Codex round 5: Debian's and Ubuntu's /run is noexec; a probe that can't run proves nothing
        self.carol_may_sudo()
        self.ran_sudo(1003, [1003])
        self.config("admins = []")
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"}, noexec=f"{self.d}/probe")
        self.assertIn("doesn't run there (mounted noexec?)", r.stdout + r.stderr)
        self.assertEqual(self.members(), ["alice", "bob"])

    def handover(self, carol_rule):
        self.db(dict(self.USERS), {"hb-admins": ["bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        open(f"{self.d}/enrolled/bob", "w").close()                       # bob has a code; alice, coming, not yet
        self.carol_may_sudo(carol_rule)
        self.ran_sudo(1003, [1003])                                        # carol: never in hb's groups
        return self.tool("apply", "--yes", env={"SUDO_USER": "carol"})

    def test_a_handover_keeps_someone_with_a_code(self):
        # Codex round 5: run by someone allowed only hb harden apply, bob (the one with a code) would
        # leave before alice has one, and nobody could enrol her
        r = self.handover("carol ALL=(ALL) NOPASSWD: /usr/local/bin/hb harden apply")
        self.assertIn("bob stay in hb-admins for now: nobody staying has a code yet (sudo hb totp enrol alice)",
                      r.stdout + r.stderr)
        self.assertEqual(sorted(self.members()), ["alice", "bob"])
        self.assertIn("admins: not applied", r.stdout + r.stderr)          # held, not done
        open(f"{self.d}/enrolled/alice", "w").close()                     # alice enrolled: bob goes
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), ["alice"])

    def test_a_handover_through_a_full_rule_goes_ahead(self):
        self.handover("carol ALL=(ALL) NOPASSWD: ALL")                     # carol gets back in herself
        self.assertEqual(self.members(), ["alice"])

    def test_a_handover_s_fallback_needs_a_rule_for_everything(self):
        # Codex round 6: a wildcard that happens to cover the probe isn't what enrolling someone takes
        self.handover(f"carol ALL=(ALL) NOPASSWD: /usr/local/bin/hb harden apply\ncarol ALL=(ALL) NOPASSWD: {self.d}/probe/*")
        self.assertEqual(sorted(self.members()), ["alice", "bob"])

    def test_the_grant_moves_to_a_new_group_only_with_a_code_there(self):
        # Codex round 6: harden.admin_group changed: everyone in the old group loses the grant at once
        open(f"{self.d}/enrolled/bob", "w").close()                       # the only code, in hb-admins
        self.carol_may_sudo("carol ALL=(ALL) NOPASSWD: /usr/local/bin/hb harden apply")
        self.config('admins = ["alice"]', 'admin_group = "ops"', 'admin_groups = ["systemd-journal"]',
                    'admin_not_in = ["docker", "microk8s"]')
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertIn("hb's grant stays with hb-admins for now: nobody in ops has a code yet", r.stdout + r.stderr)
        with open(f"{self.sudoers_d}/10-hb-admins") as f:
            self.assertIn("%hb-admins ALL=(ALL) ALL", f.read())
        open(f"{self.d}/enrolled/alice", "w").close()                     # alice, in ops, enrolled: it moves
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        with open(f"{self.sudoers_d}/10-hb-admins") as f:
            self.assertIn("%ops ALL=(ALL) ALL", f.read())

    def test_a_move_run_through_the_grant_that_moves_waits(self):
        # Codex round 7: bob's sudo is hb-admins' grant itself, the one moving to ops
        open(f"{self.d}/enrolled/bob", "w").close()
        gid = gid_of("hb-admins")
        self.ran_sudo(1002, [1002, gid])
        self.config('admins = ["alice"]', 'admin_group = "ops"', 'admin_groups = ["systemd-journal"]',
                    'admin_not_in = ["docker", "microk8s"]')
        r = self.tool("apply", "--yes", env={"SUDO_USER": "bob"})
        self.assertIn("hb's grant stays with hb-admins for now", r.stdout + r.stderr)
        self.assertIn("you (bob) are in hb-admins yourself", r.stdout + r.stderr)
        with open(f"{self.sudoers_d}/10-hb-admins") as f:
            self.assertIn("%hb-admins ALL=(ALL) ALL", f.read())

    def test_a_move_from_an_empty_group_still_needs_a_way_in(self):
        # Codex round 8: hb-admins empty; carol, in ops, would meet the code gate there without a code
        self.db(dict(self.USERS), {"hb-admins": [], "ops": ["carol"], "systemd-journal": [], "docker": [], "microk8s": []})
        self.carol_may_sudo("carol ALL=(ALL) ALL")
        self.ran_sudo(1003, [1003, gid_of("ops")])
        self.config('admins = ["alice"]', 'admin_group = "ops"', 'admin_groups = ["systemd-journal"]',
                    'admin_not_in = ["docker", "microk8s"]')
        r = self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertIn("hb's grant stays with hb-admins for now", r.stdout + r.stderr)
        with open(f"{self.sudoers_d}/10-hb-admins") as f:
            self.assertIn("%hb-admins ALL=(ALL) ALL", f.read())

    def test_a_list_that_can_t_be_rewritten_keeps_every_name(self):
        os.makedirs(f"{self.d}/state/harden", exist_ok=True)
        listed = f"{self.d}/state/harden/sudo-to-close"
        with open(listed, "w") as f:
            f.write("dave\nmallory\n")
        real = shutil.which("grep")
        shim = f"{self.bin}/grep"
        with open(shim, "w") as f:                                         # the rewrite's write fails (a full disk)
            f.write(f'#!/bin/sh\ncase "$1" in -vxF) printf mallory; exit 2;; esac\nexec {real} "$@"\n')
        os.chmod(shim, 0o755)
        r = self.tool("apply", "--yes")                                   # bob leaves meanwhile: on it too
        self.assertIn("couldn't update", r.stdout + r.stderr)
        with open(listed) as f:
            self.assertEqual(f.read(), "bob\ndave\nmallory\n")
        os.remove(shim)
        self.tool("apply", "--yes")
        with open(listed) as f:
            self.assertEqual(f.read(), "")

    def test_a_rollback_that_fails_keeps_the_ones_coming_in(self):
        self.db(dict(self.USERS), {"hb-admins": ["bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        open(f"{self.d}/visudo-refuses-files", "w").close()               # the rule step fails after bob is out
        open(f"{self.d}/usermod-fails-for-bob", "w").close()              # and bob can't be put back
        r = self.tool("apply", "--yes")
        self.assertIn("couldn't put bob back in hb-admins", r.stdout + r.stderr)
        self.assertEqual(self.members(), ["alice"])                        # alice holds the grant
        self.assertIn("nobody in hb-admins can sudo yet (no code enrolled)", r.stdout + r.stderr)   # but no code yet

    def test_no_removal_without_the_retry_written_down_first(self):
        os.makedirs(f"{self.d}/state/harden/sudo-to-close.new")            # can't be written
        r = self.tool("apply", "--yes")
        self.assertIn("couldn't write down", r.stdout + r.stderr)
        self.assertIn("bob", self.members())
        self.assertFalse(any(c.startswith("gpasswd") for c in self.calls()))

    def test_a_handover_that_fails_later_puts_the_one_leaving_back(self):
        self.db(dict(self.USERS), {"hb-admins": ["bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        open(f"{self.d}/visudo-refuses-files", "w").close()               # the rule step fails after bob is out
        self.tool("apply", "--yes")
        self.assertEqual(self.members(), ["bob"])                          # back; alice's joining undone

    def test_a_primary_group_member_stops_the_teardown_before_anything(self):
        self.carol_may_sudo()
        self.ran_sudo(1003, [1003])
        users = dict(self.USERS)
        users["bob"] = {**users["bob"], "primary": "hb-admins"}
        self.db(users, {"hb-admins": ["alice"], "systemd-journal": [], "docker": [], "microk8s": []})
        self.config("admins = []")
        self.assertIn("bob has hb-admins as their primary group", self.line("admins"))
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), ["alice"])
        self.assertEqual(self.calls(), [])

    def test_a_close_that_fails_after_leaving_is_remembered_and_retried(self):
        open(f"{self.d}/K-fails-outside", "w").close()                 # bob's second sudo -K fails
        r = self.tool("apply", "--yes")
        self.assertEqual(self.members(), ["alice"], r.stdout + r.stderr)
        self.assertIn("bob left hb-admins, but their open sudo is still to close", self.line("admins"))
        os.remove(f"{self.d}/K-fails-outside")
        self.tool("apply", "--yes")
        self.assertEqual(self.calls()[-1], "as bob: sudo -K")
        self.assertNotIn("still to close", self.line("admins"))

    def test_an_admin_coming_in_stays_when_one_leaving_can_t_be_taken_out(self):
        self.db(dict(self.USERS), {"hb-admins": ["bob"], "systemd-journal": [], "docker": [], "microk8s": []})
        open(f"{self.d}/sudo-K-fails", "w").close()                    # bob's open sudo can't be closed
        self.tool("apply", "--yes")                                    # alice listed: in; bob: stays for now
        self.assertEqual(sorted(self.members()), ["alice", "bob"])

    def test_a_group_hb_doesn_t_grant_is_left_alone(self):
        self.write(f"{self.sudoers_d}/10-hb-admins", "%hb-admins ALL=(ALL) ALL\n")   # someone's own, not hb's
        self.config("admins = []")
        self.ran_sudo(1003, [1003])
        self.assertIn("not managed", self.line("admins"))
        self.assertIn("not needed", self.line("admin_sessions"))
        self.tool("apply", "--yes", env={"SUDO_USER": "carol"})
        self.assertEqual(self.members(), ["alice", "bob"])
        self.assertEqual(self.calls(), [])

    def sessions_setup(self):
        """alice listed and settled; dave, never listed now, has a session and a service from before;
        alice's own session carries the group too (she's in it)."""
        self.tool("apply", "--yes")
        open(f"{self.d}/enrolled/alice", "w").close()
        gid = gid_of("hb-admins")
        self.process(700, 1004, [1004, 1004, gid], "/user.slice/user-1004.slice/session-7.scope")
        self.process(701, 1004, [1004, 1004, gid], "/user.slice/user-1004.slice/session-7.scope")
        self.process(702, 1004, [1004, 1004, gid], "/system.slice/dave-app.service")
        self.process(703, 1001, [1001, 1001, gid], "/user.slice/user-1001.slice/session-9.scope")
        self.process(704, 1004, [1004, 1004], "/user.slice/user-1004.slice/session-8.scope")   # a new login of his
        self.process(705, 1004, [1004, 1004, gid], "/")                     # in no session or unit (a container's)
        self.process(706, 1004, [1004, 1004, gid], "/")                     # another one: each is named
        self.process(707, 1004, [1004, 1004, gid], "/user.slice/user-1001.slice/session-9.scope")   # in alice's
        self.write(f"{self.d}/sessions.json", json.dumps({"7": "1004", "8": "1004", "9": "1001"}))

    def test_old_sessions_are_listed(self):
        self.sessions_setup()
        line = self.line("admin_sessions")
        self.assertTrue(line.startswith("todo  admin_sessions dave, out of hb-admins, can still sudo from what was open "
                                        "before: "), line)
        self.assertIn("session 7 (since Thu 2026-12-10 09:00:00 UTC, from 203.0.113.7)", line)
        self.assertIn("dave-app.service", line)
        self.assertIn("process 705, in no session or unit", line)
        self.assertIn("process 706, in no session or unit", line)
        self.assertIn("a process in session 9, which is alice's", line)
        self.assertNotIn("alice, out of", line)                       # a member: her own session isn't listed
        self.assertNotIn("session 8", line)
        self.assertEqual(self.tool("check").stdout.strip(), "warn: pending admin_sessions")
        with open(f"{self.d}/calls.log") as f:
            before = f.read().count("loginctl")
        self.tool("check")
        with open(f"{self.d}/calls.log") as f:
            self.assertEqual(f.read().count("loginctl"), before)       # check looks nothing up

    def test_sudo_rs_alone_has_no_old_sessions_to_end(self):
        self.sessions_setup()
        open(f"{self.d}/sudo-rs", "w").close()
        self.assertIn("not needed (sudo-rs looks groups up at each sudo)", self.line("admin_sessions"))

    def test_sessions_end_only_on_a_yes_typed_at_a_terminal(self):
        self.sessions_setup()
        r = self.tool("apply", "--yes")                                # --yes never answers it
        self.assertIn("only when someone says so at a terminal", r.stdout + r.stderr)
        out = self.tool_tty("apply", "--yes", timeout=20)              # --yes at a terminal: still not asked
        self.assertIn("only when someone says so at a terminal", out)
        r = self.tool("apply")                                         # no terminal at all
        self.assertFalse(any(c.startswith("loginctl") for c in self.calls()))
        out = self.tool_tty("apply", script=[("apply admin_sessions?", None, "y"),
                                             ("end dave's 1 session(s) opened while dave was in hb-admins?", None, "n")])
        self.assertIn("dave's sessions stay", out)
        self.assertFalse(any(c.startswith("loginctl") for c in self.calls()))
        out = self.tool_tty("apply", script=[("apply admin_sessions?", None, "y"),
                                             ("end dave's 1 session(s)", None, "y")])
        self.assertIn("loginctl terminate-session 7", self.calls())
        self.assertNotIn("loginctl terminate-session 9", self.calls())  # alice's, with dave's process in it
        self.assertIn("session 9 isn't dave's: end dave's processes in it yourself (sudo kill 707)", out)
        self.assertIn("ended dave's session 7", out)
        self.assertIn("dave-app.service runs with hb-admins's group as dave: restart it yourself", out)
        self.assertFalse(any(c.startswith("systemctl") for c in self.calls()))      # services: named only

    def test_a_session_that_changed_meanwhile_is_left_alone(self):
        self.sessions_setup()

        def gone():                                                    # dave logged out of it meanwhile
            for pid in (700, 701):
                shutil.rmtree(f"{self.d}/proc/{pid}")
        out = self.tool_tty("apply", script=[("apply admin_sessions?", None, "y"),
                                             ("end dave's 1 session(s)", gone, "y")])
        self.assertIn("nothing in session 7 has hb-admins's group any more: left alone", out)
        self.assertFalse(any(c.startswith("loginctl terminate") for c in self.calls()))

    def test_a_scan_that_fails_is_a_failure_not_a_clean_bill(self):
        self.sessions_setup()
        r = self.tool("status", env={"HB_PROC": f"{self.d}/no-such-proc"})
        line = next(l for l in r.stdout.splitlines() if l.split()[1:2] == ["admin_sessions"])
        self.assertTrue(line.startswith("FAIL"), line)
        self.assertIn("the scan of", line)

    def test_someone_put_back_meanwhile_keeps_their_sessions(self):
        self.sessions_setup()

        def readd():
            db = self.read_db()
            db["groups"]["hb-admins"].append("dave")
            self.db(db["users"], db["groups"])
        out = self.tool_tty("apply", script=[("apply admin_sessions?", None, "y"),
                                             ("end dave's 1 session(s)", readd, "y")])
        self.assertIn("dave is in hb-admins again: their sessions stay", out)
        self.assertFalse(any(c.startswith("loginctl") for c in self.calls()))

    def tool_tty(self, *args, script=(), env=None, timeout=60):
        """hb-harden with a terminal of its own: for each (prompt, then, answer) in script, wait for
        the prompt, call then, and type the answer. Returns what it printed."""
        master, slave = os.openpty()

        def own_terminal():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        envs = {**os.environ, "HB_CONFIG": self.toml, "HB_HOST_FILE": self.toml, "HB_STATE": f"{self.d}/state",
                "HB_SUDOERS": f"{self.d}/sudoers", "HB_SUDOERS_DIR": self.sudoers_d, "HB_PAM_SUDO": self.pam,
                "HB_PAM_SUDO_I": self.pam_i, "HB_TOTP": self.totp, "HB_PROC": f"{self.d}/proc", "HB_PROBE_DIR": f"{self.d}/probe",
                "HB_ROOT_ONLY_TOP": self.d, "HB_HOME_BASE": f"{self.d}/home",
                "PATH": self.bin + os.pathsep + os.environ["PATH"], **(env or {})}
        p = subprocess.Popen(["unshare", "-r", os.path.join(REPO, "tools", "hb-harden"), *args], env=envs,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             preexec_fn=own_terminal, pass_fds=(slave,))
        os.close(slave)
        seen, watch = b"", [master]
        try:
            for prompt, then, answer in script:
                deadline = time.monotonic() + 30
                # read -p writes its prompt to stderr; sudo writes its own to the terminal
                while prompt.encode() not in seen:
                    ready, _, _ = select.select([p.stdout] + watch, [], [], max(0.0, deadline - time.monotonic()))
                    if not ready:
                        self.fail(f"no prompt {prompt!r} in {seen.decode(errors='replace')!r}")
                    for fd in ready:
                        if fd is master:
                            try:
                                seen += os.read(master, 4096)
                            except OSError:                     # the terminal's last process is gone
                                watch.clear()
                            continue
                        chunk = os.read(p.stdout.fileno(), 4096)
                        if not chunk:
                            self.fail(f"ended before {prompt!r}: {seen.decode(errors='replace')!r}")
                        seen += chunk
                seen = seen.replace(prompt.encode(), b"<asked>", 1)
                if then:
                    then()
                os.write(master, answer.encode() + b"\n")
            rest, _ = p.communicate(timeout=timeout)
        finally:
            os.close(master)
            if p.poll() is None:
                p.kill()
        return (seen + rest).decode(errors="replace")

if __name__ == "__main__":
    unittest.main()
