"""Phase 6: hb-upgrade's night (commands faked), the busy.d checks on fake inputs, the digest and its banner line."""
import contextlib
import copy
import datetime
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import REPO, load_tool, temp_state  # noqa: E402

up = load_tool("upgrade")
digest = load_tool("digest")
status = load_tool("status")
BUSY = os.path.join(REPO, "busy.d")
NIGHT = datetime.datetime.combine(datetime.date.today(), datetime.time(5, 0))   # inside the 07:00 window

SNAP_LIST = """Name      Version   Rev    Tracking       Publisher    Notes
core22    20260824  2955   latest/stable  canonical**  base
microk8s  v1.35.6   9072   1.35/stable    canonical**  classic,held
snapd     2.77.1    28254  latest/stable  canonical**  snapd
"""


def cfg(**over):
    u = copy.deepcopy(up.config.DEFAULTS["upgrade"])
    u.update({"enabled": True, "snaps": ["microk8s", "snapd"], "snapshot_days": 3}, **over)
    return {"upgrade": u, "snapshot": {"dir": tempfile.mkdtemp(), "keep_days": 14}, "digest": {"reminders": []},
            "busy": copy.deepcopy(up.config.DEFAULTS["busy"])}


class Fake:
    """Answers util.run for the commands a night uses, and records them."""

    def __init__(self):
        self.calls, self.restart = [], 1        # dnf needs-restarting -r: 1 = reboot needed
        self.dnf_rc, self.kernel, self.grubby_fails, self.grubby_out = 0, os.uname().release, False, None
        self.rpm = ["bash.x86_64 5.2-1", "kernel-core.x86_64 7.2.13-200"]
        self.rpm_after = ["bash.x86_64 5.2-2", "kernel-core.x86_64 7.2.14-200"]
        self.release, self.newest, self.repoquery_rc = "2023.12.20261102", "2023.12.20261116", 0
        self.active, self.tests, self.kw, self.check_rc = set(), {}, [], 0
        self.installed_names, self.extra_rc = {"snapd", "snap-confine"}, 0
        self.pgrep = None                                   # the package tool running, if one
        self.reboot_rc = 0

    def __call__(self, *cmd, **kw):
        self.calls.append(cmd)
        self.kw.append((cmd, kw))
        if cmd == ("systemctl", "reboot"):
            return self.reboot_rc, "", "Failed to reboot: Access denied" if self.reboot_rc else ""
        if cmd[:2] == ("pgrep", "-x"):
            return (0, "4242\n", "") if cmd[2] == self.pgrep else (1, "", "")
        if cmd[:4] == ("rpm", "-q", "--qf", "%{NAME}\n"):             # which of these are installed
            return 0, "".join(n + "\n" for n in cmd[4:] if n in self.installed_names), ""
        if cmd[:3] == ("dnf", "upgrade", "--refresh") and any(a.startswith("--enablerepo=copr") for a in cmd):
            return self.extra_rc, "", "Error: Failed to download metadata for repo 'copr:example:al2023'" if self.extra_rc else ""
        if cmd[:2] == ("rpm", "-q") and cmd[-1] == "system-release":
            return 0, self.release + "\n", ""
        if cmd[:2] == ("dnf", "repoquery"):                     # dnf 4 prints its own newline after --qf
            return self.repoquery_rc, f"{self.newest}\n\n" if self.repoquery_rc == 0 else "", \
                "Error: Failed to download metadata" if self.repoquery_rc else ""
        if cmd == ("dnf", "check"):
            return self.check_rc, "glibc-2.34-1.x86_64 is a duplicate with glibc-2.34-2.x86_64\n" if self.check_rc else "", ""
        if cmd[:3] == ("systemctl", "is-active", "--quiet"):
            return (0 if cmd[3] in self.active else 3), "", ""
        if cmd and cmd[0] in self.tests:                         # an upgrade.after test, e.g. sshd -t
            return self.tests[cmd[0]], "", "error in /etc/ssh/sshd_config line 9" if self.tests[cmd[0]] else ""
        if cmd == ("grubby", "--default-kernel"):           # the kernel the next boot starts
            if self.grubby_out is not None:
                return 0, self.grubby_out, ""
            return (1, "", "grubby: error") if self.grubby_fails else (0, f"/boot/vmlinuz-{self.kernel}\n", "")
        if cmd[:2] == ("rpm", "-qa") and cmd[-1] == "kernel*":   # a newer kernel line, installed beside the default
            return 0, f"1761000000 kernel-core {self.kernel}\n1762000000 kernel6.12 6.12.40-1.amzn2023.x86_64\n", ""
        if cmd[:2] == ("rpm", "-qa"):
            return 0, "\n".join(self.rpm) + "\n", ""
        if cmd[:3] == ("dnf", "upgrade", "--refresh"):
            if self.dnf_rc == 0:
                self.rpm = self.rpm_after
            return self.dnf_rc, "", "Error: cannot download repomd.xml" if self.dnf_rc else ""
        if cmd[:2] == ("dnf", "needs-restarting"):
            return self.restart, "Reboot is required to fully utilize these updates.\n" if self.restart else "", ""
        if cmd[:2] == ("snap", "list"):
            return 0, SNAP_LIST, ""
        return 0, "", ""

    def did(self, *prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)


class UpgradeTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.fake, self.busy, self.notes, self.booted = Fake(), [], [], 0     # booted long before any wait
        self.boot = "boot-1"
        for name, val in (("run", self.fake), ("busy", lambda skip=(): list(self.busy)), ("busy_by", lambda skip=(): [{"check": "x", "why": w} for w in self.busy]), ("ask", lambda q: False),
                          ("notify", lambda *a: self.notes.append(a)), ("boot_time", lambda: self.booted),
                          ("boot_id", lambda: self.boot)):
            self.addCleanup(setattr, up.util, name, getattr(up.util, name))
            setattr(up.util, name, val)
        self.addCleanup(setattr, up.agents, "sessions", up.agents.sessions)      # a box without coding agents
        up.agents.sessions = lambda uids=None, notice=None: []
        self.links = tempfile.mkdtemp()                       # where systemctl enable puts the timer's link
        self.addCleanup(shutil.rmtree, self.links, True)
        self.addCleanup(setattr, up, "TIMER_LINK", up.TIMER_LINK)
        up.TIMER_LINK = os.path.join(self.links, "hb-upgrade.timer")
        self.addCleanup(setattr, up.distro, "family", up.distro.family)   # dnf's night, in any container
        up.distro.family = lambda: up.distro.REDHAT

    def enabled(self, days_ago):
        os.symlink("/etc/systemd/system/hb-upgrade.timer", up.TIMER_LINK)
        t = time.time() - days_ago * 86400
        os.utime(up.TIMER_LINK, (t, t), follow_symlinks=False)

    def test_a_new_box_waits_for_its_first_night_quietly(self):
        # 4 Dec: a box set up that morning warned "no upgrade in 2 days" before its first night
        c = cfg(start="01:45", snaps=[])                    # no snap hold to speak first
        self.assertEqual(up.verdict(c), (1, "warn: no upgrade yet, and hb-upgrade.timer isn't enabled (sudo hb install apply)"))
        self.enabled(days_ago=0.2)
        rc, line = up.verdict(c)
        self.assertEqual(rc, 0, line)
        self.assertTrue(line.startswith("ok: no upgrade yet; the first is due at 01:45 (hb-upgrade.timer enabled "), line)
        os.unlink(up.TIMER_LINK)
        self.enabled(days_ago=3)                              # three nights and still nothing
        rc, line = up.verdict(c)
        self.assertEqual(rc, 1)
        self.assertIn("no upgrade yet, though hb-upgrade.timer was enabled", line)
        up.save_state({"dnf": {"at": int(time.time()) - 5 * 86400, "rc": 0}})
        self.assertEqual(up.verdict(c)[1], (f"warn: no upgrade since "
                         f"{datetime.datetime.fromtimestamp(time.time() - 5 * 86400):%d %b}: is hb-upgrade.timer running?"))

    def test_snap_holds(self):
        rc, line = up.chk_snaps(cfg())
        self.assertEqual(rc, 1)
        self.assertIn("snapd", line)
        self.assertNotIn("microk8s", line)                     # already held
        self.assertEqual(up.chk_snaps(cfg(snaps=["microk8s"]))[0], 0)
        self.assertEqual(up.chk_snaps(cfg(snaps=["lxd"]))[0], 2)

    def test_with_upgrade_off_only_the_hold_is_managed(self):
        # a box that updates some other way still wants microk8s held, refreshed when someone chooses
        off = cfg(enabled=False, snaps=["microk8s", "snapd"])
        self.assertEqual(up.verdict(off), (1, "warn: snaps: will hold auto-refresh for snapd "
                                              "(you refresh them when you choose instead)"))
        self.assertEqual(up.do_plan(off, apply=True, yes=True), 1)    # the fake snap list doesn't change
        self.assertTrue(self.fake.did("snap", "refresh", "--hold", "microk8s", "snapd"))
        self.assertEqual(up.verdict(cfg(enabled=False, snaps=["microk8s"])),
                         (0, "ok: snaps: microk8s held; nothing refreshes them until you do (sudo snap refresh NAME)"))
        self.assertEqual(up.verdict(cfg(enabled=False, snaps=[])), (0, "ok: not managed"))
        old = (up.os.geteuid, up.config.load)
        self.addCleanup(lambda: (setattr(up.os, "geteuid", old[0]), setattr(up.config, "load", old[1])))
        up.os.geteuid, up.config.load = (lambda: 0), (lambda: off)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(up.main(["hb-upgrade", "run"]), 0)
        self.assertEqual(out.getvalue(), "not managed (upgrade.enabled is false); only the snap hold is\n")
        self.assertFalse(self.fake.did("dnf", "upgrade", "--refresh", "-y"))

    def test_reboot_reason(self):
        why, unknown = up.reboot_reason()
        self.assertIn("Reboot is required", why)
        self.assertIsNone(unknown)
        self.fake.restart = 0
        self.assertEqual(up.reboot_reason(), (None, None))
        self.fake.kernel = "9.9.9-1.fc44.x86_64"               # the next boot starts another kernel
        self.assertIn("9.9.9", up.reboot_reason()[0])
        self.fake.restart = 2                                  # dnf itself failed: the kernel comparison decides
        self.assertIn("9.9.9", up.reboot_reason()[0])

    def test_a_kernel_installed_beside_the_boot_default_is_no_reason_to_reboot(self):
        # AL2023: kernel6.12 installed after the running 6.1, but grubby still boots the running one.
        # Rebooting for it would boot the same kernel again, every night.
        self.fake.restart = 0
        self.assertEqual(up.reboot_reason(), (None, None))
        self.assertEqual(up.do_run(cfg(snaps=["microk8s"]), now=NIGHT), 0)
        self.assertFalse(self.fake.did("systemctl", "reboot"))

    def test_grubby_without_a_kernel_in_its_answer_is_unknown(self):
        self.fake.restart, self.fake.grubby_out = 0, "/boot\n"   # what grubby prints without root, exit 0
        self.assertEqual(up.reboot_reason(), (None, "grubby --default-kernel: no kernel in its answer"))

    def test_a_reboot_check_that_cant_answer_says_so(self):
        for rc, text in ((2, "exit 2"), (127, "not installed"), (124, "timed out")):
            self.fake.restart = rc
            self.assertEqual(up.reboot_reason(), (None, f"dnf needs-restarting -r: {text}"))
        self.fake.restart, self.fake.grubby_fails = 0, True    # dnf says no, but the boot kernel is unknown
        self.assertEqual(up.reboot_reason(), (None, "grubby --default-kernel: exit 1"))
        self.fake.grubby_fails = False
        c = cfg(snaps=["microk8s"])                            # held already, so only the reboot speaks
        self.fake.restart = 127
        self.assertEqual(up.do_run(c, now=NIGHT), 0)           # no reboot: nothing says one is needed
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        rc, line = up.verdict(c)
        self.assertEqual(rc, 1)
        self.assertIn("can't tell whether a reboot is needed: dnf needs-restarting -r: not installed", line)
        self.fake.restart = 0                                  # the next night it answers: ok again
        up.save_state({**up.load_state(), "night": "earlier"})
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.verdict(c)[0], 0)

    def test_window(self):
        self.assertTrue(up.in_window(cfg(), datetime.datetime(2026, 11, 2, 4, 30)))
        self.assertFalse(up.in_window(cfg(), datetime.datetime(2026, 11, 2, 7, 0)))
        self.assertFalse(up.in_window(cfg(), datetime.datetime(2026, 11, 2, 4, 29)))
        early = cfg(start="01:45", window_end="03:45")
        self.assertTrue(up.in_window(early, datetime.datetime(2026, 11, 2, 1, 45)))
        self.assertTrue(up.in_window(early, datetime.datetime(2026, 11, 2, 3, 44)))
        self.assertFalse(up.in_window(early, datetime.datetime(2026, 11, 2, 4, 30)))
        self.assertFalse(up.in_window(early, datetime.datetime(2026, 11, 2, 1, 30)))
        self.assertEqual(up.do_run(early, now=NIGHT), 0)                 # 05:00: outside, nothing done
        self.assertFalse(self.fake.did("dnf", "upgrade"))

    def test_a_night_that_runs_past_the_window_disrupts_nothing(self):
        c = cfg(snaps=["microk8s"])
        answers = iter([True, True, False, False])           # in at the start and before dnf; dnf ends after window_end
        self.addCleanup(setattr, up, "in_window", up.in_window)
        up.in_window = lambda cfg, now=None: next(answers)
        self.assertEqual(up.do_run(c), 0)
        st = up.load_state()
        self.assertTrue(self.fake.did("dnf", "upgrade"))
        self.assertFalse(self.fake.did("snap", "refresh"))
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertEqual((st["snaps_busy"], st["reboot"]["busy"]), ("the window ended at 07:00",) * 2)

    def test_the_window_is_asked_again_right_before_dnf_and_the_reboot(self):
        self.addCleanup(setattr, up, "in_window", up.in_window)
        answers = iter([True, False])                       # the snapshot took the rest of the window
        up.in_window = lambda cfg, now=None: next(answers)
        self.assertEqual(up.do_run(cfg()), 0)
        self.assertFalse(self.fake.did("dnf", "upgrade"))
        up.save_state({})
        answers = iter([True, True, True, False])           # in at the start, snaps, reboot gate; out by the end
        up.in_window = lambda cfg, now=None: next(answers)
        self.assertEqual(up.do_run(cfg()), 0)
        self.assertTrue(self.fake.did("dnf", "upgrade"))
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertEqual(up.load_state()["reboot"]["busy"], "the window ended at 07:00")

    def test_the_reboot_asks_the_window_after_its_notice(self):
        self.addCleanup(setattr, up, "in_window", up.in_window)
        answers = iter([True, True, True, False])           # start, dnf, the reboot gate; out after the notice
        up.in_window = lambda cfg, now=None: next(answers)
        self.assertEqual(up.do_run(cfg()), 0)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        r = up.load_state()["reboot"]
        self.assertEqual(r["busy"], "the window ended at 07:00")
        self.assertNotIn("rebooted_at", r)

    def test_window_settings(self):
        self.assertIsNone(up.settings_problem(cfg(start="1:45", window_end="03:45")))
        self.assertIn("must come before", up.settings_problem(cfg(start="03:45", window_end="01:45")))
        self.assertIn("must come before", up.settings_problem(cfg(start="23:00", window_end="01:00")))
        self.assertIn("upgrade.start '25:00': HH:MM", up.settings_problem(cfg(start="25:00")))

    def test_busy_night_then_idle(self):
        c = cfg()
        self.busy = ["tmux session web runs claude"]
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        st = up.load_state()
        self.assertEqual(st["dnf"]["changed"], ["bash.x86_64", "kernel-core.x86_64"])
        self.assertEqual(st["reboot"]["busy"], "tmux session web runs claude")
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertFalse(self.fake.did("snap", "refresh", "microk8s"))    # a microk8s refresh waits too
        self.assertTrue(self.fake.did(up.util.HB, "snapshot", "create", "upgrade"))
        dnf_runs = sum(1 for c_ in self.fake.calls if c_[:2] == ("dnf", "upgrade"))
        self.busy = []                                                  # 30 minutes later: idle
        up.do_run(c, now=NIGHT)
        self.assertEqual(sum(1 for c_ in self.fake.calls if c_[:2] == ("dnf", "upgrade")), dnf_runs)  # once a night
        self.assertTrue(self.fake.did("snap", "refresh", "microk8s", "snapd"))
        self.assertTrue(self.fake.did("systemctl", "reboot"))
        st = up.load_state()
        self.assertIn("rebooted_at", st["reboot"])
        self.assertEqual((st["reboot"]["night"], st["reboot"]["from_boot"]), (st["night"], up.util.boot_id()))  # digest
        self.assertNotIn("failed", st["reboot"])
        # Codex review 10 Dec: a systemctl reboot that failed is marked, and the next attempt clears it
        self.fake.reboot_rc = 1
        self.assertEqual(up.reboot(st, "kernel 9.9.9 is set to boot"), 1)
        self.assertTrue(up.load_state()["reboot"]["failed"])
        self.fake.reboot_rc = 0
        self.assertEqual(up.reboot(up.load_state(), "kernel 9.9.9 is set to boot"), 0)
        self.assertNotIn("failed", up.load_state()["reboot"])

    def test_no_reboot_needed(self):
        self.fake.restart, self.fake.kernel = 0, os.uname().release
        self.assertEqual(up.do_run(cfg(), now=NIGHT), 0)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertTrue(up.verdict(cfg(snaps=["microk8s"]))[1].startswith("ok: "))

    def test_forced_after_days(self):
        self.busy = ["load 3.1"]
        up.save_state({"night": datetime.date.today().isoformat(), "dnf": {"at": int(time.time()), "rc": 0},
                       "snaps": {"at": 1, "rc": 0}, "reboot": {"needed_since": int(time.time()) - 9 * 86400}})
        self.assertEqual(up.verdict(cfg(snaps=["microk8s"]))[0], 1)                      # waiting more than 7 days: shown
        up.do_run(cfg(force_after_days=0), now=NIGHT)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        up.do_run(cfg(force_after_days=8), now=NIGHT)
        self.assertTrue(self.fake.did("systemctl", "reboot"))
        self.assertTrue(any(n[1] == "upgrade.reboot" and n[0] == "warn" for n in self.notes))

    def test_dnf_failure(self):
        self.fake.dnf_rc, self.fake.restart = 1, 0
        self.assertEqual(up.do_run(cfg(), now=NIGHT), 2)
        self.assertEqual(self.notes[0][:2], ("warn", "upgrade.dnf"))
        self.assertEqual(up.verdict(cfg(snaps=["microk8s"]))[0], 2)

    def test_no_reboot_while_a_package_tool_runs_forced_or_not(self):
        self.fake.pgrep = "rpm"                              # someone's rpm -i, at 05:00
        up.save_state({"night": datetime.date.today().isoformat(), "dnf": {"at": int(time.time()), "rc": 0},
                       "snaps": {"at": 1, "rc": 0}, "reboot": {"needed_since": int(time.time()) - 9 * 86400}})
        self.assertEqual(up.do_run(cfg(force_after_days=8), now=NIGHT), 0)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertEqual(up.load_state()["reboot"]["busy"], "rpm is running")
        self.fake.pgrep = None
        up.do_run(cfg(force_after_days=8), now=NIGHT)
        self.assertTrue(self.fake.did("systemctl", "reboot"))

    def test_outside_the_window_does_nothing(self):
        c = cfg(window_end="04:45")                         # 05:00 is after it
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        self.assertEqual(self.fake.calls, [])

    def test_old_upgrade_snapshots_go(self):
        c = cfg()
        old = (datetime.datetime.now() - datetime.timedelta(days=5)).strftime("%Y%m%d-%H%M")
        new = datetime.datetime.now().strftime("%Y%m%d-%H%M")
        for n in (f"upgrade-{old}", f"upgrade-{new}", f"phase1-{old}"):
            os.mkdir(os.path.join(c["snapshot"]["dir"], n))
        up.snapshot(c)
        deleted = [x[3] for x in self.fake.calls if x[:3] == ("btrfs", "subvolume", "delete")]
        self.assertEqual([os.path.basename(p) for p in deleted], [f"upgrade-{old}"])

    def test_zero_days_means_no_snapshot_and_none_left(self):
        c = cfg(snapshot_days=0)
        old = (datetime.datetime.now() - datetime.timedelta(days=5)).strftime("%Y%m%d-%H%M")
        new = datetime.datetime.now().strftime("%Y%m%d-%H%M")
        for n in (f"upgrade-{old}", f"upgrade-{new}", f"phase1-{old}"):
            os.mkdir(os.path.join(c["snapshot"]["dir"], n))
        up.snapshot(c)
        self.assertFalse(any("create" in x for x in self.fake.calls), self.fake.calls)
        deleted = sorted(os.path.basename(x[3]) for x in self.fake.calls if x[:3] == ("btrfs", "subvolume", "delete"))
        self.assertEqual(deleted, sorted([f"upgrade-{old}", f"upgrade-{new}"]))   # hb snapshot's own stay

    def test_hold(self):
        self.assertEqual(up.do_hold("2h"), 0)
        r = subprocess.run([os.path.join(BUSY, "hold")], env={**os.environ, "HB_STATE": up.util.STATE},
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("hold until", r.stdout)
        self.assertEqual(up.do_hold("9d"), 2)
        up.do_hold("off")
        r = subprocess.run([os.path.join(BUSY, "hold")], env={**os.environ, "HB_STATE": up.util.STATE})
        self.assertEqual(r.returncode, 0)


APT_CONFIG = """APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
"""
# what dpkg --audit printed (exit 0) for a package whose postinst failed, in the Ubuntu 26.04 container
AUDIT = """The following packages are only half configured, probably due to problems
configuring them the first time.  The configuration should be retried using
dpkg --configure <package> or the configure menu option in dselect:
 php8.5-fpm           server-side, HTML-embedded scripting language (FPM-CGI binary)

"""


class DebFake:
    """Answers util.run on a Debian or Ubuntu box: unattended-upgrades installs on apt's timer; hb
    looks, and reboots."""

    def __init__(self):
        self.calls = []
        # dpkg-query's ${db:Status-Abbrev}: rc is removed with its settings kept, so not installed
        self.deb = ["ii bash:amd64 5.3-2ubuntu1", "ii libc6:amd64 2.43-2ubuntu2.6", "rc openssh-server:amd64 1:10.2p1-2"]
        self.uu_installed, self.aptconf, self.timers = True, APT_CONFIG, "enabled\nenabled\n"
        self.ran, self.state, self.audit, self.pgrep = 0, "inactive", "", None
        self.calendar, self.delay = "*-*-* 06:00:00", "1h"                # apt's own, until a reload reads hb's
        self.next = int(time.time()) + 3600
        self.bus = None                    # how D-Bus answers: None, fails, garbage, wrong-type, no-number, infinity
        self.cleared = False                                                # a file after hb's: #clear the list

    def reload(self):
        """systemctl daemon-reload: hb's drop-in for apt's daily upgrade, read as systemd would."""
        try:
            with open(up.UU_DROPIN) as f:
                text = f.read()
        except FileNotFoundError:
            self.calendar, self.delay = "*-*-* 06:00:00", "1h"
            return
        self.calendar = re.findall(r"^OnCalendar=(.+)$", text, re.M)[-1]
        self.delay = "0" if "RandomizedDelaySec=0" in text else "1h"

    def __call__(self, *cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ("pgrep", "-x"):                      # unattended-upgrade-shutdown, always there
            return (0, "4242\n", "") if cmd[2] in (self.pgrep, "unattended-upgr") else (1, "", "")
        if cmd[:2] == ("pgrep", "-f"):                      # unattended-upgrade itself, by its command line
            return (0, "4343\n", "") if self.pgrep == "unattended-upgrade" and "unattended-upgrade" in cmd[2] else (1, "", "")
        if cmd[:4] == ("dpkg-query", "-W", "-f", "${Status}"):
            return (0, "install ok installed", "") if self.uu_installed else \
                (1, "", "dpkg-query: no packages found matching unattended-upgrades")
        if cmd[:3] == ("dpkg-query", "-W", "-f"):
            return 0, "\n".join(self.deb) + "\n", ""
        if cmd == ("apt-config", "dump"):                   # hb's file of bug fixes, read as apt would
            try:
                with open(up.UU_FIXES) as f:
                    extra = "".join(ln for ln in f.read().splitlines(True) if not ln.startswith("//"))
            except FileNotFoundError:
                extra = ""
            return 0, self.aptconf + ("" if self.cleared else extra), ""
        if cmd[:2] == ("systemctl", "is-enabled"):
            return (0 if self.timers == "enabled\nenabled\n" else 1), self.timers, ""
        if cmd == ("systemctl", "daemon-reload"):
            self.reload()
            return 0, "", ""
        if cmd == ("systemctl", "show", up.UU_TIMER, "-P", "TimersCalendar"):
            return 0, f"{{ OnCalendar={self.calendar} ; next_elapse=Tue 2026-12-08 03:45:00 CET }}\n", ""
        if cmd == ("systemctl", "show", up.UU_TIMER, "-P", "RandomizedDelayUSec"):
            return 0, self.delay + "\n", ""
        if cmd[:3] == ("systemctl", "show", up.UU_TIMER):    # a timer's time as systemd before 258 shows it,
            return 0, "Thu 2026-12-10 06:12:34 CET\n", ""      # whatever --timestamp= says
        if cmd[:4] == ("busctl", "--json=short", "get-property", "org.freedesktop.systemd1"):
            return self.busctl(*cmd[4:])
        if cmd[:3] == ("systemctl", "show", up.UU_SERVICE):
            return 0, self.state + "\n", ""
        if cmd == ("dpkg", "--audit"):
            return 0, self.audit, ""
        if cmd[:2] == ("snap", "list"):
            return 0, SNAP_LIST, ""
        return 0, "", ""

    def did(self, *prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)

    def busctl(self, path, interface, prop):
        """busctl --json=short get-property: apt's timer, in microseconds; other units have no Timer."""
        if (path, interface) != ("/org/freedesktop/systemd1/unit/apt_2ddaily_2dupgrade_2etimer",
                                 "org.freedesktop.systemd1.Timer"):
            return 1, "", f"Failed to get property {prop} on interface {interface}: Unknown interface\n"
        usec = {"LastTriggerUSec": self.ran * 1_000_000 + 518_610 if self.ran else 0,
                "NextElapseUSecRealtime": self.next * 1_000_000 + 518_610 if self.next else 0}.get(prop)
        if usec is None or self.bus == "fails":
            return 1, "", f"Failed to get property {prop}: Unknown property\n"
        if self.bus == "garbage":
            return 0, "t 1796952844292330\n", ""
        if self.bus == "infinity":
            usec = 2**64 - 1
        return 0, json.dumps({"type": "u" if self.bus == "wrong-type" else "t",
                              "data": str(usec) if self.bus == "no-number" else usec}) + "\n", ""


class DebianUpgradeTest(unittest.TestCase):
    """Debian and Ubuntu: unattended-upgrades installs, hb looks at what it did and reboots when idle."""

    def setUp(self):
        temp_state(self)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.fake, self.busy, self.notes = DebFake(), [], []
        for name, val in (("run", self.fake), ("busy", lambda skip=(): list(self.busy)), ("busy_by", lambda skip=(): [{"check": "x", "why": w} for w in self.busy]), ("ask", lambda q: False),
                          ("notify", lambda *a: self.notes.append(a)), ("boot_time", lambda: 0),
                          ("boot_id", lambda: "boot-1")):
            self.addCleanup(setattr, up.util, name, getattr(up.util, name))
            setattr(up.util, name, val)
        self.addCleanup(setattr, up.agents, "sessions", up.agents.sessions)      # a box without coding agents
        up.agents.sessions = lambda uids=None, notice=None: []
        self.root = tempfile.mkdtemp()                        # stands in for /: /boot, /run
        self.addCleanup(shutil.rmtree, self.root, True)
        for name, val in (("family", lambda: up.distro.DEBIAN), ("ROOT", self.root)):
            self.addCleanup(setattr, up.distro, name, getattr(up.distro, name))
            setattr(up.distro, name, val)
        for name, val in (("UU_STAMP", "upgrade-stamp"), ("UU_LOG", "unattended-upgrades.log"),
                          ("TIMER_LINK", "hb-upgrade.timer"),
                          ("UU_DROPIN", "etc/systemd/system/apt-daily-upgrade.timer.d/50-hb.conf"),
                          ("UU_FIXES", "etc/apt/apt.conf.d/52hb-bug-fixes")):
            self.addCleanup(setattr, up, name, getattr(up, name))
            setattr(up, name, os.path.join(self.root, val))
        os.makedirs(os.path.join(self.root, "etc/apt/apt.conf.d"))
        with open(os.path.join(self.root, "etc/os-release"), "w") as f:
            f.write('NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=resolute\n')
        self.assertIsNone(up.fix_apt_timer(cfg()))            # apt's daily upgrade before hb's window
        self.fake.calls.clear()
        os.makedirs(os.path.join(self.root, "boot"))
        os.makedirs(os.path.join(self.root, "run"))
        self.boots(os.uname().release)
        # its runs at noon today: before or after the tests run, the days compare the same
        self.noon = int(datetime.datetime.combine(datetime.date.today(), datetime.time(12, 0)).timestamp())

    def boots(self, version):
        link = os.path.join(self.root, "boot", "vmlinuz")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(f"vmlinuz-{version}", link)

    def uu(self, ok=True, ran=None):
        """apt's daily upgrade started (noon today); unattended-upgrade succeeded in it, or last the day before."""
        self.fake.ran = ran or self.noon
        t = self.fake.ran + 14 if ok else self.fake.ran - 86400
        open(up.UU_STAMP, "w").close()
        os.utime(up.UU_STAMP, (t, t))

    def log(self, *entries):
        """unattended-upgrades.log lines: (seconds after its start, level, message)."""
        with open(up.UU_LOG, "a") as f:
            for after, level, text in entries:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.fake.ran + after))},512 {level} {text}\n")

    def reboot_required(self, *pkgs):
        with open(os.path.join(self.root, "run", "reboot-required"), "w") as f:
            f.write("*** System restart required ***\n")
        with open(os.path.join(self.root, "run", "reboot-required.pkgs"), "w") as f:
            f.write("".join(p + "\n" for p in pkgs))

    def next_night(self):
        up.save_state({**up.load_state(), "night": "earlier"})

    def test_it_installs_hb_tells_what_changed_and_reboots_when_idle(self):
        c = cfg(snaps=["microk8s"])
        self.uu()
        self.assertEqual(up.do_run(c, now=NIGHT), 0)           # the first look: nothing to compare with yet
        st = up.load_state()
        self.assertEqual((st["apt"]["rc"], st["apt"]["changed"], st["apt"]["ok"]), (0, [], self.noon + 14))
        self.assertFalse(self.fake.did("systemctl", "reboot"))  # nothing asks for one
        self.assertFalse(self.fake.did("dnf") or self.fake.did(up.util.HB, "snapshot"))   # it installs, not hb
        # then it installs a libc and a kernel, which ask for a reboot; someone is working
        self.fake.deb = ["ii bash:amd64 5.3-2ubuntu1", "ii libc6:amd64 2.43-2ubuntu2.7",
                         "ii linux-image-7.0.0-44-generic:amd64 7.0.0-44.44", "rc openssh-server:amd64 1:10.2p1-2"]
        self.reboot_required("libc6", "linux-image-7.0.0-44-generic")
        self.busy = ["tmux session web runs claude"]
        up.do_run(c, now=NIGHT)
        st = up.load_state()
        changed = ["libc6:amd64", "linux-image-7.0.0-44-generic:amd64"]
        self.assertEqual(st["apt"]["changed"], changed)
        self.assertEqual(st["reboot"]["why"],
                         "the packages ask for one (/run/reboot-required: libc6, linux-image-7.0.0-44-generic)")
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertEqual(up.verdict(c), (0, f"ok: unattended-upgrades {datetime.datetime.fromtimestamp(self.noon):%d %b} "
                                            "12:00: 2 packages changed; snaps: refreshed; reboot waiting "
                                            "(busy: tmux session web runs claude)"))   # the snaps: on the first run
        self.busy = []                                         # 30 minutes later: idle
        up.do_run(c, now=NIGHT)
        self.assertTrue(self.fake.did("systemctl", "reboot"))
        self.assertEqual(up.load_state()["apt"]["changed"], changed)      # added up over the night, once each
        self.next_night()
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.load_state()["apt"]["changed"], [])           # a new night counts afresh

    def test_a_failed_run_fails_the_check_and_is_told_once(self):
        c = cfg(snaps=["microk8s"])
        self.uu(ok=False)
        self.log((-7200, "ERROR", "Lock could not be acquired"),            # an earlier run's
                 (5, "WARNING", "Unclean dpkg state detected, trying to correct"),
                 (40, "ERROR", "Installing the upgrades failed!"),
                 (40, "ERROR", "error message: installed php8.5-fpm package post-installation script subprocess "
                               "returned error exit status 1"),
                 (9000, "ERROR", "Lock could not be acquired"))             # hours later: apt-daily's download
        self.reboot_required("libc6")
        up.do_run(c, now=NIGHT)
        up.do_run(c, now=NIGHT)
        self.assertEqual([n[:2] for n in self.notes if n[1] == "upgrade.apt"], [("warn", "upgrade.apt")])
        error = ("Installing the upgrades failed!; error message: installed php8.5-fpm package post-installation "
                 "script subprocess returned error exit status 1")
        self.assertEqual(up.verdict(c), (2, f"fail: unattended-upgrades failed "
                                            f"{datetime.datetime.fromtimestamp(self.noon):%d %b} 12:00: {error}"))
        self.assertTrue(self.fake.did("systemctl", "reboot"))   # dpkg is clean: its failure holds nothing back
        self.next_night()                                       # the same failure the next night: told again
        up.do_run(c, now=NIGHT)
        self.assertEqual(len([n for n in self.notes if n[1] == "upgrade.apt"]), 2)
        open(up.UU_LOG, "w").close()                            # nothing in its log: apt's job stopped first
        up.do_run(c, now=NIGHT)
        self.assertIn("may have stopped before running it (sudo apt-get check)", up.load_state()["apt"]["error"])
        self.uu(ok=True)                                        # it succeeds: ok again
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.verdict(c)[0], 0)
        self.fake.ran = self.noon + 3600                        # started again the same day: skipped, no failure
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.load_state()["apt"]["rc"], 0)

    def test_a_half_installed_package_stops_the_snaps_and_the_reboot(self):
        c = cfg(snaps=["microk8s"])
        self.uu(ok=False)
        self.reboot_required("libc6")
        self.fake.audit = AUDIT
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertFalse(self.fake.did("snap", "refresh") or self.fake.did("systemctl", "reboot"))
        self.assertEqual(up.verdict(c), (2, "fail: dpkg left php8.5-fpm half-installed or half-configured "
                                            "(dpkg --audit; sudo dpkg --configure -a)"))
        os.unlink(up.UU_DROPIN)                                 # Codex 10 Dec: a timer out of place (a warning)
        self.fake.reload()                                      # mustn't hide it
        self.assertEqual(up.verdict(c)[0], 2)
        self.assertIn("half-installed", up.verdict(c)[1])
        up.fix_apt_timer(c)
        self.fake.audit, self.fake.pgrep = "", "dpkg"           # dpkg runs: half-done by design, not asked
        self.fake.calls.clear()
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertFalse(self.fake.did("dpkg", "--audit"))
        self.fake.pgrep = None                                  # done, and clean
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        self.assertTrue(self.fake.did("snap", "refresh", "microk8s"))
        self.assertTrue(self.fake.did("systemctl", "reboot"))
        self.assertNotIn("dpkg_audit", up.load_state())

    def test_no_reboot_while_it_runs_forced_or_not(self):
        c = cfg(snaps=["microk8s"], force_after_days=1)
        self.uu(ok=False)                                       # today's run hasn't touched the stamp yet
        self.fake.state, self.fake.pgrep = "activating", "unattended-upgrade"
        self.reboot_required()
        up.save_state({"night": datetime.date.today().isoformat(), "snaps": {"at": 1, "rc": 0},
                       "reboot": {"needed_since": int(time.time()) - 9 * 86400}})
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        st = up.load_state()
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertEqual(st["reboot"]["busy"], "unattended-upgrade is running")
        self.assertEqual((st["apt"]["rc"], st["apt"]["running"]), (0, True))   # not judged mid-run
        self.assertFalse(self.fake.did("dpkg", "--audit"))

    def test_the_shutdown_helper_is_no_package_tool(self):
        # 5 Dec, a real Ubuntu box: unattended-upgrade-shutdown --wait-for-signal runs the whole time it is up,
        # and its name, cut to 15 characters, is unattended-upgrade's (unattended-upgr): no reboot, ever
        self.assertIsNone(up.distro.package_tool_running(self.fake))
        self.fake.pgrep = "unattended-upgrade"
        self.assertEqual(up.distro.package_tool_running(self.fake), "unattended-upgrade")
        (_, pattern), = up.distro.PACKAGE_TOOL_LINES        # the command lines ps showed, there and in the container
        self.assertIsNone(re.search(pattern, "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown "
                                             "--wait-for-signal"))
        for line in ("/usr/bin/python3 /usr/bin/unattended-upgrade", "/usr/bin/python3 /usr/bin/unattended-upgrade --download-only"):
            self.assertTrue(re.search(pattern, line), line)

    def test_reboot_reason(self):
        D, running = up.distro.DEBIAN, os.uname().release
        self.assertEqual(up.reboot_reason(D), (None, None))
        self.boots("7.0.0-44-generic")
        self.assertEqual(up.reboot_reason(D), (f"kernel 7.0.0-44-generic is set to boot, {running} runs", None))
        self.boots(running)
        self.reboot_required("libc6", "linux-base", "dbus", "systemd", "openssl", "libssl3t64")
        self.assertEqual(up.reboot_reason(D), ("the packages ask for one (/run/reboot-required: dbus, libc6, "
                                               "libssl3t64, linux-base, openssl, ...)", None))
        for name in ("boot/vmlinuz", "run/reboot-required"):
            os.unlink(os.path.join(self.root, name))
        self.assertEqual(up.reboot_reason(D),
                         (None, "no /boot/vmlinuz or /vmlinuz link, so the kernel that boots next is unknown"))

    def test_apt_s_daily_upgrade_runs_before_hb_s_first_look(self):
        c = cfg(snaps=[])
        self.assertEqual(up.chk_apt_timer(c), (0, "apt-daily-upgrade.timer runs at 03:45, before hb's first look (04:30)"))
        with open(up.UU_DROPIN) as f:
            self.assertIn("OnCalendar=\nOnCalendar=*-*-* 03:45:00\nRandomizedDelaySec=0\n", f.read())
        os.unlink(up.UU_DROPIN)                                            # apt's own time again
        self.fake.reload()
        rc, line = up.chk_apt_timer(c)
        self.assertEqual((rc, line), (1, "will run apt-daily-upgrade.timer at 03:45, before hb's first look (04:30); "
                                         "now at apt's own time, so a reboot an update asks for waits a night"))
        self.assertEqual(up.verdict(c), (1, f"warn: {line} (sudo hb upgrade apply)"))
        self.assertEqual(up.do_plan(c, apply=True, yes=True), 0)
        self.assertTrue(self.fake.did("systemctl", "daemon-reload"))
        self.assertFalse(self.fake.did("systemctl", "restart"))            # a restart could run one it calls missed
        self.assertEqual(up.chk_apt_timer(c)[0], 0)
        with open(up.UU_DROPIN, "a") as f:                                 # changed by hand: hb's again
            f.write("OnCalendar=*-*-* 12:00:00\n")
        self.assertIn("says otherwise", up.chk_apt_timer(c)[1])
        up.fix_apt_timer(c)
        c2 = cfg(snaps=[], start="00:30")                                  # the day before
        with open(up.UU_DROPIN, "w") as f:
            f.write(up.uu_dropin(c2))
        self.assertEqual(up.chk_apt_timer(c2), (1, f"{up.UU_DROPIN} is written, but systemd hasn't read it yet "
                                                    "(apply reloads it)"))
        up.fix_apt_timer(c2)
        self.assertEqual(up.chk_apt_timer(c2), (0, "apt-daily-upgrade.timer runs at 23:45, before hb's first look (00:30)"))
        self.assertEqual(up.chk_apt_timer(cfg(snaps=[], enabled=False)),
                         (0, f"not managed (upgrade.enabled is false) ({up.UU_DROPIN} from before still sets its time)"))

    def test_bug_fixes_come_with_the_security_updates_when_asked(self):
        c = cfg(snaps=[])
        self.assertEqual(up.chk_bug_fixes(c), (0, "hb adds nothing (upgrade.bug_fixes is false): unattended-upgrades "
                                                  "takes what this box's apt settings allow (the distribution's "
                                                  "default: security updates only)"))
        on = cfg(snaps=[], bug_fixes=True)
        rc, line = up.chk_bug_fixes(on)
        self.assertEqual((rc, line), (1, "will let unattended-upgrades take the release's bug fixes too, not only its "
                                         f"security updates ({up.UU_FIXES})"))
        self.assertEqual(up.verdict(on), (1, f"warn: {line} (sudo hb upgrade apply)"))
        self.assertEqual(up.do_plan(on, apply=True, yes=True), 0)
        with open(up.UU_FIXES) as f:                                        # Ubuntu's: the pocket by its suite
            self.assertIn('Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-updates";\n', f.read())
        self.assertEqual(os.stat(up.UU_FIXES).st_mode & 0o7777, 0o644)
        self.assertEqual(up.chk_bug_fixes(on), (0, "unattended-upgrades takes the bug fixes too (<codename>-updates), "
                                                   "not only the security updates"))
        self.fake.cleared = True                                            # a later file clears the list
        self.assertIn("but apt doesn't read it as Unattended-Upgrade::Allowed-Origins", up.chk_bug_fixes(on)[1])
        self.fake.cleared = False
        with open(up.UU_FIXES, "a") as f:                                   # changed by hand: hb's again
            f.write('Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-proposed";\n')
        self.assertIn("which says otherwise now", up.chk_bug_fixes(on)[1])
        up.fix_bug_fixes(on)
        self.assertEqual(up.chk_bug_fixes(on)[0], 0)
        rc, line = up.chk_bug_fixes(c)                                      # turned off: hb's file goes
        self.assertEqual((rc, line), (1, f"will remove {up.UU_FIXES}: unattended-upgrades takes no bug fixes from hb "
                                         "(upgrade.bug_fixes is false)"))
        self.assertEqual(up.do_plan(c, apply=True, yes=True), 0)
        self.assertFalse(os.path.exists(up.UU_FIXES))
        self.fake.aptconf = APT_CONFIG + 'Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-updates";\n'
        self.assertEqual(up.chk_bug_fixes(c), (0, "hb adds nothing (upgrade.bug_fixes is false); this box's own apt "
                                                  "settings name <codename>-updates"))
        self.assertIsNone(up.fix_bug_fixes(c))                              # nothing of hb's to remove
        with open(os.path.join(self.root, "etc/os-release"), "w") as f:     # Debian: by its codename
            f.write("ID=debian\nVERSION_CODENAME=trixie\n")
        up.fix_bug_fixes(on)
        with open(up.UU_FIXES) as f:
            self.assertIn('Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-updates,'
                          'label=Debian";\n', f.read())
        self.assertEqual(up.chk_bug_fixes(on)[0], 0)
        self.assertEqual(up.chk_bug_fixes(cfg(snaps=[], enabled=False)),
                         (0, f"not managed (upgrade.enabled is false) ({up.UU_FIXES} from before still adds the bug fixes)"))
        self.assertIn("bug_fixes", [name for name, _, _ in up.items()])

    def test_the_unattended_item_says_what_to_change_and_changes_nothing(self):
        c = cfg(snaps=[])
        self.assertEqual(up.chk_unattended(c),
                         (0, "unattended-upgrades installs the updates (apt-daily-upgrade.timer); the reboot is hb's"))
        self.fake.aptconf = APT_CONFIG + 'Unattended-Upgrade::Automatic-Reboot "true";\n'
        rc, line = up.chk_unattended(c)
        self.assertEqual(rc, 1)
        self.assertIn("reboots the box itself, busy or not (Unattended-Upgrade::Automatic-Reboot)", line)
        self.fake.aptconf = APT_CONFIG.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "0"')
        self.assertEqual(up.chk_unattended(c), (2, "apt's daily job doesn't install updates: "
                                                   'APT::Periodic::Unattended-Upgrade is "0" '
                                                   "(sudo dpkg-reconfigure -plow unattended-upgrades sets both to 1)"))
        self.fake.aptconf = APT_CONFIG.replace('Update-Package-Lists "1"', 'Update-Package-Lists "0"')
        self.assertIn("doesn't fetch the package lists", up.chk_unattended(c)[1])
        self.fake.aptconf = APT_CONFIG + 'APT::Periodic::Enable "0";\n'          # Ubuntu's container image
        self.assertIn('APT::Periodic::Enable is "0"', up.chk_unattended(c)[1])
        self.fake.aptconf, self.fake.timers = APT_CONFIG, "enabled\ndisabled\n"
        self.assertEqual(up.chk_unattended(c), (2, "apt's daily timers don't run: apt-daily-upgrade.timer is disabled "
                                                   "(sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer)"))
        self.fake.uu_installed = False
        self.assertEqual(up.verdict(c), (2, "fail: unattended-upgrades isn't installed, so nothing installs updates "
                                            "(sudo apt-get install unattended-upgrades)"))
        self.fake.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(up.do_plan(c, apply=True, yes=True), 2)
        self.assertIn("unattended: unattended-upgrades isn't installed", out.getvalue())
        self.assertIn("(yours to change: hb doesn't)", out.getvalue())
        self.assertFalse([cmd for cmd in self.fake.calls                   # read only (apt_timer's and bug_fixes' looks too)
                          if cmd[0] not in ("dpkg-query", "snap") and cmd[:2] != ("systemctl", "show")
                          and cmd != ("apt-config", "dump")])
        self.assertEqual(up.chk_unattended(cfg(enabled=False, snaps=["microk8s"]))[0], 0)

    def test_dnfs_settings_are_refused(self):
        D, R = up.distro.DEBIAN, up.distro.REDHAT
        for over, words in ((dict(release="latest"), "upgrade.release is dnf's"),
                            (dict(security_only=True), "upgrade.security_only is dnf's"),
                            (dict(repos=["amazonlinux"]), "upgrade.repos is dnf's"),
                            (dict(extra=[{"repo": "copr:x", "packages": ["snapd"]}]), "upgrade.extra is dnf's"),
                            (dict(after=[{"unit": "php8.5-fpm"}]), "upgrade.after: on Debian and Ubuntu")):
            self.assertIn(words, up.settings_problem(cfg(**over), D) or "", over)
            self.assertIsNone(up.settings_problem(cfg(**over), R), over)
        self.assertIn("upgrade.bug_fixes is unattended-upgrades'", up.settings_problem(cfg(bug_fixes=True), R))
        self.assertIsNone(up.settings_problem(cfg(bug_fixes=True), D))
        self.assertIn("true or false", up.settings_problem(cfg(bug_fixes="yes"), D))
        self.assertIsNone(up.settings_problem(cfg(), D))
        self.assertIn("a whole number", up.settings_problem(cfg(snapshot_days=-1), D))
        self.assertEqual(up.verdict(cfg(snaps=[], release="latest"))[0], 2)

    def test_the_check_before_and_after_the_first_look(self):
        c = cfg(snaps=[])
        self.assertEqual(up.verdict(c), (1, "warn: hb hasn't looked at unattended-upgrades yet, and hb-upgrade.timer "
                                            "isn't enabled (sudo hb install apply)"))
        os.symlink("/etc/systemd/system/hb-upgrade.timer", up.TIMER_LINK)
        self.assertTrue(up.verdict(c)[1].startswith("ok: hb hasn't looked at unattended-upgrades yet; "
                                                    "the first look is due at 04:30"))
        up.do_run(c, now=NIGHT)                                  # its timer hasn't started it yet: ran 0
        self.assertEqual(up.verdict(c), (0, "ok: unattended-upgrades not run yet: 0 packages changed"))
        t = time.time() - 3 * 86400
        os.utime(up.TIMER_LINK, (t, t), follow_symlinks=False)
        self.assertEqual(up.verdict(c), (1, "warn: apt's daily upgrade hasn't run yet: is apt-daily-upgrade.timer running?"))
        self.uu(ran=int(time.time()) - 3 * 86400)
        up.do_run(c, now=NIGHT)
        self.assertIn("warn: apt's daily upgrade last ran ", up.verdict(c)[1])
        self.assertIn("is apt-daily-upgrade.timer running?", up.verdict(c)[1])
        st = up.load_state()
        st["apt"]["at"] -= 3 * 86400                            # and hb stopped looking
        up.save_state(st)
        self.assertIn("warn: hb hasn't looked at unattended-upgrades since ", up.verdict(c)[1])

    def test_status(self):
        c = cfg(snaps=["microk8s"])
        self.uu()
        up.do_run(c, now=NIGHT)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            up.do_status(c)
        text = out.getvalue()
        self.assertIn("ok    unattended unattended-upgrades installs the updates", text)
        self.assertIn("installs: unattended-upgrades, from apt-daily-upgrade.timer (next ", text)
        self.assertIn("hb looks each night from 04:30 and reboots when needed and idle, until 07:00", text)
        self.assertNotIn("dnf", text)
        self.assertIn(f"(next {datetime.datetime.fromtimestamp(self.fake.next):%d %b %H:%M})", text)

    def test_the_timer_times_are_read_the_same_on_every_systemd(self):
        # 11 Dec, a report from a box with systemd 255: systemctl show printed the last start as a date,
        # --timestamp=unix or not (so do 252 and 257), hb read none, and a failed night went untold
        self.assertEqual(up.unit_path("apt-daily-upgrade.timer"),
                         "/org/freedesktop/systemd1/unit/apt_2ddaily_2dupgrade_2etimer")
        self.assertEqual(up.unit_path("1x@a_b.timer"), "/org/freedesktop/systemd1/unit/_31x_40a_5fb_2etimer")
        self.assertEqual(up.unit_path("zż9"), "/org/freedesktop/systemd1/unit/z_c5_bc9")
        c = cfg()
        self.uu(ok=False)
        self.log((40, "ERROR", "Installing the upgrades failed!"))
        up.do_run(c, now=NIGHT)
        st = up.load_state()
        self.assertEqual((st["apt"]["ran"], st["apt"]["rc"]), (self.noon, 1))      # whole seconds, as before
        self.assertEqual([n[:2] for n in self.notes], [("warn", "upgrade.apt")])
        self.assertFalse(any(call[:2] == ("systemctl", "show") and "LastTriggerUSec" in call for call in self.fake.calls))
        self.assertEqual(up.timer_next(up.UU_TIMER), datetime.datetime.fromtimestamp(self.fake.next))

    def test_a_time_that_cant_be_read_is_said_not_taken_for_never(self):
        c = cfg()
        for bus in ("fails", "garbage", "wrong-type", "no-number"):
            with self.subTest(bus):
                self.notes.clear()
                up.save_state({})
                self.fake.bus = bus
                self.uu(ok=False)                                # a failed run hb can't see the start of
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    up.do_run(c, now=NIGHT)
                self.assertIn("unattended-upgrades: last run unknown (apt-daily-upgrade.timer's LastTriggerUSec "
                              "can't be read with busctl); ", out.getvalue())
                st = up.load_state()
                self.assertEqual((st["apt"]["ran"], st["apt"]["rc"], st["apt"].get("unread"), self.notes),
                                 (0, 0, True, []))
                self.assertEqual(up.verdict_apt_run(c, st), (1, (
                    "warn: can't tell when apt's daily upgrade last ran (apt-daily-upgrade.timer's LastTriggerUSec "
                    "can't be read with busctl), so a failed night would go untold")))
                self.assertIsNone(up.timer_next(up.UU_TIMER))
        self.fake.bus = None                                     # read again: told, and the warning goes
        up.do_run(c, now=NIGHT)
        st = up.load_state()
        self.assertEqual((st["apt"]["ran"], st["apt"]["rc"], "unread" in st["apt"]), (self.noon, 1, False))
        self.assertEqual([n[:2] for n in self.notes], [("warn", "upgrade.apt")])
        # Codex 11 Dec: a read that fails between two of the same night's runs doesn't tell that failure again
        self.fake.bus = "fails"
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.load_state()["apt"]["told"], self.noon)
        self.fake.bus = None
        up.do_run(c, now=NIGHT)
        self.assertEqual(len(self.notes), 1)
        st = up.load_state()                                     # nor does state from before "told" (rc, ran)
        del st["apt"]["told"]
        up.save_state(st)
        up.do_run(c, now=NIGHT)
        self.assertEqual(len(self.notes), 1)
        self.fake.ran = self.noon + 86400                        # another start that failed: told, once
        up.do_run(c, now=NIGHT)
        up.do_run(c, now=NIGHT)
        self.assertEqual(len(self.notes), 2)
        self.fake.ran = self.noon
        self.fake.bus, self.fake.ran = "infinity", 0             # systemd's infinity: none, not unreadable
        up.do_run(c, now=NIGHT)
        st = up.load_state()
        self.assertEqual((st["apt"]["ran"], "unread" in st["apt"]), (0, False))
        self.assertIsNone(up.timer_next(up.UU_TIMER))
        self.fake.bus, self.fake.next = None, 0                  # a timer with nothing coming: no next
        self.assertEqual(up.timer_time(up.UU_TIMER, "NextElapseUSecRealtime"), 0)
        self.assertIsNone(up.timer_next(up.UU_TIMER))
        self.assertIsNone(up.timer_time("hb-upgrade.timer", "LastTriggerUSec"))   # this fake serves apt's timer only


def can_fake_root():
    return shutil.which("unshare") is not None and subprocess.run(
        ["unshare", "-r", "true"], capture_output=True).returncode == 0


class AmazonLinuxUpgradeTest(unittest.TestCase):
    """Stage 4 on Amazon Linux 2023: a resolved release, security only, one repository, the after rules,
    and reboots left to a person."""

    setUp = UpgradeTest.setUp

    AL = dict(release="latest", security_only=True, repos=["amazonlinux"], reboot="never", snaps=["microk8s"],
              refresh_snaps=False, snapshot_days=0)

    def upgrade_call(self):
        return next(((c, kw) for c, kw in self.fake.kw if c[:2] == ("dnf", "upgrade")), (None, None))

    def test_the_newest_release_is_resolved_then_named(self):
        self.fake.restart = 0
        self.assertEqual(up.do_run(cfg(**self.AL), now=NIGHT), 0)
        cmd, kw = self.upgrade_call()
        self.assertEqual(cmd, ("dnf", "upgrade", "--refresh", "-y", "--disablerepo=*", "--enablerepo=amazonlinux",
                               "--setopt=amazonlinux.skip_if_unavailable=False", "--releasever=2023.12.20261116",
                               "--security"))
        self.assertIsNone(kw["timeout"])                      # an RPM transaction is never killed halfway
        q = next(c for c in self.fake.calls if c[:2] == ("dnf", "repoquery"))
        self.assertIn("--releasever=latest", q)
        self.assertIn("--enablerepo=amazonlinux", q)
        st = up.load_state()
        self.assertEqual(st["dnf"]["release"], "2023.12.20261116")
        self.assertIn("dnf 2023.12.20261116: 2 packages", up.summary(st))
        self.assertFalse(self.fake.did("snap", "refresh", "microk8s"))   # held only: never refreshed here

    def test_another_major_version_or_no_answer_means_no_upgrade(self):
        for newest, rc, text in (("2025.0.20270301", 0, "is another major version than 2023.12.20261102"),
                                 ("", 1, "can't tell the newest release (Error: Failed to download metadata)")):
            self.fake.newest, self.fake.repoquery_rc, self.fake.calls, self.fake.kw = newest, rc, [], []
            up.save_state({})
            self.assertEqual(up.do_run(cfg(**self.AL), now=NIGHT), 2)
            self.assertEqual(self.upgrade_call(), (None, None))
            vrc, line = up.verdict(cfg(**self.AL))
            self.assertEqual(vrc, 2)
            self.assertIn(text, line)

    def test_extra_rules_take_every_update_of_their_packages(self):
        self.fake.restart = 0
        extra = [{"repo": "copr:example:al2023", "packages": ["snapd", "snap-confine", "btop"]}]
        self.assertEqual(up.do_run(cfg(**dict(self.AL, extra=extra)), now=NIGHT), 0)
        upgrades = [c for c in self.fake.calls if c[:2] == ("dnf", "upgrade")]
        self.assertEqual(len(upgrades), 2)
        self.assertIn("--security", upgrades[0])
        self.assertEqual(upgrades[1], ("dnf", "upgrade", "--refresh", "-y", "--disablerepo=*", "--enablerepo=amazonlinux",
                                       "--setopt=amazonlinux.skip_if_unavailable=False", "--enablerepo=copr:example:al2023",
                                       "--setopt=copr:example:al2023.skip_if_unavailable=False",
                                       "--releasever=2023.12.20261116", "snapd", "snap-confine"))   # btop isn't installed
        self.assertNotIn("--security", upgrades[1])

    def test_a_failed_extra_rule_fails_the_night(self):
        self.fake.restart, self.fake.extra_rc = 0, 1
        extra = [{"repo": "copr:example:al2023", "packages": ["snapd"]}]
        self.assertEqual(up.do_run(cfg(**dict(self.AL, extra=extra)), now=NIGHT), 2)
        d = up.load_state()["dnf"]
        self.assertEqual(d["rc"], 1)
        self.assertEqual(d["error"], "from copr:example:al2023: Error: Failed to download metadata for repo 'copr:example:al2023'")
        self.assertEqual(up.verdict(cfg(**dict(self.AL, extra=extra)))[0], 2)

    def test_an_extra_transaction_waits_when_the_main_one_ran_past_the_window(self):
        self.fake.restart = 0
        extra = [{"repo": "copr:example:al2023", "packages": ["snapd"]}]
        self.addCleanup(setattr, up, "in_window", up.in_window)
        answers = iter([True, True, False, False])          # start, before dnf; then out: before extra, reboot
        up.in_window = lambda cfg, now=None: next(answers)
        self.assertEqual(up.do_run(cfg(**dict(self.AL, extra=extra))), 0)
        self.assertEqual(len([c for c in self.fake.calls if c[:2] == ("dnf", "upgrade")]), 1)
        self.assertEqual(up.load_state()["dnf"]["rc"], 0)                 # waiting isn't failing

    def test_no_extra_after_a_failed_upgrade(self):
        self.fake.restart, self.fake.dnf_rc = 0, 1
        extra = [{"repo": "copr:example:al2023", "packages": ["snapd"]}]
        up.do_run(cfg(**dict(self.AL, extra=extra)), now=NIGHT)
        self.assertEqual(len([c for c in self.fake.calls if c[:2] == ("dnf", "upgrade")]), 1)

    def test_extra_settings(self):
        for extra, word in (("copr", "a list"), ([{"repo": "copr:x"}], "repo and packages"),
                            ([{"repo": "copr x", "packages": ["snapd"]}], "repository id"),
                            ([{"repo": "copr:x", "packages": []}], "package names"),
                            ([{"repo": "copr:x", "packages": ["snapd; rm"]}], "package names")):
            self.assertIn(word, up.settings_problem(cfg(**dict(self.AL, extra=extra))) or "", extra)
        self.assertIsNone(up.settings_problem(cfg(**dict(self.AL, extra=[{"repo": "copr:x:y", "packages": ["snapd"]}]))))

    def test_a_pinned_release_is_used_as_it_is(self):
        self.fake.restart = 0
        up.do_run(cfg(**dict(self.AL, release="2023.12.20261102")), now=NIGHT)
        self.assertIn("--releasever=2023.12.20261102", self.upgrade_call()[0])
        self.assertFalse(self.fake.did("dnf", "repoquery"))

    def test_after_rules_restart_only_what_changed_and_ran(self):
        rules = [{"packages": ["openssh-server", "openssl-libs"], "test": ["/usr/sbin/sshd", "-t"], "unit": "sshd"},
                 {"unit": "microk8s-management-firewall", "action": "reload-or-restart"},   # every night
                 {"packages": ["fail2ban-server"], "test": ["/usr/bin/fail2ban-client", "-t"], "unit": "fail2ban"},
                 {"packages": ["amazon-ssm-agent"], "unit": "amazon-ssm-agent"}]
        self.fake.rpm = ["openssh-server.aarch64 9.9p1-15", "amazon-ssm-agent.aarch64 3.3.5600.0-1",
                         "fail2ban-server.noarch 1.1.0-1"]
        self.fake.rpm_after = ["openssh-server.aarch64 9.9p1-16", "amazon-ssm-agent.aarch64 3.3.5700.0-1",
                               "fail2ban-server.noarch 1.1.0-1"]
        self.fake.active = {"sshd", "microk8s-management-firewall", "fail2ban"}   # the SSM agent wasn't running
        self.fake.restart = 0
        self.assertEqual(up.do_run(cfg(**dict(self.AL, after=rules)), now=NIGHT), 0)
        ran = [c for c in self.fake.calls if c[0] in ("/usr/sbin/sshd", "/usr/bin/fail2ban-client")
               or c[:2] in (("systemctl", "restart"), ("systemctl", "reload-or-restart"))]
        self.assertEqual(ran, [("/usr/sbin/sshd", "-t"), ("systemctl", "restart", "sshd"),
                               ("systemctl", "reload-or-restart", "microk8s-management-firewall")])
        self.assertEqual(up.load_state()["dnf"]["after"], ["restart sshd", "reload-or-restart microk8s-management-firewall"])
        self.assertEqual(up.verdict(cfg(**dict(self.AL, after=rules)))[0], 0)

    def test_a_failing_test_leaves_the_unit_as_it_is_and_fails_the_night(self):
        rules = [{"packages": ["openssh-server"], "test": ["/usr/sbin/sshd", "-t"], "unit": "sshd"}]
        self.fake.rpm, self.fake.rpm_after = ["openssh-server.aarch64 9.9p1-15"], ["openssh-server.aarch64 9.9p1-16"]
        self.fake.active, self.fake.tests, self.fake.restart = {"sshd"}, {"/usr/sbin/sshd": 255}, 0
        self.assertEqual(up.do_run(cfg(**dict(self.AL, after=rules)), now=NIGHT), 2)
        self.assertFalse(self.fake.did("systemctl", "restart", "sshd"))
        rc, line = up.verdict(cfg(**dict(self.AL, after=rules)))
        self.assertEqual(rc, 2)
        self.assertIn("sshd: /usr/sbin/sshd -t failed (error in /etc/ssh/sshd_config line 9), not restarted", line)

    def test_reboot_never_waits_for_a_person(self):
        self.fake.restart = 1                                  # needs-restarting: a reboot is needed
        self.assertEqual(up.do_run(cfg(**self.AL), now=NIGHT), 0)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 0)
        self.assertIn("reboot waiting, for you (upgrade.reboot = never)", line)
        st = up.load_state()
        st["reboot"]["needed_since"] -= 8 * 86400
        up.save_state(st)
        self.assertEqual(up.verdict(cfg(**self.AL))[0], 1)    # a week later: the check warns

    def test_a_reboot_by_hand_ends_the_wait(self):
        # upgrade.reboot = never: the person reboots when they choose, and from then on the check
        # mustn't say "reboot waiting" (nor warn about the days it waited) until the next night.
        self.fake.restart = 1
        self.assertEqual(up.do_run(cfg(**self.AL), now=NIGHT), 0)
        st = up.load_state()
        st["reboot"]["needed_since"] -= 8 * 86400
        up.save_state(st)
        self.assertEqual(up.verdict(cfg(**self.AL))[0], 1)
        self.booted, self.boot = int(time.time()) - 60, "boot-2"   # then the box booted
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 0)
        self.assertNotIn("reboot waiting", line)
        self.assertIn(f"; rebooted {datetime.datetime.fromtimestamp(self.booted):%d %b %H:%M}", line)
        self.assertNotIn("→", line)                            # not hb's reboot: it can't name the kernels
        # a run after that boot still finds a reboot needed: a new wait, counted from now
        up.do_run(cfg(**self.AL), now=NIGHT)
        self.assertGreater(up.load_state()["reboot"]["needed_since"], self.booted)
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 0)
        self.assertIn("reboot waiting, for you (upgrade.reboot = never)", line)

    def test_hb_upgrade_now_reboots_and_the_check_names_the_kernels(self):
        self.fake.restart = 1
        up.util.ask = lambda q: True                           # sudo hb upgrade now: "reboot now?" yes
        self.assertEqual(up.do_run(cfg(**self.AL), manual=True), 0)
        self.assertTrue(self.fake.did("systemctl", "reboot"))
        self.assertIn("reboot waiting", up.verdict(cfg(**self.AL))[1])   # until the box is back up
        self.booted, self.boot = int(time.time()) + 30, "boot-2"
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 0)
        self.assertIn(f"({os.uname().release} → {os.uname().release})", line)

    def test_a_clock_step_is_no_reboot(self):
        # The boot time in /proc/stat is the clock minus the uptime: a step forward after the wait was
        # recorded (chrony's, early after a boot) moves it past the wait. The boot id stays.
        self.fake.restart = 1
        self.booted = int(time.time()) - 60
        up.do_run(cfg(**self.AL), now=NIGHT)
        since = up.load_state()["reboot"]["needed_since"]
        self.booted = since + 120                              # the clock stepped 2 minutes forward
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 0)
        self.assertIn("reboot waiting, for you", line)
        self.assertNotIn("rebooted", line)
        up.do_run(cfg(**self.AL), now=NIGHT)
        self.assertEqual(up.load_state()["reboot"]["needed_since"], since)   # the same wait: its deadlines stand

    def test_a_wait_recorded_before_hb_kept_the_boot_id(self):
        # State an older hb wrote has no boot id beside the wait: the boot time decides, as it did.
        self.fake.restart = 1
        up.do_run(cfg(**self.AL), now=NIGHT)
        st = up.load_state()
        del st["reboot"]["needed_boot"]
        st["reboot"]["needed_since"] -= 3600                    # recorded an hour ago
        since = st["reboot"]["needed_since"]
        up.save_state(st)
        self.assertIn("reboot waiting", up.verdict(cfg(**self.AL))[1])        # booted before it: same boot
        up.do_run(cfg(**self.AL), now=NIGHT)
        st = up.load_state()
        self.assertEqual((st["reboot"]["needed_since"], st["reboot"]["needed_boot"]), (since, "boot-1"))
        del st["reboot"]["needed_boot"]
        up.save_state(st)
        self.booted, self.boot = since + 60, "boot-2"          # booted after it
        self.assertIn("; rebooted ", up.verdict(cfg(**self.AL))[1])
        up.do_run(cfg(**self.AL), now=NIGHT)
        st = up.load_state()
        self.assertGreater(st["reboot"]["needed_since"], self.booted)          # a new wait, in this boot
        self.assertEqual(st["reboot"]["needed_boot"], "boot-2")
        self.boot = ""                                          # an id that can't be read: the boot time decides
        self.assertIn("reboot waiting", up.verdict(cfg(**self.AL))[1])

    def test_an_unreadable_id_keeps_the_one_kept(self):
        # A run that can't read the id keeps the wait by its time, and mustn't drop the id it has:
        # without it, a later clock step would fake a reboot again.
        self.fake.restart = 1
        up.do_run(cfg(**self.AL), now=NIGHT)
        since = up.load_state()["reboot"]["needed_since"]
        self.boot = ""
        up.do_run(cfg(**self.AL), now=NIGHT)
        self.assertEqual(up.load_state()["reboot"]["needed_boot"], "boot-1")
        self.boot, self.booted = "boot-1", since + 120          # readable again, and the clock stepped
        rc, line = up.verdict(cfg(**self.AL))
        self.assertIn("reboot waiting", line)
        up.do_run(cfg(**self.AL), now=NIGHT)
        self.assertEqual(up.load_state()["reboot"]["needed_since"], since)

    def test_a_new_wait_with_an_unreadable_id_drops_the_old_boots(self):
        self.fake.restart = 1
        up.do_run(cfg(**self.AL), now=NIGHT)
        st = up.load_state()
        st["reboot"]["needed_since"] -= 3600
        up.save_state(st)
        self.boot, self.booted = "", int(time.time()) - 600     # rebooted since; the id can't be read
        up.do_run(cfg(**self.AL), now=NIGHT)
        r = up.load_state()["reboot"]
        self.assertGreater(r["needed_since"], self.booted)      # a new wait
        self.assertEqual(r["needed_boot"], "")                  # not the last boot's id
        self.boot = "boot-2"                                    # readable again: still this boot's wait
        self.assertIn("reboot waiting", up.verdict(cfg(**self.AL))[1])

    def test_no_reboot_needed_forgets_the_wait(self):
        self.fake.restart = 1
        up.do_run(cfg(**self.AL), now=NIGHT)
        self.fake.restart = 0
        up.do_run(cfg(**self.AL), now=NIGHT)
        r = up.load_state()["reboot"]
        self.assertNotIn("needed_since", r)
        self.assertNotIn("needed_boot", r)

    SSHD = [{"packages": ["openssh-server"], "test": ["/usr/sbin/sshd", "-t"], "unit": "sshd"}]

    def broken_sshd(self):
        self.fake.rpm, self.fake.rpm_after = ["openssh-server.aarch64 9.9p1-15"], ["openssh-server.aarch64 9.9p1-16"]
        self.fake.active, self.fake.tests = {"sshd"}, {"/usr/sbin/sshd": 255}

    def test_no_reboot_while_a_validation_failed(self):
        # an idle-reboot box: sshd's new config fails sshd -t, and a reboot is needed. Rebooting would
        # start the broken sshd; the running one must stay, and the night must say it failed.
        self.broken_sshd()
        self.fake.restart = 1
        c = cfg(**dict(self.AL, reboot="idle", after=self.SSHD))
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertFalse(self.fake.did("systemctl", "restart", "sshd"))

    def test_no_reboot_or_refresh_after_a_failed_transaction(self):
        self.fake.dnf_rc, self.fake.restart = 1, 1
        self.assertEqual(up.do_run(cfg(), now=NIGHT), 2)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        self.assertFalse(self.fake.did("snap", "refresh", "microk8s"))

    def test_a_failed_after_step_stays_until_it_works(self):
        self.broken_sshd()
        self.fake.restart = 0
        c = cfg(**dict(self.AL, after=self.SSHD))
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertIn("sshd", up.load_state()["after_pending"])
        self.assertEqual(up.do_run(c, now=NIGHT), 2)             # 30 minutes later: tried again, still broken
        self.assertFalse(self.fake.did("systemctl", "restart", "sshd"))
        st = up.load_state()                                      # the next night: openssh doesn't change again
        st["night"] = "earlier"
        up.save_state(st)
        self.fake.rpm = self.fake.rpm_after
        self.fake.tests = {"/usr/sbin/sshd": 0}                   # someone fixed the config
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        self.assertTrue(self.fake.did("systemctl", "restart", "sshd"))
        self.assertNotIn("after_pending", up.load_state())
        self.assertEqual(up.verdict(c)[0], 0)

    def test_forget_a_step_taken_care_of(self):
        self.broken_sshd()
        self.fake.restart = 0
        c = cfg(**dict(self.AL, after=self.SSHD))
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.verdict(c)[0], 2)
        self.assertEqual(up.do_forget("fail2ban"), 1)
        self.assertEqual(up.do_forget("sshd"), 0)
        self.assertEqual(up.verdict(c)[0], 0)

    def test_a_pinned_release_of_another_major_is_refused(self):
        c = cfg(**dict(self.AL, release="2025.0.20270301"))
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertEqual(self.upgrade_call(), (None, None))
        self.assertIn("pinned release 2025.0.20270301 is another major version than 2023.12.20261102", up.verdict(c)[1])

    def test_a_transaction_that_never_finished_shows(self):
        up.save_state({"dnf_started": int(time.time()) - 4 * 3600})
        rc, line = up.verdict(cfg(**self.AL))
        self.assertEqual(rc, 1)
        self.assertIn("hasn't finished: still running, or stopped halfway", line)

    def interrupted(self, test_rc=0):
        """openssh-server got installed, then the run died before its after steps were saved."""
        self.fake.rpm = self.fake.rpm_after = ["openssh-server.aarch64 9.9p1-16"]   # already the new one
        self.fake.active, self.fake.tests, self.fake.restart = {"sshd"}, {"/usr/sbin/sshd": test_rc}, 0
        up.save_state({"night": "earlier", "dnf_started": {
            "at": int(time.time()) - 6 * 3600, "before": {"openssh-server.aarch64": ["9.9p1-15"]},
            "was_active": {"sshd": True}}})
        return cfg(**dict(self.AL, after=self.SSHD))

    def test_an_interrupted_transaction_still_gets_its_after_steps(self):
        c = self.interrupted()
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        self.assertTrue(self.fake.did("/usr/sbin/sshd", "-t"))
        self.assertTrue(self.fake.did("systemctl", "restart", "sshd"))
        self.assertTrue(self.fake.did("dnf", "check"))
        st = up.load_state()
        self.assertNotIn("dnf_started", st)
        self.assertNotIn("unfinished", st)
        self.assertEqual(up.verdict(c)[0], 0)

    def test_an_interrupted_transaction_whose_test_fails_stays_pending(self):
        c = self.interrupted(test_rc=255)
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertFalse(self.fake.did("systemctl", "restart", "sshd"))
        self.assertIn("sshd", up.load_state()["after_pending"])

    def test_a_broken_package_database_stays_failed_until_clean(self):
        c = self.interrupted()
        self.fake.check_rc, self.fake.restart = 1, 1           # dnf check finds a duplicate; a reboot is due
        c["upgrade"]["reboot"] = "idle"
        self.assertEqual(up.do_run(c, now=NIGHT), 2)
        self.assertFalse(self.fake.did("systemctl", "reboot"))
        rc, line = up.verdict(c)
        self.assertEqual(rc, 2)
        self.assertIn("stopped halfway; dnf check: glibc-2.34-1.x86_64 is a duplicate", line)
        self.fake.check_rc, self.fake.restart = 0, 0           # someone cleaned it up
        self.assertEqual(up.do_run(c, now=NIGHT), 0)
        self.assertEqual(up.verdict(c)[0], 0)

    def test_forget_dnf(self):
        c = self.interrupted()
        self.fake.check_rc = 1
        up.do_run(c, now=NIGHT)
        self.assertEqual(up.do_forget("dnf"), 0)
        self.assertEqual(up.do_forget("dnf"), 1)
        self.assertNotIn("unfinished", up.load_state())

    def test_the_unit_has_no_deadline_either(self):
        with open(os.path.join(REPO, "units", "hb-upgrade.service")) as f:
            self.assertIn("TimeoutStartSec=infinity\n", f.read())

    def test_settings_that_cant_be_used(self):
        for over, text in ((dict(release="2023.x"), "upgrade.release"),
                           (dict(reboot="sometimes"), "upgrade.reboot"),
                           (dict(repos=["amazon linux"]), "upgrade.repos"),
                           (dict(after=[{"unit": "sshd", "test": ["sshd", "-t"]}]), "test starts with a full path"),
                           (dict(after=[{"unit": "sshd", "when": ["x"]}]), "a table of"),
                           (dict(after=[{"unit": "sshd", "action": "stop"}]), "action is one of"),
                           (dict(refresh_snaps="false"), "upgrade.refresh_snaps: true or false"),
                           (dict(security_only=1), "upgrade.security_only: true or false"),
                           (dict(enabled="false"), "upgrade.enabled: true or false"),
                           (dict(repos="amazonlinux"), "upgrade.repos: a list"),
                           (dict(after={"unit": "sshd"}), "upgrade.after: a list"),
                           (dict(snaps="microk8s"), "upgrade.snaps: a list"),
                           (dict(snapshot_days="0"), "upgrade.snapshot_days: a whole number"),
                           (dict(window_end="7am"), "upgrade.window_end"),
                           (dict(after=[{"unit": "sshd", "test": ["/usr/sbin/sshd", "-t"], "packages": ["openssh-server"]},
                                        {"unit": "sshd"}]), "more than one rule for sshd")):
            c = cfg(**dict(self.AL, **over))
            rc, line = up.verdict(c)
            self.assertEqual(rc, 2, over)
            self.assertIn(text, line)
            self.fake.calls = []
            self.assertEqual(up.do_run(c, now=NIGHT), 2)
            self.assertFalse(self.fake.did("dnf"), over)


@unittest.skipUnless(can_fake_root(), "needs unprivileged user namespaces (unshare -r)")
class SnapshotToolTest(unittest.TestCase):
    """tools/hb-snapshot as (namespace) root, with btrfs faked: prune and delete."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.snaps, self.bin = os.path.join(self.d, "snaps"), os.path.join(self.d, "bin")
        os.makedirs(self.snaps)
        os.makedirs(self.bin)
        self.log = os.path.join(self.d, "btrfs.log")
        with open(os.path.join(self.bin, "btrfs"), "w") as f:
            f.write(f'#!/bin/sh\necho "$*" >> {self.log}\n'
                    '[ "$1 $2" = "subvolume delete" ] && rmdir "$3"\nexit 0\n')
        os.chmod(os.path.join(self.bin, "btrfs"), 0o755)
        self.toml = os.path.join(self.d, "hb.toml")
        with open(self.toml, "w") as f:
            f.write(f'[snapshot]\ndir = "{self.snaps}"\nkeep_days = 1\n')
        now = datetime.datetime.now()
        self.old = f"phase1-{(now - datetime.timedelta(days=8)).strftime('%Y%m%d-%H%M')}"
        self.new = f"upgrade-{now.strftime('%Y%m%d-%H%M')}"
        for n in (self.old, self.new, "backup-run"):
            os.mkdir(os.path.join(self.snaps, n))

    def tool(self, *args):
        env = {**os.environ, "HB_CONFIG": self.toml, "PATH": self.bin + os.pathsep + os.environ["PATH"]}
        return subprocess.run(["unshare", "-r", os.path.join(REPO, "tools", "hb-snapshot"), *args],
                              env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                              start_new_session=True)   # no terminal: confirm can't prompt anyone

    def left(self):
        return sorted(os.listdir(self.snaps))

    def test_check_warns_and_prune_takes_only_the_old(self):
        r = self.tool("check")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("1 snapshots older than 1 days", r.stdout)
        self.assertEqual(self.tool("prune", "--yes").returncode, 0)
        self.assertEqual(self.left(), sorted([self.new, "backup-run"]))

    def test_delete_one(self):
        r = self.tool("delete", self.new, "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.left(), sorted([self.old, "backup-run"]))

    def test_delete_refuses_what_isnt_a_snapshot(self):
        for name in ("backup-run", "../x-20261108-0430", "nope-20261108-0430", ""):
            r = self.tool("delete", name, "--yes")
            self.assertEqual(r.returncode, 2, (name, r.stdout, r.stderr))
        self.assertFalse(os.path.exists(self.log))
        self.assertEqual(len(self.left()), 3)

    def test_delete_asks(self):
        r = self.tool("delete", self.new)                # no tty, no --yes: no
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(self.new, self.left())


class BusyChecksTest(unittest.TestCase):
    """The busy.d scripts on fake inputs (env overrides), as hb runs them."""

    def run_check(self, name, **env):
        p = subprocess.run([os.path.join(BUSY, name)], env={**os.environ, "HB_ROOT": REPO, **env},
                           capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout.strip()

    def test_load(self):
        f = os.path.join(tempfile.mkdtemp(), "loadavg")
        for avg, want in (("0.5 2.5 1.0", 1), ("3.0 1.2 1.0", 0)):
            with open(f, "w") as fh:
                fh.write(f"{avg} 1/100 1234\n")
            self.assertEqual(self.run_check("load", HB_LOADAVG=f)[0], want, avg)

    def test_connections(self):
        d = tempfile.mkdtemp()
        net, conf = os.path.join(d, "net"), os.path.join(d, "hb.toml")
        os.mkdir(net)
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        row = "   {n}: {l} {r} {st} 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 20 4 30 10 -1\n"

        def tables(tcp=(), tcp6=()):
            for name, rows in (("tcp", tcp), ("tcp6", tcp6)):
                with open(os.path.join(net, name), "w") as f:
                    f.write(head + "".join(row.format(n=i, l=l, r=r, st=st) for i, (l, r, st) in enumerate(rows)))

        def ports(text):
            with open(conf, "w") as f:
                f.write(f"[busy]\nports = {text}\n")
            return self.run_check("connections", HB_PROC_NET=net, HB_CONFIG=conf)

        listen = ("0100007F:04D2", "00000000:0000", "0A")              # 127.0.0.1:1234 listening: no client
        client = ("146433C6:04D2", "0A6433C6:D431", "01")              # 198.51.100.20:1234 <- 198.51.100.10
        outbound = ("146433C6:D431", "0A0B0C0D:04D2", "01")             # this box connected to someone's 1234
        tables(tcp=[listen, outbound])
        self.assertEqual(ports("[]"), (0, ""))
        self.assertEqual(ports("[1234]"), (0, ""))
        tables(tcp=[listen, client])
        self.assertEqual(ports("[1234]"), (1, "1 connection(s) to port 1234, from 198.51.100.10"))
        self.assertEqual(ports("[22]"), (0, ""))
        # IPv6, and an IPv4 client on a socket listening on both
        v6 = ("00000000000000000000000001000000:04D2", "B80D0120000000000000000001000000:9C40", "01")
        mapped = ("0000000000000000FFFF0000146433C6:04D2", "0000000000000000FFFF00000A6433C6:9C41", "01")
        tables(tcp6=[v6, mapped, ("00000000000000000000000001000000:04D2", "B80D0120000000000000000002000000:9C42", "06")])
        self.assertEqual(ports("[1234]"), (1, "2 connection(s) to port 1234, from 198.51.100.10, 2001:db8::1"))
        # a wrong setting keeps the box busy rather than let a reboot through
        self.assertEqual(ports('["1234"]'), (1, "busy.ports: '1234' is not a port (busy until hb.toml says which)"))
        self.assertEqual(ports('""')[0], 1)
        self.assertEqual(ports("{}")[0], 1)
        # so does a table it can't read; no tcp6 at all (no IPv6) is fine
        os.unlink(os.path.join(net, "tcp6"))
        self.assertEqual(ports("[1234]"), (0, ""))
        os.unlink(os.path.join(net, "tcp"))
        self.assertEqual(ports("[1234]"), (1, f"can't tell who is connected to busy.ports: {net}/tcp is missing"))
        self.assertEqual(ports("[]"), (0, ""))                          # no ports: nothing to read

    def test_web_shell_input(self):
        state, pts = tempfile.mkdtemp(), tempfile.mkdtemp()
        with open(os.path.join(state, "activity"), "w") as f:
            f.write(f"{int(time.time()) - 120}\n")
        rc, out = self.run_check("sessions", HB_PTS=pts, HB_WEBSHELL_STATE=state)
        self.assertEqual((rc, "the web shell 2 min ago" in out), (1, True))
        with open(os.path.join(state, "activity"), "w") as f:
            f.write(f"{int(time.time()) - 7200}\n")
        self.assertEqual(self.run_check("sessions", HB_PTS=pts, HB_WEBSHELL_STATE=state)[0], 0)


class BootTimeTest(unittest.TestCase):
    def test_boot_time_is_in_the_past(self):
        self.assertTrue(0 < up.util.boot_time() <= time.time())

    def test_boot_id_is_this_boots(self):
        b = up.util.boot_id()
        self.assertRegex(b, r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertEqual(up.util.boot_id(), b)
        self.assertTrue(up.util.in_this_boot(0, b))             # the id decides, whatever the time
        self.assertFalse(up.util.in_this_boot(time.time(), "00000000-0000-0000-0000-000000000000"))
        self.assertTrue(up.util.in_this_boot(time.time(), None))
        self.assertFalse(up.util.in_this_boot(0, None))


class DigestTest(unittest.TestCase):
    def setUp(self):
        self.state = temp_state(self)
        for name in ("boot_time", "boot_id"):
            self.addCleanup(setattr, digest.util, name, getattr(digest.util, name))
        digest.util.boot_time = lambda: 0                      # booted long before the reboot began waiting
        digest.util.boot_id = lambda: "boot-1"
        now = time.time()
        with open(os.path.join(self.state, "status.json"), "w") as f:
            json.dump({"ts": now, "checks": {"backup": {"level": "ok", "detail": "ok: last backup 3 h ago"},
                                             "clean": {"level": "ok", "detail": "ok: 92 GB reclaimable (dry run)"},
                                             "health.disk": {"level": "ok", "detail": "ok: / 41%"},
                                             "share": {"level": "warn", "detail": "warn: pending smb"}}}, f)
        os.makedirs(os.path.join(self.state, "upgrade"))
        with open(os.path.join(self.state, "upgrade", "state.json"), "w") as f:
            json.dump({"dnf": {"at": now - 3600, "rc": 0, "changed": ["bash.x86_64", "kernel-core.x86_64"]},
                       "reboot": {"needed_since": now - 8 * 86400, "needed_boot": "boot-1",
                                  "busy": "tmux session web runs claude", "why": "kernel 7.2.14 is installed"}}, f)

    def test_compose(self):
        yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        c = {"digest": {"reminders": [f"{yesterday} clean.dry_run = false", "2999-01-01 not yet", "soon whatever"]}}
        text, short, rem = digest.compose(c)
        self.assertIn("A REBOOT HAS WAITED", text)
        self.assertIn("upgrade: 2 packages, new kernel, reboot waiting", short)
        self.assertIn("backup last backup 3 h ago", short)
        self.assertIn("WARN  share: warn: pending smb", text)
        self.assertEqual(rem, [f"{yesterday}: clean.dry_run = false", "(not a date: 'soon whatever')"])
        banner = status.render({"ts": time.time(), "checks": {"backup": {"level": "ok", "detail": "ok"}}}, [],
                               {"ts": time.time(), "short": short, "reminders": rem})
        self.assertIn("last night: upgrade: 2 packages", banner)
        self.assertIn(f"reminder: {yesterday}: clean.dry_run = false", banner)
        stale = status.render({"ts": time.time(), "checks": {}}, [], {"ts": time.time() - 2 * 86400, "short": "x"})
        self.assertNotIn("last night", stale)

    def test_unattended_upgrades_night(self):
        # Debian, Ubuntu: hb's record of what unattended-upgrades did, in the same words
        path = os.path.join(self.state, "upgrade", "state.json")
        with open(path, "w") as f:
            json.dump({"apt": {"at": time.time() - 600, "rc": 1, "ran": time.time() - 3600, "error": "Installing the upgrades failed!",
                               "changed": ["libc6:amd64", "linux-image-7.0.0-44-generic:amd64", "linux-image-generic:amd64"]},
                       "dpkg_audit": "dpkg left php8.5-fpm half-installed or half-configured (dpkg --audit; sudo dpkg --configure -a)"}, f)
        line, notes = digest.upgrade_line(time.time())
        self.assertEqual(line, "upgrade: 3 packages (FAILED), new kernel")
        self.assertEqual(notes, ["unattended-upgrades failed: Installing the upgrades failed!",
                                 "A package is half-installed: dpkg left php8.5-fpm half-installed or half-configured "
                                 "(dpkg --audit; sudo dpkg --configure -a)"])
        with open(path, "w") as f:                    # when it last ran couldn't be read: not a plain night
            json.dump({"apt": {"at": time.time() - 600, "rc": 0, "ran": 0, "error": "", "changed": ["bash:amd64"],
                               "unread": True}}, f)
        self.assertEqual(digest.upgrade_line(time.time()), ("upgrade: 1 package (result unknown)", []))

    def test_a_reboot_belongs_to_the_night_after_its_upgrade(self):
        # a sandbox's digest: last night's new kernel beside the day before's reboot, which kept its
        # kernel, read "new kernel, rebooted 12:45 (X → X)" while the new kernel's reboot still waited
        path = os.path.join(self.state, "upgrade", "state.json")
        now, running = time.time(), os.uname().release
        with open(path) as f:
            st = json.load(f)

        def line(**reboot):
            st["reboot"].update(reboot)
            with open(path, "w") as f:
                json.dump(st, f)
            return digest.upgrade_line(now)[0]
        waiting = "upgrade: 2 packages, new kernel, reboot waiting (busy: tmux session web runs claude)"
        # older records (no night, no boot id): it came after the upgrade's record, before this boot.
        # The sandbox's: the day before's reboot happened (booted since), but before last night's run
        digest.util.boot_time = lambda: now - 20 * 3600 + 60
        self.assertEqual(line(needed_since=now - 3000, rebooted_at=now - 20 * 3600, from_kernel=running), waiting)
        digest.util.boot_time = lambda: now - 600
        self.assertRegex(line(rebooted_at=now - 1800, from_kernel="6.0.0-old", needed_boot="boot-0"),   # its wait: the boot before
                         rf"new kernel, rebooted \d\d:\d\d \(6\.0\.0-old → {re.escape(running)}\)$")
        self.assertRegex(line(from_kernel=running), r"rebooted \d\d:\d\d \(kernel unchanged\)$")   # Ubuntu's libc6
        # Codex review 10 Dec: the night hb upgrade recorded decides, not apt.at (a retry moves it on)
        st["night"], st["dnf"]["at"] = "2026-12-10", now - 60
        self.assertRegex(line(night="2026-12-10", from_boot="boot-0"), r"rebooted \d\d:\d\d \(kernel unchanged\)$")
        self.assertEqual(line(night="2026-12-09", needed_boot="boot-1"), waiting)   # the night before's; tonight's waits
        # ...and one whose systemctl reboot failed: this boot still runs, the reboot still waits
        self.assertEqual(line(night="2026-12-10", from_boot="boot-1", needed_boot="boot-1"), waiting)
        # round 2: one that failed, then someone rebooted by hand: no reboot by hb to tell
        self.assertEqual(line(from_boot="boot-0", needed_boot="boot-0", failed=True), "upgrade: 2 packages, new kernel")
        # ...and tonight's reboot beside a newer wait (a kernel installed after it, in this boot)
        self.assertRegex(line(failed=False, needed_boot="boot-1"),
                         r"rebooted \d\d:\d\d \(kernel unchanged\), reboot waiting \(busy: tmux session web runs claude\)$")
        self.assertEqual(digest.kernel_change("a", "a"), "(kernel unchanged)")
        self.assertEqual(digest.kernel_change(None, "b"), "(? → b)")

    def test_a_boot_since_ends_the_wait(self):
        digest.util.boot_time = lambda: time.time() - 60     # rebooted by hand after the night's run
        digest.util.boot_id = lambda: "boot-2"
        text, short, _ = digest.compose({"digest": {"reminders": []}})
        self.assertIn("upgrade: 2 packages, new kernel", short)
        self.assertNotIn("reboot waiting", short)
        self.assertNotIn("A REBOOT HAS WAITED", text)

    def test_a_reboot_after_the_digest_is_told_by_the_next(self):
        """One at 06:57, after a wait for coding agents, comes when the night's digest (06:45) is written."""
        now = time.time()
        rebooted = now - 86400 + 720                       # yesterday, 12 minutes after yesterday's digest
        os.makedirs(os.path.join(self.state, "digest"), exist_ok=True)

        def line(digest_at):
            with open(os.path.join(self.state, "digest", "latest.json"), "w") as f:
                json.dump({"ts": digest_at}, f)
            with open(os.path.join(self.state, "upgrade", "state.json"), "w") as f:
                json.dump({"night": "2026-12-21", "dnf": {"at": now - 7200, "rc": 0, "changed": []},
                           "reboot": {"rebooted_at": rebooted, "night": "2026-12-20", "from_boot": "boot-0", "from_kernel": os.uname().release}}, f)
            return digest.upgrade_line(now)[0]
        self.assertEqual(line(now - 86400), "upgrade: 0 packages, rebooted "
                         f"{datetime.datetime.fromtimestamp(rebooted):%d %b %H:%M} (kernel unchanged)")
        self.assertEqual(line(rebooted + 60), "upgrade: 0 packages")       # told already

    def test_an_agent_that_cant_be_told_is_a_note(self):
        now = time.time()
        with open(os.path.join(self.state, "upgrade", "state.json"), "w") as f:
            json.dump({"night": "x", "dnf": {"at": now - 7200, "rc": 0}, "reboot": {
                "needed_since": now - 7200, "needed_boot": "boot-1", "busy": "x", "agents": ["agy 12 (alice): agy takes messages only in herdr"]}}, f)
        self.assertIn("agy 12 (alice)", digest.upgrade_line(now)[1][0])

    def test_a_clock_step_is_no_reboot(self):
        digest.util.boot_time = lambda: time.time() - 60     # the clock stepped: the boot time moved, the id didn't
        text, short, _ = digest.compose({"digest": {"reminders": []}})
        self.assertIn("reboot waiting 8 days", short)
        self.assertIn("A REBOOT HAS WAITED", text)

    def test_a_wait_recorded_before_hb_kept_the_boot_id(self):
        path = os.path.join(self.state, "upgrade", "state.json")
        with open(path) as f:
            st = json.load(f)
        del st["reboot"]["needed_boot"]
        with open(path, "w") as f:
            json.dump(st, f)
        self.assertIn("reboot waiting 8 days", digest.compose({"digest": {"reminders": []}})[1])
        digest.util.boot_time = lambda: time.time() - 60     # the boot time decides
        self.assertNotIn("reboot waiting", digest.compose({"digest": {"reminders": []}})[1])

    def test_the_worker_machines(self):
        now = time.time()
        os.makedirs(os.path.join(self.state, "machines"))
        with open(os.path.join(self.state, "machines", "state.json"), "w") as f:
            json.dump({"machines": {
                "m1": {"kernel": "6.1.190-237.446", "advisories": 0, "reboot": "", "at": now - 3600},
                "m2": {"kernel": "6.1.189-236.400", "advisories": 3, "reboot": "kernel 6.1.190 is set to boot",
                       "reboot_since": now - 9 * 86400, "at": now - 3600},
                "m3": {"kernel": "6.1.190-237.446", "advisories": 1, "at": now - 3600}},
                "upgrades": {"m1": {"state": "done", "changed": 12, "finished": now - 5 * 3600},
                             "m2": {"state": "failed", "why": "Cannot download repomd.xml", "finished": now - 5 * 3600},
                             "m3": {"state": "done", "changed": 4, "finished": now - 3 * 86400}},
                "reboots": {"m1": {"state": "back", "at": now - 4 * 3600, "from_kernel": "6.1.189-236.400",
                                   "to_kernel": "6.1.190-237.446"},
                            "m3": {"state": "back", "at": now - 2 * 3600, "from_kernel": "6.1.190-237.446",
                                   "to_kernel": "6.1.190-237.446"}}}, f)
        text, short, _ = digest.compose({"digest": {"reminders": []}}, now=now)
        self.assertIn("machines: 1 upgraded, 2 rebooted", short)
        self.assertIn("machines:  3 (hb machines)", text)
        self.assertRegex(text, r"  m1: upgraded \d\d:\d\d \(12 packages\), rebooted \d\d:\d\d "
                               r"\(6\.1\.189-236\.400 → 6\.1\.190-237\.446\); kernel 6\.1\.190-237\.446, 0 advisories waiting")
        self.assertIn("  m2: upgrade FAILED; kernel 6.1.189-236.400, 3 advisories waiting, reboot waiting 9 days", text)
        self.assertRegex(text, r"  m3: rebooted \d\d:\d\d \(kernel unchanged\); kernel 6\.1\.190-237\.446, "
                               r"1 advisory waiting")
        self.assertIn("!! m2: the upgrade failed: Cannot download repomd.xml", text)
        self.assertIn("!! A REBOOT HAS WAITED 9 DAYS ON m2: kernel 6.1.190 is set to boot", text)

    def test_no_machines_no_section(self):
        text, short, _ = digest.compose({"digest": {"reminders": []}})
        self.assertNotIn("machines", text)
        self.assertNotIn("machines", short)

    def test_drift_and_disk_scan(self):
        now = time.time()
        os.makedirs(os.path.join(self.state, "inventory"))
        with open(os.path.join(self.state, "inventory", "drift.jsonl"), "w") as f:
            f.write(json.dumps({"ts": now - 2 * 86400, "changes": ["package added: old"]}) + "\n")
            f.write(json.dumps({"ts": now - 3600, "changes": [f"package added: p{i}" for i in range(14)]}) + "\n")
        with open(os.path.join(self.state, "status.json")) as f:
            cache = json.load(f)
        cache["checks"]["disk"] = {"level": "ok", "detail": "ok: scanned 01 Nov: 192.3 GB in 2.3 M files"}
        with open(os.path.join(self.state, "status.json"), "w") as f:
            json.dump(cache, f)
        text, short, _ = digest.compose({"digest": {"reminders": []}}, now=now)
        self.assertIn("changes:   14 in 24 h (hb inventory drift)", text)
        self.assertIn("  package added: p11\n  and 2 more", text)
        self.assertNotIn("package added: old", text)
        self.assertIn("disk scan: scanned 01 Nov: 192.3 GB in 2.3 M files (hb disk)", text)
        self.assertIn("14 changes to the system", short)


if __name__ == "__main__":
    unittest.main()
