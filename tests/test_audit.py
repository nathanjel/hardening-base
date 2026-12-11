"""hb-audit: the journal's lines read (sshd, sudo, systemd), days merged, a month composed, sealed
and chained (the journal and the clock faked; state in a temporary folder), and hb-status's daily
tally that it keeps."""
import contextlib
import copy
import datetime
import io
import os
import shutil
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config, util  # noqa: E402

audit = load_tool("audit")
status = load_tool("status")

DAY = datetime.date(2026, 11, 3)
T0 = audit.bounds(DAY)[0]


def e(msg, at=3600, **fields):
    return {"MESSAGE": msg, "ts": T0 + at, **fields}


SSHD = [
    e("Accepted publickey for deployer from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:AbCdEf0123456789"),
    e("Accepted keyboard-interactive/pam for deployer from 192.0.2.10 port 50200 ssh2", at=7200),
    e("Invalid user admin from 198.51.100.7 port 4022"),
    e("User root from 198.51.100.8 not allowed because none of user's groups are listed in AllowGroups"),
    e("Failed password for deployer from 198.51.100.9 port 22 ssh2"),
    e("Failed password for invalid user oracle from 198.51.100.9 port 23 ssh2"),
    e("error: maximum authentication attempts exceeded for root from 198.51.100.8 port 1 ssh2 [preauth]"),
    e("Connection closed by 198.51.100.7 port 4022 [preauth]"),
]
SUDO = [
    e("deployer : TTY=pts/0 ; PWD=/home/deployer ; USER=root ; COMMAND=/usr/local/sbin/hb integrity scan"),
    e("deployer : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/deployer ; USER=root ; COMMAND=/usr/bin/dnf upgrade"),
    e("moves : command not allowed ; TTY=pts/1 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"),
    e("   root : PWD=/ ; USER=root ; ENV=SNAP=1 ; COMMAND=/snap/bin/microk8s kubectl get nodes"),
    e("    root : (command continued) LD_LIBRARY_PATH=/x"),
    e("deployer : TTY=pts/0 ; PWD=/tmp ; USER=www-data ; ENV=A=1 B=2 ; COMMAND=/usr/bin/wp plugin list"),
    e("pam_unix(sudo:session): session opened for user root(uid=0) by deployer(uid=1001)"),
]


def cfg(**keys):
    c = copy.deepcopy(config.DEFAULTS)
    c["audit"].update(enabled=True, **keys)
    return c


class ParseTest(unittest.TestCase):
    def test_sshd(self):
        audit.known_accounts = lambda: {"root", "deployer"}
        self.addCleanup(setattr, audit, "known_accounts", audit.known_accounts)
        logins, refused = audit.logins_and_refused(SSHD)
        self.assertEqual(logins, [
            {"ts": T0 + 3600, "user": "deployer", "method": "publickey", "from": "192.0.2.10", "key": "ED25519 SHA256:AbCdEf0123456789"},
            {"ts": T0 + 7200, "user": "deployer", "method": "keyboard-interactive/pam", "from": "192.0.2.10"}])
        self.assertEqual(refused["kinds"], {"invalid user": 1, "not allowed": 1, "failed": 2, "too many tries": 1})
        self.assertEqual(refused["addresses"], ["198.51.100.7", "198.51.100.8", "198.51.100.9"])
        self.assertEqual(refused["accounts"], {"root": 2, "deployer": 1})        # oracle and admin aren't accounts here

    def test_sudo(self):
        uses = audit.sudo_uses(SUDO)
        self.assertEqual([(u["user"], u["as"], u["command"], u["refused"]) for u in uses], [
            ("deployer", "root", "/usr/local/sbin/hb integrity scan", ""),
            ("deployer", "root", "/usr/bin/dnf upgrade", "3 incorrect password attempts"),
            ("moves", "root", "/usr/bin/cat /etc/shadow", "command not allowed"),
            ("deployer", "www-data", "/usr/bin/wp plugin list", "")])           # root's own (snap's) left out

    def test_jobs(self):
        js = audit.jobs([e("", UNIT="hb-backup.service", JOB_RESULT="done"), e("", UNIT="hb-dump.service", JOB_RESULT="failed"),
                         e("", UNIT="sshd.service", JOB_RESULT="done"), e("", UNIT="hb-status.timer", JOB_RESULT="done")])
        self.assertEqual([(j["unit"], j["result"]) for j in js], [("hb-backup", "done"), ("hb-dump", "failed")])


class DayTest(unittest.TestCase):
    def setUp(self):
        d = temp_state(self)
        self.addCleanup(shutil.rmtree, d, True)
        self.ssh, self.sudo, self.sd = list(SSHD), list(SUDO), [
            e("", MESSAGE_ID=audit.JOB_DONE, UNIT="hb-backup.service", JOB_RESULT="done"),
            e("", at=90, MESSAGE_ID=audit.STARTUP)]

        def journal(since, until, *matches, fields=None):
            if "SYSLOG_IDENTIFIER=sudo" in matches:
                src = self.sudo
            elif "_PID=1" in matches:
                src = self.sd
            else:
                src = self.ssh
            return [x for x in src if since <= x["ts"] < until]
        self.addCleanup(setattr, audit, "journal", audit.journal)
        audit.journal = journal
        self.addCleanup(setattr, audit, "known_accounts", audit.known_accounts)
        audit.known_accounts = lambda: {"root", "deployer"}
        self.addCleanup(setattr, audit, "bans", audit.bans)
        audit.bans = lambda s, t: [{"ts": T0 + 5, "jail": "sshd", "ip": "198.51.100.8"}]

    def test_a_day_noted_and_kept_when_the_source_forgets(self):
        rec = audit.note(DAY)
        self.assertEqual(len(rec["logins"]), 2)
        self.assertEqual(rec["boots"], [T0 + 90])
        self.assertEqual(rec["jobs"], [{"ts": T0 + 3600, "unit": "hb-backup", "result": "done"}])
        self.assertEqual(rec["bans"][0]["ip"], "198.51.100.8")
        self.ssh, self.sudo, self.sd = SSHD[1:3], [], []        # the journal rotated: lines gone
        audit.bans = lambda s, t: []                               # fail2ban purged its day-old bans
        rec = audit.note(DAY)
        self.assertEqual(len(rec["logins"]), 2)
        self.assertEqual(len(rec["sudo"]), 4)
        self.assertEqual(rec["refused"]["kinds"]["failed"], 2)
        self.assertEqual(rec["boots"], [T0 + 90])
        self.assertEqual(len(rec["bans"]), 1)

    def test_an_unreadable_journal_is_named(self):
        audit.journal = lambda *a, **k: None
        rec = audit.note(DAY)
        self.assertEqual(rec["unread"], ["journal (sshd)", "journal (sudo)", "journal (systemd)"])
        self.assertNotIn("logins", rec)

    def month(self, month="2026-11"):
        for d in audit.month_days(month)[:3]:
            dd = d
            rec = {"day": dd.isoformat(), "logins": [{"ts": audit.bounds(dd)[0] + 60, "user": "deployer",
                                                      "method": "publickey", "from": "192.0.2.10", "key": "ED25519 SHA256:x"}],
                   "jobs": [{"ts": audit.bounds(dd)[0] + 60, "unit": "hb-upgrade", "result": "done"}],
                   "upgrade": [{"ts": audit.bounds(dd)[0] + 60, "what": "upgrade", "rc": 0, "changed": 3, "error": ""}],
                   "checks": {"runs": 96, "checks": {"integrity": {"ok": 96, "warn": 0, "fail": 0, "worst": "ok",
                                                                   "last_detail": "every program and library as installed"},
                                                     "backup": {"ok": 90, "warn": 0, "fail": 6, "worst": "fail",
                                                                "worst_detail": "the repository is locked",
                                                                "last_detail": "last backup 2 h ago"}}}}
            util.write_json(audit.day_path(dd), rec)

    def test_the_report(self):
        self.month()
        text = "\n".join(audit.compose(cfg(title="Example box"), "2026-11", ()))
        self.assertIn("# Example box: security evidence, November 2026", text)
        self.assertIn("- Days noted: 3 of 30 (missing: 2026-11-04, ", text)
        self.assertIn("| Patching | 8.8 | hb-upgrade: 3 runs, 3 ok; 9 packages changed; 0 boots;", text)
        self.assertIn("| Package integrity | 8.7, 8.19 | checked on 3 days, ok throughout. At the end: every program", text)
        self.assertIn("| Backups and restore drills | 8.13, 5.30 | hb-backup: no runs recorded; restore drills: 0; "
                      "checked on 3 days; failed on 3 days. At the end: last backup 2 h ago |", text)
        self.assertIn("| deployer | 3 | publickey 3 | 192.0.2.10 | ED25519 SHA256:x |", text)
        self.assertIn("- 2026-11-01 backup: the repository is locked", text)
        self.assertIn("## Patching (Annex A 8.8)", text)
        self.assertIn("- The report before: none (this is the first)", text)
        plain = "\n".join(audit.compose(cfg(controls=""), "2026-11", ()))
        self.assertNotIn("Annex A", plain)
        self.assertIn("| Area | This month |", plain)

    def test_an_apt_night_that_couldnt_be_read_is_unknown_not_ok(self):
        # hb upgrade on Debian, Ubuntu: when apt's daily upgrade last ran couldn't be read from systemd
        now = time.time()
        os.makedirs(os.path.join(util.STATE, "upgrade"), exist_ok=True)
        util.write_json(os.path.join(util.STATE, "upgrade", "state.json"),
                        {"apt": {"at": now, "rc": 0, "ran": 0, "changed": [], "error": "", "unread": True}})
        (fact,) = audit.upgrade_facts(now - 60, now + 60)
        self.assertTrue(fact["unread"])
        self.month()
        first = audit.day_path(audit.month_days("2026-11")[0])
        rec = util.read_json(first, {})
        rec["upgrade"] = [{**rec["upgrade"][0], "changed": 0, "unread": True}]
        util.write_json(first, rec)
        text = "\n".join(audit.compose(cfg(), "2026-11", ()))
        self.assertIn("| unknown: when apt's daily upgrade ran couldn't be read | 0 |", text)
        self.assertEqual(text.count("| ok | 3 |"), 2)                 # the other two nights

    def test_sealed_once_and_chained(self):
        self.month("2026-10")
        self.month("2026-11")
        c = cfg()
        self.assertTrue(audit.seal(c, "2026-10"))
        self.assertFalse(audit.seal(c, "2026-10"))                # written once
        self.assertTrue(audit.seal(c, "2026-11"))
        with open(audit.report_path("2026-11")) as f:
            self.assertIn(f"- The report before: 2026-10.md, sha256 {audit.sha256(audit.report_path('2026-10'))}", f.read())
        self.assertIsNone(audit.chain_problem())
        with open(audit.report_path("2026-10"), "a") as f:
            f.write("an edit\n")
        self.assertEqual(audit.chain_problem(), "2026-10.md changed after it was sealed (it no longer matches 2026-11.md's record of it)")
        rc, line = audit.verdict(c, now=time.mktime((2026, 12, 2, 12, 0, 0, 0, 0, -1)))
        self.assertEqual(rc, 2)

    def test_run_notes_two_days_and_seals_the_month_before(self):
        self.month("2026-11")
        now = time.mktime((2026, 12, 1, 0, 20, 0, 0, 0, -1))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            audit.do_run(cfg(), now=now)
        self.assertTrue(out.getvalue().startswith("sealed "))
        self.assertTrue(os.path.exists(audit.day_path(datetime.date(2026, 11, 30))))
        self.assertTrue(os.path.exists(audit.day_path(datetime.date(2026, 12, 1))))
        self.assertTrue(os.path.exists(audit.report_path("2026-11")))
        self.assertEqual(audit.verdict(cfg(), now=now), (0, "ok: days noted; 1 month sealed, the latest 2026-11"))

    def test_verdicts(self):
        self.assertEqual(audit.verdict(copy.deepcopy(config.DEFAULTS)), (0, "ok: not configured"))
        now = time.mktime((2026, 12, 5, 12, 0, 0, 0, 0, -1))
        self.assertEqual(audit.verdict(cfg(), now=now)[0], 1)                       # nothing noted lately
        self.month("2026-11")
        util.write_json(audit.day_path(datetime.date(2026, 12, 4)), {"day": "2026-12-04"})
        self.assertEqual(audit.verdict(cfg(), now=now), (1, "warn: 2026-11 isn't sealed (sudo hb audit run)"))
        self.assertIn("keep_days", audit.settings_problem(cfg(keep_days=30)))
        self.assertIn("controls", audit.settings_problem(cfg(controls="soc2")))


class TallyTest(unittest.TestCase):
    def setUp(self):
        d = temp_state(self)
        self.addCleanup(shutil.rmtree, d, True)

    def test_a_day_of_refreshes(self):
        now = time.mktime((2026, 12, 2, 10, 0, 0, 0, 0, -1))
        status.tally_day({"backup": ("ok", "fine"), "integrity": ("ok", "as installed")}, now)
        status.tally_day({"backup": ("fail", "locked"), "integrity": ("ok", "as installed")}, now + 900)
        status.tally_day({"backup": ("warn", "slow"), "integrity": ("ok", "as installed")}, now + 1800)
        day = util.read_json(os.path.join(status.days_dir(), "2026-12-02.json"), {})
        self.assertEqual(day["runs"], 3)
        b = day["checks"]["backup"]
        self.assertEqual((b["ok"], b["warn"], b["fail"], b["worst"], b["worst_detail"], b["last"], b["last_detail"]),
                         (1, 1, 1, "fail", "locked", "warn", "slow"))
        util.write_json(os.path.join(status.days_dir(), "2026-10-01.json"), {})
        status.tally_day({}, now + 2700)
        self.assertFalse(os.path.exists(os.path.join(status.days_dir(), "2026-10-01.json")))   # past DAYS_KEPT


if __name__ == "__main__":
    unittest.main()
