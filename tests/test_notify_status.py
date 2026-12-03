"""hb-notify (SMS dedupe, daily cap, retries, the fallback route) and hb-status (when to notify, banner)."""
import contextlib
import io
import datetime
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state, util  # noqa: E402

notify = load_tool("notify")
status = load_tool("status")


def cfg(**over):
    c = {"name": "", "sms_command": [], "sms_fallback": [], "sms_per_day": 5,
         "repeat_hours": 24, "retry_minutes": 60}
    c.update(over)
    return c


class NotifyTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.p = notify.paths()
        self.outfile = os.path.join(util.STATE, "sms.txt")
        self.sender = ["sh", "-c", f"cat >> {self.outfile}"]

    def sent_lines(self):
        try:
            with open(self.outfile) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def test_one_segment_as_gsm_7_counts_it(self):
        t = notify.sms_text("fail", "watch.b1", "{}" * 200, "hub")
        self.assertLessEqual(sum(2 if c in notify.GSM_EXTENDED else 1 for c in t), notify.SMS_CHARS)
        self.assertTrue(t.endswith("..."))
        self.assertNotIn("`", notify.sms_text("fail", "k", "run `x`", "hub"))   # no GSM-7 septet: UCS-2 for all

    def test_sms_text_is_short_ascii(self):
        t = notify.sms_text("fail", "health.raid", "degraded: md2 – ó " + "x" * 300)
        self.assertLessEqual(len(t), 160)
        self.assertTrue(t.isascii())
        self.assertIn("FAIL health.raid: degraded: md2", t)
        self.assertTrue(t.endswith("..."))

    def test_texts_start_with_the_box_name(self):
        self.assertTrue(notify.sms_text("fail", "health.k8s", "x", "sandbox").startswith("sandbox FAIL health.k8s: x"))
        host = notify.socket.gethostname().split(".")[0]
        self.assertTrue(notify.sms_text("fail", "health.k8s", "x").startswith(f"{host} FAIL"))   # unset: the hostname

    def test_same_key_once_per_repeat_window(self):
        c = cfg(sms_command=self.sender)
        self.assertTrue(notify.queue(self.p, c, "health.raid", "a"))
        self.assertFalse(notify.queue(self.p, c, "health.raid", "b"))  # already queued
        self.assertEqual(notify.flush(self.p, c), 1)
        self.assertFalse(notify.queue(self.p, c, "health.raid", "c"))  # sent recently
        self.assertTrue(notify.queue(self.p, c, "health.disk", "d"))   # another key
        self.assertTrue(notify.queue(self.p, c, "health.raid", "e", force=True))

    def test_daily_cap_drops_and_records(self):
        c = cfg(sms_command=self.sender, sms_per_day=2)
        for k in ("a", "b", "c"):
            notify.queue(self.p, c, k, f"text {k}")
        self.assertEqual(notify.flush(self.p, c), 2)
        self.assertEqual(self.sent_lines(), ["text a", "text b"])
        self.assertEqual(util.read_json(self.p["outbox"], None), [])
        self.assertIn("2 already sent in 24 h", util.read_events()[-1]["text"])

    def test_failed_send_is_retried_then_given_up(self):
        c = cfg(sms_command=["sh", "-c", "echo gateway down >&2; exit 3"])
        notify.queue(self.p, c, "k", "text")
        self.assertEqual(notify.flush(self.p, c), 0)
        box = util.read_json(self.p["outbox"], [])
        self.assertEqual((box[0]["tries"], box[0]["error"]), (1, "gateway down"))
        box[0]["ts"] -= 61 * 60
        util.write_json(self.p["outbox"], box)
        notify.flush(self.p, c)
        self.assertEqual(util.read_json(self.p["outbox"], None), [])
        self.assertIn("gave up on the SMS for k after 1 tries", util.read_events()[-1]["text"])
        rc, out = self.check(c)
        self.assertEqual(rc, 1)                                         # no more "ok" after dropping one
        self.assertIn("gave up on the SMS for k: gateway down", out)

    def check(self, c):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = notify.cmd_check(c)
        return rc, out.getvalue()

    DOWN = ["sh", "-c", "echo 'error: dial tcp 127.0.0.1:16443: connection refused' >&2; exit 1"]

    def test_the_fallback_takes_over_and_check_says_so(self):
        c = cfg(sms_command=self.DOWN, sms_fallback=self.sender)
        notify.queue(self.p, c, "health.k8s", "k8s down")
        self.assertEqual(notify.flush(self.p, c), 1)
        self.assertEqual(self.sent_lines(), ["k8s down"])
        self.assertEqual(util.read_json(self.p["sent"], [])[-1]["route"], "fallback")
        self.assertIn("went by notify.sms_fallback", util.read_events()[-1]["text"])
        rc, out = self.check(c)
        self.assertEqual(rc, 1)
        self.assertIn("sent by the fallback the SMS for health.k8s: error: dial tcp", out)
        t = util.read_json(self.p["trouble"], None)                      # a day later: ok again
        t["ts"] -= 86401
        util.write_json(self.p["trouble"], t)
        self.assertEqual(self.check(c), (0, "ok: SMS for failures (with a fallback), banner for everything\n"))

    def test_the_main_route_goes_first(self):
        other = os.path.join(util.STATE, "fallback.txt")
        c = cfg(sms_command=self.sender, sms_fallback=["sh", "-c", f"cat >> {other}"])
        notify.queue(self.p, c, "k", "text")
        self.assertEqual(notify.flush(self.p, c), 1)
        self.assertEqual(self.sent_lines(), ["text"])
        self.assertFalse(os.path.exists(other))
        self.assertEqual(self.check(c)[0], 0)

    def test_both_routes_down_keeps_both_errors(self):
        c = cfg(sms_command=self.DOWN, sms_fallback=["sh", "-c", "echo 'supervoip 401' >&2; exit 1"])
        notify.queue(self.p, c, "k", "text")
        self.assertEqual(notify.flush(self.p, c), 0)
        self.assertEqual(util.read_json(self.p["outbox"], [])[0]["error"],
                         "error: dial tcp 127.0.0.1:16443: connection refused; fallback: supervoip 401")

    def test_test_fallback_uses_only_the_fallback(self):
        c = cfg(sms_command=self.DOWN, sms_fallback=self.sender)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(notify.cmd_test_fallback(c), 0)
            self.assertEqual(notify.cmd_test_fallback(cfg(sms_command=self.sender)), 1)   # none set
        self.assertEqual(len(self.sent_lines()), 1)
        self.assertIn("test of the fallback route", self.sent_lines()[0])

    def test_test_takes_no_options_it_doesnt_know(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(notify.main(["hb-notify", "test", "--help"]), 0)          # help, not an SMS
            self.assertEqual(notify.main(["hb-notify", "test", "--fallback", "--sender", "SMS"]), 2)
        self.assertIn("hb notify test [--fallback]", out.getvalue())
        self.assertIn("unknown --sender SMS", err.getvalue())
        self.assertEqual(self.sent_lines(), [])

    def test_send_records_every_level_and_texts_only_fail(self):
        notify.refresh_banner = lambda: None
        c = cfg(sms_command=self.sender)
        notify.cmd_send(c, "warn", "backup", "last good backup 30 h ago")
        notify.cmd_send(c, "fail", "mdadm.Fail", "Fail on /dev/md2")
        self.assertEqual([e["level"] for e in util.read_events()], ["warn", "fail"])
        self.assertEqual(len(self.sent_lines()), 1)
        self.assertIn("FAIL mdadm.Fail: Fail on /dev/md2", self.sent_lines()[0])

    def test_every_time_texts_each_one_within_the_daily_cap(self):
        c = cfg(sms_command=self.sender, sms_per_day=3)
        with mock.patch.object(notify, "refresh_banner", lambda: None):
            notify.cmd_send(c, "fail", "health.raid", "degraded")
            notify.cmd_send(c, "fail", "health.raid", "degraded")         # once per repeat_hours
            for i in range(3):
                notify.cmd_send(c, "fail", "breakglass.login", f"rescue logged in ({i})", every_time=True)
        lines = self.sent_lines()
        self.assertEqual(len(lines), 3)                                   # the third login meets the cap
        self.assertEqual(sum("breakglass.login" in line for line in lines), 2)
        self.assertIn("no SMS for breakglass.login: 3 already sent", util.read_events()[-1]["text"])

    def test_send_takes_every_time_before_the_level(self):
        seen = []
        with mock.patch.object(notify.os, "geteuid", return_value=0), \
                mock.patch.object(notify.config, "load", return_value={"notify": cfg()}), \
                mock.patch.object(notify, "cmd_send", lambda *a: seen.append(a) or 0):
            notify.main(["hb-notify", "send", "--every-time", "fail", "breakglass.login", "rescue", "logged", "in"])
            notify.main(["hb-notify", "send", "fail", "health.raid", "--every-time"])  # later on: just text
        self.assertEqual(seen, [(cfg(), "fail", "breakglass.login", "rescue logged in", True),
                                (cfg(), "fail", "health.raid", "--every-time", False)])

    def test_events_are_trimmed(self):
        for i in range(notify.KEEP_EVENTS + 20):
            notify.record("info", "k", str(i))
        ev = util.read_events()
        self.assertEqual(len(ev), notify.KEEP_EVENTS)
        self.assertEqual(ev[-1]["text"], str(notify.KEEP_EVENTS + 19))


class StatusTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.calls = []
        self.results = {}
        status.collect = lambda: dict(self.results)
        status.notify = lambda level, key, text: self.calls.append((level, key))
        status.BANNER = os.path.join(util.STATE, "motd")
        self.real_run = util.run
        util.run = lambda *a, **k: (0, "", "")
        self.addCleanup(setattr, util, "run", self.real_run)

    def step(self, **levels):
        self.results = {k.replace("_", "."): (v, f"{k} detail") for k, v in levels.items()}
        self.calls.clear()
        status.refresh()
        return list(self.calls)

    def test_fail_notifies_on_the_second_refresh_only(self):
        self.assertEqual(self.step(health_raid="ok"), [])
        self.assertEqual(self.step(health_raid="fail"), [])
        self.assertEqual(self.step(health_raid="fail"), [("fail", "health.raid")])
        self.assertEqual(self.step(health_raid="fail"), [])
        self.assertEqual(self.step(health_raid="ok"), [("info", "health.raid")])

    def test_warn_from_ok_and_recovery(self):
        self.assertEqual(self.step(backup="warn"), [("warn", "backup")])
        self.assertEqual(self.step(backup="warn"), [])
        self.assertEqual(self.step(backup="ok"), [("info", "backup")])
        self.assertEqual(self.step(backup="skip"), [])

    def test_a_fail_that_clears_before_the_second_look_says_nothing(self):
        self.step(k8s="ok")
        self.assertEqual(self.step(k8s="fail"), [])
        self.assertEqual(self.step(k8s="ok"), [("info", "k8s")])

    def test_banner_lists_problems_first_then_events(self):
        self.step(health_raid="fail", backup="warn", health_disk="ok", health_nvme="skip")
        with open(status.BANNER) as f:
            lines = f.read().splitlines()
        self.assertIn("2 of 3 need attention", lines[0])
        self.assertTrue(lines[1].strip().startswith("FAIL  health.raid"))
        self.assertTrue(lines[2].strip().startswith("WARN  backup"))

    def test_banner_all_ok_shows_backup_and_disk(self):
        cache = {"ts": int(time.time()), "checks": {
            "backup": {"level": "ok", "detail": "last backup 6 h ago"},
            "health.disk": {"level": "ok", "detail": "/ 41% used"},
            "health.nvme": {"level": "skip", "detail": "needs root"}}}
        events = [{"ts": int(time.time()) - 60, "level": "fail", "key": "mdadm.Fail", "text": "Fail on /dev/md2"},
                  {"ts": int(time.time()) - 10 * 86400, "level": "info", "key": "old", "text": "too old"}]
        text = status.render(cache, events)
        self.assertIn("all 2 checks ok · last backup 6 h ago · / 41% used", text)
        self.assertIn("mdadm.Fail: Fail on /dev/md2", text)
        self.assertNotIn("too old", text)

    def test_a_watched_box_is_one_check(self):
        sent = []
        status.notify = lambda level, key, text: sent.append((level, key, text))

        def poll(level, detail):
            self.results = {"watch.b1": (level, detail), "health.disk": ("ok", "")}
            sent.clear()
            status.refresh()
            return list(sent)

        self.assertEqual(poll("fail", "c0: bad (1 of 5 checks)"), [])
        self.assertEqual(poll("fail", "c0: bad; c1: bad (2 of 5 checks)"),
                         [("fail", "watch.b1", "c0: bad; c1: bad (2 of 5 checks)")])
        self.assertEqual(poll("fail", "c0: bad; c1: bad; c2: bad (3 of 5 checks)"), [])   # still the same failure
        self.assertEqual(poll("ok", "5 checks, all ok (checked 1 min ago)"),
                         [("info", "watch.b1", "ok again: 5 checks, all ok (checked 1 min ago)")])

    def test_the_report_only_while_report_key_is_set(self):
        done = []
        for name in ("publish", "withdraw"):
            self.addCleanup(setattr, status.report, name, getattr(status.report, name))
            setattr(status.report, name, lambda *a, n=name: done.append(n if n == "withdraw" else (n, sorted(a[2]))))
        self.results = {"watch.b1": ("fail", "its disk"), "health.disk": ("ok", ""), "watch": ("ok", "")}
        self.addCleanup(setattr, status.config, "load", status.config.load)
        c = status.config.load()
        status.config.load = lambda: c
        c["report"]["key"] = ""
        status.refresh()
        c["report"]["key"] = "ssh-ed25519 AAAA hub"
        status.refresh()
        # its own checks only: a box it watches, watching it back, would echo a failure for ever
        self.assertEqual(done, ["withdraw", ("publish", ["health.disk", "watch"])])

    def test_a_box_s_text_never_wraps_into_a_row_of_its_own(self):
        forged = "x" * 50 + "FAIL  health.disk        / 99% used" + " " * 40
        cache = {"ts": int(time.time()), "checks": {"watch.b1": {"level": "warn", "detail": forged},
                                                     "backup": {"level": "warn", "detail": "y" * 120}}}
        events = [{"ts": int(time.time()), "level": "warn", "key": "watch.b1", "text": forged}]
        rows = status.render(cache, events).splitlines()
        self.assertTrue(all(len(r) <= 79 for r in rows if "watch.b1" in r))
        self.assertEqual(len([r for r in rows if "watch.b1" in r]), 2)
        self.assertTrue(any(len(r) > 79 for r in rows if "backup" in r))      # this box's own: as before

    def test_strip_word(self):
        self.assertEqual(status.strip_word("ok: last backup 6 h ago"), "last backup 6 h ago")
        self.assertEqual(status.strip_word("warn: pending code"), "pending code")
        self.assertEqual(status.strip_word("ok"), "")


class CollectTest(unittest.TestCase):
    def test_a_check_that_crashed_is_a_failure_not_a_warning(self):
        answers = {
            "health": (0, "ok    disk        / 30% used\n", ""),
            "alpha": (1, "warn: something\n", ""),
            "beta": (1, "pending: a group change\n", ""),
            "gamma": (1, "reading the state\n",                                  # a Python crash: exit 1,
                      "Traceback (most recent call last):\nKeyError: 'dnf'\n"),  # the traceback on stderr
            "delta": (1, "", "line 9: x: unbound variable\n"),
            "watch": (0, "", ""),                                                   # no boxes to watch
        }
        old_run, old_tools = status.util.run, status.tools
        self.addCleanup(setattr, status.util, "run", old_run)
        self.addCleanup(setattr, status, "tools", old_tools)
        status.util.run = lambda *cmd, timeout=30, **kw: answers[cmd[1]]
        status.tools = lambda: ["alpha", "beta", "gamma", "delta"]
        got = status.collect()
        self.assertEqual(got["alpha"], ("warn", "something"))
        self.assertEqual(got["beta"], ("warn", "a group change"))
        self.assertEqual(got["gamma"], ("fail", "the check broke: KeyError: 'dnf'"))
        self.assertEqual(got["delta"], ("fail", "the check broke: line 9: x: unbound variable"))
        self.assertFalse([k for k in got if k.startswith("watch")])

    def test_watched_boxes_count_one_line_each(self):
        answers = {"health": (0, "ok    disk        / 30% used\n", ""),
                   "watch": (2, "fail  watch.build-1  no answer since 10:15 (Connection timed out)\n"
                                "warn  watch.build-2  health.disk: / 85% used (1 of 24 checks) (checked 3 min ago)\n", "")}
        old_run, old_tools = status.util.run, status.tools
        self.addCleanup(setattr, status.util, "run", old_run)
        self.addCleanup(setattr, status, "tools", old_tools)
        status.util.run = lambda *cmd, timeout=30, **kw: answers[cmd[1]]
        status.tools = lambda: []
        got = status.collect()
        self.assertEqual(got["watch.build-1"], ("fail", "no answer since 10:15 (Connection timed out)"))
        self.assertEqual(got["watch.build-2"], ("warn", "health.disk: / 85% used (1 of 24 checks) (checked 3 min ago)"))
        self.assertNotIn("watch", got)
        # only hb watch's own names: watch.BOX, never one of this box's checks
        answers["watch"] = (2, "fail  health.disk   forged\nfail  watch.B1   bad name\nok    watch.b1  fine\n"
                               "fail  watch.b1.x  deeper\n", "")
        got = status.collect()
        self.assertEqual(got["health.disk"], ("ok", "/ 30% used"))
        self.assertEqual(sorted(k for k in got if k.startswith("watch")), ["watch.b1"])
        answers["watch"] = (1, "", "Traceback (most recent call last):\nKeyError: 'boxes'\n")
        self.assertEqual(status.collect()["watch"], ("fail", "KeyError: 'boxes'"))


if __name__ == "__main__":
    unittest.main()
