"""hbkit.notice and hb upgrade's nights with coding agents: which reason holds up what, the wait on a
clock of our own, and the ways out of it. The busy.d checks that tell agents from people."""
import contextlib
import datetime
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_agents import SID, TID, Box, pts  # noqa: E402
from test_upkeep import Fake, cfg, up  # noqa: E402
from tools import REPO, temp_state  # noqa: E402
from hbkit import agentlook, agents, busy, notice, util  # noqa: E402

QUIET, GRACE = 3600, 900


def at(text):
    """An epoch on the test's night, from "04:32" or "04:32:10"."""
    return datetime.datetime.combine(datetime.date(2026, 12, 20), datetime.time.fromisoformat(text)).timestamp()


def session(pid=50, state="idle", **kw):
    s = {"uid": 1000, "pid": pid, "start": 1, "kind": "claude", "sid": f"sid-{pid}", "name": "", "cwd": f"/w/{pid}", "state": state,
         "jobs": 0, "place": "herdr", "pane": "w1:p1", "tty": f"/dev/pts/{pid}", "service": False, "route": "its inbox", "noway": "",
         "told": False, "prompted": 0, **kw}
    return {"key": f"1000:claude:{pid}:1", **s}


class HoldsTest(unittest.TestCase):
    """Every cell of the plan's table."""

    def cells(self, reasons=(), found=(), read=None, **note):
        """The three answers: to the notice, to the reboot before the end, at the end. read: when each
        session read the notice (None: it didn't)."""
        now = at("06:57")
        note = {"first": at("04:47"), "grace": GRACE, "keys": {}, **note,
                "sessions": {s["key"]: {"read": read} for s in found} if read else {}}
        return [bool(notice.holds(c, list(reasons), list(found), note, now, QUIET)) for c in ("notice", "early", "end")]

    def test_the_boxs_own_reasons(self):
        s = session()
        for check in ("asterisk-calls", "jobs", "hold", "package tool", "processes", "someones-own-check"):
            self.assertEqual(self.cells([{"check": check, "why": "x"}], [s], read=at("04:33")), [True] * 3, check)
        for check in ("terminals", "builds", "load", "connections"):                                       # they only delay it
            self.assertEqual(self.cells([{"check": check, "why": "x"}], [s], read=at("04:33")), [False, True, False], check)
            self.assertEqual(self.cells([{"check": check, "why": "x"}], [s]), [False, True, True], check)     # not told
        self.assertEqual(self.cells([], [s], read=at("04:33")), [False] * 3)

    def test_sessions(self):
        long_ago = at("04:33")
        for s, read, want in ((session(state="idle"), long_ago, [False, False, False]),
                              (session(state="waiting"), long_ago, [False, False, False]),
                              (session(state="working"), long_ago, [False, True, False]),
                              (session(state="idle", jobs=2), long_ago, [False, True, False]),
                              (session(state="unknown", noway="x", route=""), long_ago, [False, True, False]),     # told, then changed
                              (session(state="idle", noway="x", route=""), long_ago, [False, False, False]),
                              (session(state="idle"), None, [False, True, True]),                          # no receipt
                              (session(state="working"), None, [False, True, True]),
                              (session(state="idle", noway="x", route=""), None, [True, True, True]),      # can't be told
                              (session(state="idle"), at("06:50"), [False, True, True]),                   # in its 15 minutes
                              (session(state="idle"), at("06:42"), [False, False, False])):                # just over
            self.assertEqual(self.cells([], [s], read=read), want, (s, read))
        empty = session(kind="codex", sid="", route="nothing to tell")
        self.assertEqual(self.cells([], [empty]), [False] * 3)
        s = session(state="idle")
        for idle, want in ((("06:54", "06:56"), False),                                                      # a person waits: it has finished
                           (("06:55", "06:56"), True),                                                     # or is about to go on:
                           (("06:55", "06:55"), True), (None, True)):                                      # the look took two minutes
            note = {"by": "now", "first": at("04:47"), "grace": GRACE,
                    "sessions": {s["key"]: {"read": at("06:50"), "idle": idle and [at(t) for t in idle]}}}
            self.assertEqual(bool(notice.holds("end", [], [s], note, at("06:57"), QUIET)), want, idle)
            self.assertTrue(notice.holds("end", [], [s], {**note, "by": "night"}, at("06:57"), QUIET))      # at night each has its time

    def test_people(self):
        s, read = session(), at("04:33")
        typed = {"check": "sessions", "why": "input", "tty": "/dev/pts/50", "at": int(at("06:40"))}
        self.assertEqual(self.cells([typed], [s], read=read), [True] * 3)
        own = {"/dev/pts/50": {"person": at("02:00"), "own": at("06:40")}}                                 # hb's own keys
        self.assertEqual(self.cells([typed], [s], read=read, keys=own), [False] * 3)
        self.assertEqual(self.cells([{**typed, "at": at("06:41")}], [s], read=read, keys=own), [True] * 3)  # a key after them
        recent = {"/dev/pts/50": {"person": at("06:30"), "own": at("06:40")}}                              # and before them
        self.assertEqual(self.cells([typed], [s], read=read, keys=recent), [True] * 3)
        self.assertEqual(self.cells([{**typed, "tty": "/dev/pts/9"}], [s], read=read, keys=own), [True] * 3)
        self.assertEqual(self.cells([], [session(prompted=at("06:30"))], read=read), [True] * 3)           # from a phone
        self.assertEqual(self.cells([], [session(prompted=at("05:30"))], read=read), [False] * 3)

    def test_not_before_the_time_they_were_told(self):
        note = {"first": at("04:47"), "grace": GRACE, "sessions": {"1000:claude:50:1": {"read": at("04:30")}}}
        self.assertTrue(notice.holds("early", [], [session()], note, at("04:46:59"), QUIET))
        self.assertFalse(notice.holds("early", [], [session()], note, at("04:47"), QUIET))

    def test_forced(self):
        """It overrides what it always did; the agents still get their notice, their time, and the end."""
        s, read, f = session(), at("04:33"), {"forced": True}
        for check in ("asterisk-calls", "terminals", "sessions", "load"):
            self.assertEqual(self.cells([{"check": check, "why": "x"}], [s], read=read, **f), [False] * 3)
        for check in ("package tool", "processes", "hold"):
            self.assertEqual(self.cells([{"check": check, "why": "x"}], [s], read=read, **f), [True] * 3)
        self.assertEqual(self.cells([], [session(noway="x", route="")], **f), [False] * 3)
        self.assertEqual(self.cells([], [session(state="working")], read=read, **f), [False, True, False])
        self.assertEqual(self.cells([], [s], **f), [False, True, True])
        self.assertEqual(self.cells([], [s], read=at("06:50"), **f), [False, True, True])

    def test_what_was_shown_to_who_said_yes(self):
        s, typed = session(noway="x", route=""), {"check": "sessions", "why": "x", "tty": "/dev/pts/4", "at": int(at("06:40"))}
        call, job = {"check": "asterisk-calls", "why": "1 call"}, {"check": "jobs", "why": "hb-backup is running"}
        hold = {"check": "hold", "why": "until 08:00", "until": 1}
        seen = [call, job, hold]
        ordered = {"by": "now", "shown": json.loads(json.dumps(notice.shown_now(seen, [s])))}              # as the unit reads it
        self.assertEqual(self.cells([{"check": "package tool", "why": "x"}], [s], **ordered), [True] * 3)
        for reasons, found, want in ((seen, [s], False),
                                     ([typed], [s], False),                                                # their answer, or anyone
                                     ([], [{**s, "prompted": at("06:41")}], False),                        # "stop now, please"
                                     ([{**call, "why": "2 calls"}], [s], True),                            # one more
                                     ([{"check": "jobs", "why": "hb-restore is running"}], [s], True),     # another job
                                     ([job, {"check": "jobs", "why": "hb-restore is running"}], [s], True),
                                     ([{"check": "hold", "why": "until 08:00", "until": 2}], [s], True),    # given again since
                                     ([{"check": "someones-own-check", "why": "x"}], [s], True),           # not shown at all
                                     ([], [s, session(51, noway="x", route="")], True)):
            self.assertEqual(self.cells(reasons, found, **ordered), [want] * 3, (reasons, found))
        lost = {"by": "now", "shown": notice.shown_now([], [session()])}                                   # could be told when shown
        self.assertEqual(self.cells([], [session(noway="it doesn't answer", route="")], **lost), [True] * 3)
        self.assertEqual(self.cells([typed], [session()], read=at("04:33")), [True] * 3)                   # nobody ordered it


class Night:
    """A night on a clock of our own. Events are (time, function): what happens on the box, in order."""

    def __init__(self, case, start="04:30", **upgrade):
        self.case, self.t, self.events, self.sent, self.notes, self.log = case, at(start), [], [], [], []
        self.reasons, self.found, self.reads, self.ticks = [], [], {}, [at(f"{h:02}:{m:02}") for h in (5, 6) for m in (0, 30)]
        self.ticks.append(at("04:30") + 86400)
        self.fake = Fake()
        self.cfg = cfg(snaps=[], **upgrade)
        self.ended, self.step, self.tries, self.first_notice = None, 0, [], 1e12
        case.state = temp_state(case)
        case.enterContext(contextlib.redirect_stdout(io.StringIO()))
        for mod, name, val in ((up.util, "run", self.run), (up.util, "busy_by", lambda skip=(): [dict(r) for r in self.reasons]),
                               (up.util, "boot_id", lambda: "boot-1"), (up.util, "notify", lambda *a: self.notes.append((self.hm(), *a))),
                               (up.agents, "sessions", self.sessions), (up.agents, "tell", self.tell),
                               (up, "timer_next", lambda unit: next((datetime.datetime.fromtimestamp(x) for x in self.ticks if x > self.t), None)),
                               (up.distro, "family", lambda: up.distro.REDHAT)):
            case.addCleanup(setattr, mod, name, getattr(mod, name))
            setattr(mod, name, val)
        up.save_state({"night": "2026-12-20", "reboot": {"needed_since": self.t, "why": "new kernel"}})

    def hm(self):
        return f"{datetime.datetime.fromtimestamp(self.t):%H:%M}"

    def run(self, *cmd, **kw):
        if cmd == ("systemctl", "reboot"):
            self.ended = ("reboot", self.hm())
        return self.fake(*cmd, **kw)

    # the clock
    def now(self):
        return self.t

    def wall(self):
        return self.t + self.step

    def sleep(self, seconds):
        until = self.t + max(1, seconds)
        self.happen(until)
        self.t = max(self.t, until)

    def happen(self, until):
        while self.events and self.events[0][0] <= until:
            when, do = self.events.pop(0)
            self.t = max(self.t, when)
            do()

    # the agents
    def sessions(self, uids=None, notice=None):
        ident = notice[0] if notice else None
        if ident and "20 " in ident:                       # a record's row can carry the time the notice was sent
            self.case.assertLessEqual(notice[1], self.first_notice)
        return [{**s, "told": bool(ident) and (s["key"], ident) in self.reads} for s in self.found]

    def tell(self, to, text, cancel, quiet, own=None):
        self.case.assertEqual(quiet, QUIET)
        what = "notice" if "needs a reboot" in text else "off" if "called off" in text else "reminder"
        self.t += 5
        if what == "notice":
            self.first_notice = min(self.first_notice, self.t)
            self.tries += [s["pid"] for s in to]           # noted before it is sent: after a crash it counts
            self.case.assertLessEqual({s["key"] for s in to}, set(notice.load()["sessions"]))
        out = {}
        for s in to:
            real = next((x for x in self.found if x["key"] == s["key"]), None)
            if real and real.get("lost"):                  # its look ended in the middle
                out[s["key"]] = {"sent": None, "why": "hb can't tell whether it got the message"}
                if real["lost"] == "read":
                    self.reads[real["key"], text.split("]")[0] + "]"] = self.t
                continue
            if not real or real.get("deaf"):
                out[s["key"]] = {"sent": False, "why": "its input line has a draft in it"}
                continue
            self.sent.append((self.hm(), what, real["pid"], cancel))
            if not real.get("slow"):
                self.reads[real["key"], text.split("]")[0] + "]"] = self.t
            out[s["key"]] = {"sent": True, "why": "", **real.get("typed", {})}
        return out

    def at(self, when, do):
        self.events.append((at(when), do))

    def change(self, when, pid, **kw):
        self.at(when, lambda: next(s for s in self.found if s["pid"] == pid).update(kw))

    def go(self, forced=False, late=lambda: ""):
        """One run of the timer, from here to its end; (how it ended, when)."""
        self.happen(self.t)
        rc = up.wait_for_agents(self.cfg, up.Due("new kernel", forced, late), self)
        self.case.assertEqual(rc, 0)
        return self.ended or ("no reboot", self.hm())

    def why(self):
        return up.load_state()["reboot"].get("busy")

    def told(self, what):
        return [(t, pid) for t, w, pid, _ in self.sent if w == what]


class NightTest(unittest.TestCase):
    def test_all_idle(self):
        n = Night(self, "04:32")
        n.found = [session(50), session(51, "waiting")]
        self.assertEqual(n.go(), ("reboot", "04:49"))                     # 2 minutes to tell them, 15 to get ready
        self.assertEqual(n.told("notice"), [("04:32", 50), ("04:32", 51)])
        self.assertEqual(n.sent[0][3], True)                              # an open question may be cancelled
        self.assertEqual((n.told("reminder"), n.told("off")), ([], []))
        owner = [x for x in n.notes if x[2] == "upgrade.reboot"]
        self.assertEqual(len(owner), 1)                                   # the owner's line goes out first, once
        self.assertEqual(owner[0][0], "04:32")
        self.assertIn("2 agent sessions told; it comes when they have finished, 04:49 at the earliest, 06:57 at the latest", owner[0][3])
        self.assertEqual(notice.load()["outcome"]["what"], "rebooting")
        self.assertIsNone(notice.open_note())

    def test_the_reboot_comes_when_they_have_finished(self):
        n = Night(self, "04:32")
        n.found = [session(50, "working"), session(51)]
        n.change("05:20:30", 50, state="idle", jobs=1)                    # its turn has ended, its build hasn't
        n.change("05:40:30", 50, jobs=0)
        how, when = n.go()
        self.assertEqual(how, "reboot")
        self.assertIn(when, ("05:41", "05:42"))
        self.assertEqual(n.told("reminder"), [])

    def test_the_end_of_the_window_comes_first(self):
        n = Night(self, "04:32")
        n.found = [session(50, "working"), session(51)]
        n.reasons = [{"check": "builds", "why": "make is running"}, {"check": "load", "why": "load 12"}]
        self.assertEqual(n.go(), ("reboot", "06:57"))
        self.assertEqual(n.told("reminder"), [("06:40", 50)])             # only who still works, once
        self.assertEqual([c for _, w, _, c in n.sent if w == "reminder"], [False])
        self.assertEqual(n.told("off"), [])

    def test_a_call_only_delays_it(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.at("04:40", lambda: n.reasons.append({"check": "asterisk-calls", "why": "1 call"}))
        n.at("05:10:30", n.reasons.clear)
        self.assertEqual(n.go()[1][:4], "05:1")

    def test_somebody_there_at_the_end(self):
        for reason in ({"check": "sessions", "why": "input on /dev/pts/3", "tty": "/dev/pts/3", "at": at("06:50")},
                       {"check": "jobs", "why": "hb-backup is running"}, {"check": "asterisk-calls", "why": "1 call"}):
            n = Night(self, "04:32")
            n.found = [session(50, "working"), session(51)]
            n.at("06:50", lambda r=reason: n.reasons.append(r))
            self.assertEqual(n.go(), ("no reboot", "06:57"))
            self.assertEqual(n.told("off"), [("06:57", 50), ("06:57", 51)])
            self.assertEqual([c for _, w, _, c in n.sent if w == "off"], [False, False])
            self.assertEqual(n.why(), f"called off 06:57: {reason['why']}")
            self.assertNotIn("agents", up.load_state()["reboot"])
            self.assertEqual(notice.load()["outcome"]["what"], "called off")

    def test_once_a_night(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.reasons = [{"check": "jobs", "why": "x"}]
        n.ticks = []
        n.at("04:40", n.reasons.clear)
        n.at("04:42", lambda: n.reasons.append({"check": "jobs", "why": "hb-backup is running"}))
        self.assertEqual(n.go(), ("no reboot", "06:57"))
        sent = len(n.sent)
        n.t, n.reasons = at("06:30"), []
        self.assertEqual(n.go()[0], "no reboot")
        self.assertEqual(len(n.sent), sent)

    def test_a_prompt_from_a_phone(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.change("04:40", 50, prompted=int(at("04:40")))
        self.assertEqual(n.go()[1][:4], "05:4")                           # busy.idle_minutes later

    def test_a_session_that_turns_up(self):
        n = Night(self, "04:32")
        n.found = [session(50, "working")]
        n.at("05:00", lambda: n.found.append(session(51)))
        n.change("05:03", 50, state="idle")
        self.assertIn(n.go()[1], ("05:15", "05:16", "05:17"))             # it has its 15 minutes, too
        self.assertEqual(len(n.told("notice")), 2)
        n = Night(self, "04:32")                                          # after the last call nobody is told any more
        n.found = [session(50, "working")]
        n.at("06:50", lambda: n.found.append(session(51)))
        self.assertEqual(n.go()[0], "no reboot")
        self.assertEqual(n.told("notice"), [("04:32", 50)])
        self.assertEqual(n.told("off")[0][1], 50)
        self.assertIn("claude 51", up.load_state()["reboot"]["busy"])

    def test_one_that_goes_away(self):
        n = Night(self, "04:32")
        n.found = [session(50), session(51, "working")]
        n.at("04:50", lambda: n.found.pop())
        self.assertIn(n.go()[1], ("04:50", "04:51"))

    def test_no_receipt_no_reboot(self):
        n = Night(self, "04:32")
        n.found = [session(50), session(51, slow=True)]
        self.assertEqual(n.go(), ("no reboot", "06:57"))
        self.assertEqual(len(n.told("notice")), 2)                        # sent once, never again
        self.assertEqual(sorted(p for _, p in n.told("off")), [50, 51])
        self.assertIn("claude 51", up.load_state()["reboot"]["agents"][0])
        self.assertNotIn("claude 50", " ".join(up.load_state()["reboot"]["agents"]))

    def test_a_draft_that_goes_away(self):
        n = Night(self, "04:32")
        n.found = [session(50), session(51, deaf=True)]
        n.change("05:00", 51, deaf=False)
        self.assertIn(n.go()[1], ("05:15", "05:16", "05:17"))
        self.assertEqual([p for _, p in n.told("notice")], [50, 51])

    def test_one_that_cant_be_told_keeps_everyone_from_being_told(self):
        n = Night(self, "06:30")
        n.ticks = [at("05:00")]
        n.found = [session(50), session(51, noway="agy takes messages only in herdr", route="")]
        self.assertEqual(n.go(), ("no reboot", "06:40"))
        self.assertEqual(n.sent, [])
        r = up.load_state()["reboot"]
        self.assertIn("agy takes messages only in herdr", r["agents"][0])
        c = cfg(snaps=[])
        up.save_state({**up.load_state(), "dnf": {"at": int(datetime.datetime.now().timestamp()), "rc": 0},
                       "reboot": {**r, "needed_since": datetime.datetime.now().timestamp(), "needed_boot": "boot-1"}})
        rc, line = up.verdict(c)
        self.assertEqual(rc, 1)                                           # from the first night on
        self.assertIn("hb can't tell every coding agent", line)
        self.assertIn("claude 51", line)

    def test_the_run_before_the_next_tick_leaves_it_to_that_one(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.reasons = [{"check": "jobs", "why": "hb-backup is running"}]
        self.assertEqual(n.go(), ("no reboot", "04:32"))
        self.assertEqual((n.why(), n.sent), ("hb-backup is running", []))
        n.t = at("06:30")                                                 # the last one stays, and looks on
        n.at("06:36", n.reasons.clear)
        how, when = n.go()
        self.assertEqual((how, n.told("notice")[0][0]), ("reboot", "06:36"))
        self.assertIn(when, ("06:53", "06:54"))

    def test_an_upgrade_that_ran_past_the_last_tick(self):
        n = Night(self, "06:35")                                          # no tick comes any more: it counts from now
        n.found = [session(50)]
        n.reasons = [{"check": "jobs", "why": "hb-backup is running"}]
        n.at("06:38", n.reasons.clear)
        self.assertEqual(n.go()[0], "reboot")
        n = Night(self, "06:41")
        n.found = [session(50)]
        self.assertEqual(n.go(), ("no reboot", "06:41"))                  # too late to give them their time
        self.assertEqual(n.sent, [])

    def test_a_window_too_short(self):
        n = Night(self, "04:30", window_end="04:45")
        n.found = [session(50)]
        self.assertEqual(n.go()[0], "no reboot")
        self.assertIn("too short to tell the agents 15 minutes before", n.why())

    def test_what_is_left_open_only_delays_it(self):
        """A forgotten editor, a build, load: the agents are told all the same, and the reboot comes at the end."""
        for check in notice.SOFT:
            n = Night(self, "04:32")
            n.found = [session(50)]
            n.reasons = [{"check": check, "why": "tmux pane runs vim"}]
            self.assertEqual(n.go(), ("reboot", "06:57"), check)
            self.assertEqual((n.told("notice"), n.told("off")), ([("04:32", 50)], []))
            self.assertIn("the reboot comes although tmux pane runs vim", sys.stdout.getvalue())
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.reasons = [{"check": "builds", "why": "make is running"}]
        n.at("05:10:30", n.reasons.clear)                                 # it gets to finish
        self.assertEqual(n.go()[1][:4], "05:1")

    def test_hold_calls_it_off_at_once(self):
        n = Night(self, "04:32")
        n.found = [session(50, "working")]
        n.at("05:00:30", lambda: n.reasons.append({"check": "hold", "why": "hb upgrade hold until 20 Dec 09:00"}))
        self.assertIn(n.go()[1], ("05:01", "05:02"))
        self.assertEqual(len(n.told("off")), 1)

    def test_the_window_is_asked_last_thing(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        self.assertEqual(n.go(late=lambda: "the window ended at 07:00")[0], "no reboot")
        self.assertEqual(len(n.told("off")), 1)

    def test_a_reboot_that_fails(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        n.fake.reboot_rc = 1
        n.go()
        self.assertEqual(len(n.told("off")), 1)
        self.assertEqual(notice.load()["outcome"]["why"], "systemctl reboot failed")
        self.assertTrue(up.load_state()["reboot"]["failed"])

    def test_they_all_close_before_the_notice(self):
        n = Night(self, "06:30")
        n.ticks, n.found = [], [session(50)]
        n.reasons = [{"check": "jobs", "why": "x"}]
        n.at("06:33", lambda: (n.found.clear(), n.reasons.clear()))
        self.assertIn(n.go(), (("reboot", "06:33"), ("reboot", "06:34")))  # as on a box without agents
        self.assertEqual(n.sent, [])

    def test_forced(self):
        n = Night(self, "04:32")
        n.found = [session(50, "working"), session(51, noway="x", route="")]
        n.reasons = [{"check": "terminals", "why": "tmux pane runs vim"}]
        self.assertEqual(n.go(forced=True), ("reboot", "06:57"))
        self.assertEqual([p for _, p in n.told("notice")], [50])

    def test_hbs_own_keys(self):
        n = Night(self, "04:32")
        n.found = [session(50, kind="agy", route="typed in herdr", typed={"tty": "/dev/pts/50", "before": int(at("01:00")),
                                                                          "after": int(at("04:32:04"))})]
        n.at("04:33", lambda: n.reasons.append({"check": "sessions", "why": "input on /dev/pts/50", "tty": "/dev/pts/50",
                                                "at": int(at("04:32:04"))}))
        self.assertEqual(n.go(), ("reboot", "04:49"))

    def test_keys_keep_the_persons_time(self):
        """A second send must not take hb's first keys for a person's, nor forget the person's."""
        box = Night(self)
        w = notice.Wait(notice.new_note("x", at("04:32"), GRACE, at("06:57"), at("06:40")), QUIET, box)
        for before, after, want in ((100, 200, {"person": 100, "own": 200}), (200, 300, {"person": 100, "own": 300}),
                                    (350, 400, {"person": 350, "own": 400})):
            box.found = [session(50, typed={"tty": "/dev/pts/50", "before": before, "after": after})]
            w.tell(box.found, "called off", False)
            self.assertEqual(w.note["keys"]["/dev/pts/50"], want)

    def test_a_send_that_ended_in_the_middle(self):
        """Who may have got it isn't sent it again, counts as told when its record says so, and hears of the end."""
        n = Night(self, "04:32")
        n.found = [session(50, lost="read"), session(51)]
        self.assertEqual(n.go(), ("reboot", "04:49"))
        self.assertEqual(n.told("notice"), [("04:32", 51)])
        n = Night(self, "04:32")
        n.found = [session(50, lost="unread"), session(51)]
        n.change("06:50", 50, lost=None)
        self.assertEqual(n.go(), ("no reboot", "06:57"))
        self.assertEqual((n.told("notice"), sorted(p for _, p in n.told("off"))), ([("04:32", 51)], [50, 51]))
        self.assertEqual(sorted(n.tries), [50, 51])

    def test_the_busy_checks_are_asked_last(self):
        """A look at the sessions can take a minute: a call that came in it must count."""
        n = Night(self, "04:32")
        n.found = [session(50)]
        look = n.sessions

        def slow(uids=None, notice=None):
            if n.t >= at("04:48"):
                n.reasons = [{"check": "asterisk-calls", "why": "1 call"}]
            return look(uids, notice)
        up.agents.sessions = slow
        n.at("05:30", lambda: None)
        self.assertEqual(n.go(), ("no reboot", "06:57"))

    def test_the_clock_is_set_back(self):
        """What hb promised goes by its own time; a person's prompt is recorded by the box's clock."""
        n = Night(self, "04:32")
        n.found = [session(50)]

        def back():
            n.step = -3 * 3600
            n.found[0]["prompted"] = int(n.wall())
        n.at("04:40", back)
        self.assertEqual(n.go()[1][:4], "05:4")                           # an hour after the prompt, by any clock

    def test_the_clock_set_back_takes_hbs_own_keys_with_it(self):
        n = Night(self, "04:32")
        note = notice.new_note("x", n.t, GRACE, at("06:57"), at("06:40"), by="night")
        note["keys"] = {"/dev/pts/4": {"person": 0, "own": int(at("04:32"))}}
        w = notice.Wait(note, QUIET, n)
        n.step = 600
        w.look()
        self.assertEqual(len(note["keys"]), 1)                            # set forward: they still say what they said
        n.step = 600 - 3600
        w.look()
        self.assertEqual(note["keys"], {})

    def test_every_wait_has_its_own_id(self):
        Night(self)
        ids = {notice.new_note("x", at("12:00:01") + i, GRACE, at("13:00"))["id"] for i in range(3)}
        self.assertEqual(len(ids), 3)

    def test_a_slow_look_in_the_wait(self):
        """One that turns up in a look that ends after the last call isn't told any more."""
        n = Night(self, "06:30")
        n.ticks, n.found, look = [], [session(50, "working")], n.sessions

        def slow(uids=None, notice=None):
            if at("06:39") <= n.t < at("06:40"):
                n.found.append(session(51))
                n.t = at("06:40:30")
            return look(uids, notice)
        up.agents.sessions = slow
        self.assertEqual(n.go()[0], "no reboot")
        self.assertEqual([p for _, p in n.told("notice")], [50])

    def test_the_window_ends_in_the_last_look(self):
        """Without agents too, the window is asked after the look, which can take its time."""
        n, ended = Night(self, "06:58"), []
        st = up.load_state()
        up.plain_reboot(st, up.Due("new kernel", late=lambda: "the window ended" if ended else ""), [], lambda: ended.append(1) or ([], []))
        self.assertIsNone(n.ended)
        self.assertEqual(up.load_state()["reboot"]["busy"], "the window ended")

    def test_without_agents_the_last_run_of_the_night(self):
        """What is left open delays the reboot to the night's last run; what stops it stops that one, too."""
        vim, job, tool, hold = ({"check": c, "why": c} for c in ("terminals", "jobs", "package tool", "hold"))
        for start, reasons, forced, boots in (("04:32", [], False, True), ("04:32", [vim], False, False), ("06:00:01", [vim], False, False),
                                              ("06:30:01", [vim], False, True), ("06:30:01", [vim, job], False, False),
                                              ("06:30:01", [vim, tool], False, False), ("04:32", [vim, job], True, True),
                                              ("04:32", [tool], True, False), ("06:30:01", [vim, hold], True, False)):
            n = Night(self, start)
            n.reasons = reasons
            up.wait_for_agents(n.cfg, up.Due("new kernel", forced), n)
            self.assertEqual(bool(n.ended), boots, (start, reasons, forced))
            if not boots:
                self.assertEqual(n.why(), [r for r in reasons if r != vim or not up.last_run(n.cfg, datetime.datetime.fromtimestamp(n.t))][-1]["why"])
        for start, boots in (("06:00:01", False), ("06:30:01", True)):    # and through the night's own run
            n = Night(self, start)
            n.reasons = [vim]
            up.save_state({**up.load_state(), "night": datetime.date.today().isoformat(), "dnf": {"rc": 0}})
            self.assertEqual(up.do_run(n.cfg, now=datetime.datetime.fromtimestamp(n.t)), 0)
            self.assertEqual(bool(n.ended), boots, start)
        n = Night(self, "06:30:01")                                       # one that came in the last look
        up.plain_reboot(up.load_state(), up.Due("new kernel"), [vim], lambda: ([vim, job], []), True)
        self.assertEqual((n.ended, n.why()), (None, "jobs"))

    def test_the_last_run(self):
        n = Night(self)
        last = lambda text: up.last_run(n.cfg, datetime.datetime.fromtimestamp(at(text)))
        for start, end, times in (("04:30", "07:00", {"04:30": False, "06:29:59": False, "06:30": True, "06:59": True}),
                                  ("04:30", "05:01", {"04:32": False, "05:00": True}), ("04:30", "05:00", {"04:30": True}),
                                  ("01:45", "03:45", {"02:45": False, "03:14": False, "03:15": True})):
            n.cfg["upgrade"].update(start=start, window_end=end)          # hb install's times: every 30 minutes before the end
            self.assertEqual({t: last(t) for t in times}, times)

    def test_hbs_own_jobs_go_first(self):
        """hb machines starts at the same minute as each run, and a backup can run into the first one."""
        n, real, jobs = Night(self, "06:30:01"), up.util.run, [1, 1, 0]
        up.util.run = lambda *c, **k: (jobs.pop(0) if len(jobs) > 1 else jobs[0], "", "") if c[0].endswith("busy.d/jobs") else real(*c, **k)
        up.let_jobs_finish(n)
        self.assertEqual((n.t, jobs), (at("06:30:31"), [0]))
        jobs[:] = [1]                                                     # a long one: the busy check has it then
        up.let_jobs_finish(n)
        self.assertEqual(n.t, at("06:40:31"))
        asked = []
        self.addCleanup(setattr, up, "let_jobs_finish", up.let_jobs_finish)
        up.let_jobs_finish = lambda: asked.append(1)
        up.save_state({**up.load_state(), "night": datetime.date.today().isoformat(), "dnf": {"rc": 0}})
        up.do_run(n.cfg, now=datetime.datetime.fromtimestamp(at("06:30:01")))
        self.assertEqual(asked, [1])

    def test_nobody_is_told_after_the_last_call(self):
        n = Night(self, "06:39")
        n.found, look = [session(50)], n.sessions

        def slow(uids=None, notice=None):
            n.t = max(n.t, at("06:40:30"))
            return look(uids, notice)
        up.agents.sessions = slow
        self.assertEqual(n.go()[0], "no reboot")
        self.assertEqual(n.sent, [])

    def test_a_crash_at_the_very_end_is_called_off(self):
        n = Night(self, "04:32")
        n.found = [session(50)]

        def dies(*cmd, **kw):
            if cmd == ("systemctl", "reboot"):
                raise KeyboardInterrupt
            return n.fake(*cmd, **kw)
        up.util.run = dies
        with self.assertRaises(KeyboardInterrupt):
            n.go()
        self.assertEqual(up.do_stopped(), 0)
        self.assertEqual(len(n.told("off")), 1)


class AfterAnEndTest(unittest.TestCase):
    """hb upgrade stopped, and what the other commands say while a wait goes on."""

    def open(self, n, **kw):
        n.found = [session(50), session(51)]
        note = notice.new_note("new kernel", n.t, GRACE, at("06:57"), at("06:40"), by="night", **kw)
        note["sessions"] = {n.found[0]["key"]: {**n.found[0], "title": "claude 50", "sent": 1}, n.found[1]["key"]:
                            {**n.found[1], "title": "claude 51", "sent": None, "maybe": True}}
        notice.save(note)

    def test_a_crash_is_called_off(self):
        n = Night(self, "05:00")
        self.open(n)
        self.assertEqual(up.do_stopped(), 0)
        self.assertEqual([p for _, p in n.told("off")], [50, 51])         # whoever may have got the notice
        self.assertEqual(notice.load()["outcome"]["why"], "hb stopped while it waited")
        self.assertEqual(up.do_stopped(), 0)                              # once
        self.assertEqual(len(n.sent), 2)

    def test_not_when_there_is_nothing_to_call_off(self):
        n = Night(self, "05:00")
        self.assertEqual(up.do_stopped(), 0)
        self.open(n)
        fd = notice.lock()                                                # another one waits, and lives
        self.assertEqual(up.do_stopped(), 0)
        self.assertIn("a reboot waits for the agents (1 told", up.waiting_line())
        os.close(fd)
        self.assertEqual(up.waiting_line(), "")
        up.util.boot_id = lambda: "boot-2"                                # an earlier boot's
        self.assertEqual(up.do_stopped(), 0)
        self.assertEqual(n.sent, [])

    def test_the_box_going_down_is_no_call_off(self):
        n = Night(self, "05:00")
        self.open(n)
        real = up.util.run
        up.util.run = lambda *c, **k: (1, "stopping\n", "") if c == ("systemctl", "is-system-running") else real(*c, **k)
        self.assertEqual(up.do_stopped(), 0)
        self.assertEqual((n.sent, notice.load()["outcome"]["what"]), ([], "the box went down"))

    def test_now(self):
        n = Night(self, "12:00")
        n.found = [session(50, "working", prompted=int(at("11:55"))), session(51, noway="x", route="")]
        n.reasons = [{"check": "jobs", "why": "hb-backup is running"}, {"check": "terminals", "why": "herdr pane runs vim"}]
        asked = []
        self.addCleanup(setattr, up.util, "ask", up.util.ask)
        up.util.ask = lambda q: asked.append(q) or False
        st, due = up.load_state(), up.Due("new kernel")
        self.assertEqual(up.now_or_not(n.cfg, st, due, *up.look_now(n.cfg)), 1)
        self.assertEqual(asked, ["tell the agents (2) and reboot 17 minutes from now, whatever they do?"])
        self.assertEqual(notice.load(), {})
        wrote = f"a person wrote to {agents.title(n.found[0])} at 11:55"                                  # a yes covers what was shown
        self.assertIn(wrote, sys.stdout.getvalue())
        up.util.ask = lambda q: True
        self.assertEqual(up.now_or_not(n.cfg, st, due, *up.look_now(n.cfg)), 0)
        self.assertTrue(n.fake.did("systemd-run", "--unit=hb-upgrade-now"))
        self.assertFalse(n.fake.did("systemctl", "reboot"))
        note = notice.load()
        self.assertEqual((note["by"], note["first"] - note["started"], note["end"] - note["first"], note["last_call"]),
                         ("now", 120 + GRACE, GRACE, None))
        self.assertIn(["jobs", "hb-backup is running"], note["shown"])
        self.assertIn("a reboot waits for the agents (0 told", up.waiting_line())                         # before its unit runs
        # the unit's own part: the window doesn't count, what was shown holds nothing
        n.t = note["started"]
        self.assertEqual(n.fake.calls[-1][-2:], ("wait", note["id"]))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(up.do_wait(n.cfg, "2026-12-20 11:00:00"), 2)                                 # only its own
        n.reasons.append({"check": "sessions", "why": "input on /dev/pts/3", "tty": "/dev/pts/3", "at": n.t + 60})     # their "y"
        n.found[0]["prompted"] = int(n.t) + 120                                                           # "stop now, please"
        rc = up.end_wait(n.cfg, notice.Wait(note, QUIET, n))
        self.assertEqual((rc, n.ended[0], n.t - note["first"]), (0, "reboot", 0))                         # though it still works
        self.assertEqual([p for _, p in n.told("notice")], [50])

    def ordered(self, n):
        """hb upgrade now's wait, from the yes to its end: (how, minutes after the first moment it could come)."""
        with mock.patch.object(up, "time", types.SimpleNamespace(**{**vars(time), "time": lambda: n.t})), \
                mock.patch.object(up.util, "ask", lambda q: True):
            self.assertEqual(up.now_or_not(n.cfg, up.load_state(), up.Due("new kernel"), *up.look_now(n.cfg, n)), 0)
        note = notice.load()
        up.end_wait(n.cfg, notice.Wait(note, QUIET, n))
        return (n.ended or ["no reboot"])[0], round((n.t - note["first"]) / 60, 1 if n.ended else 0)

    def test_now_waits_for_who_reads_it_late(self):
        for read, want in ((1, 0), (3, 1), (10, 8), (16.5, 15)):
            n = Night(self, "12:00")
            n.found = [session(50, "working", slow=True), session(51)]
            key = n.found[0]["key"]
            n.events.append((n.t + read * 60, lambda n=n, key=key: n.reads.update({(key, f"{agentlook.NOTICE}{notice.load()['id']}]"): n.t})))
            how, after = self.ordered(n)
            self.assertEqual(how, "reboot", read)
            self.assertTrue(want - 1 <= after <= want + 1, (read, after))
        idle, works, asks = {"state": "idle"}, {"state": "working"}, {"state": "waiting"}
        for work, want in (((("12:14", idle),), 0),                       # read at 12:13; done before the first moment,
                           ((("12:18:30", idle),), 4),                    # after it: two minutes idle are enough,
                           ((("12:16:55", idle), ("12:17:05", works)), 11),            # an instant between two turns isn't,
                           ((("12:16:30", idle), ("12:17:30", works), ("12:19:30", idle), ("12:20:30", works)), 11),       # nor two of them,
                           ((("12:14", asks),), 11),                      # nor is a question,
                           ((("12:14", {**idle, "jobs": 1}),), 11)):      # nor a job that goes on
            n = Night(self, "12:00")
            n.found = [session(50, "working", slow=True)]
            key = n.found[0]["key"]
            n.at("12:13", lambda n=n, key=key: n.reads.update({(key, f"{agentlook.NOTICE}{notice.load()['id']}]"): n.t}))
            for t, what in work:
                n.at(t, lambda n=n, what=what: n.found[0].update(what))
            how, after = self.ordered(n)
            self.assertEqual((how, want - 1 <= after <= want + 1), ("reboot", True), (work, after))
        n = Night(self, "12:00")                                          # one that never does
        n.found = [session(50, "working", slow=True)]
        self.assertEqual(self.ordered(n), ("no reboot", 15))
        self.assertEqual([p for _, p in n.told("off")], [50])

    def test_now_and_what_begins_meanwhile(self):
        call, job = {"check": "asterisk-calls", "why": "1 call"}, {"check": "jobs", "why": "hb-backup is running"}
        for reason in (call, job):                                        # it goes first, if it doesn't take too long
            n = Night(self, "12:00")
            n.found = [session(50)]
            n.at("12:10", lambda n=n, r=reason: n.reasons.append(r))
            n.at("12:20:30", lambda n=n: n.reasons.clear())
            how, after = self.ordered(n)
            self.assertEqual((how, 3 <= after <= 5), ("reboot", True), after)
        n = Night(self, "12:00")
        n.found = [session(50)]
        n.at("12:10", lambda: n.reasons.append(call))
        self.assertEqual(self.ordered(n), ("no reboot", 15))
        for shown, end, want in ((call, "12:25:30", (9, "reboot")), (call, None, (15, "no reboot")),      # a call gets to end, shown or not
                                 (job, None, (0, "reboot"))):                                             # yes was to this backup
            n = Night(self, "12:00")
            n.found, n.reasons = [session(50)], [shown]
            if end:
                n.at(end, n.reasons.clear)
            how, after = self.ordered(n)
            self.assertEqual((round(after), how), want, (shown, end))
        n = Night(self, "12:00")                                          # who turns up is told, while a full grace fits
        n.found = [session(50)]
        n.at("12:14", lambda: n.found.append(session(51)))
        self.assertEqual((self.ordered(n)[0], len(n.told("notice"))), ("reboot", 2))
        n = Night(self, "12:00")
        n.found, n.reasons = [session(50, "working")], [{"check": "jobs", "why": "x"}]
        n.at("12:01", n.reasons.clear)
        n.at("12:03", lambda: n.reasons.append(job))
        n.at("12:22", lambda: n.found.append(session(51, "waiting")))
        self.assertEqual(self.ordered(n), ("no reboot", 15))
        self.assertEqual((n.told("notice"), n.told("reminder")), ([("12:00", 50)], []))
        n = Night(self, "12:00")
        n.found = [session(50)]
        n.at("12:05:30", lambda: n.reasons.append({"check": "hold", "why": "hb upgrade hold until 13:05", "until": 5}))
        self.assertEqual(self.ordered(n)[0], "no reboot")
        self.assertLess(n.t, at("12:08"))

    def test_what_the_agents_are_told(self):
        note = notice.new_note("x", at("12:00"), GRACE, at("12:32"), by="now")
        text = notice.text_notice(note)
        self.assertIn("It comes at 12:17 at the earliest and 12:32 at the latest, even if you still work. Be ready by 12:17:\n1. Finish", text)
        self.assertNotIn("unless a person", text)
        text = notice.text_notice(notice.new_note("x", at("04:30"), GRACE, at("06:57"), at("06:40"), by="night"))
        self.assertIn("when every agent session here has finished, at 04:47 at the earliest. At 06:57 it comes even if you still work, "
                      "unless a person or another job needs the machine then. Be ready by that time:\n1. Finish", text)

    def test_now_without_agents(self):
        """Yes is to what was shown: not to a package tool, nor to what began while the question stood."""
        n = Night(self, "12:00")
        self.addCleanup(setattr, up.util, "ask", up.util.ask)
        job, call = {"check": "jobs", "why": "hb-backup is running"}, {"check": "asterisk-calls", "why": "1 call"}
        yes = {"check": "sessions", "why": "input on /dev/pts/8 0 min ago", "tty": "/dev/pts/8", "at": 1e12}    # the answer itself
        for before, after, boots in (([job], [job], True), ([], [], True), ([], [call], False), ([job], [call], False), ([], [yes], True),
                                     ([call], [call], True), ([call], [{**call, "why": "2 calls"}], False)):
            n.reasons, n.ended = before, None
            up.util.ask = lambda q, a=after: n.__dict__.update(reasons=a) or True
            up.now_or_not(n.cfg, up.load_state(), up.Due("new kernel"), *up.look_now(n.cfg))
            self.assertEqual(bool(n.ended), boots, (before, after))
        n.ended, n.fake.pgrep = None, "dnf"
        up.now_or_not(n.cfg, up.load_state(), up.Due("new kernel"), *up.look_now(n.cfg))
        self.assertIsNone(n.ended)
        n.fake.pgrep, n.reasons = None, []
        up.util.ask = lambda q: n.found.append(session(50)) or True
        up.now_or_not(n.cfg, up.load_state(), up.Due("new kernel"), *up.look_now(n.cfg))
        self.assertIsNone(n.ended)

    def test_a_now_called_off_in_the_day_doesnt_spend_the_night(self):
        n = Night(self, "04:32")
        n.found = [session(50)]
        notice.save({"id": "x", "by": "now", "night": "2026-12-20", "boot": "boot-1", "outcome": {"what": "called off", "why": "x"}})
        self.assertEqual(n.go()[0], "reboot")

    def test_only_one_waits(self):
        Night(self)
        fd = notice.lock()
        self.assertIsNone(notice.lock())
        os.close(fd)
        fd = notice.lock()
        self.assertIsNotNone(fd)
        os.close(fd)


class ChecksTest(unittest.TestCase):
    """busy.d's agents, builds and terminals on a /proc of our own."""

    def setUp(self):
        self.box = Box(self)

    def check(self, name, conf=None, **env):
        def run(**more):
            p = subprocess.run([os.path.join(REPO, "busy.d", name)], env={**os.environ, "HB_ROOT": REPO, **env, **more},
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.stderr, "")
            return p.returncode, p.stdout
        rc, out = run()
        rc2, lines = run(HB_BUSY="json")
        self.assertEqual(rc, rc2)
        return rc, out.strip(), busy.parse(lines)

    def test_agents(self):
        self.assertEqual(self.check("agents"), (0, "", []))
        self.box.claude(50)
        self.box.claude(51, "waiting")
        if os.geteuid():
            self.assertEqual(self.check("agents"), (0, "", []))
            self.box.claude(52, "busy")
            rc, out, reasons = self.check("agents")
            self.assertEqual((rc, [r["pid"] for r in reasons], reasons[0]["sid"]), (1, [52], SID))
            self.assertIn("is working", out)
            self.box.add(60, 50, "bash", ["bash", "-c", "x"], env={"CLAUDE_CODE_SESSION_ID": SID})
            self.assertIn("has 1 command running", self.check("agents")[2][0]["why"])

    def test_builds(self):
        self.box.add(10, 1, "bash", ["-bash"])
        self.box.add(11, 1, "python3", ["/usr/bin/python3", "-m", "http.server"])
        self.assertEqual(self.check("builds"), (0, "", []))
        self.box.add(20, 1, "herdr", ["herdr", "server"], env={"CLAUDE_CODE_SESSION_ID": "started-it"})
        self.box.claude(50, ppid=20)
        self.box.add(60, 50, "bash", ["bash", "-c", "make"], env={"CLAUDE_CODE_SESSION_ID": SID})
        self.box.add(61, 60, "make", ["make"], env={"CLAUDE_CODE_SESSION_ID": SID})                        # the session's
        self.box.add(62, 1, "cargo", ["cargo", "test"], env={"CODEX_THREAD_ID": TID})                      # left its parent
        self.box.add(63, 20, "bash", ["-bash"], env={"CLAUDE_CODE_SESSION_ID": "started-it"})
        self.box.add(64, 63, "docker", ["/usr/bin/docker", "build", "."], env={"CLAUDE_CODE_SESSION_ID": "started-it"})   # a person's
        self.box.add(30, 1, "codex", ["codex", "app-server"])
        self.box.add(65, 30, "go", ["go", "test"])                                                         # below the service, unnamed
        rc, out, reasons = self.check("builds")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "make is running (pid 61) (and 3 more)")
        self.assertEqual([r["why"] for r in reasons], ["make is running (pid 61)", "cargo is running (pid 62)",
                                                       "an image build is running (pid 64)", "go is running (pid 65)"])
        for pid in range(70, 106):                                                                         # each once, with their number
            self.box.add(pid, 61, "make", ["make"])
        self.assertEqual([r["why"] for r in self.check("builds")[2]][:2], ["make is running (37 processes)", "cargo is running (pid 62)"])

    def test_terminals(self):
        box = self.box
        box.add(20, 1, "herdr", ["herdr", "server"])
        box.add(21, 1, "tmux: server", ["tmux", "new"])
        box.add(22, 1, "screen", ["SCREEN", "-S", "x"])
        for i, (ppid, argv) in enumerate(((20, ["-bash"]), (21, ["bash", "--norc"]), (22, ["/bin/zsh", "-l"]), (21, ["fish"]))):
            box.add(30 + i, ppid, os.path.basename(argv[0]).lstrip("-"), argv, tty=pts(i))
        box.add(40, 1, "sshd-session", ["sshd"])                           # no multiplexer: busy.d/sessions has it
        box.add(41, 40, "vim", ["vim"], tty=pts(9))
        box.add(42, 21, "tmux", ["tmux", "attach"], tty=pts(10))           # a look at another tmux
        box.add(43, 20, "bash", ["-bash"], tty=pts(11), front=False)
        box.claude(50, ppid=43, tty=pts(11))                               # an agent: busy.d/agents'
        box.add(51, 50, "sleep", ["sleep", "9"], tty=pts(12))              # in a terminal the agent gave it
        for i, argv in enumerate((["btop"], ["/usr/bin/less", "x"], ["tail", "-f", "log"], ["man", "ls"])):       # they only show something
            box.add(44 + i, 20, os.path.basename(argv[0]), argv, tty=pts(13 + i))
        self.assertEqual(self.check("terminals"), (0, "", []))
        box.add(70, 20, "tail", ["tail", "-f", "log"], tty=pts(20))        # one that feeds a job
        box.add(71, 20, "python3", ["python3", "importer.py"], tty=pts(20), group=70)
        self.assertEqual([r["tty"] for r in self.check("terminals")[2]], ["/dev/pts/20"])
        for pid in (70, 71):
            shutil.rmtree(f"{box.proc}/{pid}")
        for pid, ppid, argv, name in ((60, 21, ["bash", "job.sh"], "bash"), (61, 22, ["vim", "x"], "vim"), (62, 20, ["sh", "-ec", "x"], "sh")):
            box.add(pid, ppid, name, argv, tty=pts(pid))
            rc, out, reasons = self.check("terminals")
            self.assertEqual((rc, reasons[-1]["tty"] if len(reasons) == 1 else pid), (1, f"/dev/pts/{pid}" if len(reasons) == 1 else pid))
            self.assertTrue(any(r["why"].endswith(f"runs {name}") and r["pid"] == pid for r in reasons), reasons)
        self.assertTrue(any(r["why"].startswith("screen pane pts/61") for r in reasons))

    def test_sessions_names_every_terminal(self):
        state, d = tempfile.mkdtemp(), tempfile.mkdtemp()
        with open(os.path.join(state, "activity"), "w") as f:
            f.write(f"{int(datetime.datetime.now().timestamp()) - 120}\n")
        rc, out, reasons = self.check("sessions", HB_PTS=d, HB_WEBSHELL_STATE=state)
        self.assertEqual((rc, reasons[0]["tty"]), (1, "the web shell"))
        self.assertTrue(abs(reasons[0]["at"] + 120 - datetime.datetime.now().timestamp()) < 60)

    def test_hold(self):
        with open(f"{self.box.d}/hold", "w") as f:
            f.write("1999999999\n")
        rc, out, reasons = self.check("hold", HB_STATE=self.box.d)
        self.assertEqual((rc, reasons), (1, [{"why": out, "until": 1999999999}]))
        self.assertTrue(out.startswith("hb upgrade hold until "), out)
        with open(f"{self.box.d}/hold", "w") as f:
            f.write("1000\n")
        self.assertEqual(self.check("hold", HB_STATE=self.box.d), (0, "", []))

    def test_every_job_is_a_reason(self):
        self.box.script("systemctl", """#!/bin/sh
case "$*" in
  "is-active hb-backup.service") echo activating; exit 3;;                 # as systemd has a oneshot unit at work
  "is-active hb-restore.service") echo active;;
  "is-active hb-clean.service") echo failed; exit 3;;
  *) echo inactive; exit 3;;
esac
""")
        env = {"PATH": f"{self.box.d}:{os.environ['PATH']}"}
        self.assertEqual(self.check("jobs", **env), (1, "hb-backup is running", [{"why": "hb-backup is running"}, {"why": "hb-restore is running"}]))
        self.box.script("systemctl", "#!/bin/sh\necho inactive\nexit 3\n")
        self.assertEqual(self.check("jobs", **env), (0, "", []))

    def test_asterisk(self):
        """A question that fails isn't "no calls"."""
        conf = self.box.write("hb.toml", '[health]\nasterisk_container = "pbx"\n')
        env = {"HB_CONFIG": conf, "PATH": f"{self.box.d}:{os.environ['PATH']}"}
        for inspect, query, want in (("echo true", "echo '2 active channels'; echo '1 active call'", (1, "1 active call(s) in pbx")),
                                     ("echo true", "echo '0 active channels'; echo '0 active calls'", (0, "")),
                                     ("echo true", "exit 1", (1, "can't tell whether pbx has calls: Asterisk doesn't answer")),
                                     ("echo true", "echo 'Unable to connect to remote asterisk'", (1, "can't tell whether pbx has calls: Asterisk doesn't answer")),
                                     ("echo false", "exit 1", (0, "")),
                                     ("echo 'Error: No such object: pbx' >&2; exit 1; # up", "exit 1", (0, "")),
                                     ("echo 'error: no such object: pbx' >&2; exit 1; # up", "exit 1", (0, "")),
                                     ("echo 'Cannot connect to the Docker daemon' >&2; exit 1", "exit 1", (0, "")),  # no Asterisk at all
                                     ("echo 'Cannot connect to the Docker daemon' >&2; exit 1; # up", "exit 1",
                                      (1, "can't tell whether pbx has calls: docker doesn't answer"))):
            self.box.script("pgrep", f"#!/bin/sh\nexit {0 if '# up' in inspect else 1}\n")
            inspect = inspect.removesuffix("; # up")
            self.box.script("docker", f"#!/bin/sh\ncase $1 in inspect) {inspect};; exec) {query};; esac\n")
            self.assertEqual(self.check("asterisk-calls", **env)[:2], want, (inspect, query))

    def test_every_reason_with_its_check(self):
        d = tempfile.mkdtemp()
        self.addCleanup(setattr, util, "HB_ROOT", util.HB_ROOT)
        util.HB_ROOT = d
        os.mkdir(f"{d}/busy.d")
        for name, text in (("a", "echo '{\"why\": \"one\", \"tty\": \"t\"}'; echo '{\"why\": \"two\"}'; exit 1"), ("b", "echo fine; exit 0"),
                           ("c", "echo plain; echo more; exit 1"), ("d", "echo broken >&2; exit 3"), ("e", "exit 1"), (".f", "exit 1")):
            with open(f"{d}/busy.d/{name}", "w") as f:
                f.write(f"#!/bin/sh\n{text}\n")
            os.chmod(f"{d}/busy.d/{name}", 0o755)
        self.assertEqual(util.busy_by(), [{"why": "one", "tty": "t", "check": "a"}, {"why": "two", "check": "a"}, {"why": "plain", "check": "c"},
                                          {"why": "broken", "check": "d"}, {"why": "e", "check": "e"}])
        self.assertEqual(util.busy(), ["one", "plain", "broken", "e"])
        self.assertEqual(util.busy(skip=("a", "c")), ["broken", "e"])

    def test_the_answers(self):
        self.assertEqual(busy.parse("plain words\nmore\n"), [{"why": "plain words"}])
        self.assertEqual(busy.parse('{"why": "a", "x": 1}\n{"why": "b"}\n'), [{"why": "a", "x": 1}, {"why": "b"}])
        self.assertEqual(busy.parse("{not json\n"), [{"why": "{not json"}])
        self.assertEqual(busy.parse("\n"), [])


if __name__ == "__main__":
    unittest.main()
