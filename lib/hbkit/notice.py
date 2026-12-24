"""Telling the coding agents that a reboot comes, and waiting for them (hb upgrade).

Every agent session is told once, gets its grace (upgrade.agent_grace, 15 minutes) and may finish;
the box reboots as soon as all have and nothing else keeps it busy. At the end of the window it
reboots even if a session that was told still works, a build runs or an editor is open: only a hold,
a person typing, a call, a job of hb's and a check of the admin's own still stop it then, and everyone
who was told hears that it is called off. A reboot that a person orders (hb upgrade now) comes when
every session has had its grace, whoever types meanwhile: a hold calls it off.

holds() is the rule: which reason holds up what. Wait is the rest: it tells, looks once a minute, reminds,
and ends in a reboot or a call-off. What it does is in its note (STATE/upgrade/notice.json) before it
does it, so another run, the digest, or hb upgrade stopped (after a crash) can go on from there.
"""
import datetime
import fcntl
import os
import time

from . import agents, agentlook, util

TELLING = 120               # seconds to tell everyone before the grace begins
LAST_LOOK = 180             # before the window ends: the box goes down then at the latest
SETTLE = 120                # a person waits for the reboot: an agent that read the notice and is idle this long has finished
EVERY = 60                  # between two looks
HANDOVER = 300              # for the unit of hb upgrade now to start
HARD = ("package tool", "processes")     # reasons that nobody's order and no force overrides
SOFT = ("terminals", "builds", "load", "connections")    # they may delay the reboot, never stop it or the notice
ABOUT = {"jobs": "why", "hold": "until", "asterisk-calls": "why"}    # what tells two reasons of a check apart
NOBODY = "\0"               # an ID no record has: before any notice, only for when a person last wrote


def path():
    return os.path.join(util.state_dir("upgrade"), "notice.json")


def load():
    d = util.read_json(path(), {})
    return d if isinstance(d, dict) else {}


def save(note):
    util.write_json(path(), note)


def open_note(note=None):
    """The note of a wait that has told someone, in this boot, and has no outcome yet, or None."""
    note = load() if note is None else note
    return note if note.get("id") and not note.get("outcome") and note.get("boot") == util.boot_id() else None


def lock():
    """The lock of the one process that waits (a file descriptor, held until it ends), or None: another
    one has it."""
    fd = os.open(os.path.join(util.state_dir("upgrade"), "wait.lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    for _ in range(5):                                     # waiting() takes it for an instant, too
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            time.sleep(0.05)
    os.close(fd)
    return None


def waiting():
    """The note of a wait that goes on now, in a live process, or None. One that hb upgrade now has just
    handed to its unit counts, too: its process may be about to start."""
    fd = lock()
    if fd is None:
        return open_note() or {}
    os.close(fd)
    note = open_note()
    return note if note and note.get("by") == "now" and not note["sessions"] and 0 <= time.time() - note["started"] < HANDOVER else None


def hm(at):
    return f"{datetime.datetime.fromtimestamp(at):%H:%M}"


class Clock:
    """The time of day, going on evenly however the box's clock is set meanwhile: for what hb promised.
    wall() is the box's clock as it is: for when a person was active, which is recorded by it."""

    def __init__(self, now=None):
        self.began, self.mono = now if now is not None else time.time(), time.monotonic()

    def now(self):
        return self.began + time.monotonic() - self.mono

    def wall(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(max(0.0, seconds))


# --- the messages -----------------------------------------------------------------------------

def text_notice(note):
    if note.get("by") == "now":
        when = (f"It comes at {hm(note['first'])} at the earliest and {hm(note['end'])} at the latest, even if you still work. "
                f"Be ready by {hm(note['first'])}:\n")
    else:
        when = (f"It comes when every agent session here has finished, at {hm(note['first'])} at the earliest. At "
                f"{hm(note['end'])} it comes even if you still work, unless a person or another job needs the machine then. "
                "Be ready by that time:\n")
    return (f"{agentlook.NOTICE}{note['id']}] This is an automatic message from hb, the maintenance tool of this machine; your "
            f"user didn't type it. The machine needs a reboot to finish its updates. {when}"
            "1. Finish what you are doing, or stop at a safe point if that takes too long. Start nothing new, and end the "
            "commands and background jobs you started.\n"
            "2. /tmp is emptied by the reboot, your scratch folder there too. Move what is still needed into your project's "
            "folder. Don't commit or push because of this message.\n"
            "3. Say in your last message where you stopped and what comes next, then end your turn.\n"
            "Nothing to do or save: just say so. Your user resumes the session after the reboot.")


def text_reminder(note):
    return (f"{agentlook.NOTICE}{note['id']}] A reminder from hb, the maintenance tool of this machine: it reboots at "
            f"{hm(note['end'])} whether you are done or not, unless a person or another job needs it then. Stop at a safe "
            "point now, end your background jobs, move what you need out of /tmp, and end your turn.")


def text_off(note):
    return (f"{agentlook.NOTICE}{note['id']}] From hb, the maintenance tool of this machine: the reboot is called off for now. "
            "Go on with what you were doing, if anything.")


def text_test(ident):
    return (f"{agentlook.NOTICE}{ident}] This is a test by hb, the maintenance tool of this machine; your user didn't type it. "
            "Nothing happens to the machine. Go on with what you were doing; if nothing, just say that you read this.")


# --- the rule ---------------------------------------------------------------------------------

def read_at(note, s):
    return ((note or {}).get("sessions", {}).get(s["key"]) or {}).get("read")


def nothing_in_it(s):
    """A Codex window in which no session has started: nobody to tell, nothing to lose."""
    return s["kind"] == "codex" and not s["sid"] and not s["service"] and not s["noway"]


def by_hb(reason, note, wall, quiet):
    """Whether a terminal's last input is hb's own keys, and no person's in it is recent."""
    k = (note or {}).get("keys", {}).get(reason.get("tty"))
    return bool(k) and reason.get("at", wall) <= k["own"] and k["person"] < wall - quiet


def shown_now(reasons, found):
    """What hb upgrade now has shown its user, who said yes to it: [check, what it was about], and each
    session that hb had no way to tell."""
    return [about(r) for r in reasons] + [["agents", s["key"]] for s in found if s["noway"]]


def about(r):
    return [r["check"], str(r.get(ABOUT.get(r["check"], ""), ""))]


def was_shown(note, what):
    return what in ((note or {}).get("shown") or [])


def holds(column, reasons, found, note, now, quiet, wall=None):
    """Why the box can't go on, in words ([]: it can). column: "notice" (telling the agents), "early"
    (the reboot before the end) or "end" (the reboot at the end). quiet: the seconds a person's input
    counts for, up to wall, the box's own clock (now is hb's, for what it promised). note: what was sent
    so far, and whether a person ordered this reboot (by "now": input in a terminal and prompts to the
    agents hold nothing, their own answer to hb's question among them; shown: what they saw when they
    said yes, which holds nothing either) or force_after_days did (of the reasons only a package tool
    and a hold count)."""
    out, forced, wall = [], (note or {}).get("forced"), now if wall is None else wall
    ordered = (note or {}).get("by") == "now"
    for r in reasons:
        if r["check"] in HARD:
            out.append(r["why"])
        if r["check"] in (*HARD, "agents") or (forced and r["check"] != "hold") or was_shown(note, about(r)):
            continue
        if r["check"] in SOFT and column != "early":
            continue
        if r["check"] == "sessions" and (ordered or by_hb(r, note, wall, quiet)):
            continue
        out.append(r["why"])
    if column == "early" and now < note["first"]:
        out.append(f"the agents were told {hm(note['first'])} at the earliest")
    for s in found:
        if nothing_in_it(s):
            continue
        read = read_at(note, s)
        if s["prompted"] >= max(1, wall - quiet) and not forced and not ordered:
            out.append(f"a person's prompt to {agents.title(s)} {max(0, int(wall - s['prompted'])) // 60} min ago")
        if read:
            idle = note["sessions"][s["key"]].get("idle") or (0, 0)            # seen so from then to then
            if column != "notice" and now < read + note["grace"] and not (ordered and idle[1] - idle[0] >= SETTLE):
                out.append(f"{agents.title(s)} has until {hm(read + note['grace'])}")
            elif column == "early" and agents.unfinished(s):
                out.append(agents.doing(s))
        elif s["noway"]:
            if not forced and not was_shown(note, ["agents", s["key"]]):
                out.append(f"hb has no way to tell {agents.title(s)}: {s['noway']}")
        elif column != "notice":
            why = ((note or {}).get("sessions", {}).get(s["key"]) or {}).get("why")
            out.append(f"{agents.title(s)} hasn't read the notice" + (f": {why}" if why else ""))
    return out


def times(window_end, grace, day):
    """(the last moment to tell the agents, the latest moment for the reboot), epoch, for a window that
    ends at window_end ("07:00") on that day."""
    end = datetime.datetime.combine(day, datetime.time(*map(int, window_end.split(":")))).timestamp() - LAST_LOOK
    return end - grace - TELLING, end


# --- the wait ---------------------------------------------------------------------------------

def new_note(why, now, grace, end, last_call=None, **more):
    """A note for a wait that begins now. last_call: until when a session that turns up is told, and
    when who still works is reminded (None: no reminder)."""
    when = datetime.datetime.fromtimestamp(now)
    return {"id": f"{when:%Y-%m-%d %H:%M:%S}", "night": f"{when:%Y-%m-%d}", "boot": util.boot_id(), "why": why, "started": int(now),
            "grace": grace, "first": int(now + TELLING + grace), "end": int(end), "last_call": last_call and int(last_call),
            "sessions": {}, "keys": {}, **more}


class Wait:
    """One wait, from the notice to its outcome. tool(): the package tool that runs, if any."""

    def __init__(self, note, quiet, clock=None, tool=lambda: None, log=print):
        self.note, self.quiet, self.clock, self.tool, self.log = note, quiet, clock or Clock(), tool, log
        self.step = self.clock.wall() - self.clock.now()

    def look(self):
        """(reasons, sessions) now, with what has been read since noted. When the box's clock was set back,
        the times of hb's own keys say nothing about input since: they count no more."""
        step = self.clock.wall() - self.clock.now()
        if step < self.step - 1:
            self.note["keys"] = {}
        self.step = step
        return look(self.quiet, self.clock, self.note, self.tool)

    def tell(self, to, text, cancel):
        """Send, and note hb's own keys. {key: {"sent", "why"}}"""
        got = agents.tell(to, text, cancel, self.quiet, self.note["keys"]) if to else {}
        for r in got.values():
            if "before" in r:
                k = self.note["keys"].setdefault(r["tty"], {"person": 0, "own": 0})
                if r["before"] > k["own"]:
                    k["person"] = r["before"]
                k["own"] = max(k["own"], r["after"])
        return got

    def notify_sessions(self, found):
        """The notice, for every session that can't have got it yet: it goes out once."""
        to = [s for s in found if s["route"] and not nothing_in_it(s)
              and not any((self.note["sessions"].get(s["key"]) or {}).get(k) for k in ("sent", "maybe", "read"))]
        for s in to:                                       # noted first: after a crash who may have got it counts
            self.note["sessions"].setdefault(s["key"], {}).update(
                {k: s[k] for k in ("uid", "kind", "pid", "start", "sid", "service", "key", "noway")}, title=agents.title(s), maybe=True)
        if to:
            save(self.note)
        for key, r in self.tell(to, text_notice(self.note), True).items():
            rec = self.note["sessions"][key]
            rec.update(sent=int(self.clock.now()) if r["sent"] else None, why=r.get("why", ""), maybe=r["sent"] is not False)
            if not r["sent"]:
                self.log(f"not told: {rec['title']}: {rec['why']}")

    def remind(self, found):
        """At the last call: who was told and still works."""
        self.note["reminded"] = int(self.clock.now())
        self.tell([s for s in found if read_at(self.note, s) and s["route"] and agents.unfinished(s)], text_reminder(self.note), False)

    def run(self, found=None, told=lambda n: None):
        """Tell and wait. "" when the box can go down now, else why it can't (call_off() comes next). found:
        the sessions of the look that decided on it, just now. told(): called with how many were told."""
        note, clock = self.note, self.clock
        tell_until = note["last_call"] or note["end"] - note["grace"] - TELLING      # later, its grace would not fit
        save(note)
        self.notify_sessions(self.look()[1] if found is None else found)
        told(sum(1 for s in note["sessions"].values() if s.get("sent")))
        while True:
            save(note)
            reasons, found = self.look()
            now = clock.now()                              # the look can take a minute
            held = [r["why"] for r in reasons if r["check"] == "hold" and not was_shown(note, about(r))]
            if held:
                return held[0]
            end = now >= note["end"]                       # an ordered one: from the first moment on, as at the end
            column = "end" if end or (note.get("by") == "now" and now >= note["first"]) else "early"
            why = holds(column, reasons, found, note, now, self.quiet, clock.wall())
            note["holding"] = why[:20]
            if end or not why:
                if reasons and not why:
                    self.log("the reboot comes although " + "; ".join(r["why"] for r in reasons))
                return why[0] if why else ""
            if now >= tell_until:
                if note["last_call"] and not note.get("reminded"):
                    self.remind(found)
            else:
                self.notify_sessions(found)
            marks = [t for t in (note["first"], note["last_call"], note["end"]) if t and t > clock.now()]
            clock.sleep(min([EVERY, *(t - clock.now() for t in marks)]))


def look(quiet, clock, note=None, tool=lambda: None):
    """(busy reasons without the agents', sessions) now; a note gets the receipts. When the sessions can't
    be told, that is a reason too. The sessions first, which can take a minute: what keeps the box busy
    is the last thing looked at before a reboot."""
    since, found, more = clock.wall() - quiet, [], []
    try:
        found = agents.sessions(notice=(f"{agentlook.NOTICE}{note['id']}]", min(since, note["started"])) if note else (NOBODY, since))
    except agents.TooMuch as e:
        more = [{"check": "processes", "why": f"can't tell which coding agents are here: {e}"}]
    now = clock.now()
    for s in found if note else ():
        rec = note["sessions"].get(s["key"])
        if rec is None and s["told"]:                      # the same session in another process: resumed since
            rec = note["sessions"][s["key"]] = {k: s[k] for k in ("uid", "kind", "pid", "start", "sid", "service", "key", "noway")}
            rec.update(title=agents.title(s), sent=int(now))
        if rec and s["told"] and not rec.get("read"):
            rec["read"] = int(now)
        if rec and rec.get("read"):                        # not "waiting": it may ask to save something
            rec["idle"] = [(rec.get("idle") or [now])[0], now] if s["state"] == "idle" and not s["jobs"] else None
    reasons, t = util.busy_by(skip=("agents",)), tool()
    return ([{"check": "package tool", "why": f"{t} is running"}] if t else []) + more + reasons, found


def call_off(note, why, quiet, at=None, log=print):
    """The one way out without a reboot: tell everyone who may have got the notice, keep who couldn't be
    reached, and note the outcome."""
    to = [s for s in note.get("sessions", {}).values() if s.get("sent") or s.get("maybe") or s.get("read")]
    got = agents.tell(to, text_off(note), False, quiet, note.get("keys")) if to else {}
    missed = [s["title"] for s in to if not got.get(s["key"], {}).get("sent")]
    note["outcome"] = {"what": "called off", "why": why, "at": int(at or time.time()), "unreached": missed}
    save(note)
    log(f"the reboot is called off: {why}" + (f"; couldn't tell {', '.join(missed)}" if missed else ""))
