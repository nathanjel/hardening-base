"""What one box shows another: its hb status results, read over SSH by hb watch on the watching
box. The box: hb ssh's report account (USER), whose key runs one command, reading FILE; hb status
writes FILE on each refresh. The watching box: hb watch, which reads it and treats what it says as
untrusted (a box broken into could say anything): parse() takes only the form below, with check
names, levels and plain text, all bounded. Python 3.11+, stdlib only.

FILE: the line MARKER, then one JSON object:
  {"host": "build-1", "ts": 1764770000, "checks": {"health.disk": {"level": "ok", "detail": "..."}, ...}}
"""
import grp
import json
import os
import re

from hbkit import util

USER = "hb-report"
DIR = "/var/lib/hb-report"
FILE = DIR + "/status.json"
COMMAND = "/usr/bin/cat " + FILE
MARKER = "hb-report 1"
MAX_BYTES = 256 * 1024
MAX_CHECKS = 200
DETAIL_MAX = 200
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")       # whole names only (fullmatch: no newline at the end)
TS_MIN, TS_MAX = 1e9, 1e11                             # 2001 to 5138: a time, not inf, NaN or nonsense
LEVELS = ("ok", "warn", "fail", "skip")


def render(host, ts, checks):
    """FILE's text from hb status's cache entries ({key: {"level", "detail", ...}}): only what parse()
    takes, so the watching box never refuses a report for its size (a check's detail can be long)."""
    kept = sorted((k, v) for k, v in checks.items() if NAME.fullmatch(k) and v.get("level") in LEVELS)[:MAX_CHECKS]
    body = {"host": clean(host, 64), "ts": int(ts),
            "checks": {k: {"level": v["level"], "detail": clean(v.get("detail", ""))} for k, v in kept}}
    return MARKER + "\n" + json.dumps(body, separators=(",", ":")) + "\n"


def group_id():
    try:
        return grp.getgrnam(USER).gr_gid
    except KeyError:
        return None


def publish(host, ts, checks, root=""):
    """Write FILE for the report account: root's, readable by its group only (hb status, when
    report.key is set). Nothing without the account (hb ssh makes it). Returns the path, or None."""
    gid = group_id()
    if gid is None:
        return None
    d = root + DIR
    os.makedirs(d, mode=0o750, exist_ok=True)
    os.chown(d, 0, gid)
    os.chmod(d, 0o750)
    path = root + FILE
    util.write_atomic(path, render(host, ts, checks), mode=0o640, group=gid)   # readable from the start
    return path


def withdraw(root=""):
    """Remove FILE (report.key is no longer set; the account may stay)."""
    try:
        os.unlink(root + FILE)
    except FileNotFoundError:
        pass


def clean(text, limit=DETAIL_MAX):
    """Printable ASCII only (no terminal escapes reach a login banner or a text), at most limit long."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(text))[:limit]


def parse(raw):
    """({"host", "ts", "checks": {name: (level, detail)}}, None) from what the report account
    printed, or (None, why). Anything before MARKER is left out (a banner sshd may print)."""
    if len(raw) > MAX_BYTES:
        return None, f"more than {MAX_BYTES // 1024} KB"
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    lines = text.split("\n")
    try:
        start = lines.index(MARKER)
    except ValueError:
        return None, "no report in the answer" + (f": {clean(text.strip().splitlines()[-1], 80)}" if text.strip() else "")
    try:
        body = json.loads("\n".join(lines[start + 1:]))
    except (ValueError, RecursionError) as e:
        return None, f"not a report: {clean(e, 80)}"
    if not isinstance(body, dict) or not isinstance(body.get("checks"), dict) \
            or isinstance(body.get("ts"), bool) or not isinstance(body.get("ts"), (int, float)):
        return None, "not a report: no ts or checks"
    if not TS_MIN < body["ts"] < TS_MAX:                 # also false for NaN; no float() of a huge int
        return None, f"not a report: ts {clean(body['ts'], 40)}"
    if len(body["checks"]) > MAX_CHECKS:
        return None, f"more than {MAX_CHECKS} checks"
    checks = {}
    for name, v in body["checks"].items():
        if not isinstance(name, str) or not NAME.fullmatch(name):
            return None, f"a check named {clean(name, 40)!r}"
        if not isinstance(v, dict) or v.get("level") not in LEVELS or not isinstance(v.get("detail", ""), str):
            return None, f"{name}: not a level and a detail"
        checks[name] = (v["level"], clean(v.get("detail", "")))
    return {"host": clean(body.get("host", ""), 64), "ts": float(body["ts"]), "checks": checks}, None
