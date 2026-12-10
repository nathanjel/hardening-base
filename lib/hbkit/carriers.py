"""Who still carries a group, and who ran sudo: for hb harden's admins (stdlib only).

Classic sudo matches %GROUP against the groups of the session it runs in, so a process started
while its user was in a group keeps that group's sudo after the user leaves it. These read /proc
(HB_PROC in tests):

  carriers.py caller --proc DIR       the first process above this one that runs wholly as
                                      someone (real, effective, saved and fs uid not root): the
                                      session sudo was run from. "UID GID,GID,..." (its Gid and
                                      Groups); exit 1 when there's none
  carriers.py carriers --proc DIR GID processes not root's whose Gid or Groups hold GID, one line
                                      each, "UID PID WHERE": WHERE is session-ID (a logind
                                      session), a unit (NAME.service, NAME.scope), or -
"""
import os
import re
import sys


def status(proc, pid):
    """{"ppid", "uids", "gids"} of a process from its status file, or None (gone, unreadable)."""
    out = {"ppid": 0, "uids": [], "gids": []}
    try:
        with open(os.path.join(proc, pid, "status")) as f:
            for line in f:
                key, _, value = line.partition(":")
                if key == "PPid":
                    out["ppid"] = int(value)
                elif key == "Uid":
                    out["uids"] = [int(x) for x in value.split()]
                elif key == "Gid":
                    out["gids"] = [int(value.split()[0])] + out["gids"]
                elif key == "Groups":
                    out["gids"] = out["gids"] + [int(x) for x in value.split()]
    except (OSError, ValueError, IndexError):
        return None
    return out if out["uids"] else None


def where(proc, pid):
    """The logind session or unit a process runs in, from its cgroup (v2), or "-"."""
    try:
        with open(os.path.join(proc, pid, "cgroup")) as f:
            path = [line.split(":", 2)[2].strip() for line in f if line.startswith("0::")][0]
    except (OSError, IndexError):
        return "-"
    m = re.search(r"/session-([^/]+)\.scope(?:/|$)", path)
    if m:
        return "session-" + m.group(1)
    m = re.search(r"/([^/]+\.(?:service|scope))(?:/|$)", path)
    return m.group(1) if m else "-"


def caller(proc):
    pid, seen = "self", 0
    while seen < 200:
        st = status(proc, pid)
        if st is None:
            return 1
        if st["uids"] and all(u != 0 for u in st["uids"]):
            print(st["uids"][0], ",".join(str(g) for g in dict.fromkeys(st["gids"])))
            return 0
        if st["ppid"] <= 1:
            return 1
        pid, seen = str(st["ppid"]), seen + 1
    return 1


def carriers(proc, gid):
    for pid in sorted((p for p in os.listdir(proc) if p.isdigit()), key=int):
        st = status(proc, pid)
        if st is None or st["uids"][0] == 0 or gid not in st["gids"]:
            continue
        print(st["uids"][0], pid, where(proc, pid))
    return 0


def main(argv):
    verb, rest = (argv[0] if argv else ""), argv[1:]
    proc = "/proc"
    if rest[:1] == ["--proc"] and len(rest) >= 2:
        proc, rest = rest[1], rest[2:]
    if verb == "caller" and not rest:
        return caller(proc)
    if verb == "carriers" and len(rest) == 1 and rest[0].isdigit():
        return carriers(proc, int(rest[0]))
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
