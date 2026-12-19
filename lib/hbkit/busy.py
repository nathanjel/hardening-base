"""What the busy.d checks written in Python share: how they answer.

A busy.d check exits 0 when its part of the box is idle; else it prints why, and exits 1. hb upgrade
wants to know of every reason which terminal, process or session it is about, to tell an agent's own
doings from a person's: it sets HB_BUSY=json, and a check that knows more prints a JSON object for
each reason instead ("why", and what else it knows). One that doesn't prints its line as ever.
"""
import json
import os
import sys


def answer(reasons):
    """Print the reasons and exit: dicts with at least "why", the most telling first."""
    if os.environ.get("HB_BUSY") == "json":
        for r in reasons:
            print(json.dumps(r))
    elif reasons:
        more = len(reasons) - 1
        print(reasons[0]["why"] + (f" (and {more} more)" if more else ""))
    sys.exit(1 if reasons else 0)


def parse(out):
    """[reason] from what a check printed: its JSON lines, else its first line as it is."""
    found = []
    for line in out.splitlines():
        try:
            r = json.loads(line) if line.startswith("{") else None
        except ValueError:
            r = None
        if isinstance(r, dict) and isinstance(r.get("why"), str):
            found.append(r)
    first = next((line for line in out.splitlines() if line.strip()), "")
    return found or ([{"why": first}] if first else [])
