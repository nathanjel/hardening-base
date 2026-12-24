#!/usr/bin/env python3
"""Write hb's settings into docs/hb-toml.html, the hb.toml builder page.

  python3 docs/make-hb-toml.py           update the page's settings block
  python3 docs/make-hb-toml.py --check   exit 1 when the page is out of date (tests/test_docs.py)

The settings come from lib/hbkit/config.py (DEFAULTS: every key, its default and so its type, and
ANY_NUMBER), each one's description from its comment in hb.toml.example, and the rest from EXTRA
below: the order and titles of the sections, the values hb accepts for some keys, and the tables
inside lists (fw.zones, backup.dumps, watch.boxes, upgrade.extra, upgrade.after). A key that
hb.toml.example doesn't describe stops the script, so the page can't fall behind the code.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "lib"))
from hbkit import config  # noqa: E402

PAGE = os.path.join(HERE, "hb-toml.html")
EXAMPLE = os.path.join(REPO, "hb.toml.example")
BEGIN = '<script type="application/json" id="hb-schema">'
END = "</script>"

# The sections in the order of docs/INSTALL.md, grouped; each one's title.
GROUPS = [
    ("Install and notices", [
        ("install", "Timers"),
        ("notify", "Texts and the banner"),
        ("digest", "Morning digest"),
        ("inventory", "State dump and drift"),
        ("disk", "Disk scan"),
        ("snapshot", "btrfs snapshots"),
    ]),
    ("Updates", [
        ("upgrade", "Nightly updates"),
        ("busy", "Who counts as working"),
    ]),
    ("Backups", [
        ("backup", "Backups and database dumps"),
        ("restore", "Restore drill"),
        ("rebuild", "Rebuild"),
    ]),
    ("Watchers", [
        ("health", "Health"),
        ("certs", "Certificates and CRLs"),
        ("secrets", "Readable secrets"),
        ("integrity", "Package integrity"),
        ("audit", "Audit evidence"),
    ]),
    ("Network", [
        ("wg", "WireGuard"),
        ("fw", "Firewall"),
        ("probe", "Outside scan"),
    ]),
    ("Access", [
        ("harden", "Host settings and admins"),
        ("totp", "Codes"),
        ("ssh", "SSH"),
        ("breakglass", "Break-glass kit"),
        ("fail2ban", "fail2ban"),
    ]),
    ("Kubernetes", [
        ("k8s", "microk8s"),
        ("machines", "Worker machines"),
    ]),
    ("Extras", [
        ("alerts", "RAID and disk alerts"),
        ("clean", "Cleanup"),
        ("share", "Windows shares"),
        ("webshell", "Web shell"),
        ("report", "Being watched"),
        ("watch", "Watching other boxes"),
    ]),
]

# Values hb accepts (its tools refuse others); "" where leaving it unset is a choice of its own.
ENUMS = {
    "harden.permit_root_login": ["no", "prohibit-password", "forced-commands-only", "yes"],
    "harden.llmnr": ["no", "resolve", "yes"],
    "harden.x11_forwarding": ["no", "yes"],
    "k8s.flavour": ["microk8s"],
    "health.mac": ["enforcing", "permissive", "off"],
    "secrets.groups": ["note", "warn"],
    "audit.controls": ["iso27001", ""],
    "fail2ban.mode": ["normal", "ddos", "extra", "aggressive"],
    "upgrade.reboot": ["idle", "never"],
    "webshell.public_login": ["both", "keys"],
    "machines.reboot": ["never", "window"],
}
ITEM_ENUMS = {
    "backup.dumps_auto": ["postgres", "mysql", "redis"],
    # the timers hb install knows: units/*.timer
    "install.timers": sorted(n[:-len(".timer")] for n in os.listdir(os.path.join(REPO, "units")) if n.endswith(".timer")),
}
INT_LISTS = {"probe.expect_tcp", "busy.ports"}
ARGV = {"notify.sms_command", "notify.sms_fallback"}     # a command and its arguments, each exactly
MULTILINE = {"breakglass.note"}                           # text with line breaks

# Formats the page checks (a warning, not an error: hb itself decides).
PATTERNS = {
    "upgrade.start": (r"^([01]\d|2[0-3]):[0-5]\d$", "a time, HH:MM"),
    "upgrade.window_end": (r"^([01]\d|2[0-3]):[0-5]\d$", "a time, HH:MM"),
    "machines.window": (r"^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$", "HH:MM-HH:MM"),
    "harden.journal_max_use": (r"^(\d+[KMGT]?)?$", "a size such as 500M or 2G"),
    "backup.restic_sha256": (r"^([0-9a-f]{64})?$", "64 hex digits"),
    "backup.restic_version": (r"^(\d+\.\d+\.\d+)?$", "a version such as 0.19.1"),
    "wg.address": (r"^([0-9A-Fa-f:.]+/\d{1,3})?$", "an address with its prefix, e.g. 10.77.0.1/24"),
}
ITEM_PATTERNS = {
    "harden.sysctl": (r"^[A-Za-z0-9_.*/-]+\s*=\s*\S", '"key = value"'),
    "ssh.keys": (r"^[a-z_][a-z0-9_.-]*\s+(ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+)\s+[A-Za-z0-9+/=]+(\s.*)?$",
                 '"USER TYPE KEY [COMMENT]"'),
    "wg.peers": (r"^[a-z0-9][a-z0-9-]{0,31}\s+[0-9A-Fa-f:.]+\s+[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$",
                 '"NAME ADDRESS PUBLIC-KEY": a lowercase name, an address without a prefix, a 44-character key'),
    "share.shares": (r"^\S+\s+\S+$", '"NAME PATH"'),
    "digest.reminders": (r"^\d{4}-\d{2}-\d{2}\s+\S", '"YYYY-MM-DD text"'),
    "fail2ban.ignoreip": (r"^[0-9a-fA-F:.]+(/\d{1,3})?$", "an address or network"),
    "ssh.key_only_from": (r"^[0-9a-fA-F:.]+(/\d{1,3})?$", "a network, e.g. 10.77.0.0/24"),
    "report.from": (r"^[0-9a-fA-F:.]+(/\d{1,3})?$", "an address or network"),
}

# Lists of tables, and fw.zones (a table of tables), field by field: type, required, description.
STRUCTS = {
    "fw.zones": {
        "kind": "zones",
        "note": "One table per zone hb fw manages, [fw.zones.NAME]; zones not listed stay as they are. "
                "hb fw writes each one whole. sudo hb fw export ZONE prints a zone as it is today, in this form.",
        "fields": [
            ("target", "str", False, 'what happens to what no rule lets in: "default", "ACCEPT", "DROP" or "%%REJECT%%"'),
            ("interfaces", "list", False, 'interfaces in the zone, e.g. ["wg0"]'),
            ("sources", "list", False, "networks in the zone"),
            ("services", "list", False, 'firewalld services let in, e.g. ["ssh", "https", "wireguard"]'),
            ("ports", "list", False, 'ports let in, e.g. ["16443/tcp"]'),
            ("rules", "list", False, 'ports let in from one network: "PORT/PROTO from NETWORK", e.g. "5060/udp from 192.0.2.0/27"'),
            ("forward", "bool", False, "forwarding between the zone's interfaces"),
        ],
    },
    "backup.dumps": {
        "kind": "tables",
        "fields": [
            ("images", "list", True, 'the images whose containers are dumped, by their own name: "postgres" matches '
                                     'postgres:17 and localhost:32000/postgres@sha256:..., not postgres-exporter'),
            ("command", "argv", True, "what runs in the container; its output is the dump, exit 0 means good. "
                                      "With each, it gets each database's name as its last argument"),
            ("each", "argv", False, "what lists the databases to dump, one name a line"),
            ("suffix", "str", False, 'the file\'s ending, ".sql" unless set'),
        ],
    },
    "watch.boxes": {
        "kind": "inline",
        "fields": [
            ("name", "str", True, "the box's name here: its line is watch.NAME"),
            ("address", "str", True, "its address or name"),
            ("host_key", "str", True, "its public host key, as in its /etc/ssh/ssh_host_ed25519_key.pub"),
            ("port", "int", False, "its SSH port, 22 unless set"),
        ],
    },
    "upgrade.extra": {
        "kind": "inline",
        "fields": [
            ("repo", "str", True, 'the repository, e.g. "copr:copr.fedorainfracloud.org:owner:project"'),
            ("packages", "list", True, "the packages that take every update from it (only those installed)"),
        ],
    },
    "upgrade.after": {
        "kind": "inline",
        "note": "One rule per unit: when one of its packages changed (no packages: every night) and the unit was "
                "running, its test runs, then systemctl restart (or action). A failing test leaves the unit alone "
                "and the step pending: nothing refreshes or reboots until it is done (or hb upgrade forget UNIT). dnf only.",
        "fields": [
            ("unit", "str", True, "the systemd unit, e.g. sshd"),
            ("packages", "list", False, "packages whose change triggers it; empty: every night"),
            ("test", "argv", False, 'a command that must pass first, e.g. ["/usr/sbin/sshd", "-t"]'),
            ("action", "str", False, 'systemctl\'s verb instead of restart, e.g. "reload-or-restart"'),
        ],
    },
}


def scan_value(text):
    """(depth change, index of a # comment outside strings or None) of one line of a value."""
    depth, quote, i = 0, None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == "#":
            return depth, i
        i += 1
    return depth, None


def example_notes(text):
    """({(section, key): description}, {section: description}) from hb.toml.example's comments:
    a key's comment and the indented comment lines under it; a section's comment lines between
    its header and its first key."""
    keys, sections = {}, {}
    section, last, intro = None, None, False
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        m = re.match(r"^\[([a-z0-9_.]+)\]\s*$", line)
        if m:
            section, last, intro = m.group(1), None, True
            continue
        m = re.match(r"^([a-z_][a-z0-9_]*)\s*=\s*(.*)$", line)
        if m and section:
            rest = m.group(2)
            depth, at = scan_value(rest)
            while at is None and depth > 0 and i < len(lines):
                rest = lines[i]
                i += 1
                d, at = scan_value(rest)
                depth += d
            last, intro = m.group(1), False
            keys[(section, last)] = rest[at + 1:].strip() if at is not None else ""
            continue
        m = re.match(r"^\s+#\s?(.*)$", line)
        if m and last:
            keys[(section, last)] = (keys[(section, last)] + " " + m.group(1).strip()).strip()
            continue
        m = re.match(r"^#\s?(.*)$", line)
        if m and intro and section:
            sections[section] = (sections.get(section, "") + " " + m.group(1).strip()).strip()
            continue
        last = None
    return keys, sections


def kind_of(value):
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "table"
    raise TypeError(value)


def schema():
    with open(EXAMPLE, encoding="utf-8") as f:
        notes, intros = example_notes(f.read())
    listed = [name for _, sections in GROUPS for name, _ in sections]
    missing = sorted(set(config.DEFAULTS) - set(listed))
    extra = sorted(set(listed) - set(config.DEFAULTS))
    if missing or extra:
        raise SystemExit(f"GROUPS and config.DEFAULTS differ: missing {missing}, unknown {extra}")
    out = {"groups": [], "sections": [], "anyNumber": sorted(config.ANY_NUMBER)}
    problems = []
    for group, sections in GROUPS:
        out["groups"].append({"name": group, "sections": [name for name, _ in sections]})
        for name, title in sections:
            keys = []
            for key, default in config.DEFAULTS[name].items():
                dotted = f"{name}.{key}"
                item = {"key": key, "type": kind_of(default), "default": default}
                if dotted in STRUCTS:
                    s = STRUCTS[dotted]
                    item["struct"] = {"kind": s["kind"], "fields": [
                        {"key": k, "type": t, "required": r, "note": n} for k, t, r, n in s["fields"]]}
                    note = s.get("note") or notes.get((name, key), "")
                else:
                    note = notes.get((name, key))
                if not note:
                    problems.append(f"hb.toml.example doesn't describe {dotted}")
                item["note"] = note or ""
                if dotted in ENUMS:
                    item["enum"] = ENUMS[dotted]
                if dotted in ITEM_ENUMS:
                    item["itemEnum"] = ITEM_ENUMS[dotted]
                if item["type"] == "list":
                    item["item"] = ("int" if dotted in INT_LISTS else "table" if dotted in STRUCTS
                                    else "argv" if dotted in ARGV else "str")
                if dotted in MULTILINE:
                    item["multiline"] = True
                if dotted in PATTERNS:
                    item["pattern"], item["patternSays"] = PATTERNS[dotted]
                if dotted in ITEM_PATTERNS:
                    item["itemPattern"], item["itemPatternSays"] = ITEM_PATTERNS[dotted]
                keys.append(item)
            out["sections"].append({"name": name, "title": title, "group": group,
                                    "note": intros.get(name, ""), "keys": keys})
    unused = [k for k in list(STRUCTS) + list(ENUMS) + list(ITEM_ENUMS) + list(PATTERNS) + list(ITEM_PATTERNS)
              + list(INT_LISTS) + list(ARGV) + list(MULTILINE)
              if k.split(".")[0] not in config.DEFAULTS or k.split(".", 1)[1] not in config.DEFAULTS[k.split(".")[0]]]
    problems += [f"{k} is no setting of hb's" for k in unused]
    if problems:
        raise SystemExit("\n".join(problems))
    return out


def render(page):
    start = page.index(BEGIN) + len(BEGIN)
    end = page.index(END, start)
    text = json.dumps(schema(), ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return page[:start] + text + page[end:]


def main(argv):
    with open(PAGE, encoding="utf-8") as f:
        page = f.read()
    new = render(page)
    if "--check" in argv[1:]:
        if new != page:
            print("docs/hb-toml.html is out of date: python3 docs/make-hb-toml.py")
            return 1
        print("docs/hb-toml.html is up to date")
        return 0
    if new != page:
        with open(PAGE, "w", encoding="utf-8") as f:
            f.write(new)
        print("docs/hb-toml.html updated")
    else:
        print("docs/hb-toml.html already up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
