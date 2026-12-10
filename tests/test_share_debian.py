"""hb-share on Debian and Ubuntu (C): samba's services are masked before the package can start
them, and smbd starts only once hb has checked its unit, smb.conf and the firewall."""
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from test_share import harness  # noqa: E402
from tools import REPO  # noqa: E402

ME = pwd.getpwuid(os.getuid())

# One script plays dpkg-query, apt-get, rpm, systemctl, testparm, firewall-cmd, ss and pdbedit,
# keeping the box in {d}/box.json: installed packages, masked/enabled/active units, the drop-ins
# systemd has loaded. apt-get install samba starts smbd and nmbd unless masked (Debian's postinst).
# systemctl start of a unit whose loaded drop-in has ConditionPathExists=P does nothing while P is
# missing; a masked unit doesn't start.
FAKE = r'''#!/usr/bin/env python3
import json, os, re, sys
d = os.environ["FAKE_D"]
me, a = os.path.basename(sys.argv[0]), sys.argv[1:]
box = json.load(open(d + "/box.json"))
def save(): json.dump(box, open(d + "/box.json", "w"))
with open(d + "/calls.log", "a") as f: f.write(me + " " + " ".join(a) + "\n")
unitdir = os.environ["HB_UNITDIR"]
def dropins(u):
    p = os.path.join(unitdir, u + ".service.d")
    return sorted(os.path.join(p, f) for f in os.listdir(p)) if os.path.isdir(p) else []
def is_masked(u): return u in box["masked"] or u in box.get("masked_runtime", [])
def can_start(u):
    if is_masked(u): return False
    for f in box["loaded"].get(u, []):
        m = re.search(r"^ConditionPathExists=(\S+)", open(f).read(), re.M) if os.path.exists(f) else None
        if m and not os.path.exists(m.group(1)): return False
    return True
def start(u):
    if can_start(u) and u not in box["active"]: box["active"].append(u)
if me == "dpkg-query":
    name = a[-1]
    print("installed" if "db:Status" in a[2] and name in box["installed"] else ("4.23" if name in box["installed"] else ""), end="")
    sys.exit(0 if name in box["installed"] else 1)
elif me == "rpm":
    sys.exit(0 if a[-1] in box["installed"] else 1)
elif me == "apt-get":
    for p in a[a.index("install") + 1:]:
        if p.startswith("-"): continue
        box["installed"].append(p)
        if p == "samba":
            os.makedirs(os.path.dirname(os.environ["HB_SMB_CONF"]), exist_ok=True)
            open(os.environ["HB_SMB_CONF"], "w").write("[global]\n\tworkgroup = WORKGROUP\n")   # the package's own
            for u in ("smbd", "nmbd"):
                if not is_masked(u):
                    box["enabled"].append(u); start(u)
    save()
elif me == "systemctl":
    now, quiet = "--now" in a, "-q" in a or "--quiet" in a
    if box.get("manager_down") and a[0] in ("stop", "is-active", "is-enabled"): sys.exit(1)   # no answer, nothing printed
    if a[0] == "is-enabled" and box.get("is_enabled_silent", 0) > 0:     # no answer this many times, then back
        box["is_enabled_silent"] -= 1
        json.dump(box, open(d + "/box.json", "w")); sys.exit(1)
    a = [x for x in a if x not in ("-q", "--now", "--quiet")]
    verb, units = a[0], [u.replace(".service", "") for u in a[1:]]
    if verb == "mask":                                     # stops it only with --now, as systemctl
        box["masked"] += [u for u in units if u not in box["masked"]]
        if now: box["active"] = [u for u in box["active"] if u not in units]
    elif verb == "unmask":
        box["masked"] = [u for u in box["masked"] if u not in units]
    elif verb == "daemon-reload":                          # a masked unit's drop-ins aren't loaded
        box["loaded"] = {u: ([] if is_masked(u) else dropins(u)) for u in ("smbd", "nmbd", "smb")}
        box["read"] = {f: open(f).read() for fs in box["loaded"].values() for f in fs}
    elif verb == "is-enabled":
        u = units[0]
        print("masked" if u in box["masked"] else "masked-runtime" if u in box.get("masked_runtime", [])
              else ("enabled" if u in box["enabled"] else "disabled"))
        sys.exit(0 if u in box["enabled"] and not is_masked(u) else 1)
    elif verb == "is-active":
        if not quiet: print("active" if units[0] in box["active"] else "inactive")
        sys.exit(0 if units[0] in box["active"] else 3)
    elif verb == "show":
        u, prop = units[0], a[a.index("-p") + 1]
        loaded = box["loaded"].get(u, [])
        text = "".join(box.get("read", {}).get(f, "") for f in loaded)        # as systemd read them
        expand = {"any": ["0.0.0.0/0", "::/0"], "localhost": ["127.0.0.0/8", "::1/128"]}
        def addrs(key):
            out = []
            for m in re.finditer(r"^" + key + r"=(.*)$", text, re.M):
                out = [] if not m.group(1).strip() else out + [x for w in m.group(1).split() for x in expand.get(w, [w])]
            return " ".join(out)
        if prop == "NeedDaemonReload":
            print("yes" if dropins(u) != loaded or any(open(f).read() != box.get("read", {}).get(f) for f in loaded if os.path.exists(f)) else "no")
        elif prop == "DropInPaths": print(" ".join(loaded))
        elif prop == "IPAddressDeny": print(addrs("IPAddressDeny"))
        elif prop == "IPAddressAllow": print((addrs("IPAddressAllow") + " " + box.get("extra_allow", "")).strip())
    elif verb == "enable":
        if any(u in box["masked"] for u in units): sys.exit(1)
        box["enabled"] += units
    elif verb == "disable":
        box["enabled"] = [u for u in box["enabled"] if u not in units]
        box["active"] = [u for u in box["active"] if u not in units]
    elif verb == "stop":
        if box.get("stop_fails"): sys.exit(1)
        box["active"] = [u for u in box["active"] if u not in units]
    elif verb in ("restart", "start"):
        if any(u in box["masked"] for u in units): sys.exit(1)
        for u in units: start(u)
    elif verb == "try-restart":
        pass
    save()
elif me == "testparm":
    sys.exit(0)
elif me == "firewall-cmd":
    zones = box["zones"]
    if a[0].startswith("--get-zone-of-interface="):
        dev = a[0].split("=", 1)[1]
        z = next((n for n, v in zones.items() if dev in v["interfaces"]), None)
        print(z or "no zone"); sys.exit(0 if z else 2)
    elif a[0] == "--get-default-zone": print("public")
    elif a[0] == "--list-all-zones":
        for n, v in zones.items():
            print(f"{n}\n  target: {v.get('target', 'default')}\n  interfaces: {' '.join(v['interfaces'])}\n"
                  f"  sources: {' '.join(v.get('sources', []))}\n"
                  f"  services: {' '.join(v.get('services', []))}\n  ports: {' '.join(v.get('ports', []))}\n"
                  "  rich rules: \n" + "".join(f"\t{r}\n" for r in v.get("rich", [])))
elif me == "ip":
    if "-6" in a:
        if box.get("route6"): print(f"default via fe80::1 dev {box['route6']} proto ra")
    else:
        print("default via 192.0.2.1 dev eth0 proto static")
elif me == "systemctl-stop-fails":
    pass
elif me == "ss":
    if "smbd" in box["active"] or "smb" in box["active"]: print("LISTEN 0 50 0.0.0.0:445 0.0.0.0:*")
elif me == "pdbedit":
    pass
'''


class ShareDebianTest(unittest.TestCase):
    def setUp(self):
        d = self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for sub in ("bin", "root/var/lib/dpkg", "root/etc", "units", "etc", "state"):
            os.makedirs(f"{d}/{sub}")
        with open(f"{d}/root/var/lib/dpkg/status", "w") as f:
            f.write("Package: base-files\nStatus: install ok installed\n")
        with open(f"{d}/root/etc/os-release", "w") as f:
            f.write("ID=ubuntu\nID_LIKE=debian\n")
        with open(f"{d}/bin/fake", "w") as f:
            f.write(FAKE)
        os.chmod(f"{d}/bin/fake", 0o755)
        for name in ("dpkg-query", "apt-get", "rpm", "systemctl", "testparm", "firewall-cmd", "ss", "pdbedit", "ip"):
            os.symlink("fake", f"{d}/bin/{name}")
        self.box({"installed": [], "masked": [], "enabled": [], "active": [], "loaded": {},
                  "zones": {"wg": {"interfaces": ["wg0"], "ports": ["445/tcp"]},
                            "public": {"interfaces": ["eth0"], "services": ["ssh"], "ports": ["30000-32767/tcp"]},
                            "trusted": {"target": "ACCEPT", "interfaces": ["cni0"]}}})
        self.cfg = f"{d}/hb.toml"
        with open(self.cfg, "w") as f:
            f.write(f'[wg]\naddress = "10.77.0.1/24"\n\n[share]\nuser = "{ME.pw_name}"\nshares = ["work ~/hb-test-share-x"]\n')
        self.ready = f"{d}/etc/share-ready"

    def box(self, data=None):
        if data is not None:
            with open(f"{self.d}/box.json", "w") as f:
                json.dump(data, f)
        with open(f"{self.d}/box.json") as f:
            return json.load(f)

    def fn(self, script):
        env = dict(os.environ, HB_CONFIG=self.cfg, HB_STATE=f"{self.d}/state", FAKE_D=self.d,
                   HB_DISTRO_ROOT=f"{self.d}/root", HB_UNITDIR=f"{self.d}/units", HB_SMB_CONF=f"{self.d}/etc/samba/smb.conf",
                   HB_SHARE_READY=self.ready, HB_SHARE_SETTLE="0", HB_UNIT_PATHS=f"{self.d}/run-units {self.d}/lib-units",
                   PATH=f"{self.d}/bin" + os.pathsep + os.environ["PATH"])
        p = subprocess.run(["bash", "-c", f'source "$1"; {script}', "_", harness()], env=env,
                           capture_output=True, text=True, timeout=120)
        return p.stdout + p.stderr

    def calls(self):
        try:
            with open(f"{self.d}/calls.log") as f:
                return [l.strip() for l in f]
        except OSError:
            return []

    def test_masked_before_the_package_can_start_anything(self):
        out = self.fn("chk_package; fix_package")
        self.assertIn("will mask smbd nmbd samba-ad-dc", out)
        box = self.box()
        self.assertEqual(sorted(box["masked"]), ["nmbd", "samba-ad-dc", "smbd"])
        self.assertEqual(box["active"], [])                               # the postinst started nothing
        calls = self.calls()
        self.assertLess(calls.index("systemctl mask --now -q smbd nmbd samba-ad-dc"), calls.index("apt-get install -y -q samba"))
        with open(f"{self.d}/state/share/masked") as f:
            self.assertEqual(f.read().split(), ["nmbd", "samba-ad-dc", "smbd"])

    def test_smbd_starts_only_after_it_is_all_checked(self):
        out = self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?")
        self.assertIn("rc=0", out)
        box = self.box()
        self.assertEqual(box["active"], ["smbd"])
        self.assertIn("nmbd", box["masked"])
        self.assertIn("samba-ad-dc", box["masked"])
        self.assertTrue(os.path.exists(self.ready))
        self.assertEqual(os.stat(self.ready).st_mode & 0o777, 0o600)
        with open(f"{self.d}/units/smbd.service.d/hb-share.conf") as f:
            self.assertIn(f"ConditionPathExists={self.ready}", f.read())
        self.assertIn("listening on 0.0.0.0:445", self.fn("chk_smb"))

    def test_the_package_s_own_smb_conf_doesn_t_start_it(self):
        out = self.fn("fix_package && fix_unit && fix_smb; echo rc=$?")     # the conf item skipped
        self.assertIn("smb.conf isn't as hb.toml gives it", out)
        self.assertFalse(os.path.exists(self.ready))
        self.assertEqual(self.box()["active"], [])

    def test_without_the_unit_item_smbd_stays_masked(self):
        for _ in range(2):                                                # and on a retry
            out = self.fn("fix_package; fix_conf; fix_smb; echo rc=$?")
            self.assertIn("stays masked until its drop-in is in place", out)
            self.assertIn("smbd", self.box()["masked"])
            self.assertFalse(os.path.exists(self.ready))
        self.assertEqual(self.fn("systemctl start smbd; echo rc=$?").strip().splitlines()[-1], "rc=1")

    def zones(self, **changes):
        box = self.box()
        for name, zone in changes.items():
            box["zones"][name] = zone
        self.box(box)

    def test_checks_failing_after_unmasking_mask_it_again(self):
        self.zones(wg={"interfaces": ["wg0"]})                            # the firewall isn't ready
        out = self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?")
        self.assertIn("smbd stopped until it passes the checks again: the firewall", out)
        self.assertFalse(os.path.exists(self.ready))
        self.assertIn("smbd", self.box()["masked"])
        with open(f"{self.d}/state/share/masked") as f:
            self.assertIn("smbd", f.read().split())                       # hb's again
        self.zones(wg={"interfaces": ["wg0"], "ports": ["445/tcp"]})
        self.assertIn("rc=0", self.fn("fix_smb; echo rc=$?"))             # fixed: it goes ahead

    def test_the_firewall_must_keep_445_to_the_tunnel(self):
        for name, zones, why in (
                ("a range", {"public": {"interfaces": ["eth0"], "ports": ["400-500/tcp"]}}, "open in zone public"),
                ("the tunnel's zone shared", {"wg": {"interfaces": ["wg0", "eth1"], "ports": ["445/tcp"]}}, "holds eth1 too"),
                ("the way in accepts all", {"public": {"target": "ACCEPT", "interfaces": ["eth0"]}}, "accepts everything"),
                ("samba-dc", {"public": {"interfaces": ["eth0"], "services": ["samba-dc"]}}, "open in zone public")):
            with self.subTest(name):
                saved = self.box()["zones"]
                self.zones(**zones)
                out = self.fn("chk_firewall; echo rc=$?")
                self.assertIn("rc=2", out)
                self.assertIn(why, out)
                box = self.box()
                box["zones"] = saved
                self.box(box)
        out = self.fn("chk_firewall; echo rc=$?")                         # trusted: ACCEPT, but not the way in
        self.assertIn("rc=0", out)

    def test_samba_installed_before_hb_is_stopped_and_masked(self):
        box = self.box()
        box["installed"].append("samba")
        box["enabled"] += ["smbd", "nmbd"]
        box["active"] += ["smbd", "nmbd"]
        self.box(box)
        os.makedirs(f"{self.d}/etc/samba", exist_ok=True)
        out = self.fn("chk_package; echo rc=$?")
        self.assertIn("will mask (and stop) smbd nmbd samba-ad-dc", out)
        self.assertIn("rc=1", out)
        self.fn("fix_package")
        box = self.box()
        self.assertEqual(box["active"], [])
        self.assertEqual(sorted(box["masked"]), ["nmbd", "samba-ad-dc", "smbd"])

    def test_every_start_is_checked_again(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        self.fn("systemctl stop smbd")
        with open(f"{self.d}/etc/samba/smb.conf", "a") as f:
            f.write("\n[extra]\n\tpath = /\n")                          # changed meanwhile; the conf item declined
        out = self.fn("fix_smb; echo rc=$?")
        self.assertIn("smb.conf isn't as hb.toml gives it", out)
        self.assertFalse(os.path.exists(self.ready))
        self.assertEqual(self.box()["active"], [])
        self.assertIn("smbd", self.box()["masked"])

    def test_a_drop_in_of_someone_else_s_stops_it(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        with open(f"{self.d}/units/smbd.service.d/zz-mine.conf", "w") as f:
            f.write("[Service]\nIPAddressAllow=any\n")
        out = self.fn("systemctl daemon-reload; fix_conf; fix_smb; echo rc=$?")
        self.assertIn("drop-ins that aren't hb's", out)
        self.assertIn("2", self.fn("chk_unit; echo $?").split()[-1])           # broken: hb's file can't change it
        self.assertEqual(self.box()["active"], [])
        self.assertFalse(os.path.exists(self.ready))

    def test_address_lists_that_aren_t_hbs_stop_it(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()
        box["extra_allow"] = "0.0.0.0/0"                                  # widened somewhere hb doesn't see
        self.box(box)
        out = self.fn("fix_smb; echo rc=$?")
        self.assertIn("address lists aren't hb's", out)
        self.assertEqual(self.box()["active"], [])

    def test_a_reinstall_forgets_the_old_check(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()                                                  # samba purged; the flag stays
        box["installed"].remove("samba")
        box["active"] = []
        self.box(box)
        self.fn("fix_package")
        self.assertFalse(os.path.exists(self.ready))
        box = self.box()
        self.assertIn("smbd", box["masked"])
        self.assertEqual(box["active"], [])                               # the postinst started nothing

    def test_a_drop_in_waiting_on_disk_keeps_the_mask(self):
        self.fn("fix_package && fix_conf && fix_unit")
        os.makedirs(f"{self.d}/lib-units/smbd.service.d")
        with open(f"{self.d}/lib-units/smbd.service.d/x.conf", "w") as f:
            f.write("[Unit]\nConditionPathExists=\n")                     # would undo hb's condition
        out = self.fn("fix_smb; echo rc=$?")
        self.assertIn("smbd stays masked: drop-ins that aren't hb's", out)
        self.assertIn("smbd", self.box()["masked"])

    def test_an_administrator_s_mask_is_kept_when_a_check_fails(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        self.fn("systemctl mask smbd")                                    # the administrator's, smbd still running
        self.zones(wg={"interfaces": ["wg0"]})
        self.fn("echo '# drift' >> \"$CONF\"; fix_conf")                   # a repair: its restart is checked, and fails
        self.assertEqual(self.box()["active"], [])
        with open(f"{self.d}/state/share/masked") as f:
            self.assertNotIn("smbd", f.read().split())                    # still theirs

    def test_a_stop_that_fails_is_a_failure(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()
        box["stop_fails"] = True
        self.box(box)
        self.zones(wg={"interfaces": ["wg0"]})
        out = self.fn("restart_checked; echo rc=$?")
        self.assertIn("may still be running (systemd says: active)", out)
        self.assertIn("rc=1", out)

    def test_firewall_rich_rules_sources_and_ipv6(self):
        for name, change, why in (
                ("a rich rule", {"public": {"interfaces": ["eth0"], "rich": ['rule family="ipv4" source address="192.168.1.0/24" '
                                                                            'port port="445" protocol="tcp" accept']}},
                 "rich rules open 445/tcp"),
                ("a LAN source on the tunnel's zone", {"wg": {"interfaces": ["wg0"], "ports": ["445/tcp"], "sources": ["192.168.1.0/24"]}},
                 "bound to sources outside"),
                ("an IPv6 way in that accepts all", {"v6": {"target": "ACCEPT", "interfaces": ["eth6"]}}, "accepts everything"),
                ("a rich rule for everything from a LAN", {"public": {"interfaces": ["eth0"], "rich": [
                    'rule family="ipv4" source address="192.168.1.0/24" accept']}}, "rich rules open 445/tcp"),
                ("a rich rule for all of TCP from a LAN", {"public": {"interfaces": ["eth0"], "rich": [
                    'rule family="ipv4" source address="192.168.1.0/24" protocol value="6" accept']}}, "rich rules open 445/tcp"),
                ("a forward to 445", {"public": {"interfaces": ["eth0"], "rich": [
                    'rule family="ipv4" forward-port port="8445" protocol="tcp" to-port="445"']}}, "rich rules open 445/tcp"),
                ("a forward to 445 by name", {"public": {"interfaces": ["eth0"], "rich": [
                    'rule family="ipv4" forward-port port="8445" protocol="tcp" to-port="microsoft-ds"']}}, "rich rules open 445/tcp"),
                ("445 by name", {"public": {"interfaces": ["eth0"], "ports": ["microsoft-ds/tcp"]}}, "open in zone public"),
                ("only a name in the tunnel's zone", {"wg": {"interfaces": ["wg0"], "ports": ["ssh/tcp"]}}, "isn't open in zone wg"),
                ("a LAN bound to an ACCEPT zone", {"lan": {"target": "ACCEPT", "interfaces": [], "sources": ["192.168.1.0/24"]}},
                 "accepts everything from 192.168.1.0/24")):
            with self.subTest(name):
                box = self.box()
                saved = json.loads(json.dumps(box))
                box["zones"].update(change)
                box["route6"] = "eth6"
                self.box(box)
                out = self.fn("chk_firewall; echo rc=$?")
                self.assertIn("rc=2", out)
                self.assertIn(why, out)
                self.box(saved)
        self.zones(public={"interfaces": ["eth0"], "rich": [                  # hb fw's own shape, another port: fine
            'rule family="ipv4" source address="192.0.2.0/24" port port="22" protocol="tcp" accept',
            'rule family="ipv4" forward-port port="80" protocol="tcp" to-port="8080"',
            'rule family="ipv4" source address="192.0.2.0/24" protocol value="udp" accept']})
        self.assertIn("rc=0", self.fn("chk_firewall; echo rc=$?"))
        self.zones(wg={"interfaces": ["wg0"], "ports": ["445/tcp"], "sources": ["10.77.0.0/25"]})   # inside: fine
        self.assertIn("rc=0", self.fn("chk_firewall; echo rc=$?"))

    def test_on_fedora_another_drop_in_is_no_restart_loop(self):
        self.rpm_box()
        box = self.box()
        box["installed"].append("samba")
        box["enabled"].append("smb")
        box["active"].append("smb")
        self.box(box)
        os.makedirs(f"{self.d}/units/smb.service.d")
        with open(f"{self.d}/units/smb.service.d/timeout.conf", "w") as f:
            f.write("[Service]\nTimeoutStartSec=90\n")                    # someone's, harmless
        self.fn("fix_unit; systemctl daemon-reload")
        self.assertIn("rc=0", self.fn("chk_unit; echo rc=$?"))
        before = len(self.calls())
        self.fn("fix_unit")                                               # nothing to change: nothing restarted
        self.assertFalse([c for c in self.calls()[before:] if "restart" in c])

    def test_a_shut_without_a_guard_left_is_a_failure(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        out = self.fn('rm() { return 1; }; mask_all() { return 1; }; record() { return 1; }; shut "a test"; echo rc=$?')
        self.assertIn("nothing keeps smbd from starting at the next boot", out)
        self.assertIn("rc=1", out)

    def test_a_mask_for_this_boot_and_no_condition_is_no_guard(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()
        box["masked_runtime"] = ["smbd"]                                   # the administrator's, gone at reboot
        self.box(box)
        os.remove(f"{self.d}/units/smbd.service.d/hb-share.conf")          # and no condition on disk
        out = self.fn('shut "a test"; echo rc=$?')
        self.assertIn("nothing keeps smbd from starting at the next boot", out)
        self.assertIn("rc=1", out)

    def test_a_stop_systemd_doesn_t_answer_is_no_stop(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()
        box["manager_down"] = True
        self.box(box)
        out = self.fn('shut "a test"; echo rc=$?')
        self.assertIn("may still be running (systemd says: nothing)", out)
        self.assertIn("rc=1", out)

    def test_a_repair_systemd_doesn_t_answer_about_is_a_failure(self):
        self.assertIn("rc=0", self.fn("fix_package && fix_conf && fix_unit && fix_smb; echo rc=$?"))
        box = self.box()
        box["manager_down"] = True
        self.box(box)
        out = self.fn("echo '# drift' >> \"$CONF\"; fix_conf; echo rc=$?")
        self.assertIn("systemd doesn't say whether it runs", out)
        self.assertIn("rc=1", out)
        self.assertFalse(os.path.exists(self.ready))
        self.assertIn("masking it without claiming it", out)
        with open(f"{self.d}/state/share/masked") as f:
            self.assertNotIn("smbd", f.read().split())                    # not hb's to lift later
        self.assertIn("smbd", self.box()["masked"])

    def test_systemd_answering_again_meanwhile_claims_nothing(self):
        box = self.box()
        box["masked"].append("smbd")                                       # the administrator's
        box["is_enabled_silent"] = 1                                       # the first question unanswered
        self.box(box)
        out = self.fn("fix_package; echo rc=$?")
        self.assertIn("rc=1", out)
        self.assertFalse(os.path.exists(f"{self.d}/state/share/masked") and
                         "smbd" in open(f"{self.d}/state/share/masked").read().split())
        self.fn("fix_package")                                             # answered now
        with open(f"{self.d}/state/share/masked") as f:
            self.assertEqual(sorted(f.read().split()), ["nmbd", "samba-ad-dc"])   # smbd stays theirs

    def test_no_answer_about_masks_masks_nothing_before_an_install(self):
        box = self.box()
        box["manager_down"] = True
        self.box(box)
        out = self.fn("fix_package; echo rc=$?")
        self.assertIn("doesn't say whether smbd is masked", out)
        self.assertIn("rc=1", out)
        self.assertNotIn("samba", self.box()["installed"])

    def test_a_drop_in_written_but_not_reloaded_is_a_reload(self):
        self.rpm_box()
        box = self.box()
        box["installed"].append("samba")
        self.box(box)
        self.fn("fix_unit")                                               # written and loaded
        with open(self.cfg) as f:
            cfg = f.read()
        with open(self.cfg, "w") as f:
            f.write(cfg.replace("10.77.0.1/24", "10.78.0.1/24"))          # a new tunnel network
        self.fn('d="$(dropin_wanted)"; printf "%s\\n" "$d" > "$DROPIN"')     # written, then stopped before the reload
        out = self.fn("chk_unit; echo rc=$?")
        self.assertIn("rc=1", out)
        self.assertIn("hasn't read", out)

    def test_a_run_cut_short_while_unmasking_leaves_it_to_a_person(self):
        self.fn("fix_package && fix_conf && fix_unit && unrecord smbd")    # then stopped, before the unmask
        out = self.fn("fix_smb; echo rc=$?; chk_smb; echo chk=$?")
        self.assertIn("smbd is masked, not by hb: left alone", out)
        self.assertIn("chk=2", out)

    def test_a_mask_for_this_boot_is_refused(self):
        box = self.box()
        box["masked_runtime"] = ["nmbd"]
        self.box(box)
        out = self.fn("chk_package; echo rc=$?")
        self.assertIn("nmbd masked for this boot only", out)
        self.assertIn("rc=2", out)

    def test_the_unit_item_is_done_while_smbd_waits_masked(self):
        out = self.fn("fix_package && fix_unit; chk_unit; echo rc=$?")
        self.assertIn("written; systemd loads it when smbd is unmasked", out)
        self.assertIn("rc=0", out)
        self.assertEqual([n for n in os.listdir(f"{self.d}/units/smbd.service.d") if n.startswith(".")], [])

    def rpm_box(self):
        os.remove(f"{self.d}/root/var/lib/dpkg/status")
        with open(f"{self.d}/root/etc/os-release", "w") as f:
            f.write("ID=fedora\n")
        os.makedirs(f"{self.d}/root/var/lib/rpm")
        with open(f"{self.d}/root/var/lib/rpm/rpmdb.sqlite", "w") as f:
            f.write("x")

    def test_nmb_is_stopped_even_when_masked(self):
        self.rpm_box()
        box = self.box()
        box["installed"].append("samba")
        box["masked"].append("nmb")
        box["active"].append("nmb")                                       # masked, still running
        self.box(box)
        self.assertIn("stop and disable nmb", self.fn("chk_smb"))
        self.fn("fix_smb")
        self.assertNotIn("nmb", self.box()["active"])

    def test_a_run_cut_short_after_masking_resumes_with_the_package_installed(self):
        self.fn("mask_all")                                               # then stopped; someone installs samba
        box = self.box()
        box["installed"].append("samba")
        self.box(box)
        os.makedirs(f"{self.d}/etc/samba", exist_ok=True)
        self.assertIn("samba 4.23", self.fn("chk_package"))
        out = self.fn("fix_conf && fix_unit && fix_smb; echo rc=$?")
        self.assertIn("rc=0", out)
        self.assertEqual(self.box()["active"], ["smbd"])

    def test_an_administrator_s_mask_is_left_alone(self):
        box = self.box()
        box["masked"] = ["smbd"]                                          # before hb
        self.box(box)
        self.fn("fix_package")
        with open(f"{self.d}/state/share/masked") as f:
            self.assertNotIn("smbd", f.read().split())
        out = self.fn("fix_conf; fix_unit; fix_smb; echo rc=$?; chk_smb; echo chk=$?")
        self.assertIn("smbd is masked, not by hb: left alone", out)
        self.assertIn("chk=2", out)
        self.assertIn("smbd", self.box()["masked"])

    def test_on_rpm_boxes_nothing_is_masked(self):
        os.remove(f"{self.d}/root/var/lib/dpkg/status")
        with open(f"{self.d}/root/etc/os-release", "w") as f:
            f.write("ID=fedora\n")
        os.makedirs(f"{self.d}/root/var/lib/rpm")
        with open(f"{self.d}/root/var/lib/rpm/rpmdb.sqlite", "w") as f:
            f.write("x")
        out = self.fn("chk_package; echo; dropin_wanted")
        self.assertIn("will install samba", out)
        self.assertNotIn("mask", out)
        self.assertNotIn("ConditionPathExists", out)
        self.assertIn("smb's traffic", out)


class PackagesTest(unittest.TestCase):
    """lib/hb.sh's package helpers and the per-family names, from hbkit/distro.py (C)."""

    def setUp(self):
        self.t = ShareDebianTest("test_masked_before_the_package_can_start_anything")
        self.t.setUp()
        self.addCleanup(self.t.doCleanups)

    def sh(self, script):
        env = dict(os.environ, HB_DISTRO_ROOT=f"{self.t.d}/root", FAKE_D=self.t.d, HB_UNITDIR=f"{self.t.d}/units",
                   HB_SMB_CONF=f"{self.t.d}/etc/samba/smb.conf", PATH=f"{self.t.d}/bin" + os.pathsep + os.environ["PATH"])
        p = subprocess.run(["bash", "-c", f'source "{REPO}/lib/hb.sh"; {script}'], env=env, capture_output=True, text=True)
        return p.stdout + p.stderr

    def test_debian(self):
        self.assertEqual(self.sh("pkg_db").strip(), "dpkg")
        self.assertEqual(self.sh("pkg_installed samba && echo yes || echo no").strip(), "no")
        self.sh("DEBIAN_FRONTEND=x pkg_install samba")
        self.assertIn("apt-get install -y -q samba", self.t.calls())
        self.assertEqual(self.sh("pkg_installed samba && pkg_version samba").strip(), "4.23")
        self.assertEqual(self.sh("distro mdadm-conf; distro smartd-conf; distro smartd-unit").split(),
                         ["/etc/mdadm/mdadm.conf", "/etc/smartd.conf", "smartmontools"])

    def test_red_hat(self):
        os.remove(f"{self.t.d}/root/var/lib/dpkg/status")
        with open(f"{self.t.d}/root/etc/os-release", "w") as f:
            f.write("ID=fedora\n")
        os.makedirs(f"{self.t.d}/root/var/lib/rpm")
        with open(f"{self.t.d}/root/var/lib/rpm/rpmdb.sqlite", "w") as f:
            f.write("x")
        self.assertEqual(self.sh("pkg_db").strip(), "rpm")
        self.assertEqual(self.sh("distro mdadm-conf; distro smartd-conf; distro smartd-unit").split(),
                         ["/etc/mdadm.conf", "/etc/smartmontools/smartd.conf", "smartd"])


if __name__ == "__main__":
    unittest.main()
