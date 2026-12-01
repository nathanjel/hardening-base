"""hb-machines: the machines from the Nodes' label, and status through a pod on each (against a
kubectl stand-in that also answers for the machine)."""
import contextlib
import copy
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config, util  # noqa: E402

machines = load_tool("machines")
REAL = {name: getattr(machines, name) for name in ("in_window", "may_start_reboot")}   # before any test patches them

# kubectl: logs each call (one JSON list per line); `get nodes` prints {d}/nodes.json (fails with
# nodes-fail); `get namespace` prints {d}/ns (NotFound without it); `apply` keeps its input as
# apply-N.json, and a namespace applied becomes {d}/ns; `delete namespace` removes {d}/ns (fails
# with ns-stuck); `wait` fails with never-ready; `get pod` prints {d}/pod-reason. `exec` answers for
# the machine: the command after LC_ALL=C prints {d}/out-KEY and exits with {d}/rc-KEY, KEY being
# cat, rpm, grubby, needs-restarting, updateinfo, snap or getent; the defaults are below.
KUBECTL = r'''
import json, os, sys
d = sys.argv[1]
a = sys.argv[2:]
with open(os.path.join(d, "log"), "a") as f:
    f.write(json.dumps(a) + "\n")
def has(name):
    return os.path.exists(os.path.join(d, name))
def cat(name, default=""):
    try:
        with open(os.path.join(d, name)) as f:
            return f.read()
    except OSError:
        return default
DEFAULTS = {
    "cat": "mid-1\n",
    "rpm": "2023.9.20261102\n",
    "grubby": "/boot/vmlinuz-6.1.189-236.400.amzn2023.x86_64\n",
    "needs-restarting": "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n",
    "updateinfo": ("ALAS2023-2026-101 Important/Sec. openssl-libs-1:3.2.2-1.amzn2023.0.3.x86_64\n"
                   "ALAS2023-2026-101 Important/Sec. openssl-1:3.2.2-1.amzn2023.0.3.x86_64\n"
                   "ALAS2023-2026-117 Medium/Sec. glibc-2.34-117.amzn2023.0.2.x86_64\n"),
    "snap": ("Name      Version   Rev    Tracking       Publisher   Notes\n"
             "core20    20240416  2318   latest/stable  canonical**  base\n"
             "microk8s  v1.32.9   8148   1.32/stable    canonical**  classic,held\n"),
    "getent": "",
    "rpm-qa": "bash.x86_64 5.2.15-1.amzn2023\nopenssl-libs.x86_64 3.2.2-1.amzn2023.0.2\nvim-minimal.x86_64 9.1-1\n",
    "rpm-qa-after": "bash.x86_64 5.2.15-1.amzn2023\nopenssl-libs.x86_64 3.2.2-1.amzn2023.0.3\nvim-minimal.x86_64 9.1-2\n",
    "repoquery": "2023.9.20261127\n\n",
    "dnf-check": "",
    "processes": "",
    "sudoers": ("\x1e/etc/sudoers.d/90-cloud-init-users\n# Created by cloud-init v. 22.2.2\n\n"
                "# User rules for ec2-user\nec2-user ALL=(ALL) NOPASSWD:ALL\n\n"
                "\x1e/etc/sudoers.d/admins\nDefaults:%wheel timestamp_timeout=5\n%wheel ALL=(ALL) ALL\n\n"),
}
RCS = {"getent": "2"}
KERNEL_AFTER = "6.1.190-237.446.amzn2023.x86_64"
if a[0] == "get" and a[1] == "node":              # one Node by name: after the reboot, another boot
    if has("node-get-fail"):
        sys.stderr.write("Error from server: etcdserver: request timed out\n"); sys.exit(1)
    item = next(i for i in json.loads(cat("nodes.json"))["items"] if i["metadata"]["name"] == a[2])
    flags = int(cat("flag-count", "0") or 0)       # the launcher's flag, there for this many reads
    if flags > 0:
        item["metadata"].setdefault("annotations", {})["busy.example.com/3f9a1c0b"] = json.dumps(
            {"what": "deploy, slot apps", "since": "2026-11-30T19:02:11Z", "pid": 1234})
        with open(os.path.join(d, "flag-count"), "w") as f:
            f.write(str(flags - 1))
    if has("rebooted"):
        if has("never-back"):
            item["status"]["conditions"] = [{"type": "Ready", "status": "Unknown"}]
        else:
            item["status"]["nodeInfo"].update(bootID="boot-2", kernelVersion=cat("kernel-after", KERNEL_AFTER).strip())
    item["spec"]["unschedulable"] = has("cordoned") or bool(item["spec"].get("unschedulable") and not has("uncordoned"))
    sys.stdout.write(json.dumps(item)); sys.exit(0)
if a[0] in ("cordon", "uncordon"):
    open(os.path.join(d, a[0] + "ed"), "w").close()
    if a[0] == "uncordon" and has("cordoned"):
        os.remove(os.path.join(d, "cordoned"))
    sys.exit(0)
if a[0] == "annotate":
    with open(os.path.join(d, "annotations"), "a") as f:
        f.write(a[-1] + "\n")
    sys.exit(0)
if a[0] == "drain":
    with open(os.path.join(d, "drain.json"), "w") as f:
        json.dump(a, f)
    if has("rc-drain"):
        sys.stderr.write("error: unable to drain node \"m1\" due to error: global timeout reached: 5m0s\n"); sys.exit(1)
    sys.exit(0)
if a[0] == "get" and a[1] == "pods" and "--field-selector" in a:
    pods = [{"metadata": {"namespace": "slot-a", "name": "web-1", "labels": {"app": "web"},
                          "ownerReferences": [{"kind": "ReplicaSet"}]},
             "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"namespace": "kube-system", "name": "calico-node-x", "labels": {"k8s-app": "calico-node"},
                          "ownerReferences": [{"kind": "DaemonSet"}]},
             "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"namespace": "hb-machines", "name": "reboot-m1", "labels": {"app.kubernetes.io/managed-by": "hb"}},
             "status": {"phase": "Running"}}]
    if has("helper-pod"):
        pods.append({"metadata": {"namespace": "kube-system", "name": "hostpath-provisioner-pvc-1a2b", "labels": {}},
                     "status": {"phase": "Pending"}})
    if has("unready-pod"):
        pods.append({"metadata": {"namespace": "slot-b", "name": "api-1", "labels": {},
                                  "ownerReferences": [{"kind": "ReplicaSet"}]},
                     "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]}})
    n = int(cat("busy-count", "0") or 0)
    if n > 0:
        pods.append({"metadata": {"namespace": "launcher-images", "name": "prune-m1",
                                  "labels": {"app.kubernetes.io/managed-by": "launcher"}},
                     "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}})
        with open(os.path.join(d, "busy-count"), "w") as f:
            f.write(str(n - 1))
    sys.stdout.write(json.dumps({"items": pods})); sys.exit(0)
if a[0] == "get" and a[1] == "nodes":
    if has("nodes-fail"):
        sys.stderr.write("The connection to the server 127.0.0.1:16443 was refused\n"); sys.exit(1)
    sys.stdout.write(cat("nodes.json", '{"items": []}')); sys.exit(0)
if a[0] == "get" and a[1] == "namespace":
    if has("ns"):
        sys.stdout.write(cat("ns")); sys.exit(0)
    sys.stderr.write('Error from server (NotFound): namespaces "hb-machines" not found\n'); sys.exit(1)
if a[0] == "get" and a[1] == "pod":
    sys.stdout.write(cat("pod-reason")); sys.exit(0)
if a[0] == "apply":
    doc = sys.stdin.read()
    n = len([x for x in os.listdir(d) if x.startswith("apply-")])
    with open(os.path.join(d, f"apply-{n}.json"), "w") as f:
        f.write(doc)
    if has("apply-fail"):
        sys.stderr.write("Error from server (Forbidden): pods is forbidden\n"); sys.exit(1)
    doc = json.loads(doc)
    for item in doc.get("items", [doc]):
        if item["kind"] == "Namespace":
            with open(os.path.join(d, "ns"), "w") as f:
                json.dump(item, f)
    sys.exit(0)
if a[0] == "delete" and a[1] == "namespace":
    if has("ns-stuck"):
        sys.stderr.write("error: timed out waiting for the condition\n"); sys.exit(1)
    if has("ns"):
        os.remove(os.path.join(d, "ns"))
    sys.exit(0)
if a[0] == "delete":
    sys.exit(0)
if a[0] == "wait":
    if has("never-ready"):
        sys.stderr.write("error: timed out waiting for the condition on pods/look-m1\n"); sys.exit(1)
    sys.exit(0)
if a[0] == "exec":
    cmd = a[a.index("LC_ALL=C") + 1:]
    key = cmd[0]
    if cmd[:3] == ["rpm", "-q", "--qf"] and cmd[3] == "%{NAME}\n":
        mine = cat("installed-names").split()
        sys.stdout.write("".join(n + "\n" for n in cmd[4:] if n in mine)); sys.exit(0)
    if cmd[:2] == ["rpm", "-qa"]:
        key = "rpm-qa-after" if has("upgraded") else "rpm-qa"
    elif cmd[:2] == ["dnf", "check"]:
        key = "dnf-check"
    elif cmd[:2] == ["dnf", "repoquery"]:
        key = "repoquery"
    elif cmd[:2] == ["systemctl", "is-active"]:
        running = has("still-running")
        sys.stdout.write("active\n" if running else "inactive\n"); sys.exit(0 if running else 3)
    elif cmd[0] == "systemd-run" and "--on-active=5" in cmd:
        with open(os.path.join(d, "reboot.json"), "w") as f:
            json.dump(cmd, f)
        if has("rc-reboot"):
            sys.stderr.write("Failed to start transient timer unit: Access denied\n"); sys.exit(1)
        open(os.path.join(d, "rebooted"), "w").close()
        sys.exit(0)
    elif cmd[0] == "systemd-run":
        with open(os.path.join(d, "systemd-run.json"), "w") as f:
            json.dump(cmd, f)
        if has("rc-systemd-run"):
            sys.stderr.write("Failed to start transient service unit: Unit hb-machines-upgrade.service already exists.\n")
            sys.exit(1)
        with open(os.path.join(d, "upgrade-started"), "w") as f:
            f.write(cmd[cmd.index("sh", cmd.index("-c")) + 1])
        if has("run-long"):                      # the unit keeps running after it starts
            open(os.path.join(d, "still-running"), "w").close()
        else:
            with open(os.path.join(d, "upgrade-rc"), "w") as f:
                f.write(cat("dnf-rc", "0"))
            open(os.path.join(d, "upgraded"), "w").close()
        sys.exit(0)
    if cmd[:2] == ["dnf", "needs-restarting"]:
        key = "needs-restarting"
    elif cmd[0] == "dnf" and "updateinfo" in cmd:
        key = "updateinfo"
    elif cmd[0] == "sh":                         # one of hb's scripts: "# hb: NAME" on its first line
        key = cmd[2].splitlines()[0].split(": ")[1]
    elif cmd[:3] == ["snap", "refresh", "--hold"]:
        key = "snap-hold"
        open(os.path.join(d, "held"), "w").close()
    if key == "upgrade-state":
        sys.stdout.write("started %s\nrc %s\n" % (cat("upgrade-started").strip(), cat("upgrade-rc").strip()))
        sys.stdout.write("".join("log " + l + "\n" for l in cat("upgrade-log").splitlines()))
        sys.exit(0)
    if key == "remove":
        with open(os.path.join(d, "remove-args.json"), "w") as f:
            json.dump(cmd[4:], f)
        if not has("rc-remove"):
            open(os.path.join(d, "removed"), "w").close()
    if has("removed") and key in ("getent", "sudoers"):
        sys.exit(2 if key == "getent" else 0)
    if key == "snap" and has("snap-loose") and not has("held"):
        sys.stdout.write(DEFAULTS["snap"].replace("classic,held", "classic")); sys.exit(0)
    sys.stdout.write(cat(f"out-{key}", DEFAULTS.get(key, "")))
    sys.exit(int(cat(f"rc-{key}", RCS.get(key, "0")) or 0))
sys.stderr.write("fake kubectl: unexpected " + " ".join(a) + "\n"); sys.exit(9)
'''

LABEL = "example.com/machine"
KERNEL = "6.1.189-236.400.amzn2023.x86_64"


def node(name="m1", ready=True, mid="mid-1", kernel=KERNEL, cordoned=False, address="10.0.0.11",
         created="2026-11-02T10:00:00Z", note=None):
    """A Node; mid "" for one no kubelet has reported for (made ahead of a launch); note: hb's cordon note."""
    return {"metadata": {"name": name, "labels": {LABEL: name}, "creationTimestamp": created,
                         "annotations": {"hardening-base/cordoned": note} if note else {}},
            "spec": {"unschedulable": True} if cordoned else {},
            "status": {"conditions": [{"type": "Ready", "status": "True" if ready else "Unknown"}],
                       "addresses": [{"type": "InternalIP", "address": address}, {"type": "Hostname", "address": name}],
                       "nodeInfo": {"architecture": "amd64", "kernelVersion": kernel, "machineID": mid,
                                    "bootID": "boot-1"}}}


def settings(**machines_keys):
    cfg = copy.deepcopy(config.DEFAULTS)
    cfg["machines"]["label"] = LABEL
    cfg["machines"].update(machines_keys)
    cfg["upgrade"].update({"enabled": True, "release": "latest", "security_only": True,
                           "repos": ["amazonlinux"], "snaps": ["microk8s"]})
    return cfg


class Base(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "kubectl.py"), "w") as f:
            f.write(KUBECTL)
        for name, value in (("KUBECTL", [sys.executable, "-I", os.path.join(self.d, "kubectl.py"), self.d]),
                            ("local_machine_id", lambda: "host-mid"),
                            ("local_names", lambda: {"thehost.example.net", "thehost"}),
                            ):
            self.addCleanup(setattr, machines, name, getattr(machines, name))
            setattr(machines, name, value)
        self.target = ("2023.9.20261116", None)        # what dnfrelease.resolve says: the newest release
        self.real_resolve = machines.dnfrelease.resolve
        self.addCleanup(setattr, machines.dnfrelease, "resolve", machines.dnfrelease.resolve)
        machines.dnfrelease.resolve = lambda cfg, run=None: self.target
        for name, value in (("POLL", 0), ("in_window", lambda cfg, now=None: self.window)):
            self.addCleanup(setattr, machines, name, getattr(machines, name))
            setattr(machines, name, value)
        self.window = True

    def put(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def nodes(self, *items):
        self.put("nodes.json", json.dumps({"items": list(items)}))

    def calls(self):
        try:
            with open(os.path.join(self.d, "log")) as f:
                return [json.loads(line) for line in f]
        except FileNotFoundError:
            return []

    def execs(self):
        return [c[c.index("LC_ALL=C") + 1:] for c in self.calls() if c[0] == "exec"]

    def applied(self):
        names = sorted((x for x in os.listdir(self.d) if x.startswith("apply-")), key=lambda x: int(x[6:-5]))
        out = []
        for name in names:
            with open(os.path.join(self.d, name)) as f:
                out.append(json.load(f))
        return out

    def status(self, cfg):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_status(cfg)
        return rc, buf.getvalue()


class SettingsTest(unittest.TestCase):
    def test_defaults_are_fine_and_manage_nothing(self):
        cfg = copy.deepcopy(config.DEFAULTS)
        self.assertIsNone(machines.settings_problem(cfg))
        self.assertEqual(machines.verdict(cfg), (0, "ok: not configured"))

    def test_bad_settings(self):
        for keys, word in (({"label": "Not A Label!"}, "label"),
                           ({"label": "-bad.example/x"}, "label"),
                           ({"image": "busybox:1.37.0"}, "digest"),
                           ({"image": "busybox@sha256:abc"}, "digest"),
                           ({"remove_accounts": "ec2-user"}, "list"),
                           ({"remove_accounts": ["root"]}, "root"),
                           ({"remove_accounts": ["Bad Name"]}, "account")):
            cfg = settings(**keys)
            problem = machines.settings_problem(cfg)
            self.assertIn(word, problem or "", keys)
            self.assertEqual(machines.verdict(cfg)[0], 2, keys)

    def test_good_labels(self):
        for label in ("example.com/machine", "machine", "a.b-c.example/x_y.z", "node-role.kubernetes.io/worker"):
            self.assertIsNone(machines.settings_problem(settings(label=label)), label)


class CheckTest(Base):
    def test_not_configured_asks_nothing_of_the_cluster(self):
        cfg = settings(label="")
        self.assertEqual(machines.verdict(cfg), (0, "ok: not configured"))
        self.assertEqual(self.calls(), [])

    def test_one_machine_never_looked(self):
        self.nodes(node())
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 0)
        self.assertEqual(line, "ok: 1 machine: m1; never looked (sudo hb machines status)")
        self.assertEqual(self.calls(), [["get", "nodes", "-l", LABEL, "-o", "json"]])

    def test_no_machines(self):
        self.nodes()
        self.assertEqual(machines.verdict(settings()), (0, f"ok: no machines (no Node labelled {LABEL})"))

    def test_not_ready_warns(self):
        self.nodes(node("m1"), node("m2", ready=False, mid="mid-2"))
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertTrue(line.startswith("warn: m2 not Ready; 2 machines: m1, m2"), line)

    def test_this_hosts_own_node_is_never_a_machine(self):
        self.nodes(node("m1"), node("anothername", mid="host-mid"))
        found, host_labelled, err = machines.list_machines(settings())
        self.assertEqual([m["name"] for m in found], ["m1"])
        self.assertTrue(host_labelled)
        self.assertIsNone(err)
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("this host's own Node carries", line)
        self.assertIn("1 machine: m1", line)

    def test_never_joined_warns_after_an_hour(self):
        self.nodes(node("m1"), node("t3", ready=False, mid="", created="2026-11-30T10:45:00Z"))
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertTrue(line.startswith("warn: t3 never joined (its Node made 30 Nov "), line)

    def test_joining_is_fine_for_an_hour(self):
        just_now = machines.datetime.datetime.now(machines.datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.nodes(node("m1"), node("t3", ready=False, mid="", created=just_now))
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 0, line)
        self.assertIn("2 machines: m1, t3; never looked (sudo hb machines status); joining: t3", line)

    def test_this_host_by_its_name_too(self):
        self.nodes(node("m1"), node("TheHost", mid="unknown-mid"))
        found, host_labelled, _ = machines.list_machines(settings())
        self.assertEqual([m["name"] for m in found], ["m1"])
        self.assertTrue(host_labelled)

    def test_cluster_out_of_reach_warns(self):
        self.put("nodes-fail", "")
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("can't list the machines: The connection to the server", line)


class StatusTest(Base):
    def test_a_machine_looked_at_through_its_pod(self):
        self.nodes(node())
        cfg = settings(remove_accounts=["ec2-user"])
        self.put("rc-getent", "0")
        self.put("out-getent", "ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash\n")
        rc, out = self.status(cfg)
        self.assertEqual(rc, 0, out)

        ns_doc, pod = self.applied()
        ns, policy = ns_doc["items"]
        self.assertEqual(ns["metadata"]["name"], "hb-machines")
        self.assertEqual(ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "privileged")
        self.assertEqual(ns["metadata"]["labels"]["app.kubernetes.io/managed-by"], "hb")
        self.assertEqual(policy["spec"]["policyTypes"], ["Ingress", "Egress"])
        spec = pod["spec"]
        self.assertEqual(pod["metadata"]["namespace"], "hb-machines")
        self.assertEqual(spec["nodeName"], "m1")
        self.assertTrue(spec["hostPID"])
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["tolerations"], [{"operator": "Exists"}])
        self.assertEqual(spec["activeDeadlineSeconds"], machines.POD_DEADLINE)
        self.assertNotIn("hostNetwork", spec)
        (c,) = spec["containers"]
        self.assertTrue(c["securityContext"]["privileged"])
        self.assertEqual(c["image"], config.DEFAULTS["machines"]["image"])
        self.assertNotIn("limits", c["resources"])

        execs = self.execs()
        self.assertEqual(execs[0], ["cat", "/etc/machine-id"])          # first: the way in proven
        for call in (c for c in self.calls() if c[0] == "exec"):
            self.assertEqual(call[:7], ["exec", "-n", "hb-machines", "look-m1", "-c", "nsenter", "--"])
            self.assertEqual(call[7:7 + len(machines.ENTER)], machines.ENTER)
        dnf = next(e for e in execs if "updateinfo" in e)
        self.assertEqual(dnf, ["dnf", "-q", "--refresh", "--disablerepo=*", "--enablerepo=amazonlinux",
                               "--setopt=amazonlinux.skip_if_unavailable=False",
                               "--releasever=2023.9.20261116", "updateinfo", "list", "--security"])
        self.assertIn(["getent", "passwd", "ec2-user"], execs)

        calls = self.calls()
        self.assertIn(["delete", "pod", "look-m1", "-n", "hb-machines", "--wait=false", "--ignore-not-found"], calls)
        self.assertEqual(calls[-1][:3], ["delete", "namespace", "hb-machines"])
        self.assertFalse(os.path.exists(os.path.join(self.d, "ns")))

        rec = machines.load_state()["machines"]["m1"]
        self.assertEqual(rec["release"], "2023.9.20261102")
        self.assertEqual(rec["boot_kernel"], KERNEL)
        self.assertEqual(rec["reboot"], "")
        self.assertEqual((rec["advisories"], rec["security"], rec["packages"]), (2, 2, 3))
        self.assertEqual(rec["snaps"], {"microk8s": "held"})
        self.assertEqual(rec["accounts"], ["ec2-user"])
        self.assertEqual(rec["unknown"], [])
        for text in ("m1  10.0.0.11, amd64, Ready", "release   2023.9.20261102 (the newest: 2023.9.20261116)",
                     f"kernel    {KERNEL} runs; the same is set to boot", "reboot    not needed",
                     "waiting   2 security advisories, 3 packages, for release 2023.9.20261116, from amazonlinux: "
                     "glibc, openssl, openssl-libs",
                     "snaps     microk8s held", "accounts  ec2-user still there"):
            self.assertIn(text, out)
        rc, line = machines.verdict(cfg)
        self.assertEqual(rc, 1)
        self.assertRegex(line, r"^warn: m1 still has ec2-user \(sudo hb machines apply\); 1 machine: m1; "
                               r"looked \d\d \w{3} \d\d:\d\d$")

    def test_reboot_due_by_the_kernel_set_to_boot(self):
        self.nodes(node())
        self.put("out-grubby", "/boot/vmlinuz-6.1.190-237.446.amzn2023.x86_64\n")
        rc, out = self.status(settings())
        self.assertEqual(rc, 0, out)
        self.assertIn(f"reboot    kernel 6.1.190-237.446.amzn2023.x86_64 is set to boot, {KERNEL} runs", out)

    def test_reboot_due_by_needs_restarting(self):
        self.nodes(node())
        self.put("rc-needs-restarting", "1")
        self.put("out-needs-restarting", "Core libraries or services have been updated since boot-up:\n  * kernel\n\n"
                                         "Reboot is required to fully utilize these updates.\n")
        rc, out = self.status(settings())
        self.assertIn("reboot    dnf needs-restarting: kernel updated since boot", out)

    def test_dnf_without_the_plugin_is_no_reboot(self):
        self.nodes(node())
        self.put("rc-needs-restarting", "1")
        self.put("out-needs-restarting", "")
        rc, out = self.status(settings())
        self.assertIn("reboot    not known (below)", out)
        self.assertIn("can't tell dnf needs-restarting -r: exit 1", out)
        self.assertIsNone(machines.load_state()["machines"]["m1"]["reboot"])

    def test_what_cant_be_told_is_said(self):
        self.nodes(node())
        self.put("rc-updateinfo", "1")
        self.put("rc-snap", "127")
        rc, out = self.status(settings(remove_accounts=["ec2-user"]))
        self.assertEqual(rc, 0, out)
        rec = machines.load_state()["machines"]["m1"]
        self.assertIsNone(rec["advisories"])
        self.assertEqual(len(rec["unknown"]), 2, rec["unknown"])
        self.assertIn("can't tell dnf updateinfo: exit 1", out)
        self.assertIn("can't tell snap list: exit 127", out)
        self.assertIn("accounts  none of ec2-user", out)

    def test_all_advisories_without_security_only(self):
        self.nodes(node())
        cfg = settings()
        cfg["upgrade"].update({"security_only": False, "release": "", "repos": []})
        self.target = ("", None)
        self.put("out-updateinfo", "ALAS2023-2026-101 Important/Sec. openssl-libs-1:3.2.2-1.amzn2023.0.3.x86_64\n"
                                   "ALAS2023-2026-102 bugfix tzdata-2026a-1.amzn2023.0.1.noarch\n")
        rc, out = self.status(cfg)
        dnf = next(e for e in self.execs() if "updateinfo" in e)
        self.assertEqual(dnf, ["dnf", "-q", "--refresh", "updateinfo", "list"])
        self.assertIn("waiting   2 advisories (1 security), 2 packages, for its own release", out)

    def test_no_newest_release_means_no_count(self):
        self.nodes(node())
        self.target = (None, "can't tell the newest release (Error: Failed to download metadata)")
        rc, out = self.status(settings())
        self.assertEqual(rc, 0, out)
        self.assertFalse([e for e in self.execs() if "updateinfo" in e])
        self.assertNotIn("  waiting   ", out)
        self.assertIn("can't tell the advisories waiting: can't tell the newest release (Error: Failed", out)
        self.assertIsNone(machines.load_state()["machines"]["m1"]["advisories"])

    def test_a_machine_on_the_newest_release_shows_just_it(self):
        self.nodes(node())
        self.target = ("2023.9.20261102", None)
        rc, out = self.status(settings())
        self.assertIn("release   2023.9.20261102\n", out)

    def test_a_node_that_never_joined_isnt_looked_at(self):
        self.nodes(node("m1"), node("t3", ready=False, mid="", created="2026-11-30T10:45:00Z"))
        rc, out = self.status(settings())
        self.assertEqual(rc, 0, out)
        pods = [d["spec"]["nodeName"] for d in self.applied() if d.get("kind") == "Pod"]
        self.assertEqual(pods, ["m1"])
        self.assertIn("never joined: no kubelet has reported for its Node (made 30 Nov", out)

    def test_the_wrong_machine_stops_at_once(self):
        self.nodes(node())
        self.put("out-cat", "some-other-id\n")
        rc, out = self.status(settings())
        self.assertEqual(rc, 1)
        self.assertEqual(self.execs(), [["cat", "/etc/machine-id"]])
        self.assertIn("couldn't look: the pod didn't reach the machine's own files", out)
        self.assertEqual(self.calls()[-1][:3], ["delete", "namespace", "hb-machines"])
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("m1 couldn't be looked at: the pod didn't reach", line)

    def test_a_pod_that_never_starts(self):
        self.nodes(node())
        self.put("never-ready", "")
        self.put("pod-reason", "ErrImagePull")
        rc, out = self.status(settings())
        self.assertEqual(rc, 1)
        self.assertIn(f"couldn't look: the pod wasn't ready in {machines.POD_SECONDS} s (ErrImagePull)", out)
        self.assertEqual(self.execs(), [])
        self.assertIn(["delete", "pod", "look-m1", "-n", "hb-machines", "--wait=false", "--ignore-not-found"],
                      self.calls())
        self.assertFalse(os.path.exists(os.path.join(self.d, "ns")))

    def test_a_namespace_that_isnt_hbs_is_left_alone(self):
        self.nodes(node())
        self.put("ns", json.dumps({"metadata": {"name": "hb-machines", "labels": {"team": "someone"}}}))
        rc, out = self.status(settings())
        self.assertEqual(rc, 2)
        self.assertIn("isn't hb's", out)
        self.assertEqual(self.applied(), [])
        self.assertFalse(any(c[0] == "delete" for c in self.calls()))

    def test_an_earlier_runs_namespace_goes_first(self):
        self.nodes(node())
        self.put("ns", json.dumps({"metadata": {"name": "hb-machines", "labels": machines.MANAGED}}))
        rc, out = self.status(settings())
        self.assertEqual(rc, 0, out)
        kinds = [c[:2] for c in self.calls()]
        self.assertLess(kinds.index(["delete", "namespace"]), kinds.index(["apply", "-f"]))

    def test_a_machine_not_ready_is_skipped(self):
        self.nodes(node("m1", ready=False), node("m2", mid="mid-2"))
        self.put("out-cat", "mid-2\n")
        rc, out = self.status(settings())
        self.assertEqual(rc, 1)
        pods = [d["spec"]["nodeName"] for d in self.applied() if d.get("kind") == "Pod"]
        self.assertEqual(pods, ["m2"])
        self.assertIn("m1  10.0.0.11, amd64, not Ready", out)
        self.assertIn("not Ready: not looked at", out)

    def test_namespace_left_behind_is_an_error(self):
        self.nodes(node())
        self.put("ns-stuck", "")
        rc, out = self.status(settings())
        self.assertEqual(rc, 2)
        self.assertIn("wasn't deleted", out)


EC2_USER = "ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash\n"
KUBEPODS = "4242 0::/kubepods/burstable/pod1a2b/3c4d \n4243 0::/kubepods.slice/kubepods-burstable.slice/x.scope \n"


class PlanTest(Base):
    def setUp(self):
        super().setUp()
        self.answer = False
        self.addCleanup(setattr, machines.util, "ask", machines.util.ask)
        machines.util.ask = lambda q: self.answer
        self.nodes(node())

    def present(self, processes=""):
        self.put("rc-getent", "0")
        self.put("out-getent", EC2_USER)
        self.put("out-processes", processes)

    def plan(self, cfg, apply=False, yes=False):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_plan(cfg, apply=apply, yes=yes)
        return rc, buf.getvalue()

    def removed_with(self):
        try:
            with open(os.path.join(self.d, "remove-args.json")) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def test_plan_changes_nothing(self):
        self.present()
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]))
        self.assertEqual(rc, 1, out)
        self.assertIn("m1: accounts: ec2-user goes (uid 1000; reserved as uid1000 after); "
                      "/etc/sudoers.d/90-cloud-init-users goes (only rules for them); "
                      "cloud-init (where there is one) makes no default user again", out)
        self.assertNotIn("admins", out)                         # a file with other rules stays
        self.assertNotIn("snaps", out)                          # microk8s is held already
        self.assertIsNone(self.removed_with())
        pods = [d["metadata"]["name"] for d in self.applied() if d.get("kind") == "Pod"]
        self.assertEqual(pods, ["plan-m1"])
        self.assertEqual(self.calls()[-1][:3], ["delete", "namespace", "hb-machines"])
        self.assertIn(["sh", "-c", machines.PROCS, "sh", "1000"], self.execs())

    def test_apply_removes_the_account_forced_past_its_containers(self):
        self.present(KUBEPODS)
        cfg = settings(remove_accounts=["ec2-user"])
        rc, out = self.plan(cfg, apply=True, yes=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("in use by 2 container processes: userdel forced", out)
        args = self.removed_with()
        self.assertRegex(args[0], r"^/var/lib/hb/backup/\d{8}-\d{6}-machines$")
        self.assertEqual(args[1:], ["user:ec2-user:1000:force", "file:/etc/sudoers.d/90-cloud-init-users"])
        remove = next(c for c in self.calls() if c[0] == "exec" and "# hb: remove" in c[-len(args) - 2])
        self.assertEqual(remove[3], "apply-m1")
        self.assertIn("  now: none of ec2-user", out)
        self.assertIn(f"copies of what changed: {args[0]}, on m1", out)
        rec = machines.load_state()["machines"]["m1"]
        self.assertEqual(rec["accounts"], [])
        self.assertEqual(rec["snaps"], {"microk8s": "held"})
        rc, line = machines.verdict(cfg)
        self.assertEqual(rc, 0, line)

    def test_a_process_outside_the_containers_stops_it(self):
        self.present(KUBEPODS + "777 0::/user.slice/user-1000.slice/session-3.scope \n")
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]), apply=True, yes=True)
        self.assertEqual(rc, 2, out)
        self.assertIn("ec2-user (uid 1000) runs processes outside the containers (777): not removed", out)
        self.assertIsNone(self.removed_with())

    def test_no_process_no_force(self):
        self.present()
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]), apply=True, yes=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.removed_with()[1], "user:ec2-user:1000:")

    def test_it_asks_first(self):
        self.present()
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]), apply=True)
        self.assertEqual(rc, 1, out)
        self.assertIsNone(self.removed_with())

    def test_a_leftover_sudoers_file_goes_alone(self):
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]), apply=True, yes=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("m1: accounts: /etc/sudoers.d/90-cloud-init-users goes (only rules for them)", out)
        self.assertNotIn("cloud-init (where", out)
        self.assertEqual(self.removed_with()[1:], ["file:/etc/sudoers.d/90-cloud-init-users"])

    def test_nothing_to_change(self):
        self.put("out-sudoers", "")
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]))
        self.assertEqual(rc, 0, out)
        self.assertIn("nothing to change", out)

    def test_a_failed_removal_is_said(self):
        self.present()
        self.put("rc-remove", "1")
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]), apply=True, yes=True)
        self.assertEqual(rc, 2, out)
        self.assertIn("  failed: exit 1", out)

    def test_snaps_held(self):
        self.put("snap-loose", "")
        cfg = settings()
        rc, out = self.plan(cfg)
        self.assertEqual(rc, 1, out)
        self.assertIn("m1: snaps: will hold auto-refresh for microk8s", out)
        rc, out = self.plan(cfg, apply=True, yes=True)
        self.assertEqual(rc, 0, out)
        self.assertIn(["snap", "refresh", "--hold", "microk8s"], self.execs())
        self.assertIn("  now: microk8s held", out)
        self.assertEqual(machines.load_state()["machines"]["m1"]["snaps"], {"microk8s": "held"})

    def test_machines_not_ready_are_left_out(self):
        self.nodes(node("m1", ready=False), node("t3", ready=False, mid=""))
        rc, out = self.plan(settings(remove_accounts=["ec2-user"]))
        self.assertEqual(rc, 1, out)
        self.assertIn("m1: not Ready: left out", out)
        self.assertIn("t3: never joined: left out", out)
        self.assertEqual(self.applied(), [])

    def test_check_warns_about_a_snap_not_held(self):
        util.write_json(machines.state_path(), {"looked": 1, "machines": {"m1": {"snaps": {"microk8s": "not held"}}}})
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("m1: microk8s not held", line)


class UpgradeTest(Base):
    def setUp(self):
        super().setUp()
        self.answer = True
        self.addCleanup(setattr, machines.util, "ask", machines.util.ask)
        machines.util.ask = lambda q: self.answer
        self.nodes(node())

    def upgrade(self, cfg=None, nightly=False, yes=True, names=()):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_upgrade(cfg or settings(), list(names), nightly=nightly, yes=yes)
        return rc, buf.getvalue()

    def started_with(self):
        try:
            with open(os.path.join(self.d, "systemd-run.json")) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def up(self):
        return machines.load_state()["upgrades"]["m1"]

    def test_by_hand(self):
        self.put("out-grubby", "/boot/vmlinuz-6.1.190-237.446.amzn2023.x86_64\n")
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        cmd = self.started_with()
        run_id = cmd[cmd.index("-c") + 3]
        self.assertRegex(run_id, r"^\d{8}-\d{6}$")
        self.assertEqual(cmd[:cmd.index("-c") + 2], [
            "systemd-run", "--unit=hb-machines-upgrade", "--collect", "--quiet",
            "--description=hb machines: the nightly upgrade", "-p", "Nice=10", "--", "sh", "-c",
            machines.UPGRADE])
        self.assertEqual([shlex.split(c) for c in cmd[cmd.index("-c") + 4:]], [[
            "dnf", "upgrade", "--refresh", "-y", "--disablerepo=*", "--enablerepo=amazonlinux",
            "--setopt=amazonlinux.skip_if_unavailable=False", "--releasever=2023.9.20261116", "--security"]])
        pod = next(d for d in self.applied() if d.get("kind") == "Pod")
        self.assertEqual(pod["metadata"]["name"], "upgrade-m1")
        self.assertEqual(pod["spec"]["activeDeadlineSeconds"], machines.UPGRADE_WAIT + 900)
        up = self.up()
        self.assertEqual((up["state"], up["rc"], up["changed"], up["release"]), ("done", 0, 2, "2023.9.20261116"))
        self.assertEqual(up["changed_names"], ["openssl-libs.x86_64", "vim-minimal.x86_64"])
        self.assertNotIn("before", up)
        rec = machines.load_state()["machines"]["m1"]
        self.assertEqual(rec["reboot"], f"kernel 6.1.190-237.446.amzn2023.x86_64 is set to boot, {KERNEL} runs")
        self.assertIn("m1: upgrading", out)
        self.assertRegex(out, r"m1: \d\d \w{3} \d\d:\d\d done: 2 packages changed \(release 2023.9.20261116\); "
                              r"reboot needed: kernel 6.1.190")
        self.assertEqual(self.calls()[-1][:3], ["delete", "namespace", "hb-machines"])
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 0, line)
        self.assertTrue(line.endswith("; reboot waiting: m1"), line)

    def test_extra_rules_follow_the_upgrade(self):
        cfg = settings()
        cfg["upgrade"]["extra"] = [{"repo": "copr:example:al2023", "packages": ["snapd", "snap-confine", "btop"]}]
        self.put("installed-names", "snapd snap-confine")          # btop isn't on the machine
        rc, out = self.upgrade(cfg=cfg)
        self.assertEqual(rc, 0, out)
        cmds = [shlex.split(c) for c in self.started_with()[self.started_with().index("-c") + 4:]]
        self.assertEqual(len(cmds), 2)
        self.assertIn("--security", cmds[0])
        self.assertEqual(cmds[1], ["dnf", "upgrade", "--refresh", "-y", "--disablerepo=*", "--enablerepo=amazonlinux",
                                   "--setopt=amazonlinux.skip_if_unavailable=False", "--enablerepo=copr:example:al2023",
                                   "--setopt=copr:example:al2023.skip_if_unavailable=False",
                                   "--releasever=2023.9.20261116", "snapd", "snap-confine"])
        self.assertIn("; dnf upgrade", self.up()["command"])

    def test_extra_rules_without_their_packages_add_nothing(self):
        cfg = settings()
        cfg["upgrade"]["extra"] = [{"repo": "copr:example:al2023", "packages": ["btop"]}]
        rc, out = self.upgrade(cfg=cfg)
        self.assertEqual(len(self.started_with()) - self.started_with().index("-c") - 4, 1)

    def test_it_asks_first(self):
        self.answer = False
        rc, out = self.upgrade(yes=False)
        self.assertEqual(rc, 1)
        self.assertEqual(self.applied(), [])
        self.assertIsNone(self.started_with())

    def test_a_machine_by_name_and_one_that_isnt(self):
        rc, out = self.upgrade(names=["nope"])
        self.assertEqual(rc, 2)
        self.assertIn("not a machine here: nope", out)
        rc, out = self.upgrade(names=["m1"])
        self.assertEqual(rc, 0, out)

    def test_a_failed_upgrade(self):
        self.put("dnf-rc", "1")
        self.put("upgrade-log", "Downloading Packages:\nError: Failed to download packages: Cannot download repomd.xml")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        up = self.up()
        self.assertEqual((up["state"], up["rc"]), ("failed", 1))
        self.assertIn("Cannot download repomd.xml", up["why"])
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 2)
        self.assertIn("m1: the upgrade failed", line)

    def test_no_release_no_upgrade(self):
        self.target = (None, "can't tell the newest release (Error: Failed to download metadata)")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIsNone(self.started_with())
        self.assertIn("can't tell the newest release", self.up()["why"])

    def test_the_release_is_the_machines_own_answer(self):
        self.target = None
        machines.dnfrelease.resolve = self.real_resolve
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        self.assertIn("--releasever=2023.9.20261127", shlex.split(self.started_with()[-1]))
        self.assertIn(["rpm", "-q", "--qf", "%{VERSION}\n", "system-release"], self.execs())
        self.assertTrue(any(e[:2] == ["dnf", "repoquery"] for e in self.execs()))

    def test_an_upgrade_hb_didnt_start_is_left_alone(self):
        self.put("still-running", "")
        self.put("upgrade-started", "20261130-040000")
        rc, out = self.upgrade()
        self.assertIsNone(self.started_with())
        self.assertEqual(self.up()["note"], "an upgrade hb didn't start is running there")

    def test_a_long_upgrade_is_collected_later(self):
        self.put("run-long", "")
        self.addCleanup(setattr, machines, "UPGRADE_WAIT", machines.UPGRADE_WAIT)
        machines.UPGRADE_WAIT = 0
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        up = self.up()
        self.assertEqual(up["state"], "running")
        self.assertIn("still running after 0 h", up["note"])
        self.assertIn("before", up)                       # kept for the run that collects it
        rc, out = self.upgrade(nightly=True, cfg=settings(upgrade=True))
        self.assertIn("still running, from an earlier run", self.up()["note"])
        os.remove(os.path.join(self.d, "still-running"))
        os.remove(os.path.join(self.d, "run-long"))
        self.put("upgrade-rc", "0")
        self.put("upgraded", "")
        rc, out = self.upgrade(nightly=True, cfg=settings(upgrade=True))
        self.assertEqual(rc, 0, out)
        up = self.up()
        self.assertEqual((up["state"], up["changed"]), ("done", 2))
        self.assertEqual(up["note"], "finished while hb wasn't waiting")
        self.assertEqual(len([1 for c in self.calls() if c[0] == "exec" and "systemd-run" in c]), 1)

    def test_one_that_stopped_halfway_blocks_until_dnf_check_is_clean(self):
        self.put("upgrade-started", "20261129-050000")
        self.put("out-dnf-check", "glibc-2.34-117.amzn2023.0.2.x86_64 is a duplicate with glibc-2.34-117.amzn2023.0.1.x86_64\n")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIsNone(self.started_with())
        up = self.up()
        self.assertEqual(up["state"], "unfinished")
        self.assertIn("the upgrade 20261129-050000 stopped halfway; dnf check: glibc", up["why"])
        self.assertEqual(machines.verdict(settings())[0], 2)
        self.put("out-dnf-check", "")
        rc, out = self.upgrade()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.up()["state"], "done")
        self.assertEqual(self.up()["note"], "the upgrade 20261129-050000 had stopped halfway; dnf check was clean")

    def test_nightly_once_a_night(self):
        cfg = settings(upgrade=True)
        rc, out = self.upgrade(cfg=cfg, nightly=True, yes=False)       # never asks
        self.assertEqual(rc, 0, out)
        os.remove(os.path.join(self.d, "systemd-run.json"))
        rc, out = self.upgrade(cfg=cfg, nightly=True, yes=False)
        self.assertEqual(rc, 0, out)
        self.assertIsNone(self.started_with())
        self.assertEqual(self.applied()[-1]["kind"], "Pod")              # no namespace made the 2nd time
        self.assertEqual(len([d for d in self.applied() if d.get("kind") == "List"]), 1)

    def test_nothing_starts_past_the_window(self):
        self.window = False
        rc, out = self.upgrade(cfg=settings(upgrade=True), nightly=True)
        self.assertIn("m1: left for the next night (past the window, machines.window)", out)
        self.assertIsNone(self.started_with())

    def test_the_check_wants_an_upgrade_every_two_days(self):
        cfg = settings(upgrade=True)
        rc, line = machines.verdict(cfg)
        self.assertEqual(rc, 1)
        self.assertIn("m1: no upgrade in 2 days (is hb-machines.timer running?)", line)
        util.write_json(machines.state_path(), {"upgrades": {"m1": {"state": "done", "ok_at": int(time.time())}}})
        self.assertEqual(machines.verdict(cfg)[0], 0)
        self.assertEqual(machines.verdict(settings())[0], 0)               # machines.upgrade false: not asked
        just_now = machines.datetime.datetime.now(machines.datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        util.write_json(machines.state_path(), {})
        self.nodes(node(created=just_now))
        self.assertEqual(machines.verdict(cfg)[0], 0)                      # a new machine has two days


class RebootTest(Base):
    AFTER = "6.1.190-237.446.amzn2023.x86_64"

    def setUp(self):
        super().setUp()
        self.answer, self.notes = True, []
        for name, value in (("ask", lambda q: self.answer), ("notify", lambda *a: self.notes.append(a))):
            self.addCleanup(setattr, machines.util, name, getattr(machines.util, name))
            setattr(machines.util, name, value)
        for name in ("REBOOT_WAIT", "BUSY_WAIT", "SETTLE_WAIT"):
            self.addCleanup(setattr, machines, name, getattr(machines, name))
        self.nodes(node())
        self.put("out-grubby", f"/boot/vmlinuz-{self.AFTER}\n")   # the new kernel, set to boot

    def reboot(self, cfg=None, name="m1", yes=True):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_reboot(cfg or settings(busy_pods=["app.kubernetes.io/managed-by=launcher"]), name, yes=yes)
        return rc, buf.getvalue()

    def kinds(self):
        return [c[0] if c[0] != "exec" else ("reboot" if "--on-active=5" in c else "exec") for c in self.calls()]

    def test_a_reboot_by_hand(self):
        rc, out = self.reboot()
        self.assertEqual(rc, 0, out)
        k = self.kinds()
        self.assertLess(k.index("cordon"), k.index("drain"))
        self.assertLess(k.index("drain"), k.index("reboot"))
        self.assertLess(k.index("reboot"), k.index("uncordon"))
        with open(os.path.join(self.d, "drain.json")) as f:
            self.assertEqual(json.load(f), ["drain", "m1", "--ignore-daemonsets", "--delete-emptydir-data", "--force",
                                            "--disable-eviction", "--pod-selector=app.kubernetes.io/managed-by!=hb",
                                            "--timeout=300s"])
        with open(os.path.join(self.d, "reboot.json")) as f:
            self.assertEqual(json.load(f), ["systemd-run", "--on-active=5", "--unit=hb-machines-reboot", "--collect",
                                            "--quiet", "--", "systemctl", "reboot"])
        reboot = next(c for c in self.calls() if c[0] == "exec" and "--on-active=5" in c)
        self.assertEqual(reboot[3], "reboot-m1")
        with open(os.path.join(self.d, "annotations")) as f:
            notes = f.read().splitlines()
        self.assertRegex(notes[0], r"^hardening-base/cordoned=hb: reboot \(kernel 6\.1\.190-237\.446\.amzn2023\.x86_64 "
                                   r"is set to boot, 6\.1\.189-236\.400\.amzn2023\.x86_64 runs\), \d\d \w{3} \d\d:\d\d UTC$")
        self.assertEqual(notes[1], "hardening-base/cordoned-")
        rb = machines.load_state()["reboots"]["m1"]
        self.assertEqual((rb["state"], rb["from_kernel"], rb["to_kernel"], rb["ours"]), ("back", KERNEL, self.AFTER, True))
        self.assertEqual(rb["not_ready"], [])
        self.assertEqual(machines.load_state()["machines"]["m1"]["reboot"], "")
        for text in ("m1: kernel 6.1.190-237.446.amzn2023.x86_64 is set to boot", "2 pods there", "m1: rebooting",
                     f"m1: back after 0 min, kernel {self.AFTER}", "m1: its pods are Ready", "m1: reboot not needed now"):
            self.assertIn(text, out)
        self.assertEqual(self.calls()[-1][:3], ["delete", "namespace", "hb-machines"])
        self.assertEqual(self.notes, [])

    def test_it_asks_first(self):
        self.answer = False
        rc, out = self.reboot(yes=False)
        self.assertEqual(rc, 1)
        self.assertNotIn("cordon", self.kinds())
        self.assertFalse(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_someone_elses_cordon_stays(self):
        self.nodes(node(cordoned=True))
        rc, out = self.reboot()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("cordon", self.kinds())
        self.assertNotIn("uncordon", self.kinds())
        self.assertIn("it is cordoned already, not by hb: it stays cordoned afterwards", out)
        self.assertIn("still cordoned (not by hb)", out)
        self.assertFalse(machines.load_state()["reboots"]["m1"]["ours"])

    def test_an_earlier_hb_cordon_is_lifted(self):
        self.nodes(node(cordoned=True, note="hb: reboot (by hand), 30 Nov 05:10 UTC"))
        rc, out = self.reboot()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("cordon", self.kinds())
        self.assertIn("uncordon", self.kinds())

    def test_work_started_before_the_cordon_is_waited_for(self):
        self.put("busy-count", "3")
        rc, out = self.reboot()
        self.assertEqual(rc, 0, out)
        self.assertIn("busy now: launcher-images/prune-m1 runs (app.kubernetes.io/managed-by=launcher)", out)
        self.assertIn("drain", self.kinds())

    def test_busy_too_long_and_nothing_else_happens(self):
        machines.BUSY_WAIT = 0
        self.put("busy-count", "99")
        rc, out = self.reboot()
        self.assertEqual(rc, 1, out)
        self.assertIn("still busy after 0 minutes", out)
        self.assertNotIn("drain", self.kinds())
        self.assertIn("uncordon", self.kinds())
        self.assertFalse(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_a_drain_that_doesnt_finish(self):
        self.put("rc-drain", "")
        rc, out = self.reboot()
        self.assertEqual(rc, 2, out)
        self.assertIn("didn't all go in 5 minutes", out)
        self.assertIn("uncordoned, not rebooted", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_a_reboot_that_doesnt_start(self):
        self.put("rc-reboot", "")
        rc, out = self.reboot()
        self.assertEqual(rc, 2, out)
        self.assertIn("the reboot didn't start", out)
        self.assertIn("uncordon", self.kinds())

    def test_a_machine_that_doesnt_come_back(self):
        machines.REBOOT_WAIT = 0
        self.put("never-back", "")
        rc, out = self.reboot()
        self.assertEqual(rc, 2, out)
        self.assertIn("m1 didn't come back in 0 minutes from its reboot: left cordoned", out)
        self.assertNotIn("uncordon", self.kinds())
        self.assertEqual(self.notes[0][:2], ("fail", "machines.reboot"))
        self.assertEqual(machines.load_state()["reboots"]["m1"]["state"], "not back")
        self.nodes(node(ready=False, cordoned=True, note="hb: reboot"))
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 2)
        self.assertIn("m1 didn't come back from its reboot at", line)

    def test_only_a_ready_machine(self):
        self.nodes(node(ready=False))
        rc, out = self.reboot()
        self.assertEqual(rc, 2)
        self.assertIn("hb can't reach it through the cluster", out)
        rc, out = self.reboot(name="nope")
        self.assertEqual(rc, 2)
        self.assertIn("not a machine here: nope", out)

    def test_the_check_on_an_hb_cordon_left_behind(self):
        self.nodes(node(cordoned=True, note="hb: reboot (by hand), 30 Nov 05:10 UTC"))
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("m1 is cordoned by hb (hb: reboot (by hand), 30 Nov 05:10 UTC)", line)

    def test_busy_with(self):
        cfg = settings(busy_pods=["app.kubernetes.io/managed-by=launcher", "example.com/busy"])
        pods = [{"name": "a/x", "owner": "", "done": False, "ready": True, "labels": {"app.kubernetes.io/managed-by": "launcher"}},
                {"name": "a/y", "owner": "", "done": True, "ready": False, "labels": {"app.kubernetes.io/managed-by": "launcher"}},
                {"name": "a/z", "owner": "", "done": False, "ready": True, "labels": {"example.com/busy": "1"}},
                {"name": "b/j", "owner": "Job", "done": False, "ready": False, "labels": {}},
                {"name": "b/k", "owner": "Job", "done": True, "ready": False, "labels": {}},
                {"name": "c/w", "owner": "ReplicaSet", "done": False, "ready": True, "labels": {"app.kubernetes.io/managed-by": "Helm"}}]
        self.assertEqual(machines.busy_with(cfg, pods), ["a/x runs (app.kubernetes.io/managed-by=launcher)",
                                                         "a/z runs (example.com/busy)", "b/j (a Job) runs"])
        self.assertIsNone(machines.busy_with(cfg, None))
        self.assertIn("busy_pods", machines.settings_problem(settings(busy_pods=["Not A Label=x"])))


class WindowTest(Base):
    AFTER = "6.1.190-237.446.amzn2023.x86_64"

    def setUp(self):
        super().setUp()
        self.notes = []
        for name, value in (("ask", lambda q: False), ("notify", lambda *a: self.notes.append(a))):
            self.addCleanup(setattr, machines.util, name, getattr(machines.util, name))
            setattr(machines.util, name, value)
        self.room = True
        self.addCleanup(setattr, machines, "may_start_reboot", machines.may_start_reboot)
        machines.may_start_reboot = lambda cfg, now=None: self.room
        self.nodes(node())
        self.put("out-grubby", f"/boot/vmlinuz-{self.AFTER}\n")    # the upgrade brings a new kernel
        self.cfg = settings(upgrade=True, reboot="window", busy_pods=["app.kubernetes.io/managed-by=launcher"])

    def nightly(self, cfg=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_nightly(cfg or self.cfg)
        return rc, buf.getvalue()

    def due(self):
        util.write_json(machines.state_path(), {"machines": {"m1": {"reboot": "kernel x is set to boot", "at": 1}}})

    def test_the_window(self):
        cfg = settings(window="01:45-03:45")
        at = lambda h, m: machines.datetime.datetime(2026, 12, 1, h, m)
        in_window, may_start = REAL["in_window"], REAL["may_start_reboot"]
        self.assertFalse(in_window(cfg, at(1, 44)))
        self.assertTrue(in_window(cfg, at(1, 45)))
        self.assertTrue(in_window(cfg, at(3, 44)))
        self.assertFalse(in_window(cfg, at(3, 45)))
        self.assertTrue(may_start(cfg, at(3, 15)))
        self.assertFalse(may_start(cfg, at(3, 16)))
        self.assertFalse(may_start(cfg, at(1, 30)))
        over = settings(window="23:30-00:30")
        self.assertTrue(in_window(over, at(23, 45)))
        self.assertTrue(in_window(over, at(0, 15)))
        self.assertFalse(in_window(over, at(0, 30)))
        self.assertEqual(machines.night_of(over, at(0, 15)), "2026-11-30")
        self.assertEqual(machines.night_of(over, at(23, 45)), "2026-12-01")
        self.assertEqual(machines.night_of(cfg, at(2, 0)), "2026-12-01")

    def test_settings(self):
        for keys, word in (({"window": "1:45-3:45"}, "window"), ({"window": "01:45-01:45"}, "window"),
                           ({"window": "01:45"}, "window"), ({"reboot": "sometimes"}, "reboot")):
            self.assertIn(word, machines.settings_problem(settings(**keys)) or "", keys)

    def test_nothing_outside_the_window(self):
        self.window = False
        rc, out = self.nightly()
        self.assertEqual((rc, out), (0, ""))
        self.assertEqual(self.calls(), [])

    def test_the_night_upgrade_then_reboot(self):
        rc, out = self.nightly()
        self.assertEqual(rc, 0, out)
        k = [c[0] if c[0] != "exec" else ("reboot" if "--on-active=5" in c else
                                          "upgrade" if "--unit=hb-machines-upgrade" in c else "exec") for c in self.calls()]
        self.assertLess(k.index("upgrade"), k.index("cordon"))
        self.assertLess(k.index("cordon"), k.index("reboot"))
        self.assertIn("uncordon", k)
        st = machines.load_state()
        self.assertEqual(st["upgrades"]["m1"]["state"], "done")
        self.assertEqual(st["reboots"]["m1"]["state"], "back")
        self.assertEqual(st["machines"]["m1"]["reboot"], "")
        self.assertEqual(self.notes, [("info", "machines.reboot", f"m1 rebooted (kernel {self.AFTER} is set to boot, "
                                                                  f"{KERNEL} runs): {KERNEL} -> {self.AFTER}")])
        os.remove(os.path.join(self.d, "rebooted"))
        rc, out = self.nightly()                                 # 15 minutes on: nothing left to do
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_reboots_only_without_upgrades(self):
        self.due()
        rc, out = self.nightly(settings(reboot="window"))
        self.assertEqual(rc, 0, out)
        self.assertIsNone(machines.load_state().get("upgrades"))
        self.assertTrue(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_not_settled_waits(self):
        self.due()
        self.put("unready-pod", "")
        rc, out = self.nightly(settings(reboot="window"))
        self.assertEqual(rc, 0, out)
        self.assertIn("m1: not settled, 1 pods not Ready: slot-b/api-1; tried again later", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_busy_waits(self):
        self.due()
        self.put("busy-count", "99")
        rc, out = self.nightly(settings(reboot="window", busy_pods=["app.kubernetes.io/managed-by=launcher"]))
        self.assertIn("m1: busy: launcher-images/prune-m1 runs", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_someone_elses_cordon_is_left_alone(self):
        self.due()
        self.nodes(node(cordoned=True))
        rc, out = self.nightly(settings(reboot="window"))
        self.assertIn("m1: cordoned, not by hb: left alone", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_no_reboot_needed_after_all(self):
        self.due()
        self.put("out-grubby", f"/boot/vmlinuz-{KERNEL}\n")
        rc, out = self.nightly(settings(reboot="window"))
        self.assertIn("m1: no reboot needed", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_not_enough_of_the_window_left(self):
        self.due()
        self.room = False
        rc, out = self.nightly(settings(reboot="window"))
        self.assertIn("m1: its reboot waits for the next night (not enough of the window left)", out)
        self.assertEqual(self.applied(), [])

    def test_a_reboot_waiting_a_week_warns(self):
        week = int(time.time()) - 8 * 86400
        util.write_json(machines.state_path(), {"looked": week, "machines": {"m1": {
            "reboot": "kernel x is set to boot", "reboot_since": week, "at": int(time.time())}}})
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("m1: reboot waiting 8 days (machines.reboot is never: sudo hb machines reboot m1)", line)
        rc, line = machines.verdict(settings(reboot="window"))
        self.assertIn("(the window found it busy or unsettled each night)", line)

    def test_reboot_since_is_kept_across_looks(self):
        st = {"machines": {"m1": {"reboot": "kernel x", "reboot_since": 100, "at": 100}}}
        machines.keep_record(st, "m1", {"reboot": "kernel y", "at": 500})
        self.assertEqual(st["machines"]["m1"]["reboot_since"], 100)
        machines.keep_record(st, "m1", {"reboot": "", "at": 600})
        self.assertNotIn("reboot_since", st["machines"]["m1"])
        machines.keep_record(st, "m1", {"reboot": "kernel z", "at": 700})
        self.assertEqual(st["machines"]["m1"]["reboot_since"], 700)

    def test_a_failed_reboot_warns(self):
        util.write_json(machines.state_path(), {"reboots": {"m1": {"state": "failed", "at": 1, "why": "the drain didn't finish: x"}}})
        rc, line = machines.verdict(settings())
        self.assertEqual(rc, 1)
        self.assertIn("didn't happen: the drain didn't finish: x", line)


class HandshakeTest(Base):
    """The launcher's side (30 Nov): a flag per piece of work, an annotation on the Node whose key
    starts with a prefix; hb reads the flags fresh after its cordon, and before it in the window."""

    def setUp(self):
        super().setUp()
        self.notes = []
        for name, value in (("ask", lambda q: True), ("notify", lambda *a: self.notes.append(a))):
            self.addCleanup(setattr, machines.util, name, getattr(machines.util, name))
            setattr(machines.util, name, value)
        self.addCleanup(setattr, machines, "may_start_reboot", machines.may_start_reboot)
        machines.may_start_reboot = lambda cfg, now=None: True
        self.nodes(node())
        self.put("out-grubby", "/boot/vmlinuz-6.1.190-237.446.amzn2023.x86_64\n")
        self.cfg = settings(reboot="window", busy_annotations=["busy.example.com/"],
                            busy_pods=["app.kubernetes.io/managed-by=launcher"],
                            busy_pod_names=["kube-system/hostpath-provisioner-*"])

    def run_it(self, unattended):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = machines.do_reboot(self.cfg, "m1", yes=True, unattended=unattended)
        return rc, buf.getvalue()

    def due(self):
        util.write_json(machines.state_path(), {"machines": {"m1": {"reboot": "kernel x is set to boot", "at": 1}}})

    def test_by_hand_hb_waits_for_the_flag_after_its_cordon(self):
        self.put("flag-count", "3")
        rc, out = self.run_it(unattended=False)
        self.assertEqual(rc, 0, out)
        self.assertIn("busy now: busy.example.com/3f9a1c0b (deploy, slot apps)", out)
        kinds = [c[:2] for c in self.calls()]
        cordon = kinds.index(["cordon", "m1"])
        self.assertIn(["get", "node"], kinds[cordon:kinds.index(["drain", "m1"])])   # read again after the cordon
        self.assertTrue(os.path.exists(os.path.join(self.d, "rebooted")))

    def test_a_flag_left_up_gives_up(self):
        machines.BUSY_WAIT, old = 0, machines.BUSY_WAIT
        self.addCleanup(setattr, machines, "BUSY_WAIT", old)
        self.put("flag-count", "99")
        rc, out = self.run_it(unattended=False)
        self.assertEqual(rc, 1)
        self.assertIn("still busy after 0 minutes: busy.example.com/3f9a1c0b (deploy, slot apps)", out)
        self.assertIn(["uncordon", "m1"], [c[:2] for c in self.calls()])
        self.assertNotIn("drain", [c[0] for c in self.calls()])

    def test_the_window_never_cordons_over_a_flag(self):
        self.put("flag-count", "99")
        rc, out = self.run_it(unattended=True)
        self.assertEqual(rc, 0)
        self.assertIn("m1: busy: busy.example.com/3f9a1c0b (deploy, slot apps); tried again later", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_a_failed_read_is_never_nobody(self):
        self.put("node-get-fail", "")
        rc, out = self.run_it(unattended=True)
        self.assertIn("m1: can't tell whether someone works there; tried again later", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_the_volume_helper_pods(self):
        self.put("helper-pod", "")
        rc, out = self.run_it(unattended=True)
        self.assertIn("m1: busy: kube-system/hostpath-provisioner-pvc-1a2b runs", out)
        self.assertNotIn("cordon", [c[0] for c in self.calls()])

    def test_flags_by_prefix_only(self):
        found = machines.busy_flags(self.cfg, {
            "busy.example.com/1": json.dumps({"what": "prune images"}),
            "busy.example.com/2": "not json",
            "example.com/busy": "x", "hardening-base/cordoned": "hb: reboot",
            "other.busy.example.com/3": "{}"})
        self.assertEqual(found, ["busy.example.com/1 (prune images)", "busy.example.com/2"])

    def test_a_pending_pod_of_the_launcher_counts(self):
        pods = [{"name": "a/pull", "owner": "", "done": False, "ready": False,
                 "labels": {"app.kubernetes.io/managed-by": "launcher"}}]
        self.assertEqual(machines.busy_with(self.cfg, pods), ["a/pull runs (app.kubernetes.io/managed-by=launcher)"])

    def test_settings(self):
        for keys, word in (({"busy_annotations": ["busy"]}, "busy_annotations"),
                           ({"busy_annotations": "busy.example.com/"}, "busy_annotations"),
                           ({"busy_pod_names": ["helper-*"]}, "busy_pod_names"),
                           ({"busy_pod_names": ["/x/"]}, "busy_pod_names")):
            self.assertIn(word, machines.settings_problem(settings(**keys)) or "", keys)
        self.assertIsNone(machines.settings_problem(self.cfg))


class ScriptTest(unittest.TestCase):
    """The scripts that run on a machine, run here: REMOVE against stand-ins for the commands that
    change accounts and files, PROCS against this test's own processes."""

    def test_remove(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.mkdir(os.path.join(d, "cloud"))
        stub = ('#!/bin/sh\necho "$(basename "$0") $*" >> %s/log\n'
                'case "$(basename "$0") $*" in "getent passwd ec2-user") echo "%s";; getent*) exit 2;; esac\n'
                % (d, EC2_USER.strip()))
        for name in ("cp", "mkdir", "getent", "userdel", "groupadd", "useradd", "rm", "visudo", "chmod"):
            with open(os.path.join(d, name), "w") as f:
                f.write(stub)
            os.chmod(os.path.join(d, name), 0o755)
        env = {"PATH": f"{d}:/usr/bin:/bin", "HB_CLOUD_CFG_D": os.path.join(d, "cloud")}
        r = subprocess.run(["sh", "-c", machines.REMOVE, "sh", "/var/lib/hb/backup/x-machines",
                            "user:ec2-user:1000:force", "file:/etc/sudoers.d/90-cloud-init-users"],
                           env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "log")) as f:
            log = f.read().splitlines()
        self.assertEqual(log, [
            "mkdir -p /var/lib/hb/backup/x-machines",
            "cp -a --parents /etc/passwd /etc/shadow /etc/group /etc/gshadow /var/lib/hb/backup/x-machines",
            "cp -a --parents /etc/sudoers.d/90-cloud-init-users /var/lib/hb/backup/x-machines",
            "getent passwd ec2-user",
            f"chmod 644 {d}/cloud/99-hb-no-default-user.cfg",
            "userdel -r -f ec2-user",
            "getent group 1000",
            "groupadd -g 1000 uid1000",
            "getent passwd 1000",
            "useradd -u 1000 -g 1000 -M -d /nonexistent -s /usr/sbin/nologin -c reserved uid 1000 (was ec2-user), "
            "never a person or a service uid1000",
            "rm -f /etc/sudoers.d/90-cloud-init-users",
            "visudo -c"])
        with open(os.path.join(d, "cloud", "99-hb-no-default-user.cfg")) as f:
            self.assertEqual(f.read(), "#cloud-config\n# hb machines removed ec2-user: cloud-init makes no default "
                                       "user again (on a new instance ID, say)\nusers: []\n")
        r = subprocess.run(["sh", "-c", machines.REMOVE, "sh", "/x", "user:ec2-user:1000:"], env=env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "log")) as f:
            self.assertIn("userdel -r ec2-user", f.read().splitlines())

    def test_remove_stops_at_the_first_failure(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for name, body in (("cp", "exit 0"), ("mkdir", "exit 0"), ("getent", 'echo "%s"' % EC2_USER.strip()),
                           ("userdel", 'echo "userdel: user ec2-user is currently used by process 4242" >&2; exit 8'),
                           ("rm", f"echo rm >> {d}/log"), ("useradd", f"echo useradd >> {d}/log")):
            with open(os.path.join(d, name), "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(os.path.join(d, name), 0o755)
        r = subprocess.run(["sh", "-c", machines.REMOVE, "sh", "/x", "user:ec2-user:1000:",
                            "file:/etc/sudoers.d/90-cloud-init-users"],
                           env={"PATH": f"{d}:/usr/bin:/bin", "HB_CLOUD_CFG_D": os.path.join(d, "none")},
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 8, r.stderr)
        self.assertIn("currently used by process", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "log")))     # neither the uid nor the file

    def test_upgrade_runs_each_command_until_one_fails(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        script = machines.UPGRADE.replace(f"d={machines.UPGRADE_DIR}", f"d={d}/up")
        r = subprocess.run(["sh", "-c", script, "sh", "20261201-014500", "echo one", "exit 3", "echo three"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(f"{d}/up/rc") as f:
            self.assertEqual(f.read().strip(), "3")
        with open(f"{d}/up/log") as f:
            self.assertEqual(f.read(), "one\n")                    # the third never ran
        with open(f"{d}/up/started") as f:
            self.assertEqual(f.read().strip(), "20261201-014500")
        r = subprocess.run(["sh", "-c", script, "sh", "20261201-020000", "echo a", "echo b"], capture_output=True, text=True)
        with open(f"{d}/up/rc") as f:
            self.assertEqual(f.read().strip(), "0")
        with open(f"{d}/up/log") as f:
            self.assertEqual(f.read(), "a\nb\n")

    def test_procs_lists_this_users_processes_with_their_cgroups(self):
        if not shutil.which("pgrep"):
            self.skipTest("no pgrep")
        r = subprocess.run(["sh", "-c", machines.PROCS, "sh", str(os.getuid())], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = machines.parse_procs(r.stdout)
        self.assertIn(os.getpid(), [pid for pid, _ in rows])
        r = subprocess.run(["sh", "-c", machines.PROCS, "sh", "4999999"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))


class ParseTest(unittest.TestCase):
    def test_updateinfo(self):
        found = machines.parse_updateinfo(
            "ALAS2023-2026-101 Important/Sec. openssl-libs-1:3.2.2-1.amzn2023.0.3.x86_64\n"
            "ALAS2023-2026-101 Important/Sec. openssl-1:3.2.2-1.amzn2023.0.3.x86_64\n"
            "Last metadata expiration check: 0:00:01 ago on Sun 30 Nov 2026.\n"
            "\n"
            "FEDORA-2026-1a2b3c bugfix tzdata-2026a-1.fc44.noarch\n")
        self.assertEqual(sorted(found), ["ALAS2023-2026-101", "FEDORA-2026-1a2b3c"])
        self.assertEqual(found["ALAS2023-2026-101"][1], {"openssl-libs-1:3.2.2-1.amzn2023.0.3.x86_64",
                                                         "openssl-1:3.2.2-1.amzn2023.0.3.x86_64"})

    def test_only_for(self):
        cloud = "# Created by cloud-init v. 22.2.2\n\n# User rules for ec2-user\nec2-user ALL=(ALL) NOPASSWD:ALL\n"
        self.assertTrue(machines.only_for(cloud, ["ec2-user"]))
        self.assertFalse(machines.only_for(cloud, ["fedora"]))
        self.assertFalse(machines.only_for(cloud + "Defaults:ec2-user !requiretty\n", ["ec2-user"]))
        self.assertFalse(machines.only_for(cloud + "#includedir /etc/sudoers.d/more\n", ["ec2-user"]))
        self.assertFalse(machines.only_for(cloud + "@include more\n", ["ec2-user"]))
        self.assertFalse(machines.only_for("# nothing but a comment\n", ["ec2-user"]))
        self.assertFalse(machines.only_for("", ["ec2-user"]))

    def test_procs_and_sudoers(self):
        self.assertEqual(machines.parse_procs(KUBEPODS + "777 0::/user.slice/x \nnoise\n"),
                         [(4242, True), (4243, True), (777, False)])
        files = machines.parse_sudoers("\x1e/etc/sudoers.d/a\nline 1\n\n\x1e/etc/sudoers.d/b\n\n")
        self.assertEqual(sorted(files), ["/etc/sudoers.d/a", "/etc/sudoers.d/b"])
        self.assertIn("line 1", files["/etc/sudoers.d/a"])

    def test_snap_list(self):
        snaps = util.snap_list("Name      Version   Rev    Tracking       Publisher   Notes\n"
                               "core20    20240416  2318   latest/stable  canonical**  base\n"
                               "microk8s  v1.32.9   8148   1.32/stable    canonical**  classic,held\n"
                               "lxd       5.21      3000   5.21/stable    canonical**  held\n")
        self.assertEqual(snaps, {"core20": {"version": "20240416", "held": False},
                                 "microk8s": {"version": "v1.32.9", "held": True},
                                 "lxd": {"version": "5.21", "held": True}})


if __name__ == "__main__":
    unittest.main()
