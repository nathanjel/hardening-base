"""hb-machines: the machines from the Nodes' label, and status through a pod on each (against a
kubectl stand-in that also answers for the machine)."""
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config, util  # noqa: E402

machines = load_tool("machines")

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
}
RCS = {"getent": "2"}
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
    if cmd[:2] == ["dnf", "needs-restarting"]:
        key = "needs-restarting"
    elif cmd[0] == "dnf" and "updateinfo" in cmd:
        key = "updateinfo"
    sys.stdout.write(cat(f"out-{key}", DEFAULTS.get(key, "")))
    sys.exit(int(cat(f"rc-{key}", RCS.get(key, "0")) or 0))
sys.stderr.write("fake kubectl: unexpected " + " ".join(a) + "\n"); sys.exit(9)
'''

LABEL = "example.com/machine"
KERNEL = "6.1.189-236.400.amzn2023.x86_64"


def node(name="m1", ready=True, mid="mid-1", kernel=KERNEL, cordoned=False, address="10.0.0.11",
         created="2026-11-02T10:00:00Z"):
    """A Node; mid "" for one no kubelet has reported for (made ahead of a launch)."""
    return {"metadata": {"name": name, "labels": {LABEL: name}, "creationTimestamp": created},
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
        self.addCleanup(setattr, machines.dnfrelease, "resolve", machines.dnfrelease.resolve)
        machines.dnfrelease.resolve = lambda cfg: self.target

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
                     "waiting   2 security advisories, 3 packages, for release 2023.9.20261116, from amazonlinux",
                     "snaps     microk8s held", "accounts  ec2-user still there"):
            self.assertIn(text, out)
        rc, line = machines.verdict(cfg)
        self.assertEqual(rc, 0)
        self.assertRegex(line, r"^ok: 1 machine: m1; looked \d\d \w{3} \d\d:\d\d$")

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
        self.assertIn("reboot    dnf needs-restarting: Core libraries or services have been updated since boot-up:", out)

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
