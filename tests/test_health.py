"""hb-health's k8s check on pod and controller lists shaped like kubectl's JSON."""
import datetime
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool  # noqa: E402

health = load_tool("health")


def ref(kind, uid, name=None):
    return [{"kind": kind, "uid": uid, "name": name or uid, "controller": True}]


def pod(ns, name, phase, ready=None, reason=None, waiting=None, containers=1, owner=None):
    st = {"phase": phase}
    if reason:
        st["reason"] = reason
    if ready is not None:
        st["containerStatuses"] = [{"ready": i < ready, "state": {"waiting": {"reason": waiting}} if waiting and i >= ready
                                    else {"running": {}}} for i in range(containers)]
    meta = {"namespace": ns, "name": name}
    if owner:
        meta["ownerReferences"] = ref(*owner)
    return {"metadata": meta, "status": st, "spec": {"containers": [{}] * containers}}


def evicted(name, owner=None):
    """What the kubelet left on 5 Nov at 23:38: phase Failed, reason Evicted, the container record gone."""
    return pod("default", name, "Failed", reason="Evicted", owner=owner)


def ctl(kind, uid, spec=None, status=None, owner=None):
    meta = {"uid": uid, "name": uid}
    if owner:
        meta["ownerReferences"] = ref(*owner)
    return {"kind": kind, "metadata": meta, "spec": spec or {}, "status": status or {}}


# 8 Nov: a Deployment of 2 whose two evicted pods were replaced by its ReplicaSet
MOWAPSA = [ctl("Deployment", "dep-mowapsa", {"replicas": 2}, {"availableReplicas": 2}),
           ctl("ReplicaSet", "rs-mowapsa", {"replicas": 2}, {"availableReplicas": 2},
               owner=("Deployment", "dep-mowapsa"))]
RUNNING = [pod("default", f"mowapsa-new{i}", "Running", 1, owner=("ReplicaSet", "rs-mowapsa")) for i in range(2)]


def iso(ago):
    """A Kubernetes timestamp ago seconds back."""
    return datetime.datetime.fromtimestamp(time.time() - ago, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def node(name="node1", ready=True, since=None, cordoned=False, joined=True):
    cond = {"type": "Ready", "status": "True" if ready else "Unknown"}
    if since is not None:
        cond["lastTransitionTime"] = iso(since)
    return {"metadata": {"name": name}, "spec": {"unschedulable": True} if cordoned else {},
            "status": {"conditions": [cond], "nodeInfo": {"machineID": "m-" + name} if joined else {}}}


def not_ready_for(p, ago, restarts=0):
    """p, its Ready condition False since ago seconds (and its containers restarted that often)."""
    p["status"]["conditions"] = [{"type": "Ready", "status": "False", "lastTransitionTime": iso(ago)}]
    for c in p["status"].get("containerStatuses") or []:
        c["restartCount"] = restarts
    return p


class K8sBase(unittest.TestCase):
    def check(self, pods, controllers=(), readable=True, nodes=None, cfg=None):
        old = health.run
        self.addCleanup(setattr, health, "run", old)

        def run(*cmd, timeout=30):
            if "nodes" in cmd:
                return 0, json.dumps({"items": nodes or [node()]})
            if health.CONTROLLERS in cmd:
                return (0, json.dumps({"items": list(controllers)})) if readable else (1, "")
            return 0, json.dumps({"items": pods})
        health.run = run
        old_exists = health.os.path.exists
        self.addCleanup(setattr, health.os.path, "exists", old_exists)
        health.os.path.exists = lambda p: True if p == health.KUBECTL[0] else old_exists(p)
        return health.check_k8s(cfg or {})


class K8sCheckTest(K8sBase):
    def test_all_fine(self):
        self.assertEqual(self.check(RUNNING + [pod("scriba", "backup-1", "Succeeded", 0)]),
                         (health.OK, "node Ready, 2 pods fine"))

    def test_evictions_whose_controller_is_whole_again_are_a_warning(self):
        old = [evicted(f"mowapsa-old{i}", ("ReplicaSet", "rs-mowapsa")) for i in range(2)]
        level, text = self.check(RUNNING + old, MOWAPSA)
        self.assertEqual(level, health.WARN, text)
        self.assertIn("2 evicted pods left over", text)
        self.assertIn("--field-selector=status.phase=Failed", text)

    def test_a_surviving_sibling_is_not_a_replacement(self):
        # a StatefulSet of 2: db-0 is up, db-1 was evicted and nothing brought it back
        sts = [ctl("StatefulSet", "sts-db", {"replicas": 2}, {"availableReplicas": 1, "readyReplicas": 1})]
        level, text = self.check([pod("default", "db-0", "Running", 1, owner=("StatefulSet", "sts-db")),
                                  evicted("db-1", ("StatefulSet", "sts-db"))], sts)
        self.assertEqual(level, health.FAIL)
        self.assertIn("default/db-1 Evicted, StatefulSet sts-db has 1 of 2 available", text)

    def test_a_replicaset_short_of_its_count_fails_even_with_siblings_up(self):
        rs = [ctl("ReplicaSet", "rs-web", {"replicas": 3}, {"availableReplicas": 2})]
        pods = [pod("default", f"web-{i}", "Running", 1, owner=("ReplicaSet", "rs-web")) for i in range(2)]
        level, text = self.check(pods + [evicted("web-old", ("ReplicaSet", "rs-web"))], rs)
        self.assertEqual(level, health.FAIL)
        self.assertIn("ReplicaSet rs-web has 2 of 3 available", text)

    def test_a_rollout_since_is_judged_by_the_deployment(self):
        sets = [ctl("Deployment", "dep-web", {"replicas": 1}, {"availableReplicas": 1}),
                ctl("ReplicaSet", "rs-web-1", {"replicas": 0}, {}, owner=("Deployment", "dep-web")),
                ctl("ReplicaSet", "rs-web-2", {"replicas": 1}, {"availableReplicas": 1}, owner=("Deployment", "dep-web"))]
        new = pod("default", "web-new", "Running", 1, owner=("ReplicaSet", "rs-web-2"))
        self.assertEqual(self.check([new, evicted("web-old", ("ReplicaSet", "rs-web-1"))], sets)[0], health.WARN)
        sets[0]["status"]["availableReplicas"] = 0
        self.assertEqual(self.check([evicted("web-old", ("ReplicaSet", "rs-web-1"))], sets)[0], health.FAIL)

    def test_daemonsets_and_jobs(self):
        ds = [ctl("DaemonSet", "ds-calico", {}, {"desiredNumberScheduled": 1, "numberAvailable": 1})]
        self.assertEqual(self.check([evicted("calico-old", ("DaemonSet", "ds-calico"))], ds)[0], health.WARN)
        done = [ctl("Job", "job-backup", {"completions": 1}, {"succeeded": 1})]
        self.assertEqual(self.check([evicted("backup-old", ("Job", "job-backup"))], done)[0], health.WARN)
        running = [ctl("Job", "job-backup", {"completions": 1}, {"active": 1})]
        level, text = self.check([evicted("backup-old", ("Job", "job-backup"))], running)
        self.assertEqual(level, health.FAIL)
        self.assertIn("Job job-backup has 0 of 1 available", text)

    def test_a_lone_evicted_pod_is_a_failure(self):
        level, text = self.check([evicted("standalone")])
        self.assertEqual(level, health.FAIL)
        self.assertEqual(text, "default/standalone Evicted, and no controller to replace it")

    def test_unknown_or_unreadable_controllers_fail(self):
        level, text = self.check([evicted("x", ("ReplicaSet", "rs-gone"))], MOWAPSA)
        self.assertEqual(level, health.FAIL)
        self.assertIn("default/x Evicted, and its ReplicaSet rs-gone is gone", text)
        level, text = self.check(RUNNING + [evicted("y", ("ReplicaSet", "rs-mowapsa"))], MOWAPSA, readable=False)
        self.assertEqual(level, health.FAIL)
        self.assertIn("default/y Evicted, and its controller couldn't be read", text)

    def test_a_pod_that_is_down_still_fails(self):
        down = [pod("scriba", "web-1", "Running", 0, waiting="CrashLoopBackOff"),
                pod("scriba", "sms-1", "Pending")]
        level, text = self.check(RUNNING + down + [evicted("mowapsa-old", ("ReplicaSet", "rs-mowapsa"))], MOWAPSA)
        self.assertEqual(level, health.FAIL)
        self.assertIn("scriba/web-1 CrashLoopBackOff 0/1", text)
        self.assertIn("scriba/sms-1 Pending 0/1", text)
        self.assertIn("1 evicted pods left over", text)

    def test_a_failed_pod_that_was_not_evicted_fails(self):
        level, text = self.check(RUNNING + [pod("default", "x", "Failed", reason="OOMKilled")])
        self.assertEqual(level, health.FAIL)
        self.assertIn("default/x OOMKilled", text)

    def test_unreadable_list_fails(self):
        old = health.run
        self.addCleanup(setattr, health, "run", old)
        health.run = lambda *cmd, timeout=30: (0, json.dumps({"items": [node()]})) if "nodes" in cmd else (0, "not json")
        old_exists = health.os.path.exists                  # as if microk8s were installed, wherever this runs
        self.addCleanup(setattr, health.os.path, "exists", old_exists)
        health.os.path.exists = lambda p: True if p == health.KUBECTL[0] else old_exists(p)
        self.assertEqual(health.check_k8s({})[0], health.FAIL)



class GraceTest(K8sBase):
    """C4 (30 Nov): a pod or node not Ready yet is no failure for pod_grace_minutes."""

    def test_a_pod_starting_is_not_down_yet(self):
        level, text = self.check(RUNNING + [not_ready_for(pod("slot-a", "web-2", "Pending"), 120)])
        self.assertEqual(level, health.OK, text)
        self.assertEqual(text, "node Ready, 2 pods fine, 1 not ready yet (slot-a/web-2)")

    def test_past_the_grace_it_is(self):
        level, text = self.check(RUNNING + [not_ready_for(pod("slot-a", "web-2", "Running", 0, waiting="ContainerCreating"), 16 * 60)])
        self.assertEqual(level, health.FAIL)
        self.assertIn("slot-a/web-2 ContainerCreating 0/1", text)

    def test_the_grace_is_a_setting(self):
        p = not_ready_for(pod("slot-a", "web-2", "Pending"), 120)
        self.assertEqual(self.check([p], cfg={"health": {"pod_grace_minutes": 1}})[0], health.FAIL)
        self.assertEqual(self.check([p], cfg={"health": {"pod_grace_minutes": 5}})[0], health.OK)

    def test_a_pod_never_ready_counts_from_its_creation(self):
        p = pod("slot-a", "web-3", "Pending")
        p["metadata"]["creationTimestamp"] = iso(60)
        self.assertEqual(self.check([p])[0], health.OK)
        p["metadata"]["creationTimestamp"] = iso(3600)
        self.assertEqual(self.check([p])[0], health.FAIL)

    def test_a_deep_crash_loop_counts_at_once(self):
        p = not_ready_for(pod("scriba", "web-1", "Running", 0, waiting="CrashLoopBackOff"), 60, restarts=6)
        level, text = self.check([p])
        self.assertEqual(level, health.FAIL)
        self.assertIn("scriba/web-1 CrashLoopBackOff 0/1", text)
        p = not_ready_for(pod("scriba", "web-1", "Running", 0, waiting="CrashLoopBackOff"), 60, restarts=2)
        self.assertEqual(self.check([p])[0], health.OK)

    def test_a_jobs_pods_by_the_job(self):
        failed_try = pod("moves", "dump-x1", "Failed", reason="Error", owner=("Job", "job-dump"))
        running = [ctl("Job", "job-dump", {"completions": 1, "backoffLimit": 3}, {"active": 1, "failed": 1})]
        self.assertEqual(self.check(RUNNING + [failed_try], running)[0], health.OK)
        done = [ctl("Job", "job-dump", {"completions": 1}, {"succeeded": 1, "failed": 1,
                    "conditions": [{"type": "Complete", "status": "True"}]})]
        self.assertEqual(self.check(RUNNING + [failed_try], done)[0], health.OK)
        gave_up = [ctl("Job", "job-dump", {"completions": 1}, {"failed": 4, "conditions": [
            {"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded"}]})]
        two = [failed_try, pod("moves", "dump-x2", "Failed", reason="Error", owner=("Job", "job-dump"))]
        level, text = self.check(RUNNING + two, gave_up)
        self.assertEqual(level, health.FAIL)
        self.assertEqual(text, "moves/Job job-dump BackoffLimitExceeded")
        self.assertEqual(self.check(RUNNING + [failed_try], readable=False)[0], health.FAIL)   # no Job to read

    def test_a_cordoned_node_is_ready(self):
        level, text = self.check(RUNNING, nodes=[node("host"), node("m1", cordoned=True)])
        self.assertEqual(level, health.OK, text)
        self.assertEqual(text, "2 nodes Ready, 2 pods fine; node m1 cordoned")

    def test_a_node_rebooting_has_the_grace(self):
        level, text = self.check(RUNNING, nodes=[node("host"), node("m1", ready=False, since=90)])
        self.assertEqual(level, health.OK, text)
        self.assertIn("node m1 not Ready since", text)
        level, text = self.check(RUNNING, nodes=[node("host"), node("m1", ready=False, since=3600)])
        self.assertEqual(level, health.FAIL)
        self.assertRegex(text, r"^node m1 not Ready since (\d\d [A-Z][a-z]{2} )?\d\d:\d\d$")   # may be yesterday
        level, text = self.check(RUNNING, nodes=[node("host"), node("m1", ready=False, since=5 * 86400)])
        self.assertRegex(text, r"^node m1 not Ready since \d\d [A-Z][a-z]{2} \d\d:\d\d$")   # days ago: the date too

    def test_since_names_the_day_unless_today(self):
        noon = datetime.datetime(2026, 12, 4, 12, 0).timestamp()
        self.assertEqual(health.since_text(noon - 3600, noon), "11:00")
        self.assertEqual(health.since_text(noon - 13 * 3600, noon), "03 Dec 23:00")
        self.assertEqual(health.since_text(noon - 5 * 86400 + 6180, noon), "29 Nov 13:43")

    def test_a_node_that_never_joined_is_hb_machines_business(self):
        level, text = self.check(RUNNING, nodes=[node("host"), node("t3", ready=False, joined=False)])
        self.assertEqual(level, health.OK, text)
        self.assertIn("node t3 never joined (hb machines check)", text)


class RebootCheckTest(unittest.TestCase):
    def check(self, nr, rpm=None, rpm_rc=0, boot=None, grubby=None):
        """nr: dnf needs-restarting's exit; rpm: the kernel listing; boot: what grubby says the next boot starts."""
        running = os.uname().release
        old = health.run
        self.addCleanup(setattr, health, "run", old)
        self.addCleanup(setattr, health.distro, "family", health.distro.family)
        health.distro.family = lambda: health.distro.REDHAT           # these are Red Hat's answers, on any box

        def run(*cmd, timeout=30):
            if cmd[0] == "rpm":
                return rpm_rc, (rpm if rpm is not None else f"1700000000 kernel-core {boot or running}\n") if rpm_rc == 0 else ""
            if cmd[0] == "grubby":
                return grubby if grubby else (0, f"/boot/vmlinuz-{boot or running}\n")
            return nr, ""
        health.run = run
        return health.check_reboot({"reboot_fail_days": 7})

    def test_answers(self):
        self.assertEqual(self.check(0)[0], health.OK)
        self.assertEqual(self.check(1), (health.WARN, "updated system libraries need a reboot"))
        self.assertEqual(self.check(0, boot="9.9.9-1.fc44.x86_64")[0], health.FAIL)   # waited long enough

    def test_no_answer_is_not_ok(self):
        for nr, text in ((2, "exit 2"), (127, "not installed"), (124, "timed out")):
            level, line = self.check(nr)
            self.assertEqual(level, health.WARN, nr)
            self.assertIn(f"can't tell whether a reboot is needed: dnf needs-restarting -r: {text}", line)
        for grubby, text in (((127, ""), "not installed"), ((0, "/boot\n"), "no kernel in its answer (needs root)")):
            level, line = self.check(0, grubby=grubby)       # "/boot" with exit 0: grubby run without root
            self.assertEqual(level, health.WARN)
            self.assertIn(f"grubby --default-kernel: {text}", line)
        level, line = self.check(0, rpm_rc=1, boot="9.9.9-1.fc44.x86_64")   # since when: rpm can't say
        self.assertEqual((level, line), (health.WARN, f"running kernel {os.uname().release}, the next boot starts 9.9.9-1.fc44.x86_64"))

    def test_amazon_linux_kernel_packages(self):
        # AL2023 has no kernel-core: the kernel is `kernel` (6.1) or kernel6.12 / kernel6.18
        out = ("1753178820 kernel 6.1.176-221.367.amzn2023.aarch64\n"
               "1761434640 kernel 6.1.189-236.399.amzn2023.aarch64\n"
               "1762620618 kernel-headers 6.1.189-236.400.amzn2023.aarch64\n"
               "1762620617 kernel-livepatch-repo-s3 2023.12.20261102-0.amzn2023.noarch\n"
               "1761900000 kernel6.12-modules-extra 6.12.40-1.amzn2023.aarch64\n"
               "1761885660 kernel 6.1.189-236.400.amzn2023.aarch64\n")
        self.assertEqual(health.util.kernel_rows(out),
                         [(1753178820, "6.1.176-221.367.amzn2023.aarch64"),
                          (1761434640, "6.1.189-236.399.amzn2023.aarch64"),
                          (1761885660, "6.1.189-236.400.amzn2023.aarch64")])
        level, line = self.check(0, rpm=out, boot="6.1.189-236.400.amzn2023.aarch64")
        self.assertEqual(level, health.FAIL)                 # installed in 2025: far past reboot_fail_days
        self.assertIn("6.1.189-236.400.amzn2023.aarch64 installed", line)

    def test_a_kernel_installed_beside_the_boot_default_is_not_a_reboot(self):
        # kernel6.12 installed after the running kernel, while grubby still boots the running one
        running = os.uname().release
        out = f"1761000000 kernel {running}\n1762000000 kernel6.12 6.12.40-1.amzn2023.aarch64\n"
        self.assertEqual(self.check(0, rpm=out), (health.OK, f"kernel {running}"))


class UnitsCheckTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, health, "run", health.run)
        self.answer = (0, "")
        health.run = lambda *cmd, timeout=30: self.answer if cmd[:2] == ("systemctl", "list-units") else (1, "")

    def test_a_unit_that_failed_and_stayed_failed_warns(self):
        cfg = {"units_ignore": []}
        self.assertEqual(health.check_units(cfg), (health.OK, "none failed"))
        self.answer = (0, "cloud-init-main.service loaded failed failed Cloud-init: Single Process\n"   # a real box's
                          "hb-dump.service loaded failed failed hb: the databases' dumps\n"
                          "logrotate.service loaded failed failed Rotate log files\n")
        self.assertEqual(health.check_units(cfg), (health.WARN, "failed: cloud-init-main.service, logrotate.service "
                                                                "(systemctl status NAME; journalctl -u NAME)"))
        self.assertEqual(health.check_units({"units_ignore": ["cloud-init-*", "logrotate.service"]}),
                         (health.OK, "none failed (3 left to hb's own checks or health.units_ignore)"))
        self.answer = (0, "".join(f"u{i}.service loaded failed failed x\n" for i in range(7)))
        self.assertEqual(health.check_units(cfg)[1], "failed: u0.service, u1.service, u2.service, u3.service, u4.service "
                                                     "and 2 more (systemctl status NAME; journalctl -u NAME)")
        self.answer = (1, "System has not been booted with systemd as init system (PID 1). Can't operate.")
        self.assertEqual(health.check_units(cfg), (health.SKIP, "systemd isn't running here"))   # a container
        self.answer = (127, "")
        self.assertEqual(health.check_units(cfg), (health.SKIP, "no systemctl"))
        self.assertIn(("units", health.check_units), health.CHECKS)


class BtrfsCheckTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for name in ("MOUNTS", "run"):
            self.addCleanup(setattr, health, name, getattr(health, name))
        self.addCleanup(setattr, health.os, "geteuid", os.geteuid)
        health.os.geteuid = lambda: 0
        health.MOUNTS = f"{d}/mounts"
        self.stats = (1, "ERROR: not a btrfs filesystem: /\n")
        health.run = lambda *cmd, timeout=30: self.stats

    def mounted(self, kind):
        with open(health.MOUNTS, "w") as f:
            f.write(f"rootfs / rootfs rw 0 0\n/dev/vda1 / {kind} rw,relatime 0 0\nproc /proc proc rw 0 0\n")

    def test_only_on_a_btrfs_root(self):
        self.mounted("ext4")                    # Ubuntu's cloud image: ext4, and btrfs-progs installed
        self.assertEqual(health.check_btrfs({}), (health.SKIP, "/ is ext4"))
        self.mounted("btrfs")
        self.stats = (0, "[/dev/md3].write_io_errs    0\n")
        self.assertEqual(health.check_btrfs({}), (health.OK, "no device errors"))
        self.stats = (64, "[/dev/md3].write_io_errs    0\n[/dev/md3].corruption_errs    2\n")
        self.assertEqual(health.check_btrfs({}), (health.FAIL, "[/dev/md3].corruption_errs    2"))
        os.unlink(health.MOUNTS)                # no mount table: btrfs is asked, as before
        self.assertEqual(health.check_btrfs({})[0], health.FAIL)


class DebianRebootCheckTest(unittest.TestCase):
    """Ubuntu: /boot/vmlinuz names the kernel the next boot starts; /run/reboot-required asks for one."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(setattr, health.distro, "ROOT", health.distro.ROOT)
        health.distro.ROOT = self.root
        os.makedirs(f"{self.root}/etc")
        with open(f"{self.root}/etc/os-release", "w") as f:
            f.write('NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\n')
        os.makedirs(f"{self.root}/boot")
        os.makedirs(f"{self.root}/var/lib/dpkg/info")
        os.makedirs(f"{self.root}/run")
        self.running = os.uname().release

    def boots(self, version, days_ago=None):
        link = f"{self.root}/boot/vmlinuz"
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(f"vmlinuz-{version}", link)
        if days_ago is not None:
            lst = f"{self.root}/var/lib/dpkg/info/linux-image-{version}.list"
            open(lst, "w").close()
            t = time.time() - days_ago * 86400
            os.utime(lst, (t, t))

    def check(self):
        return health.check_reboot({"reboot_fail_days": 7})

    def test_answers(self):
        self.assertEqual(self.check(), (health.WARN, f"kernel {self.running}; can't tell which kernel boots next: "
                                                     "no /boot/vmlinuz or /vmlinuz link"))
        self.boots(self.running)
        self.assertEqual(self.check(), (health.OK, f"kernel {self.running}"))
        with open(f"{self.root}/run/reboot-required", "w"):
            pass
        self.assertEqual(self.check(), (health.WARN, "updated packages need a reboot"))
        with open(f"{self.root}/run/reboot-required.pkgs", "w") as f:
            f.write("libc6\ndbus\nlibc6\n")
        self.assertEqual(self.check(), (health.WARN, "updated packages need a reboot (dbus, libc6)"))
        self.boots("9.9.9-1-generic", days_ago=2)
        self.assertEqual(self.check(), (health.WARN, f"running kernel {self.running}, 9.9.9-1-generic installed 2 days ago"))
        self.boots("9.9.9-2-generic", days_ago=8)
        self.assertEqual(self.check()[0], health.FAIL)
        self.boots("9.9.9-3-generic")                  # no package file list: since when, unknown
        self.assertEqual(self.check(), (health.WARN, f"running kernel {self.running}, the next boot starts 9.9.9-3-generic"))


class ReadAgainTest(unittest.TestCase):
    def test_a_check_command_a_signal_ended_runs_once_more(self):
        # snap's scope for kubectl ends when root's user manager stops (SIGTERM): the check reads again
        n = os.path.join(tempfile.mkdtemp(), "runs")
        cmd = ["sh", "-c", f'c=$(cat {n} 2>/dev/null || echo 0); echo $((c + 1)) > {n}; '
                           f'[ "$c" -lt 1 ] && kill -TERM $$; echo node1 Ready']
        self.assertEqual(health.run(*cmd), (0, "node1 Ready\n"))
        with open(n) as f:
            self.assertEqual(f.read(), "2\n")


if __name__ == "__main__":
    unittest.main()
