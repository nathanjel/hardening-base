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


# excerpts of the stock configs: Ubuntu 26.04's apache2 and nginx, Amazon Linux 2023's httpd
UBUNTU_APACHE = """<Directory />
	Options FollowSymLinks
	AllowOverride None
	Require all denied
</Directory>

<Directory /usr/share>
	AllowOverride None
	Require all granted
</Directory>

<Directory /var/www/>
	Options Indexes FollowSymLinks
	AllowOverride None
	Require all granted
</Directory>

#<Directory /srv/>
#	Options Indexes FollowSymLinks
#</Directory>
IncludeOptional sites-enabled/*.conf
"""
AL2023_HTTPD = """ServerRoot "/etc/httpd"
Include conf.modules.d/*.conf
<Directory "/var/www/html">
    #
    # Possible values for the Options directive are "None", "All",
    # or any combination of:
    #   Indexes Includes FollowSymLinks SymLinksifOwnerMatch ExecCGI MultiViews
    #
    Options Indexes FollowSymLinks
    AllowOverride None
</Directory>
IncludeOptional conf.d/*.conf
"""
AL2023_AUTOINDEX = """Alias /icons/ "/usr/share/httpd/icons/"

<Directory "/usr/share/httpd/icons">
    Options Indexes MultiViews FollowSymlinks
    AllowOverride None
    Require all granted
</Directory>
"""
AL2023_WELCOME = """<LocationMatch "^/+$">
    Options -Indexes
    ErrorDocument 403 /.noindex.html
</LocationMatch>
"""
NGINX_SITE = """server {
	listen 80 default_server;
	root /var/www/html;
	# autoindex on;
	location / {
		try_files $uri $uri/ =404;
	}
	# what the shop's customers download
	location /downloads/ {
		alias /srv/downloads/;
		autoindex
		  on;
	}
}
"""


class ListingsCheckTest(unittest.TestCase):
    def setUp(self):
        self.top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.top, True)
        self.addCleanup(setattr, health, "WEB_TOP", health.WEB_TOP)
        health.WEB_TOP = self.top
        self.cfg = {"listings_allowed": list(health.config.DEFAULTS["health"]["listings_allowed"])}
        self.addCleanup(setattr, health, "run", health.run)
        self.active = {"apache2", "httpd", "nginx"}
        health.run = lambda *cmd, timeout=30: (0, "".join("active\n" if u in self.active else "inactive\n"
                                                          for u in cmd[2:])) if cmd[:2] == ("systemctl", "is-active") else (1, "")

    def write(self, rel, text=""):
        path = os.path.join(self.top, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def write_path(self, rel, text="server {}\n"):
        self.write(rel, text)
        return os.path.join(self.top, rel)

    def test_folders_a_web_server_lists_warn(self):
        self.assertEqual(health.check_listings(self.cfg), (health.SKIP, "no Apache or nginx config"))
        self.write("etc/apache2/apache2.conf", UBUNTU_APACHE)                     # Ubuntu's, as shipped
        self.write("etc/apache2/sites-enabled/000-default.conf", "<VirtualHost *:80>\n\tDocumentRoot /var/www/html\n</VirtualHost>\n")
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "Apache lists no folders"))   # no mod_autoindex
        self.write("etc/apache2/mods-enabled/autoindex.load", "LoadModule autoindex_module /usr/lib/apache2/modules/mod_autoindex.so\n")
        self.assertEqual(health.check_listings(self.cfg),
                         (health.WARN, "Apache lists folders without an index page: /etc/apache2/apache2.conf:13 (/var/www/) "
                                       "(Options without Indexes, autoindex off; or health.listings_allowed)"))
        self.write("etc/apache2/sites-enabled/000-off.conf", "<Directory /srv/site>\n  Options +Indexes\n"   # Codex 10 Dec:
                                                             "  Options -Indexes\n</Directory>\n"                    # turned off
                                                             "<Directory /srv/again>\n  Options Indexes\n"           # again, in
                                                             "  Options FollowSymLinks\n</Directory>\n")             # order
        self.write("etc/apache2/sites-enabled/shop.conf", "<VirtualHost *:443>\n  <Directory /opt/web/>\n    Options +Indexes\n"
                                                         "  </Directory>\n  <Location /pub>\n    options all\n  </Location>\n"
                                                         "  Options -Indexes +FollowSymLinks\n</VirtualHost>\n")
        self.write("etc/nginx/sites-enabled/default", NGINX_SITE)
        rc, line = health.check_listings(self.cfg)
        self.assertEqual(rc, health.WARN)
        self.assertIn("Apache and nginx list folders without an index page: /etc/apache2/apache2.conf:13 (/var/www/), "
                      "/etc/apache2/sites-enabled/shop.conf:3 (/opt/web/), /etc/apache2/sites-enabled/shop.conf:6 (/pub) "
                      "and 1 more", line)
        self.cfg["listings_allowed"] += ["/var/www/", "/opt/*", "/etc/apache2/sites-enabled/shop.conf"]
        self.assertEqual(health.check_listings(self.cfg)[1], "Apache and nginx list folders without an index page: "
                         "/etc/nginx/sites-enabled/default:11 (/downloads/) (Options without Indexes, autoindex off; "
                         "or health.listings_allowed)")                       # over two lines; the comment isn't it
        self.active = {"apache2"}                                                 # nginx installed, stopped
        self.assertNotIn("nginx", health.check_listings(self.cfg)[1])
        self.active = {"httpd"}                                                   # Fedora's name for it
        self.assertNotIn("nginx", health.check_listings(self.cfg)[1])
        self.active = set()
        self.assertEqual(health.check_listings(self.cfg), (health.SKIP, "Apache and nginx: installed, not running"))
        health.run = lambda *cmd, timeout=30: (1, "System has not been booted with systemd as init system (PID 1).")
        self.assertIn("/downloads/", health.check_listings(self.cfg)[1])          # systemd can't say: the config is judged
        self.active = {"apache2", "nginx"}
        health.run = lambda *cmd, timeout=30: (0, "".join("active\n" if u in self.active else "inactive\n" for u in cmd[2:]))
        self.cfg["listings_allowed"].append("/downloads/")
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "Apache and nginx list no folders (4 allowed by "
                                                                      "health.listings_allowed)"))
        self.assertIn(("listings", health.check_listings), health.CHECKS)

    def test_a_snippet_a_site_includes_is_read(self):
        # Codex review 10 Dec: the fixed folders left out /etc/nginx/snippets, which a site includes
        self.write("etc/nginx/nginx.conf", "http {\n  include /etc/nginx/sites-enabled/*;\n}\n")
        self.write("etc/nginx/sites-enabled/site", "server {\n  root /var/www/html;\n  include snippets/files.conf;\n}\n")
        self.write("etc/nginx/snippets/files.conf", "location /files/ {\n  autoindex on;\n}\n")
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "nginx lists folders without an index page: "
                                                                        "/etc/nginx/snippets/files.conf:2 (/files/) "
                                                                        "(Options without Indexes, autoindex off; or "
                                                                        "health.listings_allowed)"))

    def test_apache_is_read_as_apache_reads_it(self):
        # Codex review 10 Dec, round 2: virtual hosts, includes where they stand, ServerRoot
        self.write("etc/apache2/mods-enabled/autoindex.load", "LoadModule autoindex_module x.so\n")
        self.write("etc/apache2/apache2.conf", "IncludeOptional sites-enabled/*.conf\n")
        self.write("etc/apache2/sites-enabled/two.conf",
                   "<VirtualHost *:443>\n <Directory /srv/shared>\n  Options +Indexes\n </Directory>\n</VirtualHost>\n"
                   "<VirtualHost *:443>\n <Directory /srv/shared>\n  Options -Indexes\n </Directory>\n</VirtualHost>\n")
        self.assertIn("two.conf:3 (/srv/shared)", health.check_listings(self.cfg)[1])   # the first host still lists
        os.unlink(f"{self.top}/etc/apache2/sites-enabled/two.conf")
        self.write("etc/apache2/apache2.conf", "Include snippets/off.conf\n<Directory /srv/x>\n Options Indexes\n"
                                               "</Directory>\n")              # the include first, then this: on
        self.write("etc/apache2/snippets/off.conf", "<Directory /srv/x>\n Options None\n</Directory>\n")
        self.assertIn("apache2.conf:3 (/srv/x)", health.check_listings(self.cfg)[1])
        self.write("etc/apache2/apache2.conf", "<Directory /srv/x>\n Options Indexes\n</Directory>\nInclude snippets/off.conf\n")
        self.assertEqual(health.check_listings(self.cfg)[0], health.OK)       # and the other way round: off
        self.write("etc/apache2/apache2.conf", "Include /opt/config/common.conf\n")   # relative to ServerRoot,
        self.write("opt/config/common.conf", "Include extra/site.conf\n")                # not to the file
        self.write("etc/apache2/extra/site.conf", "<Directory /srv/y>\n Options Indexes\n</Directory>\n")
        self.assertIn("extra/site.conf:2 (/srv/y)", health.check_listings(self.cfg)[1])
        self.write("etc/apache2/apache2.conf", "Include on.conf\n<Directory /srv/z>\n Options None\n</Directory>\n"
                                               "Include on.conf\n")              # read twice: the second time wins
        self.write("etc/apache2/on.conf", "<Directory /srv/z>\n Options Indexes\n</Directory>\n")
        self.assertIn("on.conf:2 (/srv/z)", health.check_listings(self.cfg)[1])
        # round 3: a condition that doesn't hold keeps its block out; ${VAR} from Define and envvars
        self.write("etc/apache2/apache2.conf", "<Directory /srv/f>\n Options Indexes\n</Directory>\n"
                                               "<IfDefine STAGING>\n Include off.conf\n</IfDefine>\n")
        self.write("etc/apache2/off.conf", "<Directory /srv/f>\n Options None\n</Directory>\n")
        self.assertIn("apache2.conf:2 (/srv/f)", health.check_listings(self.cfg)[1])
        self.write("etc/apache2/apache2.conf", "Define SITES sites-enabled\nIncludeOptional ${SITES}/*.conf\n"
                                               "IncludeOptional ${MISSING}/*.conf\n")
        self.write("etc/apache2/sites-enabled/v.conf", "<Directory /srv/v>\n Options Indexes\n</Directory>\n")
        rc, line = health.check_listings(self.cfg)
        self.assertIn("v.conf:2 (/srv/v)", line)
        self.assertIn("(not read whole: Apache: /etc/apache2/apache2.conf:3 includes ${MISSING}/*.conf, a variable "
                      "hb doesn't know)", line)
        self.write("etc/apache2/apache2.conf", "Include conf.d\n")          # a folder: a/first.conf sorts before z.conf
        self.write("etc/apache2/conf.d/a/first.conf", "<Directory /srv/w>\n Options Indexes\n</Directory>\n")
        self.write("etc/apache2/conf.d/z.conf", "<Directory /srv/w>\n Options None\n</Directory>\n")
        self.assertEqual(health.check_listings(self.cfg)[0], health.OK)

    def test_apache_s_conditions_and_defines(self):
        # Codex review 10 Dec, round 4
        self.write("etc/apache2/mods-enabled/autoindex.load", "LoadModule autoindex_module x.so\n")
        self.write("etc/apache2/envvars", "export APACHE_RUN_USER=www-data\nexport BASE=/etc/apache2\n")
        on = "<Directory /srv/m>\n Options Indexes\n</Directory>\n"
        off = "<Directory /srv/m>\n Options -Indexes\n</Directory>\n"
        self.write("etc/apache2/off.conf", off)
        cases = (                                                  # (apache2.conf, whether /srv/m is listed)
            (on + "<IfModule mod_nope.c>\n Include off.conf\n</IfModule>\n", True),      # a module not loaded
            ("LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so\n" + on
             + "<IfModule mod_headers.c>\n Include off.conf\n</IfModule>\n", False),     # one loaded above
            (on + "<IfModule headers_module>\n Include off.conf\n</IfModule>\n"
             + "LoadModule headers_module x/mod_headers.so\n", True),                    # ...but below: not yet
            (on + "<IfModule unixd_module>\n Include off.conf\n</IfModule>\n", False),   # built in
            (on + "<IfDefine APACHE_RUN_USER>\n Include off.conf\n</IfDefine>\n", True),  # envvars: no define
            (on + "Define STAGE\n<IfDefine STAGE>\n Include off.conf\n</IfDefine>\n", False),
            (on + "Define STAGE\nUndefine STAGE\n<IfDefine STAGE>\n Include off.conf\n</IfDefine>\n", True),
            (on + "Include ${BASE}/off.conf\n", False),                                   # envvars: for ${}
            (on + "Define B /etc/apache2\nDefine F ${B}/off.conf\nInclude ${F}\n", False),   # built at its line
        )
        for conf, listed in cases:
            with self.subTest(conf=conf):
                self.write("etc/apache2/apache2.conf", conf)
                self.assertEqual("(/srv/m)" in health.check_listings(self.cfg)[1], listed)
        self.write("etc/apache2/envvars", "export APACHE_ARGUMENTS='-D STAGING -DOTHER'\n")   # -D on its command line
        self.write("etc/apache2/apache2.conf", on + "<IfDefine STAGING>\n Include off.conf\n</IfDefine>\n")
        self.assertEqual(health.check_listings(self.cfg)[0], health.OK)
        self.write("etc/apache2/apache2.conf", on + "Define D ${UNSET}/x\nInclude ${D}/off.conf\n")   # unknown, said
        self.assertIn("includes ${D}/off.conf, a variable hb doesn't know", health.check_listings(self.cfg)[1])

    def test_fedora_s_apache_its_defines_and_modules(self):
        # Codex review 10 Dec, round 5: httpd.service's -DFOREGROUND; an MPM's source name; what
        # Fedora builds in (three modules: unixd is loaded, not built in)
        self.write("etc/httpd/conf.modules.d/00-base.conf", "LoadModule autoindex_module modules/mod_autoindex.so\n")
        self.write("etc/httpd/off.conf", "<Directory /srv/m>\n Options -Indexes\n</Directory>\n")
        head = 'ServerRoot "/etc/httpd"\nInclude conf.modules.d/*.conf\n<Directory /srv/m>\n Options Indexes\n</Directory>\n'
        for tail, listed in (("<IfDefine FOREGROUND>\n Include off.conf\n</IfDefine>\n", False),
                             ("LoadModule mpm_event_module modules/mod_mpm_event.so\n"
                              "<IfModule event.c>\n Include off.conf\n</IfModule>\n", False),
                             ("<IfModule unixd_module>\n Include off.conf\n</IfModule>\n", True),
                             ("<IfModule core_module>\n Include off.conf\n</IfModule>\n", False)):
            with self.subTest(tail=tail):
                self.write("etc/httpd/conf/httpd.conf", head + tail)
                self.assertEqual("(/srv/m)" in health.check_listings(self.cfg)[1], listed)
        self.assertEqual(health.web.source_names("/usr/lib/apache2/modules/libphp8.3.so"), {"mod_php.c"})
        self.assertEqual(health.web.source_names("libphp7.so"), {"mod_php.c", "mod_php7.c"})
        self.assertEqual(health.web.source_names("modules/mod_ssl.so"), {"mod_ssl.c"})

    @unittest.skipIf(os.geteuid() == 0, "root reads a folder of mode 000")
    def test_a_folder_or_main_file_it_couldn_t_read_says_so(self):
        # round 4: a wildcard over a folder it may not list; a main file it may not read, Apache's fine
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*.conf;\n}\n")
        site = self.write_path("etc/nginx/sites-enabled/a.conf")
        folder = os.path.dirname(site)
        os.chmod(folder, 0)
        self.addCleanup(os.chmod, folder, 0o755)
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "nginx lists no folders in what was read (not "
                                                                        "read whole: nginx: couldn't read "
                                                                        "/etc/nginx/sites-enabled (run with sudo))"))
        os.chmod(folder, 0o755)
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/none-here/*.conf;\n}\n")    # matches nothing: fine
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "nginx lists no folders"))
        self.write("etc/apache2/apache2.conf", "")
        main = os.path.join(self.top, "etc/nginx/nginx.conf")
        os.chmod(main, 0)
        self.addCleanup(os.chmod, main, 0o644)
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "Apache and nginx list no folders in what was "
                                                                        "read (not read whole: nginx: couldn't read "
                                                                        "/etc/nginx/nginx.conf (run with sudo))"))
        os.chmod(main, 0o644)
        # round 5: a site linked to where it may not look; a config folder it may not enter
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*.conf;\n}\n")
        target = self.write_path("srv/shut/live.conf")
        os.symlink(target, os.path.join(self.top, "etc/nginx/sites-enabled/live.conf"))
        os.chmod(os.path.dirname(target), 0)
        self.addCleanup(os.chmod, os.path.dirname(target), 0o755)
        self.assertIn("(not read whole: nginx: couldn't read /etc/nginx/sites-enabled/live.conf (run with sudo))",
                      health.check_listings(self.cfg)[1])
        os.chmod(os.path.dirname(target), 0o755)
        nginx = os.path.join(self.top, "etc/nginx")
        os.chmod(nginx, 0)
        self.addCleanup(os.chmod, nginx, 0o755)
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "Apache and nginx list no folders in what was "
                                                                        "read (not read whole: nginx: couldn't read "
                                                                        "/etc/nginx/nginx.conf (run with sudo))"))

    @unittest.skipIf(os.geteuid() == 0, "root reads a file of mode 000")
    def test_a_file_it_couldn_t_read_says_so(self):
        # round 3: health run without sudo, a site only root may read
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
        site = self.write_path("etc/nginx/sites-enabled/secret")
        os.chmod(site, 0)
        self.addCleanup(os.chmod, site, 0o644)
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "nginx lists no folders in what was read (not "
                                                                        "read whole: nginx: couldn't read "
                                                                        "/etc/nginx/sites-enabled/secret (run with sudo))"))

    def test_a_config_read_only_in_part_says_so(self):
        self.addCleanup(setattr, health.web, "FILES_AT_MOST", health.web.FILES_AT_MOST)
        health.web.FILES_AT_MOST = 3
        self.write("etc/nginx/nginx.conf", "http {\n include /etc/nginx/sites-enabled/*;\n}\n")
        for i in range(5):
            self.write(f"etc/nginx/sites-enabled/s{i}", "server {\n root /srv;\n}\n")
        self.assertEqual(health.check_listings(self.cfg), (health.WARN, "nginx lists no folders in what was read (not "
                                                                        "read whole: nginx: more than 3 files)"))
        health.web.FILES_AT_MOST = 1000
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "nginx lists no folders"))

    def test_a_later_file_turns_it_off_again(self):
        # Ubuntu's apache2.conf lists /var/www/; a site's own block for it, read later, doesn't
        self.write("etc/apache2/apache2.conf", UBUNTU_APACHE)
        self.write("etc/apache2/mods-enabled/autoindex.load", "LoadModule autoindex_module x.so\n")
        self.write("etc/apache2/sites-enabled/site.conf", "<Directory /var/www/>\n\tOptions FollowSymLinks\n</Directory>\n")
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "Apache lists no folders"))
        self.write("etc/apache2/sites-enabled/site.conf", "<Directory /var/www/>\n\tOptions +FollowSymLinks\n</Directory>\n")
        self.assertEqual(health.check_listings(self.cfg)[0], health.WARN)   # + and -: the rest stays as it was

    def test_amazon_linux_s_stock_httpd_lists_its_document_root(self):
        self.write("etc/httpd/conf/httpd.conf", AL2023_HTTPD)
        self.write("etc/httpd/conf.modules.d/00-base.conf", "#LoadModule autoindex_module modules/mod_autoindex.so\n")
        self.write("etc/httpd/conf.d/autoindex.conf", AL2023_AUTOINDEX)
        self.write("etc/httpd/conf.d/welcome.conf", AL2023_WELCOME)
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "Apache lists no folders"))   # commented out
        self.write("etc/httpd/conf.modules.d/00-base.conf", "LoadModule autoindex_module modules/mod_autoindex.so\n")
        self.assertEqual(health.check_listings(self.cfg),
                         (health.WARN, "Apache lists folders without an index page: /etc/httpd/conf/httpd.conf:9 "
                                       "(/var/www/html) (Options without Indexes, autoindex off; or health.listings_allowed)"))
        with open(os.path.join(self.top, "etc/httpd/conf/httpd.conf"), "w") as f:
            f.write(AL2023_HTTPD.replace("Options Indexes FollowSymLinks", "Options FollowSymLinks"))
        self.assertEqual(health.check_listings(self.cfg), (health.OK, "Apache lists no folders (1 allowed by "
                                                                      "health.listings_allowed)"))   # its icons


def killed(when, how, pid, name, kb, uid):
    """A kernel log line, as journalctl -o short-unix shows it."""
    t = datetime.datetime(2026, 12, 7, *when).timestamp()
    return (f"{t:.6f} box kernel: {how}: Killed process {pid} ({name}) total-vm:1298132kB, anon-rss:{kb}kB, "
            f"file-rss:16kB, shmem-rss:0kB, UID:{uid} pgtables:260kB oom_score_adj:999\n")


class MemoryCheckTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, health, "run", health.run)
        self.answer, self.cmds, self.newest = (0, ""), [], "Linux version 7.3.7-200.fc44.x86_64\n"

        def run(*cmd, timeout=30):
            self.cmds.append(cmd)
            return (0, self.newest) if "-n" in cmd else self.answer
        health.run = run

    def test_the_box_running_out_of_memory_warns(self):
        self.assertEqual(health.check_oom({}), (health.OK, "the box hasn't run out of memory in 24 h"))
        self.assertIn("_TRANSPORT=kernel", self.cmds[0])                    # every boot's, not this one's (-k)
        limited = killed((9, 0, 0), "Memory cgroup out of memory", 77, "traefik", 900000, 65532)
        self.answer = (0, "1796670000.000000 box kernel: eth0: link up\n" + limited)
        self.assertEqual(health.check_oom({}), (health.OK, "the box hasn't run out of memory in 24 h "
                                                           "(1 killed within a container's own memory limit)"))
        self.answer = (0, limited                                           # a real night, shortened
                       + killed((19, 58, 30), "Out of memory", 2036138, "python", 123760384, 0)
                       + killed((20, 4, 45), "Out of memory", 2040253, "nginx", 1976, 101)
                       + killed((20, 4, 45), "Out of memory", 2040282, "postgres", 30212, 999))
        self.assertEqual(health.check_oom({}), (health.WARN, "the box ran out of memory 07 Dec 19:58-20:04: the kernel "
                                                             "killed 3 processes, the biggest python (root, 118.0 GB) "
                                                             "(1 killed within a container's own memory limit) (journalctl -k)"))
        self.answer = (0, killed((20, 4, 45), "Out of memory (oom_kill_allocating_task)", 7, "java", 2 ** 21, 0))
        self.assertEqual(health.check_oom({})[0], health.WARN)              # Codex 10 Dec: the kernel's other wording
        self.answer = (0, killed((20, 4, 45), "Out of memory", 9, "python", 2 ** 20, 4242424))
        self.assertEqual(health.check_oom({})[1], "the box ran out of memory 07 Dec 20:04: the kernel killed 1 process, "
                                                  "the biggest python (uid 4242424, 1.0 GB) (journalctl -k)")
        self.answer = (1, "Failed to open journal")
        self.assertEqual(health.check_oom({}), (health.SKIP, "can't read the kernel's log (run with sudo)"))
        self.answer, self.newest = (0, ""), ""                              # not in the journal's group: no lines at all
        self.assertEqual(health.check_oom({}), (health.SKIP, "can't read the kernel's log (run with sudo)"))
        self.answer = (127, "")
        self.assertEqual(health.check_oom({}), (health.SKIP, "no journalctl"))
        self.assertIn(("memory", health.check_oom), health.CHECKS)


UBUNTU_CSV = """version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy
14.04 LTS,Trusty Tahr,trusty,2013-10-17,2014-04-17,2019-04-25,2019-04-25,2024-04-25,2026-04-25
16.10,Yakkety Yak,yakkety,2016-04-21,2016-10-13,2017-07-20,2040-07-20,,
24.04 LTS,Noble Numbat,noble,2023-10-26,2024-04-25,2029-05-31,2029-05-31,2034-04-25,2036-04-25
26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23,2041-04-30
"""
DEBIAN_CSV = """version,codename,series,created,release,eol,eol-lts,eol-elts
13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,
"""


class ReleaseAndMacCheckTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("SYS", "DISTRO_INFO", "APT_LISTS", "run"):
            self.addCleanup(setattr, health, name, getattr(health, name))
        health.SYS, health.DISTRO_INFO, health.APT_LISTS = f"{self.d}/sys", f"{self.d}/distro-info", f"{self.d}/lists"
        self.write("lists/archive.ubuntu.com_ubuntu_dists_resolute_main_binary-amd64_Packages", "Package: bash\n")
        for name in ("ROOT", "family"):
            self.addCleanup(setattr, health.distro, name, getattr(health.distro, name))
        health.distro.ROOT = f"{self.d}/root"
        self.fam = health.distro.DEBIAN
        health.distro.family = lambda: self.fam
        self.obsolete, self.cmds = (0, ""), []

        def run(*cmd, timeout=30):
            self.cmds.append(cmd)
            return self.obsolete
        health.run = run
        self.cfg = {"release_warn_days": 90, "obsolete_allowed": [], "mac": "enforcing"}

    def write(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def release(self, **osr):
        self.write("root/etc/os-release", "".join(f'{k}="{v}"\n' for k, v in osr.items()))

    def test_the_release_s_end_of_support(self):
        today = datetime.date.today()
        self.release(PRETTY_NAME="Fedora Linux 44", ID="fedora", VERSION_ID="44",
                     SUPPORT_END=(today + datetime.timedelta(days=400)).isoformat())
        self.fam = health.distro.REDHAT
        self.assertEqual(health.check_release(self.cfg), (health.OK, f"Fedora Linux 44: supported until "
                                                                     f"{today + datetime.timedelta(days=400):%d %b %Y}"))
        self.assertEqual(self.cmds[-1][:3], ("dnf", "repoquery", "--extras"))
        self.release(PRETTY_NAME="Fedora Linux 44", ID="fedora", SUPPORT_END=(today + datetime.timedelta(days=30)).isoformat())
        self.assertEqual(health.check_release(self.cfg)[0], health.WARN)
        self.assertIn("in 30 days: plan the release upgrade", health.check_release(self.cfg)[1])
        self.release(PRETTY_NAME="Fedora Linux 42", ID="fedora", SUPPORT_END="2026-05-13")
        self.assertEqual(health.check_release(self.cfg), (health.FAIL, "Fedora Linux 42: support ended 13 May 2026: "
                                                                       "no security updates; upgrade the release"))
        self.fam = health.distro.DEBIAN                                     # Ubuntu: distro-info-data, by series
        self.release(PRETTY_NAME="Ubuntu 26.04.1 LTS", ID="ubuntu", VERSION_ID="26.04", VERSION_CODENAME="resolute")
        self.assertEqual(health.check_release(self.cfg), (health.SKIP, "Ubuntu 26.04.1 LTS: end of support unknown: no "
                                                                       f"{self.d}/distro-info/ubuntu.csv (sudo apt-get "
                                                                       "install distro-info-data)"))
        self.write("distro-info/ubuntu.csv", UBUNTU_CSV)
        self.assertEqual(health.check_release(self.cfg), (health.OK, "Ubuntu 26.04.1 LTS: supported until 29 May 2031 "
                                                                     "(23 Apr 2036 with Ubuntu Pro)"))
        self.assertEqual(self.cmds[-1][:3], ("apt", "list", "?obsolete"))
        self.release(PRETTY_NAME="Ubuntu 16.10", ID="ubuntu", VERSION_CODENAME="yakkety")   # a server's date
        self.assertEqual(health.check_release(self.cfg), (health.OK, "Ubuntu 16.10: supported until 20 Jul 2040"))
        self.release(PRETTY_NAME="Debian GNU/Linux trixie", ID="debian", VERSION_CODENAME="trixie")   # by series alone
        self.write("distro-info/debian.csv", DEBIAN_CSV)                     # Debian: its free LTS
        self.assertEqual(health.check_release(self.cfg), (health.OK, "Debian GNU/Linux trixie: supported until 30 Jun 2030"))
        self.release(PRETTY_NAME="Ubuntu 28.04 LTS", ID="ubuntu", VERSION_ID="28.04", VERSION_CODENAME="sturdy")
        self.assertIn("isn't in", health.check_release(self.cfg)[1])

    def test_packages_no_repository_updates_warn(self):
        self.write("distro-info/ubuntu.csv", UBUNTU_CSV)
        self.release(PRETTY_NAME="Ubuntu 26.04.1 LTS", ID="ubuntu", VERSION_ID="26.04", VERSION_CODENAME="resolute")
        self.obsolete = (0, "Listing...\nhc-utils/now 0.0.4-1 all [installed,local]\n"      # a real box after 22.04
                            "libpython3.12-minimal/now 3.12.3-1 amd64 [installed,local]\n"
                            "libpython3.12-stdlib/now 3.12.3-1 amd64 [installed,local]\n"
                            "libpython3.12t64/now 3.12.3-1 amd64 [installed,local]\nmime-support/now 3.66 all [installed,local]\n")
        self.assertEqual(health.check_release(self.cfg), (health.WARN, "Ubuntu 26.04.1 LTS: supported until 29 May 2031 "
                                                                       "(23 Apr 2036 with Ubuntu Pro); 5 installed packages no "
                                                                       "repository updates: hc-utils, libpython3.12-minimal, "
                                                                       "libpython3.12-stdlib and 2 more (remove them, or "
                                                                       "health.obsolete_allowed)"))
        self.cfg["obsolete_allowed"] = ["libpython3.12*", "mime-support", "hc-utils"]
        self.assertEqual(health.check_release(self.cfg)[0], health.OK)
        self.obsolete = (100, "hc-utils/now 0.0.4-1 all [installed,local]\n")   # the tool failed: nothing claimed
        self.cfg["obsolete_allowed"] = []
        self.assertEqual(health.check_release(self.cfg), (health.OK, "Ubuntu 26.04.1 LTS: supported until 29 May 2031 "
                                                                     "(23 Apr 2036 with Ubuntu Pro); packages not checked: "
                                                                     "the package tool couldn't say (no cached metadata?)"))
        self.obsolete = (0, "adduser/now 3.153 all [installed,local]\napt/now 3.2.1 amd64 [installed,local]\n")
        shutil.rmtree(f"{self.d}/lists")                                    # no lists: apt calls everything obsolete
        self.assertEqual(health.check_release(self.cfg), (health.OK, "Ubuntu 26.04.1 LTS: supported until 29 May 2031 "
                                                                     "(23 Apr 2036 with Ubuntu Pro); packages not checked: "
                                                                     "apt has no package lists yet (sudo apt-get update)"))
        self.assertIn(("release", health.check_release), health.CHECKS)

    def test_selinux_or_apparmor_as_health_mac_wants(self):
        self.fam = health.distro.REDHAT
        self.assertEqual(health.check_mac(self.cfg), (health.WARN, "SELinux off; health.mac wants enforcing "
                                                                   "(or set it to off if that's on purpose)"))
        self.assertEqual(health.check_mac(dict(self.cfg, mac="off")), (health.OK, "SELinux off (health.mac accepts off)"))
        self.write("sys/fs/selinux/enforce", "0")                           # Amazon Linux's default
        self.assertEqual(health.check_mac(self.cfg)[0], health.WARN)
        self.assertEqual(health.check_mac(dict(self.cfg, mac="permissive")),
                         (health.OK, "SELinux permissive: it logs what it would block, and blocks nothing "
                                     "(health.mac accepts permissive)"))
        self.write("sys/fs/selinux/enforce", "1")
        self.assertEqual(health.check_mac(self.cfg), (health.OK, "SELinux enforcing"))
        os.unlink(f"{self.d}/sys/fs/selinux/enforce")
        self.fam = health.distro.DEBIAN
        self.assertEqual(health.check_mac(self.cfg)[1], "AppArmor off; health.mac wants enforcing "
                                                        "(or set it to off if that's on purpose)")
        self.write("sys/module/apparmor/parameters/enabled", "Y\n")
        self.assertEqual(health.check_mac(self.cfg), (health.SKIP, "AppArmor on, its profiles unread (root's to read: "
                                                                   "run with sudo)"))
        self.write("sys/kernel/security/apparmor/profiles", "/usr/sbin/mysqld (complain)\nlsb_release (enforce)\n"
                                                             "/usr/sbin/tcpdump (enforce)\n")
        self.assertEqual(health.check_mac(self.cfg), (health.OK, "AppArmor on, 2 profiles enforcing"))
        self.write("sys/kernel/security/apparmor/profiles", "/usr/sbin/mysqld (complain)\n")
        self.assertEqual(health.check_mac(self.cfg), (health.WARN, "AppArmor on, but no profile enforcing (1 complaining "
                                                                   "or off); health.mac wants enforcing (or set it to "
                                                                   "permissive if that's on purpose)"))
        self.assertEqual(health.check_mac(dict(self.cfg, mac="strict"))[0], health.FAIL)
        self.assertIn(("mac", health.check_mac), health.CHECKS)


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
