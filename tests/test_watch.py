"""hb-watch and the report it reads (lib/hbkit/report.py): the format and how little it trusts,
the settings, asking a box (faked, and once through a real sshd), and what hb status gets."""
import copy
import getpass
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config, report  # noqa: E402

watch = load_tool("watch")
ME = getpass.getuser()
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHku6ddAnQf9uPmyjDm40mb8nwPYLSv97wRLPY5dB2JW"
T = 1764770000                     # a time in 2025


def cfg(boxes=(), **w):
    c = copy.deepcopy(config.DEFAULTS)
    c["watch"].update(boxes=list(boxes), **w)
    return c


def box(name="build-1", **kw):
    return {"name": name, "address": "198.51.100.20", "host_key": HOST_KEY, **kw}


def answer(ts, checks):
    return report.render("build-1", ts, {k: {"level": lv, "detail": d} for k, (lv, d) in checks.items()}).encode()


class FormatTest(unittest.TestCase):
    def test_round_trip(self):
        data, why = report.parse(answer(T, {"health.disk": ("ok", "/ 30%"), "upgrade": ("fail", "dnf failed")}))
        self.assertIsNone(why)
        self.assertEqual(data["checks"], {"health.disk": ("ok", "/ 30%"), "upgrade": ("fail", "dnf failed")})
        self.assertEqual((data["host"], data["ts"]), ("build-1", float(T)))

    def test_what_comes_before_the_marker_is_left_out(self):
        data, _ = report.parse(b"Welcome!\nhb on build-1 ...\n" + answer(T, {"x": ("ok", "")}))
        self.assertEqual(data["checks"], {"x": ("ok", "")})

    def test_text_is_plain_and_short(self):
        raw = report.MARKER + "\n" + json.dumps({"ts": T, "checks": {"x": {"level": "warn",
                                                  "detail": "\x1b]0;owned\x07red\x1b[31m" + "é" * 300}}})
        data, _ = report.parse(raw.encode())
        detail = data["checks"]["x"][1]
        self.assertTrue(detail.startswith("?]0;owned?red?[31m"))
        self.assertEqual(len(detail), report.DETAIL_MAX)
        self.assertTrue(all(" " <= c <= "~" for c in detail))

    def test_what_a_box_writes_its_watcher_always_takes(self):
        # a long outage's text, odd names, and more checks than the watcher reads: bounded on the way out
        checks = {f"c{i:03}": {"level": "fail", "detail": "pod x crashing; " * 2000} for i in range(report.MAX_CHECKS + 50)}
        checks["Bad Name"] = {"level": "ok", "detail": ""}
        checks["odd"] = {"level": "great", "detail": ""}
        text = report.render("build-1\x1b", T, checks)
        self.assertLess(len(text), report.MAX_BYTES)
        data, why = report.parse(text.encode())
        self.assertIsNone(why)
        self.assertEqual(len(data["checks"]), report.MAX_CHECKS)
        self.assertEqual(data["host"], "build-1?")

    def test_the_file_is_its_group_s_from_the_start(self):
        gid = os.getgroups()[-1]                                  # one of this user's: no root needed
        self.addCleanup(setattr, report, "group_id", report.group_id)
        report.group_id = lambda: gid
        seen = []
        real = report.util.write_atomic

        def write(path, text, mode=0o600, group=None):
            seen.append((mode, group))
            real(path, text, mode, group)
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        with mock.patch.object(report.util, "write_atomic", write), \
                mock.patch.object(report.os, "chown", lambda *a: None):     # the folder: root's on a box
            path = report.publish("build-1", T, {"x": {"level": "ok", "detail": ""}}, root=root)
        self.assertEqual(seen, [(0o640, gid)])
        st = os.stat(path)
        self.assertEqual((st.st_gid, st.st_mode & 0o777), (gid, 0o640))

    def test_anything_else_is_refused(self):
        good = json.loads(answer(T, {"x": ("ok", "")}).decode().split("\n", 1)[1])
        cases = {
            "no report in the answer: Permission denied (publickey).": b"Permission denied (publickey).\n",
            "not a report: ": (report.MARKER + "\n{not json").encode(),
            "not a report: no ts or checks": (report.MARKER + "\n[]").encode(),
            "a check named 'UPPER'": (report.MARKER + "\n" + json.dumps({**good, "checks": {"UPPER": {"level": "ok"}}})).encode(),
            "../x": (report.MARKER + "\n" + json.dumps({**good, "checks": {"../x": {"level": "ok"}}})).encode(),
            "x: not a level and a detail": (report.MARKER + "\n" + json.dumps({**good, "checks": {"x": {"level": "great"}}})).encode(),
            "more than 200 checks": (report.MARKER + "\n" + json.dumps(
                {**good, "checks": {f"c{i}": {"level": "ok", "detail": ""} for i in range(201)}})).encode(),
            "more than 256 KB": b"x" * (report.MAX_BYTES + 1),
            # a name with a newline at its end would start a line of its own in hb watch status
            "a check named 'disk?'": (report.MARKER + "\n" + json.dumps({**good, "checks": {"disk\n": {"level": "ok"}}})).encode(),
            "not a report: ts inf": (report.MARKER + '\n{"ts": 1e309, "checks": {}}').encode(),
            "not a report: ts nan": (report.MARKER + '\n{"ts": NaN, "checks": {}}').encode(),
            "not a report: ts 1000000": (report.MARKER + '\n{"ts": ' + "1" + "0" * 400 + ', "checks": {}}').encode(),
            "not a report: ts 5": (report.MARKER + '\n{"ts": 5, "checks": {}}').encode(),
        }
        for want, raw in cases.items():
            data, why = report.parse(raw)
            self.assertIsNone(data, want)
            self.assertIn(want, why)
        # nesting deep enough to stop the parser (its message differs between Python versions)
        data, why = report.parse((report.MARKER + "\n" + "[" * 100000 + "]" * 100000).encode())
        self.assertEqual((data, why[:14]), (None, "not a report: "))


class SettingsTest(unittest.TestCase):
    def test_boxes(self):
        good, problems = watch.boxes(cfg([box(), box("build-2", address="build-2.internal", port=2222)]))
        self.assertEqual(problems, [])
        self.assertEqual([b["name"] for b in good], ["build-1", "build-2"])
        self.assertEqual(watch.known_hosts_line(good[1]), f"[build-2.internal]:2222 {HOST_KEY}\n")
        bad = [box("Build"), box("b2", address="-oProxyCommand=x"), box("b3", host_key="ssh-ed25519 AAAA"),
               box("b4", host_key="ssh-rsa " + HOST_KEY.split()[1]), box("b5", port=0), box(), box(),
               dict(box("b7"), user="root")]
        _, problems = watch.boxes(cfg(bad, stale_minutes=5))
        want = ["watch.stale_minutes 5", "watch.boxes[1]: name 'Build'", "watch.boxes b2: address",
                "watch.boxes b3: host_key: not a host key", "watch.boxes b4: host_key: its type and its key don't agree",
                "watch.boxes b5: port 0", "watch.boxes build-1: listed twice", "watch.boxes[8]: unknown user"]
        self.assertEqual(len(problems), len(want), problems)
        for p, w in zip(problems, want):
            self.assertTrue(p.startswith(w), (p, w))

    def test_the_command_takes_nothing_from_the_box_or_root_s_config(self):
        b = watch.boxes(cfg([box()]))[0][0]
        cmd = watch.ssh_command(b, "/k")
        self.assertEqual(cmd[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
        for opt in ("IdentityAgent=none", "BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/k",
                    "GlobalKnownHostsFile=/dev/null", "ForwardAgent=no", "ClearAllForwardings=yes",
                    "PermitLocalCommand=no", "HostKeyAlgorithms=ssh-ed25519"):
            self.assertIn(opt, cmd)
        self.assertEqual(cmd[-5:], ["-l", "hb-report", "--", "198.51.100.20", "report"])


class FetchTest(unittest.TestCase):
    def py(self, code):
        return [sys.executable, "-c", code]

    def test_answer_and_failure(self):
        self.assertEqual(watch.fetch(self.py("print('hello')")), (b"hello\n", None))
        out, why = watch.fetch(self.py("import sys; sys.stderr.write('x\\nHost key verification failed.\\n'); sys.exit(255)"))
        self.assertEqual((out, why), (None, "Host key verification failed."))

    def test_never_more_than_it_takes_nor_longer(self):
        out, why = watch.fetch(self.py("import sys\nwhile True: sys.stdout.write('x' * 65536)"))
        self.assertEqual((out, why), (None, "more than 256 KB"))
        t = time.monotonic()
        out, why = watch.fetch(self.py("import time; time.sleep(30)"), timeout=1)
        self.assertEqual((out, why), (None, "no answer in 1 s"))
        self.assertLess(time.monotonic() - t, 10)


class LookTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        key = os.path.join(tempfile.mkdtemp(), "watch-key")
        open(key, "w").close()
        self.addCleanup(setattr, watch, "KEY", watch.KEY)
        watch.KEY = key
        self.answers = {}
        self.addCleanup(setattr, watch, "fetch", watch.fetch)
        watch.fetch = lambda cmd, timeout=None: self.answers[cmd[-2]]

    def test_a_box_and_its_checks(self):
        now = time.time()
        self.answers["198.51.100.20"] = (answer(now - 300, {"health.disk": ("warn", "/ 85%"), "upgrade": ("ok", "fine")}), None)
        lines, problems = watch.look(cfg([box()]), now)
        self.assertEqual(problems, [])
        self.assertEqual(lines, [("warn", "watch.build-1", "health.disk (1 of 2 checks): health.disk: / 85% "
                                                            "(checked 5 min ago)")])
        self.assertEqual(watch.verdict(lines, problems),
                         (1, "warn: build-1: health.disk (1 of 2 checks): health.disk: / 85% (checked 5 min ago)"))
        self.answers["198.51.100.20"] = (answer(now - 60, {"health.disk": ("ok", "/ 30%"), "upgrade": ("skip", "off")}), None)
        lines, problems = watch.look(cfg([box()]), now)
        self.assertEqual(lines, [("ok", "watch.build-1", "2 checks, all ok (checked 1 min ago)")])
        self.assertEqual(watch.verdict(lines, problems), (0, "ok: 1 box, all ok"))

    def test_a_box_s_line_names_the_worst_first_and_stays_short(self):
        checks = {f"c{i:02}": ("warn", "w" * 150) for i in range(10)} | {"z": ("fail", "down"), "ok1": ("ok", "")}
        level, text = watch.judged(checks)
        self.assertEqual(level, "fail")
        self.assertTrue(text.startswith("z, c00, c01, "), text)
        self.assertIn(" (11 of 12 checks): z: down; c00: ", text)
        self.assertTrue(text.endswith("; and 9 more"), text)
        self.assertLessEqual(len(text), watch.LINE_MAX)
        # a long detail never hides a later check's name (the SMS shows the first 160 characters)
        level, text = watch.judged({"health.disk": ("fail", "x" * 200), "upgrade": ("fail", "dnf failed")})
        self.assertTrue(text.startswith("health.disk, upgrade (2 of 2 checks): "), text)
        # however many and however long, the line stays within LINE_MAX
        level, text = watch.judged({"a" * 60 + str(i): ("fail", "y" * 200) for i in range(150)})
        self.assertLessEqual(len(text), watch.LINE_MAX)
        self.assertIn("and ", text)

    def test_no_answer_warns_then_fails(self):
        c, now = cfg([box()]), time.time()
        self.answers["198.51.100.20"] = (answer(now, {"x": ("ok", "")}), None)
        watch.look(c, now)
        self.answers["198.51.100.20"] = (None, "ssh: connect to host 198.51.100.20 port 22: Connection timed out")
        lines, _ = watch.look(c, now + 15 * 60)                       # a reboot: a warn
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0][:2], ("warn", "watch.build-1"))
        self.assertIn("no answer since", lines[0][2])
        self.assertIn("Connection timed out", lines[0][2])
        lines, _ = watch.look(c, now + 46 * 60)
        self.assertEqual(lines[0][0], "fail")
        self.answers["198.51.100.20"] = (answer(now + 50 * 60, {"x": ("ok", "")}), None)
        self.assertEqual(watch.look(c, now + 50 * 60)[0][0][0], "ok")

    def test_a_box_that_never_answered(self):
        c, now = cfg([box()]), time.time()
        self.answers["198.51.100.20"] = (None, "Permission denied (publickey).")
        self.assertEqual(watch.look(c, now)[0][0][0], "warn")
        lines, _ = watch.look(c, now + 45 * 60)
        self.assertEqual(lines[0][0], "fail")
        self.assertIn("never answered", lines[0][2])

    def test_stale_results_and_a_wrong_clock(self):
        now = time.time()
        self.answers["198.51.100.20"] = (answer(now - 50 * 60, {"x": ("ok", "")}), None)
        lines, _ = watch.look(cfg([box()]), now)
        self.assertEqual(lines[0][0], "fail")
        self.assertIn("is hb-status.timer running there?", lines[0][2])
        self.answers["198.51.100.20"] = (answer(now + 20 * 60, {"x": ("ok", "")}), None)
        lines, _ = watch.look(cfg([box()]), now)
        self.assertEqual(lines[0][:2], ("warn", "watch.build-1"))
        self.assertIn("its clock is 20 min ahead", lines[0][2])

    def test_a_lying_answer_is_an_answer_that_failed(self):
        self.answers["198.51.100.20"] = (b"hb-report 1\n{\"ts\": %d, \"checks\": {\"../etc\": {\"level\": \"ok\"}}}" % T, None)
        lines, _ = watch.look(cfg([box()]))
        self.assertEqual(len(lines), 1)
        self.assertIn("a check named '../etc'", lines[0][2])

    def test_one_box_s_bad_answer_never_stops_the_others(self):
        now = time.time()
        self.answers["198.51.100.20"] = (answer(now, {"x": ("ok", "")}), None)
        self.answers["198.51.100.21"] = (answer(now, {"y": ("fail", "real")}), None)
        real = watch.look_at
        self.addCleanup(setattr, watch, "look_at", real)
        watch.look_at = lambda b, *a: (_ for _ in ()).throw(OverflowError("boom")) if b["name"] == "build-1" else real(b, *a)
        lines, _ = watch.look(cfg([box(), box("build-2", address="198.51.100.21")]), now)
        self.assertEqual(lines[0], ("fail", "watch.build-1", "couldn't judge its answer: OverflowError('boom')"))
        self.assertEqual(lines[1][:2], ("fail", "watch.build-2"))
        self.assertTrue(lines[1][2].startswith("y (1 of 1 check): y: real"), lines[1])

    def test_each_box_has_its_own_pin(self):
        now = time.time()
        self.answers["198.51.100.20"] = (answer(now, {"x": ("ok", "")}), None)
        other = "ssh-ed25519 " + HOST_KEY.split()[1][:-4] + "AAAA"
        watch.look(cfg([box(), box("build-2", host_key=other)]), now)      # the same address, two keys
        d = os.path.join(watch.util.STATE, "watch")
        with open(os.path.join(d, "known_hosts.build-1")) as f:
            self.assertEqual(f.read(), f"198.51.100.20 {HOST_KEY}\n")
        with open(os.path.join(d, "known_hosts.build-2")) as f:
            self.assertEqual(f.read(), f"198.51.100.20 {other}\n")
        watch.look(cfg([box()]), now)                                     # build-2 no longer watched
        self.assertFalse(os.path.exists(os.path.join(d, "known_hosts.build-2")))

    def test_no_key_yet(self):
        os.unlink(watch.KEY)
        lines, _ = watch.look(cfg([box()]))
        self.assertIn("no key here: sudo hb watch key", lines[0][2])

    def test_nothing_to_watch(self):
        self.assertEqual(watch.look(cfg()), ([], []))
        self.assertEqual(watch.verdict([], []), (0, "ok: not configured"))


SSHD = shutil.which("sshd") or "/usr/sbin/sshd"


@unittest.skipUnless(os.path.exists(SSHD) and shutil.which("ssh") and shutil.which("ssh-keygen"), "needs ssh and sshd")
class RealSshTest(unittest.TestCase):
    """hb watch's own ssh command against a real sshd (as this user, on a loopback port), set up as
    hb ssh sets up the report account: the key's options and a Match block, one command."""

    def setUp(self):
        temp_state(self)
        d = self.d = tempfile.mkdtemp()
        for name in ("hostkey", "client"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/{name}"], check=True)
        self.status = f"{d}/status.json"
        with open(self.status, "w") as f:
            f.write(answer(time.time(), {"health.disk": ("ok", "/ 30%")}).decode())
        command = f"/usr/bin/cat {self.status}"
        with open(f"{d}/client.pub") as f:
            pub = f.read().strip()
        with open(f"{d}/ak", "w") as f:
            f.write(f'from="127.0.0.1/32",restrict,command="{command}" {pub}\n')
        port = 20000 + os.getpid() % 20000
        with open(f"{d}/sshd_config", "w") as f:
            f.write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/hostkey\nAuthorizedKeysFile {d}/ak\n"
                    f"StrictModes no\nPidFile {d}/pid\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                    f"Match User {ME}\n    ForceCommand {command}\n    DisableForwarding yes\n    PermitTTY no\n")
        log = open(f"{d}/sshd.log", "w")
        self.addCleanup(log.close)
        self.sshd = subprocess.Popen([SSHD, "-f", f"{d}/sshd_config", "-D", "-e"], stdout=subprocess.DEVNULL,
                                     stderr=log)
        self.addCleanup(self.sshd.wait)
        self.addCleanup(self.sshd.terminate)
        time.sleep(0.5)
        for name, value in (("KEY", f"{d}/client"),):
            self.addCleanup(setattr, watch, name, getattr(watch, name))
            setattr(watch, name, value)
        self.addCleanup(setattr, report, "USER", report.USER)
        report.USER = ME
        with open(f"{d}/hostkey.pub") as f:
            self.box = box(address="127.0.0.1", port=port, host_key=" ".join(f.read().split()[:2]))

    def test_it_reads_the_box(self):
        lines, problems = watch.look(cfg([self.box]))
        self.assertEqual(problems, [])
        self.assertEqual(len(lines), 1, lines)
        self.assertEqual(lines[0][:2], ("ok", "watch.build-1"), lines)
        self.assertTrue(lines[0][2].startswith("1 check, all ok (checked "), lines)

    def test_another_host_key_is_refused(self):
        other = dict(self.box, host_key=HOST_KEY)
        lines, _ = watch.look(cfg([other]))
        self.assertEqual(lines[0][0], "warn")
        self.assertIn("Host key verification failed", lines[0][2])


if __name__ == "__main__":
    unittest.main()
