"""hb-restore: the drill against a real restic repository in a temp folder, getting files back, and
the drill's throwaway Postgres (against a kubectl stand-in)."""
import io
import contextlib
import fcntl
import json
import os
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from tools import REPO, load_tool, temp_state  # noqa: E402

restore = load_tool("restore")
HAVE_RESTIC = shutil.which("restic") is not None


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


# kubectl: logs each call; `get namespace` prints {d}/ns (NotFound without it); `get pod` prints
# {d}/pod-reason; `delete namespace` removes {d}/ns (fails with {d}/ns-stuck); `apply` keeps its
# input as apply-N.json (fails with apply-fail); `wait` fails with never-ready; `exec -i` keeps its
# input as in-N; the existence query prints 1 with db-there, the count query {d}/counts (else
# "3 42"); a load into database DB fails with loadfail-DB.
KUBECTL = """#!/bin/sh
d={d}
echo "$*" >> "$d/log"
case "$1" in
  get) if [ "$2" = namespace ]; then
         [ -e "$d/ns" ] && {{ cat "$d/ns"; exit 0; }}
         echo 'Error from server (NotFound): namespaces "hb-restore-drill" not found' >&2; exit 1
       fi
       cat "$d/pod-reason" 2>/dev/null; exit 0 ;;
  delete) if [ "$2" = namespace ]; then
            [ -e "$d/ns-stuck" ] && {{ echo "error: timed out waiting for the condition" >&2; exit 1; }}
            rm -f "$d/ns"
          fi; exit 0 ;;
  apply) n=$(ls "$d" | grep -c '^apply-'); cat > "$d/apply-$n.json"
         [ -e "$d/apply-fail" ] && {{ echo 'Error: pods "restore-0" is forbidden: violates PodSecurity' >&2; exit 1; }}; exit 0 ;;
  wait) [ -e "$d/never-ready" ] && {{ echo "error: timed out waiting for the condition on pods/restore-0" >&2; exit 1; }}; exit 0 ;;
  exec) [ "$2" = -i ] && {{ n=$(ls "$d" | grep -c '^in-'); cat > "$d/in-$n"; }}
        db=""; prev=""; for a in "$@"; do [ "$prev" = -d ] && db="$a"; prev="$a"; done
        case "$*" in
          *"SELECT 1 FROM pg_database"*) [ -e "$d/db-there" ] && echo 1; exit 0 ;;
          *"CREATE DATABASE"*) exit 0 ;;
          *"information_schema.tables"*) cat "$d/counts" 2>/dev/null || echo "3 42"; exit 0 ;;
        esac
        [ -e "$d/loadfail-$db" ] && {{ echo 'psql:<stdin>:12: ERROR:  relation "x" does not exist' >&2; exit 3; }}
        exit 0 ;;
esac
"""
APP = "shop/postgres-0/postgres/app.sql"
CRM = "shop/postgres-0/postgres/crm.sql"


def fake_kubectl(testcase):
    """A kubectl stand-in in a temp folder, for restore.KUBECTL; returns the folder."""
    d = tempfile.mkdtemp()
    testcase.addCleanup(shutil.rmtree, d, True)
    with open(f"{d}/kubectl", "w") as f:
        f.write(KUBECTL.format(d=d))
    os.chmod(f"{d}/kubectl", 0o755)
    testcase.addCleanup(setattr, restore, "KUBECTL", restore.KUBECTL)
    restore.KUBECTL = [f"{d}/kubectl"]
    return d


def dump_tree(root, entries, files):
    """A restored tree under root: hb dump's folder with its record and the files."""
    folder = root + restore.dumps_folder()
    write(os.path.join(folder, "hb-dump.json"), json.dumps({"ts": 1, "dumps": entries}).encode())
    for key, data in files.items():
        write(os.path.join(folder, key), data)


GOOD = {APP: {"image": "postgres:17-bookworm", "name": "app", "ok": True},
        CRM: {"image": "postgres:17-bookworm", "name": "crm", "ok": True}}
FILES = {APP: b"-- the app dump\n", CRM: b"-- the crm dump\n", "shop/postgres-0/postgres.globals.sql": b"-- roles\n"}


class ThrowawayTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.k = fake_kubectl(self)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        dump_tree(self.root, GOOD, FILES)

    def log(self):
        with open(os.path.join(self.k, "log")) as f:
            return f.read().splitlines()

    def kept(self, name):
        with open(os.path.join(self.k, name), "rb") as f:
            return f.read()

    def touch(self, name, text=""):
        write(os.path.join(self.k, name), text.encode())

    def test_a_dump_and_its_roles_load_into_a_throwaway_postgres_of_its_own_image(self):
        r = restore.restore_dumps([APP], self.root)
        self.assertEqual(r, [{"dump": APP, "ok": True, "image": "postgres:17-bookworm", "database": "app", "roles": True,
                              "grantors_dropped": 0, "tables": 3, "rows": 42, "seconds": r[0]["seconds"]}])
        ns, pod = json.loads(self.kept("apply-0.json")), json.loads(self.kept("apply-1.json"))
        kinds = {o["kind"]: o for o in ns["items"]}
        self.assertEqual(kinds["Namespace"]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
        self.assertEqual(kinds["NetworkPolicy"]["spec"], {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})
        spec, c = pod["spec"], pod["spec"]["containers"][0]
        self.assertEqual((pod["metadata"]["namespace"], c["image"]), ("hb-restore-drill", "postgres:17-bookworm"))
        self.assertEqual((spec["securityContext"]["runAsNonRoot"], spec["securityContext"]["seccompProfile"]),
                         (True, {"type": "RuntimeDefault"}))
        self.assertEqual(c["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                "capabilities": {"drop": ["ALL"]}})
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertTrue(all("emptyDir" in v for v in spec["volumes"]))
        self.assertIn("127.0.0.1", c["readinessProbe"]["exec"]["command"])
        self.assertEqual(self.kept("in-0"), b"-- roles\n")                   # roles first, then the dump
        self.assertEqual(self.kept("in-1"), b"-- the app dump\n")
        steps = [line.split()[0] + (" CREATE" if "CREATE DATABASE" in line else "") for line in self.log()]
        self.assertEqual(steps, ["get", "apply", "apply", "wait", "exec", "exec", "exec CREATE", "exec", "exec",
                                 "delete", "delete"])
        self.assertTrue(self.log()[-1].startswith("delete namespace hb-restore-drill"))
        self.assertIn("ON_ERROR_STOP=1", self.log()[4])

    def test_roles_load_without_who_granted_them(self):
        roles = (b'CREATE ROLE lm_app;\nGRANT lm_app TO lm_migrator WITH INHERIT TRUE GRANTED BY postgres;\n'
                 b'GRANT "a b" TO "c""d" WITH ADMIN OPTION GRANTED BY "post""gres x";\n'
                 b"COMMENT ON ROLE x IS 'GRANTED BY postgres;';\n-- not a grant, GRANTED BY postgres;\nGRANT x TO y;\n")
        write(self.root + restore.dumps_folder() + "/shop/postgres-0/postgres.globals.sql", roles)
        r = restore.restore_dumps([APP], self.root)
        self.assertEqual((r[0]["ok"], r[0]["grantors_dropped"]), (True, 2))
        self.assertEqual(self.kept("in-0"), b'CREATE ROLE lm_app;\nGRANT lm_app TO lm_migrator WITH INHERIT TRUE;\n'
                                            b'GRANT "a b" TO "c""d" WITH ADMIN OPTION;\n'
                                            b"COMMENT ON ROLE x IS 'GRANTED BY postgres;';\n-- not a grant, GRANTED BY postgres;\n"
                                            b"GRANT x TO y;\n")

    def test_one_that_doesnt_load_fails_alone_and_the_namespace_still_goes(self):
        self.touch("loadfail-app")
        r = restore.restore_dumps([APP, CRM], self.root)
        self.assertEqual((r[0]["ok"], r[1]["ok"]), (False, True))
        self.assertEqual(r[0]["error"], 'the dump didn\'t load: psql:<stdin>:12: ERROR:  relation "x" does not exist')
        self.assertTrue(self.log()[-1].startswith("delete namespace"))

    def test_a_dump_the_snapshot_doesnt_have_says_what_that_night_said(self):
        entries = dict(GOOD, **{CRM: {"image": "postgres:17", "name": "crm", "ok": False, "error": "exit 1: no such db"}})
        dump_tree(self.root, entries, {})
        os.unlink(self.root + restore.dumps_folder() + "/" + CRM)
        r = restore.restore_dumps([CRM], self.root)
        self.assertEqual(r[0]["error"], "not in the snapshot (that night's dump: exit 1: no such db)")
        self.assertNotIn("apply-1.json", os.listdir(self.k))                 # no pod for it

    def test_a_dump_that_brings_back_no_table_fails(self):
        self.touch("counts", "0 0\n")
        self.assertEqual(restore.restore_dumps([APP], self.root)[0]["error"], "it loaded, but no table came back")

    def test_a_postgres_that_never_gets_ready_says_why(self):
        self.touch("never-ready")
        self.touch("pod-reason", "ImagePullBackOff")
        self.assertEqual(restore.restore_dumps([APP], self.root)[0]["error"],
                         "the throwaway Postgres wasn't ready in 300 s (ImagePullBackOff)")

    def test_a_pod_pod_security_refuses_fails(self):
        self.touch("apply-fail")
        r = restore.restore_dumps([APP], self.root)
        self.assertIn("the drill's namespace couldn't be made", r[0]["error"])

    def test_a_namespace_of_that_name_that_isnt_hbs_is_left_alone(self):
        self.touch("ns", json.dumps({"metadata": {"name": "hb-restore-drill", "labels": {}}}))
        r = restore.restore_dumps([APP], self.root)
        self.assertIn("isn't hb's", r[0]["error"])
        self.assertFalse([line for line in self.log() if line.startswith(("delete", "apply"))])

    def test_an_earlier_drills_namespace_is_deleted_first(self):
        self.touch("ns", json.dumps({"metadata": {"labels": {"app.kubernetes.io/managed-by": "hb"}}}))
        self.assertTrue(restore.restore_dumps([APP], self.root)[0]["ok"])
        self.assertTrue(self.log()[1].startswith("delete namespace hb-restore-drill"))

    def test_a_namespace_that_stays_is_noted(self):
        self.touch("ns-stuck")
        r = restore.restore_dumps([APP], self.root)
        self.assertTrue(r[0]["ok"])
        self.assertIn("wasn't deleted", r[0]["cleanup"])
        self.assertIn("wasn't deleted", "; ".join(restore.problems({"dumps": r}, paths=False)))

    def test_without_roles_or_with_the_database_there_already(self):
        os.unlink(self.root + restore.dumps_folder() + "/shop/postgres-0/postgres.globals.sql")
        self.touch("db-there")
        r = restore.restore_dumps([APP], self.root)
        self.assertEqual((r[0]["ok"], r[0]["roles"]), (True, False))
        self.assertFalse([line for line in self.log() if "CREATE DATABASE" in line])
        self.assertEqual(self.kept("in-0"), b"-- the app dump\n")

    def test_a_snapshot_without_the_record_fails_every_dump(self):
        os.unlink(self.root + restore.dumps_folder() + "/hb-dump.json")
        r = restore.restore_dumps([APP, CRM], self.root)
        self.assertEqual({x["error"] for x in r}, {"the snapshot has no dump record (hb-dump.json)"})
        self.assertFalse(os.path.exists(os.path.join(self.k, "log")))

    def test_names_and_roles_files(self):
        self.assertIsNone(restore.dumps_problem([APP, "shop/postgres-0/postgres.sql", "a/b.c-0/d/x.y.sql"]))
        for bad in ("../etc/passwd", "/var/lib/hb/dumps/" + APP, "shop/postgres-0/postgres/../x.sql",
                    "shop/postgres-0/postgres.globals.sql", "Shop/p/c/x.sql", "shop/p", "x"):
            self.assertIsNotNone(restore.dumps_problem([bad]), bad)
        self.assertIsNotNone(restore.dumps_problem("shop/postgres-0/postgres/app.sql"))
        self.assertEqual(restore.roles_key(APP), "shop/postgres-0/postgres.globals.sql")
        self.assertEqual(restore.roles_key("shop/postgres-0/postgres.sql"), "shop/postgres-0/postgres.globals.sql")
        self.assertEqual(restore.verdict({"restore": {"drill_days": 92, "dumps": ["../x"]}})[0], 2)


@unittest.skipUnless(HAVE_RESTIC, "restic not installed")
class DrillTest(unittest.TestCase):
    def setUp(self):
        temp_state(self)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.tree = os.path.join(self.d, "tree")
        for i in range(30):
            write(os.path.join(self.tree, "home", f"f{i:02}.txt"), f"file {i}\n".encode() * (i + 1))
        write(os.path.join(self.tree, "etc", "hb.toml"), b"[backup]\n")
        write(os.path.join(self.tree, "state", "packages.txt"), b"restic\nwireguard-tools\n")
        write(os.path.join(self.tree, "big.bin"), os.urandom(3 * 10**6))
        write(os.path.join(self.tree, "empty"), b"")
        os.symlink("hb.toml", os.path.join(self.tree, "etc", "link"))
        pw = os.path.join(self.d, "pw")
        write(pw, b"test password\n")
        env = {"RESTIC_REPOSITORY": os.path.join(self.d, "repo"), "RESTIC_PASSWORD_FILE": pw,
               "RESTIC_CACHE_DIR": os.path.join(self.d, "cache")}
        for k, v in env.items():
            self.addCleanup(os.environ.pop, k, None)
            os.environ[k] = v
        subprocess.run(["restic", "init", "-q"], check=True, capture_output=True)
        subprocess.run(["restic", "backup", "-q", "--host", "box", "--tag", "hb", self.tree], check=True,
                       capture_output=True)
        self.addCleanup(setattr, restore.restic, "COMMAND", restore.restic.COMMAND)
        restore.restic.COMMAND = ["restic"]
        for name, value in (("DRILL_DIR", self.d), ("GET_DIR", self.d)):
            self.addCleanup(setattr, restore, name, getattr(restore, name))
            setattr(restore, name, value)
        notes = []
        self.addCleanup(setattr, restore.util, "notify", restore.util.notify)
        restore.util.notify = lambda *a: notes.append(a)
        self.notes = notes

    def cfg(self, **over):
        r = {"sample_files": 1000, "max_file_mb": 1, "must_have": [os.path.join(self.tree, "etc", "hb.toml"),
                                                                  os.path.join(self.tree, "state")],
             "drill_days": 92}
        r.update(over)
        return {"restore": r, "backup": {"repo": "/srv/backup"}}

    def test_without_a_backup_there_is_no_drill_to_ask_for(self):
        # 4 Dec: a new box without [backup] was told "no restore drill yet" every 15 minutes
        c = self.cfg()
        c["backup"]["repo"] = ""
        self.assertEqual(restore.verdict(c), (0, "ok: not configured (no backup to drill)"))
        self.assertEqual(restore.verdict(self.cfg()), (1, "warn: no restore drill yet (sudo hb restore drill)"))

    def test_everything_matches(self):
        r = restore.drill(self.cfg(), host="box")
        self.assertTrue(r["ok"], r)
        # 30 + hb.toml + packages.txt; big.bin is over max_file_mb, empty files aren't picked
        self.assertEqual((r["files_in_snapshot"], r["sampled"], r["matched"], r["changed"]), (32, 32, 32, 0))
        self.assertEqual(restore.verdict(self.cfg())[0], 0)
        self.assertFalse([n for n in os.listdir(self.d) if n.startswith("hb-drill-")], "temp folder left behind")

    def test_sample_is_bounded_and_must_have_always_in(self):
        r = restore.drill(self.cfg(sample_files=5), host="box", rng=random.Random(1))
        self.assertTrue(r["ok"], r)
        self.assertLessEqual(r["sampled"], 7)
        self.assertGreaterEqual(r["sampled"], 5)

    def test_silent_corruption_is_caught(self):
        # same size, same mtime, different bytes: only a byte comparison notices
        path = os.path.join(self.tree, "home", "f03.txt")
        st = os.stat(path)
        with open(path, "r+b") as f:
            f.write(b"F")
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        r = restore.drill(self.cfg(), host="box")
        self.assertFalse(r["ok"])
        self.assertEqual(r["mismatched"], [path])
        rc, line = restore.verdict(self.cfg())
        self.assertEqual(rc, 2)
        self.assertIn("1 restored files differ", line)

    def test_changed_files_are_counted_not_compared(self):
        write(os.path.join(self.tree, "home", "f04.txt"), b"edited after the backup\n")
        os.remove(os.path.join(self.tree, "home", "f05.txt"))
        r = restore.drill(self.cfg(), host="box")
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["matched"], r["changed"]), (30, 2))

    def test_missing_must_have_fails(self):
        r = restore.drill(self.cfg(must_have=[os.path.join(self.tree, "nowhere")]), host="box")
        self.assertFalse(r["ok"])
        self.assertEqual(r["missing"], [os.path.join(self.tree, "nowhere")])

    def test_no_snapshot_for_host_fails_cleanly(self):
        r = restore.drill(self.cfg(), host="other")
        self.assertFalse(r["ok"])
        self.assertIn("no snapshots yet", r["errors"][0])

    def dumps_in_the_backup(self):
        """hb dump's folder in the tree, backed up again; the drill then loads APP."""
        self.addCleanup(setattr, restore.util, "STATE", restore.util.STATE)
        restore.util.STATE = os.path.join(self.tree, "state")
        dump_tree("", GOOD, FILES)
        subprocess.run(["restic", "backup", "-q", "--host", "box", "--tag", "hb", self.tree], check=True,
                       capture_output=True)
        return fake_kubectl(self)

    def test_a_drill_loads_the_dumps_restore_dumps_names(self):
        k = self.dumps_in_the_backup()
        r = restore.drill(self.cfg(dumps=[APP]), host="box")
        self.assertTrue(r["ok"], r)
        self.assertEqual([(d["dump"], d["tables"], d["rows"]) for d in r["dumps"]], [(APP, 3, 42)])
        with open(os.path.join(k, "in-1"), "rb") as f:                  # what was loaded: the snapshot's copy
            self.assertEqual(f.read(), FILES[APP])
        rc, line = restore.verdict(self.cfg(dumps=[APP]))
        self.assertEqual(rc, 0, line)
        self.assertIn("1 of 1 dumps restored (3 tables, 42 rows)", line)
        self.assertEqual(restore.verdict(self.cfg(dumps=[APP, CRM]))[0], 1)   # one the last drill didn't do
        restore.drill(self.cfg(dumps=[APP]), host="box")
        with open(os.path.join(restore.util.state_dir("restore"), "drills.jsonl")) as f:
            self.assertEqual(len(f.read().splitlines()), 2)                 # every drill kept
        self.assertEqual(os.stat(os.path.join(restore.util.state_dir("restore"), "drills.jsonl")).st_mode & 0o077, 0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            restore.do_status(self.cfg(dumps=[APP]))
        self.assertIn(f"restored {APP}: 3 tables, 42 rows, into a throwaway postgres:17-bookworm with its roles", out.getvalue())
        self.assertFalse([n for n in os.listdir(self.d) if n.startswith("hb-drill-")])   # nothing restored stays

    def test_a_dump_that_doesnt_restore_fails_the_drill(self):
        k = self.dumps_in_the_backup()
        write(os.path.join(k, "loadfail-app"), b"")
        r = restore.drill(self.cfg(dumps=[APP]), host="box")
        self.assertFalse(r["ok"])
        self.assertEqual(restore.problems(r, paths=False), ["1 of 1 dumps didn't restore into a throwaway Postgres"])
        rc, line = restore.verdict(self.cfg(dumps=[APP]))
        self.assertEqual(rc, 2)
        self.assertEqual(restore.do_drill(self.cfg(dumps=[APP]), "box"), 1)
        self.assertEqual([n[:2] for n in self.notes], [("warn", "restore.drill")])

    def test_a_namespace_left_behind_fails_the_drill(self):
        k = self.dumps_in_the_backup()
        write(os.path.join(k, "ns-stuck"), b"")
        r = restore.drill(self.cfg(dumps=[APP]), host="box")
        self.assertTrue(r["dumps"][0]["ok"])
        self.assertFalse(r["ok"])                                          # restored data may still be there
        self.assertIn("wasn't deleted", "; ".join(restore.problems(r)))

    def test_do_drill_notifies_once_per_outcome(self):
        restore.do_drill(self.cfg(), "box")
        self.assertEqual([n[:2] for n in self.notes], [("info", "restore.drill")])

    def test_get_into_a_folder(self):
        os.remove(os.path.join(self.tree, "home", "f07.txt"))
        to = os.path.join(self.d, "out")
        self.assertEqual(restore.do_get([os.path.join(self.tree, "home", "f07.txt")], "latest", to, "box"), 0)
        with open(to + os.path.join(self.tree, "home", "f07.txt"), "rb") as f:
            self.assertEqual(f.read(), b"file 7\n" * 8)
        self.assertFalse(os.path.exists(to + os.path.join(self.tree, "home", "f08.txt")))

    def test_get_by_default_makes_a_new_private_folder(self):
        path = os.path.join(self.tree, "home", "f07.txt")
        made = []
        for _ in range(2):
            before = set(os.listdir(self.d))
            self.assertEqual(restore.do_get([path], "latest", None, "box"), 0)
            made += sorted(set(os.listdir(self.d)) - before)
        self.assertEqual(len(set(made)), 2)                    # never a name someone could take first
        for name in made:
            self.assertTrue(name.startswith("hb-restore-"), name)
            folder = os.path.join(self.d, name)
            self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
            self.assertTrue(os.path.exists(folder + path))

    def test_get_over_live_files_needs_a_yes(self):
        path = os.path.join(self.tree, "home", "f09.txt")
        write(path, b"newer\n")
        self.addCleanup(setattr, restore.util, "ask", restore.util.ask)
        restore.util.ask = lambda q: False
        self.assertEqual(restore.do_get([path], "latest", "/", "box"), 1)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"newer\n")


@unittest.skipUnless(HAVE_RESTIC, "restic not installed")
class DestinationTest(unittest.TestCase):
    """hb restore get --to DIR (docs review, 10 Dec): a folder with files asks first, and an unsafe
    one is refused. Run unprivileged: "root's" is the account running it."""
    setUp = DrillTest.setUp                            # its repository, not its tests

    def get(self, to, answer=None):
        """(exit, where the file would land, what was printed)"""
        path = os.path.join(self.tree, "home", "f07.txt")
        if answer is not None:
            self.addCleanup(setattr, restore.util, "ask", restore.util.ask)
            restore.util.ask = lambda q: answer
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = restore.do_get([path], "latest", to, "box")
        return rc, to + path, out.getvalue()

    def test_a_new_folder_under_a_sticky_shared_one_is_made_private(self):
        shared = os.path.join(self.d, "shared")
        os.mkdir(shared)
        os.chmod(shared, 0o1777)                       # as /var/tmp
        rc, got, _ = self.get(os.path.join(shared, "app-old"))
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(got))
        self.assertEqual(os.stat(os.path.join(shared, "app-old")).st_mode & 0o777, 0o700)

    def test_an_existing_empty_folder_is_used(self):
        to = os.path.join(self.d, "empty-out")
        os.mkdir(to, 0o700)
        self.assertEqual(self.get(to)[0], 0)

    def test_a_folder_with_files_asks_first(self):
        to = os.path.join(self.d, "busy")
        os.mkdir(to, 0o700)
        mine = os.path.join(to, "keep.txt")
        write(mine, b"mine\n")
        rc, got, out = self.get(to, answer=False)
        self.assertEqual(rc, 1)
        self.assertIn("already holds 1 entry", out)
        self.assertFalse(os.path.exists(got))
        rc, got, _ = self.get(to, answer=True)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(got))
        with open(mine, "rb") as f:
            self.assertEqual(f.read(), b"mine\n")

    def test_unsafe_destinations_are_refused(self):
        real = os.path.join(self.d, "real")
        os.mkdir(real, 0o700)
        link = os.path.join(self.d, "link")
        os.symlink(real, link)
        open_dir = os.path.join(self.d, "open")
        os.mkdir(open_dir)
        os.chmod(open_dir, 0o777)                       # the folder itself, writable by others
        loose_parent = os.path.join(self.d, "loose")
        os.mkdir(loose_parent)
        os.chmod(loose_parent, 0o777)                   # above it, writable by others, not sticky
        for to, why in ((link, "is a link"), (open_dir, "is writable by others (mode 777)"),
                        (os.path.join(loose_parent, "new"), "is writable by others (without the sticky bit)")):
            with self.subTest(to=to):
                rc, got, out = self.get(to)
                self.assertEqual(rc, 2)
                self.assertIn(why, out)
                self.assertFalse(os.path.exists(got))
        self.assertEqual(os.listdir(real), [])          # nothing went through the link

    def test_paths_that_aren_t_what_they_say_are_refused(self):
        real = os.path.join(self.d, "real")
        os.mkdir(real, 0o700)
        os.symlink(real, os.path.join(self.d, "via"))
        a_file = os.path.join(self.d, "a-file")
        write(a_file, b"x\n")
        for to, why in ((os.path.join(self.d, "via", "new"), "goes through a link"),
                        (os.path.join(real, "..", "real", "new"), 'without ".", ".." or "//"'),
                        (os.path.join(real, ".", "new"), 'without ".", ".." or "//"'),
                        (self.d + "//new", 'without ".", ".." or "//"'),
                        (a_file, "isn't a folder")):
            with self.subTest(to=to):
                rc, got, out = self.get(to)
                self.assertEqual(rc, 2, out)
                self.assertIn(why, out)
        self.assertEqual(os.listdir(real), [])

    def test_a_relative_path_is_taken_from_here(self):
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(self.d)
        rc, got, _ = self.get("rel-out")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(self.d, "rel-out") + os.path.join(self.tree, "home", "f07.txt")))

    def test_the_root_folder_by_another_name_is_a_restore_over_the_live_files_or_refused(self):
        rc, got, out = self.get("//", answer=False)          # slashes alone: the live files, with their question
        self.assertEqual(rc, 1)
        self.assertIn("over the live files", out)
        to_root = os.path.join(self.d, "to-root")
        os.symlink("/", to_root)
        for to, why in ((to_root, "is a link"), ("/bin/..", 'without ".", ".." or "//"')):
            with self.subTest(to=to):
                rc, got, out = self.get(to, answer=True)
                self.assertEqual(rc, 2, out)
                self.assertIn(why, out)
        bind = os.path.join(self.d, "bind-of-root")            # a bind mount of / is a folder like any other
        os.mkdir(bind, 0o700)
        self.addCleanup(setattr, restore, "is_root", restore.is_root)
        restore.is_root = lambda p: p == bind
        rc, got, out = self.get(bind, answer=True)
        self.assertEqual(rc, 2, out)
        self.assertIn("the root folder under another name", out)

    def test_one_restore_into_a_folder_at_a_time(self):
        to = os.path.join(self.d, "locked")
        os.mkdir(to, 0o700)
        write(os.path.join(to, "keep.txt"), b"mine\n")
        seen = []

        def held():
            fd = os.open(restore.get_lock(to).path, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
            finally:
                os.close(fd)
        run = restore.restic.run
        self.addCleanup(setattr, restore.restic, "run", run)
        restore.restic.run = lambda *a, **k: (seen.append(("restic", held())), run(*a, **k))[1]
        self.addCleanup(setattr, restore.util, "ask", restore.util.ask)
        restore.util.ask = lambda q: (seen.append(("ask", held())), True)[1]
        path = os.path.join(self.tree, "home", "f07.txt")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(restore.do_get([path], "latest", to, "box"), 0)
        self.assertEqual(seen, [("ask", True), ("restic", True)])
        self.assertFalse(held())                       # and let go after
        other = os.path.join(self.d, "other-name")     # the folder by another name: the same lock
        os.symlink(to, other)
        self.assertEqual(restore.get_lock(other).path, restore.get_lock(to).path)

    def test_without_a_terminal_the_question_is_a_no(self):
        code = (f"import sys; sys.path.insert(0, {os.path.join(REPO, 'lib')!r}); "
                "from hbkit import util; print(util.ask('restore into it anyway?'))")
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL, start_new_session=True)
        self.assertTrue(p.stdout.strip().endswith("False"), p.stdout + p.stderr)

    def test_a_folder_above_someone_else_owns_is_refused(self):
        parent = os.path.join(self.d, "theirs-above")
        os.mkdir(parent, 0o755)
        real = os.lstat

        def lstat(p, *a, **k):
            st = real(p, *a, **k)
            if p != parent:
                return st
            fields = list(st)
            fields[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(fields)
        self.addCleanup(setattr, restore.os, "lstat", real)
        restore.os.lstat = lstat
        rc, got, out = self.get(os.path.join(parent, "new"))
        self.assertEqual(rc, 2)
        self.assertIn(f"{parent} belongs to uid {os.geteuid() + 1}", out)
        self.assertFalse(os.path.exists(os.path.join(parent, "new")))

    def test_a_folder_someone_else_owns_is_refused(self):
        to = os.path.join(self.d, "theirs")
        os.mkdir(to, 0o700)
        real = os.lstat

        def lstat(p, *a, **k):                         # as if another account had made it
            st = real(p, *a, **k)
            if p != to:
                return st
            fields = list(st)
            fields[stat.ST_UID] = os.geteuid() + 1
            return os.stat_result(fields)
        self.addCleanup(setattr, restore.os, "lstat", real)
        restore.os.lstat = lstat
        rc, got, out = self.get(to)
        self.assertEqual(rc, 2)
        self.assertIn(f"belongs to uid {os.geteuid() + 1}", out)


class HelpersTest(unittest.TestCase):
    def test_mtime_ns(self):
        self.assertEqual(restore.mtime_ns("2026-11-01T21:37:41.82057292+01:00"), 1793565461820572920)
        self.assertEqual(restore.mtime_ns("2026-11-01T20:37:41Z"), 1793565461 * 10**9)
        with self.assertRaises(ValueError):
            restore.mtime_ns("yesterday")

    def test_verdict_overdue_and_missing(self):
        temp_state(self)
        cfg = {"restore": {"drill_days": 92}, "backup": {"repo": "/srv/backup"}}
        self.assertEqual(restore.verdict(cfg)[0], 1)
        restore.util.write_json(os.path.join(restore.util.state_dir("restore"), "drill.json"),
                                {"ts": int(time.time()) - 100 * 86400, "ok": True, "matched": 9})
        rc, line = restore.verdict(cfg)
        self.assertEqual(rc, 1)
        self.assertIn("100 days ago", line)
        self.assertEqual(restore.verdict(cfg, now=time.time() - 95 * 86400)[0], 0)


if __name__ == "__main__":
    unittest.main()
