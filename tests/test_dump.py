"""hb-dump: which containers get dumped, what a run leaves in /var/lib/hb/dumps, and the verdict."""
import contextlib
import copy
import fcntl
import io
import json
import os
import resource
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from tools import load_tool, temp_state  # noqa: E402
from hbkit import config  # noqa: E402

dump = load_tool("dump")

PG = ["sh", "-c", 'exec pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"']
EACH = ["list-dbs"]                                                 # the fake kubectl lists for it
PER_DB = ["sh", "-c", 'exec pg_dump -U "$POSTGRES_USER" -d "$1"', "sh"]
GLOBALS = ["sh", "-c", 'exec pg_dumpall -U "$POSTGRES_USER" --globals-only']

# kubectl: `get pods` prints {pods} (or fails when {fail_list} exists); `exec -n NS POD -c C -- ...`
# logs its arguments, then for files in {d} named after NS-POD: noisy- (its bytes of error output
# first), fail- (an error, exit 1), term- (SIGTERM to itself, as many times as it says), code-
# (that exit code, silently), empty- (nothing), big- (its bytes of output); otherwise it prints a
# dump naming where it ran and the command it was given. The command list-dbs prints the names
# in names-NS-POD (app and keycloak when there's none), fails for listfail-, is killed for
# listterm- like term-, sleeps for listslow-; a dump whose last argument is in faildb-NS-POD-NAME
# fails, and slow-NS-POD sleeps that many seconds instead of dumping.
KUBECTL = """#!/bin/sh
d={d}
case "$1" in
  get) [ -e "$d/fail-list" ] && {{ echo "The connection to the server was refused" >&2; exit 1; }}
       cat "$d/pods.json" ;;
  exec) echo "$*" >> "$d/exec.log"
        ns="$3" pod="$4" c="$6"; shift 7
        eval "last=\\${{$#}}"
        if [ "$1" = list-dbs ]; then
          [ -e "$d/listslow-$ns-$pod" ] && exec sleep "$(cat "$d/listslow-$ns-$pod")"
          [ -e "$d/listterm-$ns-$pod" ] && {{ n=$(cat "$d/listterm-$ns-$pod"); [ "$n" -gt 0 ] && {{ echo $((n - 1)) > "$d/listterm-$ns-$pod"; kill -TERM $$; }}; }}
          [ -e "$d/listfail-$ns-$pod" ] && {{ echo "psql: error: connection to server failed" >&2; exit 2; }}
          [ -e "$d/names-$ns-$pod" ] && {{ cat "$d/names-$ns-$pod"; exit 0; }}
          printf 'app\\nkeycloak\\n'; exit 0
        fi
        [ -e "$d/slow-$ns-$pod" ] && exec sleep "$(cat "$d/slow-$ns-$pod")"
        [ -e "$d/faildb-$ns-$pod-$last" ] && {{ echo "pg_dump: error: database $last does not exist" >&2; exit 1; }}
        [ -e "$d/noisy-$ns-$pod" ] && {{ head -c "$(cat "$d/noisy-$ns-$pod")" /dev/zero | tr '\\0' e; echo; }} >&2
        [ -e "$d/fail-$ns-$pod" ] && {{ echo "pg_dump: warning: something"; echo "pg_dump: error: connection failed" >&2; exit 1; }}
        [ -e "$d/term-$ns-$pod" ] && {{ n=$(cat "$d/term-$ns-$pod"); [ "$n" -gt 0 ] && {{ echo $((n - 1)) > "$d/term-$ns-$pod"; kill -TERM $$; }}; }}
        [ -e "$d/broke-$ns-$pod" ] && {{ n=$(cat "$d/broke-$ns-$pod"); [ "$n" -gt 0 ] && {{ echo $((n - 1)) > "$d/broke-$ns-$pod"; echo "partial"; echo "error: error reading from error stream: read message: websocket: close 1006 (abnormal closure): unexpected EOF" >&2; exit 1; }}; }}
        [ -e "$d/code-$ns-$pod" ] && exit "$(cat "$d/code-$ns-$pod")"
        [ -e "$d/empty-$ns-$pod" ] && exit 0
        [ -e "$d/big-$ns-$pod" ] && {{ head -c "$(cat "$d/big-$ns-$pod")" /dev/zero; exit 0; }}
        echo "-- dump of $ns/$pod/$c: $*" ;;
esac
"""


def pod(ns, name, *containers, phase="Running", deleting=False, init=()):
    """A pod's JSON; init: (name, image, restartPolicy or None) for its init containers."""
    meta = {"namespace": ns, "name": name}
    if deleting:
        meta["deletionTimestamp"] = "2026-11-09T04:00:00Z"
    spec = {"containers": [{"name": c, "image": i} for c, i in containers]}
    if init:
        spec["initContainers"] = [{"name": c, "image": i, **({"restartPolicy": r} if r else {})} for c, i, r in init]
    return {"metadata": meta, "status": {"phase": phase}, "spec": spec}


PODS = [
    pod("shop", "postgres-0", ("postgres", "postgres:16-alpine")),
    pod("team-a", "postgresql-0", ("postgresql", "docker.io/bitnami/postgresql:17.2.0@sha256:abc")),
    pod("team-b", "postgresql-0", ("postgresql", "docker.io/bitnami/postgresql:17")),          # another node
    pod("team-new", "postgresql-0", ("postgresql", "bitnami/postgresql:17"), phase="Pending"),
    pod("team-gone", "postgresql-0", ("postgresql", "bitnami/postgresql:17"), deleting=True),
    pod("jobs", "migrate-x1", ("postgresql", "bitnami/postgresql:17"), phase="Succeeded"),
    pod("mon", "exporter", ("exporter", "prometheuscommunity/postgres-exporter:v0.15")),
    pod("web", "app", ("app", "localhost:32000/app:3")),
]
SHOP, TEAM_A, TEAM_B = "shop/postgres-0/postgres.sql", "team-a/postgresql-0/postgresql.sql", "team-b/postgresql-0/postgresql.sql"


class DumpTest(unittest.TestCase):
    def setUp(self):
        self.state = temp_state(self)
        self.addCleanup(shutil.rmtree, self.state, True)
        d = self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(f"{d}/kubectl", "w") as f:
            f.write(KUBECTL.format(d=d))
        os.chmod(f"{d}/kubectl", 0o755)
        self.addCleanup(setattr, dump, "KUBECTL", dump.KUBECTL)
        dump.KUBECTL = [f"{d}/kubectl"]
        # the cluster alone: no engine to ask, and no server on the box
        os.makedirs(os.path.join(d, "proc"))                               # no process
        for name, value in (("ENGINES", {}), ("PROC", os.path.join(d, "proc"))):
            self.addCleanup(setattr, dump, name, getattr(dump, name))
            setattr(dump, name, value)
        self.pods(PODS)

    def pods(self, items):
        with open(f"{self.d}/pods.json", "w") as f:
            json.dump({"items": items}, f)

    def cfg(self, dumps=None, paths=("/etc", "/var/lib/hb"), max_mb=None):
        c = copy.deepcopy(config.DEFAULTS)
        c["backup"]["dumps"] = [{"images": ["postgres", "postgresql"], "command": PG}] if dumps is None else dumps
        c["backup"]["paths"] = [p.replace("/var/lib/hb", self.state) for p in paths]
        c["backup"]["repo"] = "/srv/restic"                              # hb's backup takes them off the box
        if max_mb is not None:
            c["backup"]["dumps_max_mb"] = max_mb
        return c

    def run_dumps(self, cfg=None):
        return dump.dump_all((cfg or self.cfg())["backup"])

    def files(self):
        root = dump.folder()
        return sorted(os.path.relpath(os.path.join(a, f), root) for a, _, fs in os.walk(root) for f in fs)

    def read(self, rel):
        with open(os.path.join(dump.folder(), rel)) as f:
            return f.read()

    def touch(self, name, text=""):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def execs(self):
        try:
            with open(f"{self.d}/exec.log") as f:
                return len(f.readlines())
        except FileNotFoundError:
            return 0

    # --- rules -------------------------------------------------------------------------------

    def test_image_names(self):
        for image, name in (("postgres", "postgres"), ("postgres:16-alpine", "postgres"),
                            ("docker.io/library/postgres:17@sha256:ab", "postgres"),
                            ("localhost:32000/postgres:16", "postgres"), ("localhost:32000/postgres", "postgres"),
                            ("quay.io/x/postgres-exporter:v1", "postgres-exporter")):
            self.assertEqual(dump.image_name(image), name, image)

    def test_rules_are_checked(self):
        ok = {"images": ["postgres"], "command": PG}
        self.assertIsNone(dump.rules_problem([]))
        self.assertIsNone(dump.rules_problem([ok, {"images": ["mariadb"], "command": ["x"], "suffix": ".sql.gz"}]))
        for bad, word in (({"images": "postgres", "command": PG}, "images must be a list"),
                          ({"images": [], "command": PG}, "images must be a list"),
                          ({"images": ["bitnami/postgresql"], "command": PG}, "own name only"),
                          ({"images": ["postgres:16"], "command": PG}, "own name only"),
                          ({"images": ["mysql"], "command": "mysqldump"}, "command must be"),
                          ({"images": ["mysql"], "command": []}, "command must be"),
                          ({"images": ["mysql"], "command": ["x"], "suffix": "/../x"}, "suffix"),
                          ({"images": ["mysql"], "command": ["x"], "user": "root"}, "unknown keys user"),
                          ("postgres", "must be a table")):
            self.assertIn(word, dump.rules_problem([bad]) or "", bad)
        self.assertIn("already in rule 1", dump.rules_problem([ok, {"images": ["postgres"], "command": ["y"]}]))
        self.assertIn("must be a list", dump.rules_problem({"images": ["postgres"]}))

    def test_the_size_limit_is_checked(self):
        self.assertIsNone(dump.settings_problem(self.cfg()["backup"]))
        for bad in (0, -1, True, "10", 1.5):
            rc, line = dump.verdict(self.cfg(max_mb=bad))
            self.assertEqual((rc, line), (2, "fail: backup.dumps_max_mb must be a whole number of MB above 0"), bad)

    # --- what gets dumped ------------------------------------------------------------------------

    def test_running_pods_of_the_images_on_any_node(self):
        found = dump.targets(dump.k8s_places({"items": PODS}), self.cfg()["backup"]["dumps"])
        self.assertEqual([(t["key"], t["why"]) for t in found], [
            (SHOP, None),
            (TEAM_A, None),
            (TEAM_B, None),
            ("team-new/postgresql-0/postgresql.sql", "pod Pending"),       # should be running: owed a dump
        ])                                                                 # deleting, finished, exporter, app: not
        self.assertEqual(found[0]["command"], PG)

    def test_a_run_writes_each_dump_and_a_record(self):
        rec = self.run_dumps()
        self.assertEqual(self.files(), ["hb-dump.json", SHOP, TEAM_A, TEAM_B])
        self.assertEqual(self.read(TEAM_A), f"-- dump of team-a/postgresql-0/postgresql: {' '.join(PG)}\n")
        with open(f"{self.d}/exec.log") as f:
            first = f.readline().split()
        self.assertEqual(first[:7], ["exec", "-n", "shop", "postgres-0", "-c", "postgres", "--"])
        d = rec["dumps"]
        self.assertTrue(d[TEAM_B]["ok"])
        self.assertEqual(d["team-new/postgresql-0/postgresql.sql"]["error"], "pod Pending")
        self.assertIsNone(d["team-new/postgresql-0/postgresql.sql"]["last_ok"])
        self.assertEqual(json.loads(self.read("hb-dump.json")), rec)     # the snapshot says what it has
        for rel in ("", "shop", "shop/postgres-0", SHOP):                 # root's only
            mode = stat.S_IMODE(os.stat(os.path.join(dump.folder(), rel)).st_mode)
            self.assertEqual(mode & 0o077, 0, rel)

    def test_a_failed_dump_leaves_no_file_and_says_why(self):
        self.touch("fail-team-a-postgresql-0")
        self.touch("empty-shop-postgres-0")
        rec = self.run_dumps()
        self.assertEqual(rec["dumps"][TEAM_A]["error"], "exit 1: pg_dump: error: connection failed")
        self.assertEqual(rec["dumps"][SHOP]["error"], "it wrote nothing")
        self.assertEqual(self.files(), ["hb-dump.json", TEAM_B])        # no .partial either

    def test_a_dump_killed_by_a_signal_hb_didnt_send_runs_once_more(self):
        # snap's scope for kubectl ends when root's user manager stops (a sudo or root's cron job ended)
        self.pods(PODS[:3])
        self.touch("term-shop-postgres-0", "1")
        self.touch("term-team-a-postgresql-0", "2")
        self.touch("code-team-b-postgresql-0", "3")
        d = self.run_dumps()["dumps"]
        self.assertEqual((d[SHOP]["ok"], d[SHOP]["retried"]), (True, "killed by SIGTERM"))
        self.assertEqual(d[TEAM_A]["error"], "killed by SIGTERM (twice)")
        self.assertEqual(d[TEAM_B]["error"], "exit 3")                   # no stray colon without a message
        self.assertNotIn("retried", d[TEAM_B])                            # an exit code isn't retried
        self.assertEqual(self.files(), ["hb-dump.json", SHOP])
        self.assertEqual(self.execs(), 2 + 2 + 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dump.do_status(self.cfg())
        self.assertIn("(run twice: the first killed by SIGTERM)", out.getvalue())

    def test_a_dump_whose_kubectl_stream_broke_runs_once_more(self):
        # a 2-CPU box's backup starved the API server: it missed a lease and restarted mid-dump
        self.addCleanup(setattr, dump, "STREAM_WAIT", dump.STREAM_WAIT)
        dump.STREAM_WAIT = 0
        self.pods(PODS[:3])
        self.touch("broke-shop-postgres-0", "1")
        self.touch("broke-team-a-postgresql-0", "2")
        self.touch("fail-team-b-postgresql-0")                              # pg_dump's own error: not retried
        d = self.run_dumps()["dumps"]
        self.assertEqual((d[SHOP]["ok"], d[SHOP]["retried"]), (True, "lost its kubectl stream"))
        self.assertEqual(d[TEAM_A]["error"], "exit 1 (twice; the first lost its kubectl stream): error: error reading "
                                             "from error stream: read message: websocket: close 1006 (abnormal "
                                             "closure): unexpected EOF")
        self.assertNotIn("retried", d[TEAM_B])
        self.assertEqual(self.files(), ["hb-dump.json", SHOP])                # the first try's partial output: gone
        self.assertEqual(self.execs(), 2 + 2 + 1)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dump.do_status(self.cfg())
        self.assertIn("(run twice: the first lost its kubectl stream)", out.getvalue())

    def test_the_folder_holds_only_the_last_run(self):
        self.run_dumps()
        stale = os.path.join(dump.folder() + ".new", "left-over")      # an interrupted run's folder
        os.makedirs(os.path.dirname(stale))
        open(stale, "w").close()
        self.pods([PODS[0]])
        self.run_dumps()
        self.assertEqual(self.files(), ["hb-dump.json", SHOP])
        self.assertFalse(os.path.exists(dump.folder() + ".new"))
        self.assertFalse(os.path.exists(dump.folder() + ".old"))

    def test_two_matching_containers_in_one_pod_get_their_own_files(self):
        self.pods([pod("db", "pair-0", ("main", "postgres:16"), ("replica", "postgres:16"), ("side", "busybox"))])
        self.run_dumps()
        self.assertEqual(self.files(), ["db/pair-0/main.sql", "db/pair-0/replica.sql", "hb-dump.json"])

    def test_names_that_look_alike_never_share_a_file(self):
        # pod db with containers a and b, and pod db.a with a: once all "review/db.a.sql"
        self.pods([pod("review", "db", ("a", "postgres:16"), ("b", "postgres:16")),
                   pod("review", "db.a", ("a", "postgres:16"))])
        rec = self.run_dumps()
        self.assertEqual(self.files(), ["hb-dump.json", "review/db.a/a.sql", "review/db/a.sql", "review/db/b.sql"])
        self.assertEqual(len(rec["dumps"]), 3)
        self.assertEqual(self.read("review/db.a/a.sql"), f"-- dump of review/db.a/a: {' '.join(PG)}\n")
        self.assertEqual(self.read("review/db/a.sql"), f"-- dump of review/db/a: {' '.join(PG)}\n")
        self.assertRegex(dump.verdict(self.cfg())[1], r"^ok: 3 dumps made")

    def test_a_pod_listed_twice_is_dumped_once(self):
        self.pods([PODS[0], PODS[0]])
        rec = self.run_dumps()
        self.assertEqual(self.files(), ["hb-dump.json", SHOP])
        self.assertEqual(self.execs(), 1)
        self.assertEqual(len(rec["dumps"]), 1)          # one key: the second one never replaced the first
        self.assertTrue(rec["dumps"][SHOP]["ok"])
        found = dump.targets(dump.k8s_places({"items": [PODS[0], PODS[0]]}), self.cfg()["backup"]["dumps"])
        self.assertEqual([t["key"] for t in found], [SHOP])

    def test_a_name_unfit_for_a_file_is_never_used(self):
        self.pods([pod("ok", "../../etc", ("postgres", "postgres:16")), pod("Bad_NS", "db-0", ("postgres", "postgres:16")),
                   pod("ok", "db-0", ("pg.main", "postgres:16"))])           # container names have no dots
        rec = self.run_dumps()
        self.assertEqual(self.files(), ["hb-dump.json"])
        self.assertEqual({d["error"] for d in rec["dumps"].values()}, {"a name hb won't use in a file name"})
        self.assertEqual(len(rec["dumps"]), 3)
        self.assertEqual(self.execs(), 0)

    def test_when_pods_cant_be_listed_what_was_there_is_still_owed(self):
        first = self.run_dumps()
        self.touch("fail-list")
        rec = self.run_dumps()
        self.assertEqual(rec["error"], "kubectl get pods: The connection to the server was refused")
        self.assertEqual(self.files(), ["hb-dump.json"])
        d = rec["dumps"][TEAM_B]
        self.assertEqual((d["ok"], d["last_ok"]), (False, first["ts"]))

    # --- every database in a container (each) ----------------------------------------------------

    def each_cfg(self, **kw):
        return self.cfg(dumps=[{"images": ["postgres", "postgresql"], "each": EACH, "command": PER_DB},
                               {"images": ["postgres", "postgresql"], "command": GLOBALS, "suffix": ".globals.sql"}],
                        **kw)

    def test_each_dumps_every_database_it_lists_and_the_roles_beside_them(self):
        self.pods(PODS[:2])
        self.touch("names-team-a-postgresql-0", "orders\nkeycloak\n\npostgres\nkeycloak\n")   # a blank line, one twice
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(self.files(), [
            "hb-dump.json", "shop/postgres-0/postgres.globals.sql",
            "shop/postgres-0/postgres/app.sql", "shop/postgres-0/postgres/keycloak.sql",
            "team-a/postgresql-0/postgresql.globals.sql", "team-a/postgresql-0/postgresql/keycloak.sql",
            "team-a/postgresql-0/postgresql/orders.sql", "team-a/postgresql-0/postgresql/postgres.sql"])
        # the name is the command's last argument, the listing ran first, once per container
        self.assertEqual(self.read("team-a/postgresql-0/postgresql/keycloak.sql"),
                         f"-- dump of team-a/postgresql-0/postgresql: {' '.join(PER_DB)} keycloak\n")
        self.assertEqual(self.execs(), 2 * (1 + 1) + 2 + 3)              # two lists and globals, 5 databases
        d = rec["dumps"]["team-a/postgresql-0/postgresql/orders.sql"]
        self.assertEqual((d["ok"], d["name"], d["list"]), (True, "orders", "team-a/postgresql-0/postgresql/*.sql"))
        self.assertNotIn("team-a/postgresql-0/postgresql/*.sql", rec["dumps"])     # a list that worked has no entry
        for rel in ("shop/postgres-0/postgres", "shop/postgres-0/postgres/app.sql"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(dump.folder(), rel)).st_mode) & 0o077, 0, rel)
        self.assertEqual(dump.verdict(self.each_cfg()), (0, "ok: 7 dumps made 0 h ago, 0.0 MB"))

    def test_a_database_added_later_is_found_and_a_dropped_one_goes(self):
        self.pods(PODS[:1])
        self.run_dumps(self.each_cfg())
        self.touch("names-shop-postgres-0", "keycloak\nreports\n")
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual([k for k in self.files() if "/postgres/" in k],
                         ["shop/postgres-0/postgres/keycloak.sql", "shop/postgres-0/postgres/reports.sql"])
        self.assertNotIn("shop/postgres-0/postgres/app.sql", rec["dumps"])

    def test_when_a_list_fails_the_databases_it_had_are_still_owed(self):
        self.pods(PODS[:1])
        first = self.run_dumps(self.each_cfg())
        self.touch("listfail-shop-postgres-0")
        rec = self.run_dumps(self.each_cfg())
        for name in ("app", "keycloak"):
            d = rec["dumps"][f"shop/postgres-0/postgres/{name}.sql"]
            self.assertEqual((d["ok"], d["last_ok"], d["name"]), (False, first["ts"], name))
            self.assertEqual(d["error"], "its databases couldn't be listed: exit 2: psql: error: connection to server failed")
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres.globals.sql"]["ok"])
        self.aged(30)
        rec = self.run_dumps(self.each_cfg())                              # still owed after two failed lists
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["last_ok"], first["ts"] - 30 * 3600)
        self.aged(25)
        self.assertEqual(dump.verdict(self.each_cfg())[0], 2)              # 55 h without one: fail

    def test_a_list_that_never_worked_is_owed_itself(self):
        self.pods(PODS[:1])
        self.touch("listfail-shop-postgres-0")
        rec = self.run_dumps(self.each_cfg())
        d = rec["dumps"]["shop/postgres-0/postgres/*.sql"]
        self.assertFalse(d["ok"])
        self.assertNotIn("name", d)
        self.aged(51)
        self.run_dumps(self.each_cfg())
        self.assertEqual(dump.verdict(self.each_cfg())[0], 2)
        os.unlink(os.path.join(self.d, "listfail-shop-postgres-0"))        # it lists again: its databases count
        rec = self.run_dumps(self.each_cfg())
        self.assertNotIn("shop/postgres-0/postgres/*.sql", rec["dumps"])
        self.assertEqual(dump.verdict(self.each_cfg())[0], 0)

    def test_a_pod_not_running_owes_the_databases_it_had(self):
        self.pods(PODS[:1])
        self.run_dumps(self.each_cfg())
        self.pods([pod("shop", "postgres-0", ("postgres", "postgres:16-alpine"), phase="Pending")])
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["error"], "pod Pending")
        self.assertEqual(self.execs(), 1 + 1 + 2)                          # nothing ran in the pending pod

    def test_one_database_failing_leaves_the_others(self):
        self.pods(PODS[:1])
        self.touch("faildb-shop-postgres-0-keycloak")
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["error"],
                         "exit 1: pg_dump: error: database keycloak does not exist")
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["ok"])
        self.assertEqual(dump.verdict(self.each_cfg())[1], "warn: 1 of 3 dumps failed (sudo hb dump status)")

    def test_a_listed_name_unfit_for_a_file_or_an_argument_is_never_used(self):
        self.pods(PODS[:1])
        bad = ["../../etc/passwd", "-c", "--file=/tmp/x", ".hidden", "host=evil dbname=x", "a b", "x/y", "x" * 129,
               "café", "tab\there"]
        self.touch("names-shop-postgres-0", "\n".join(["ok_db-1.v2", *bad, "x" * 128]) + "\n")
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual([k for k in self.files() if "/postgres/" in k],
                         ["shop/postgres-0/postgres/ok_db-1.v2.sql", f"shop/postgres-0/postgres/{'x' * 128}.sql"])
        refused = {k: d for k, d in rec["dumps"].items() if not d["ok"]}
        self.assertEqual(len(refused), len(bad))
        self.assertEqual({d["error"] for d in refused.values()}, {"a database name hb won't use in a file name"})
        self.assertTrue(all(k.startswith("shop/postgres-0/postgres/?") and k.isprintable() for k in refused))
        self.assertIn("shop/postgres-0/postgres/?tab\\x09here.sql", refused)
        self.assertEqual(self.execs(), 1 + 1 + 2)                          # list, globals, the two good ones

    def test_a_list_is_bounded(self):
        self.pods(PODS[:1])
        self.touch("names-shop-postgres-0", "a" * 100 + "\n" + "b" * (dump.LIST_MAX))
        self.assertEqual(self.run_dumps(self.each_cfg())["dumps"]["shop/postgres-0/postgres/*.sql"]["error"],
                         "its databases couldn't be listed: its list is over 64 KB")
        self.touch("names-shop-postgres-0", "".join(f"db{i}\n" for i in range(dump.NAMES_MAX + 1)))
        self.assertEqual(self.run_dumps(self.each_cfg())["dumps"]["shop/postgres-0/postgres/*.sql"]["error"],
                         "its databases couldn't be listed: it listed 201 databases, over 200")
        self.touch("names-shop-postgres-0", "\n\n")
        self.assertEqual(self.run_dumps(self.each_cfg())["dumps"]["shop/postgres-0/postgres/*.sql"]["error"],
                         "its databases couldn't be listed: it listed no databases")
        self.assertFalse([f for f in os.listdir(dump.folder()) if f.startswith(".list")])   # no scratch left

    def test_a_list_killed_by_a_signal_hb_didnt_send_runs_once_more(self):
        self.pods(PODS[:1])
        self.touch("listterm-shop-postgres-0", "1")
        rec = self.run_dumps(self.each_cfg())
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["ok"])
        self.touch("listterm-shop-postgres-0", "2")
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["error"],
                         "its databases couldn't be listed: killed by SIGTERM (twice)")

    def test_a_run_and_a_list_have_a_time_limit(self):
        self.pods(PODS[:3])
        self.touch("slow-shop-postgres-0", "5")                            # hangs: the run's 2 s cut it short
        with mock.patch.object(dump, "RUN_SECONDS", 2):
            t0 = time.monotonic()
            d = self.run_dumps()["dumps"]
        self.assertLess(time.monotonic() - t0, 4.5)
        self.assertEqual(d[SHOP]["error"], "timed out after 2 s")
        for key in (TEAM_A, TEAM_B):                                       # what was left wasn't run
            self.assertEqual(d[key]["error"], "not run: this run had used up its 0.000555556 h")
        self.assertEqual(self.execs(), 1)
        os.unlink(os.path.join(self.d, "slow-shop-postgres-0"))
        self.touch("listslow-team-a-postgresql-0", "5")                    # a list has LIST_TIMEOUT
        with mock.patch.object(dump, "LIST_TIMEOUT", 1):
            d = self.run_dumps(self.each_cfg())["dumps"]
        self.assertEqual(d["team-a/postgresql-0/postgresql/*.sql"]["error"],
                         "its databases couldn't be listed: timed out after 1 s")
        self.assertTrue(d["team-b/postgresql-0/postgresql/app.sql"]["ok"])
        n = self.execs()
        with mock.patch.object(dump, "RUN_SECONDS", 0):                    # no time left: no list is run
            d = self.run_dumps(self.each_cfg())["dumps"]
        self.assertEqual(d["shop/postgres-0/postgres/app.sql"]["error"], "not run: this run had used up its 0 h")
        self.assertEqual(self.execs(), n)

    def test_list_shows_each_containers_databases(self):
        self.pods(PODS[:1] + [pod("cache", "redis-0", ("redis", "redis:7-alpine"))])
        self.touch("names-shop-postgres-0", "app\n../x\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(dump.do_list(self.each_cfg()), 0)
        text = out.getvalue()
        self.assertIn("shop/postgres-0/postgres/*.sql", text)
        self.assertIn(": 2 databases\n  shop/postgres-0/postgres/app.sql\n", text)
        self.assertIn("shop/postgres-0/postgres/?../x.sql  NOT DUMPED: a database name hb won't use", text)
        self.assertIn("cache/redis-0/redis (redis:7-alpine)", text)
        self.assertIn("NO RULE", text)
        self.assertTrue(text.endswith("2 dumps to make into " + dump.folder() + "\n"), text)   # app and the roles
        self.assertFalse(os.path.exists(dump.folder()))                     # it dumped nothing
        self.assertFalse([f for f in os.listdir(dump.util.STATE) if f.startswith(".hb-dump-list")])

    # --- database containers no rule dumps --------------------------------------------------------

    def test_a_database_container_no_rule_dumps_is_noted_until_one_does_or_it_is_ignored(self):
        self.pods(PODS[:1] + [pod("cache", "redis-0", ("redis", "redis:7-alpine")),
                              pod("shop2", "db-0", ("db", "docker.io/library/mariadb:11")),
                              pod("mon", "exporter", ("exporter", "prometheuscommunity/postgres-exporter:v0.15")),
                              pod("jobs", "seed", ("db", "mariadb:11"), phase="Succeeded")])
        rec = self.run_dumps()
        self.assertEqual(rec["inventory"], [["cache/redis-0/redis", "redis:7-alpine"], ["shop/postgres-0/postgres", "postgres:16-alpine"],
                                            ["shop2/db-0/db", "docker.io/library/mariadb:11"]])
        self.assertEqual(dump.verdict(self.cfg()), (1, "warn: 2 database containers no rule dumps, "
                                                       "cache/redis-0/redis (redis:7-alpine) and more (sudo hb dump list)"))
        cfg = self.cfg()
        cfg["backup"]["dumps_ignore"] = ["redis"]                          # counts at once, before the next run
        self.assertEqual(dump.verdict(cfg)[1], "warn: 1 database container no rule dumps, "
                                               "shop2/db-0/db (docker.io/library/mariadb:11) (sudo hb dump list)")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dump.do_list(cfg)
        self.assertNotIn("redis", out.getvalue())
        self.assertIn("shop2/db-0/db (docker.io/library/mariadb:11)", out.getvalue())
        cfg["backup"]["dumps"].append({"images": ["mariadb"], "command": ["mariadb-dump", "--all-databases"]})
        self.assertEqual(dump.verdict(cfg)[0], 0)
        self.run_dumps(cfg)
        self.assertEqual(dump.verdict(cfg)[0], 0)
        cfg["backup"]["dumps_ignore"] = []                                 # taken out again: counts at once too
        self.assertEqual(dump.verdict(cfg)[1], "warn: 1 database container no rule dumps, "
                                               "cache/redis-0/redis (redis:7-alpine) (sudo hb dump list)")
        cfg["backup"]["dumps_ignore"] = ["redis"]
        cfg["backup"]["dumps"].pop()                                       # a rule taken out
        self.assertIn("shop2/db-0/db", dump.verdict(cfg)[1])

    def test_a_rule_taken_out_is_noted_for_images_hb_doesnt_know(self):
        self.pods([pod("shop", "db-0", ("db", "localhost:32000/shop-db:3")), PODS[0]])
        cfg = self.cfg(dumps=[{"images": ["shop-db"], "command": ["dump-it"]}, {"images": ["postgres"], "command": PG}])
        self.assertEqual(self.run_dumps(cfg)["inventory"], [["shop/db-0/db", "localhost:32000/shop-db:3"],
                                                            ["shop/postgres-0/postgres", "postgres:16-alpine"]])
        cfg["backup"]["dumps"] = cfg["backup"]["dumps"][1:]
        warn = (1, "warn: 1 database container no rule dumps, shop/db-0/db (localhost:32000/shop-db:3) (sudo hb dump list)")
        self.assertEqual(dump.verdict(cfg), warn)
        rec = self.run_dumps(cfg)                                          # and after the next run, postgres dumped well
        self.assertTrue(rec["dumps"][SHOP]["ok"])
        self.assertEqual(dump.verdict(cfg), warn)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dump.do_list(cfg)
        self.assertIn("shop/db-0/db (localhost:32000/shop-db:3)", out.getvalue())
        cfg["backup"]["dumps_ignore"] = ["shop-db"]                        # meant: no dump for it
        self.assertEqual(dump.verdict(cfg)[0], 0)
        cfg["backup"]["dumps_ignore"] = []
        self.touch("fail-list")                                            # pods unknown: shop-db stays known
        self.assertIn("shop-db", self.run_dumps(cfg)["known"])
        os.unlink(os.path.join(self.d, "fail-list"))
        self.pods([PODS[0]])                                               # gone: nothing left to note
        rec = self.run_dumps(cfg)
        self.assertEqual(dump.verdict(cfg)[0], 0)
        self.assertNotIn("shop-db", rec["known"])                          # and no longer kept

    def test_known_images_never_pile_up(self):
        self.pods([PODS[0]])
        cfg = self.cfg()
        for name in ("old-a", "old-b", "old-c"):                           # ignore lists that come and go
            cfg["backup"]["dumps_ignore"] = [name]
            self.run_dumps(cfg)
        self.assertEqual(dump.read_record()["known"], ["old-c"])
        cfg["backup"]["dumps_ignore"] = []
        self.assertEqual(self.run_dumps(cfg)["known"], [])
        # nor while the pods can't be listed: the last good run's known stays, nothing is added
        self.pods([pod("shop", "db-0", ("db", "localhost:32000/shop-db:3")), PODS[0]])
        cfg["backup"]["dumps_ignore"] = ["shop-db"]
        self.run_dumps(cfg)
        self.touch("fail-list")
        for name in ("old-a", "old-b", "old-c"):
            cfg["backup"]["dumps_ignore"] = [name]
            self.assertEqual(self.run_dumps(cfg)["known"], ["shop-db"])

    def test_an_image_the_last_full_look_knew_stays_known_through_an_outage(self):
        cfg = self.cfg()
        cfg["backup"]["dumps_ignore"] = ["shop-custom"]                    # named, nothing from it runs yet
        self.run_dumps(cfg)
        cfg["backup"]["dumps_ignore"] = []                                 # taken out while the pods can't be listed,
        self.touch("fail-list")                                            # and deployed then
        self.pods([pod("shop", "db-0", ("db", "localhost:32000/shop-custom:1")), PODS[0]])
        self.assertIn("shop-custom", self.run_dumps(cfg)["known"])
        self.assertIn("shop-custom", self.run_dumps(cfg)["known"])          # however long it lasts
        os.unlink(os.path.join(self.d, "fail-list"))
        self.run_dumps(cfg)
        self.assertIn("shop/db-0/db (localhost:32000/shop-custom:1)", dump.verdict(cfg)[1])

    def test_an_image_only_the_ignore_list_named_is_noted_once_taken_out(self):
        self.pods([pod("shop", "db-0", ("db", "localhost:32000/shop-db:3")), PODS[0]])
        cfg = self.cfg()
        cfg["backup"]["dumps_ignore"] = ["shop-db"]                        # never in a rule: known by the ignore list
        self.run_dumps(cfg)
        self.assertEqual(dump.verdict(cfg)[0], 0)
        cfg["backup"]["dumps_ignore"] = []
        self.assertIn("shop/db-0/db (localhost:32000/shop-db:3)", dump.verdict(cfg)[1])
        self.run_dumps(cfg)                                                # and after the next run
        self.assertIn("shop/db-0/db (localhost:32000/shop-db:3)", dump.verdict(cfg)[1])

    def test_the_inventory_of_a_record_from_before_it(self):
        self.pods(PODS[:1])
        self.run_dumps()
        path = os.path.join(dump.folder(), "hb-dump.json")
        with open(path) as f:
            rec = json.load(f)
        del rec["inventory"]
        rec["unruled"] = [["cache/redis-0/redis", "redis:7"]]             # what that run found uncovered
        with open(path, "w") as f:
            json.dump(rec, f)
        self.assertIn("cache/redis-0/redis (redis:7)", dump.verdict(self.cfg())[1])
        cfg = self.cfg()
        cfg["backup"]["dumps_ignore"] = ["redis"]
        self.assertEqual(dump.verdict(cfg)[0], 0)
        self.touch("fail-list")                                            # pods unknown: it stays as it was,
        self.assertEqual(self.run_dumps()["inventory"], [["cache/redis-0/redis", "redis:7"],  # with what it dumped
                                                         ["shop/postgres-0/postgres", "postgres:16-alpine"]])

    def test_a_record_from_before_the_inventory_knows_what_it_dumped(self):
        self.pods([pod("shop", "db-0", ("db", "localhost:32000/shop-db:3")), PODS[0]])
        cfg = self.cfg(dumps=[{"images": ["shop-db"], "command": ["dump-it"]}, {"images": ["postgres"], "command": PG}])
        self.run_dumps(cfg)
        path = os.path.join(dump.folder(), "hb-dump.json")
        with open(path) as f:
            rec = json.load(f)
        for k in ("inventory", "known"):
            del rec[k]                                                     # as the code before them wrote it
        with open(path, "w") as f:
            json.dump(rec, f)
        cfg["backup"]["dumps"] = cfg["backup"]["dumps"][1:]                # shop-db's rule taken out
        self.assertIn("shop/db-0/db (localhost:32000/shop-db:3)", dump.verdict(cfg)[1])
        self.touch("fail-list")
        self.assertIn(["shop/db-0/db", "localhost:32000/shop-db:3"], self.run_dumps(cfg)["inventory"])
        os.unlink(os.path.join(self.d, "fail-list"))
        rec = self.run_dumps(cfg)                                          # the next good listing still knows it
        self.assertIn("shop-db", rec["known"])
        self.assertIn("shop/db-0/db (localhost:32000/shop-db:3)", dump.verdict(cfg)[1])

    def test_native_sidecars_are_containers_and_one_shot_init_containers_arent(self):
        self.pods([pod("app", "web-0", ("web", "nginx:1"),
                       init=[("pg", "postgres:16", "Always"), ("seed", "postgres:16", None), ("cache", "redis:7", "Always")])])
        found = dump.targets(dump.k8s_places({"items": [pod("app", "web-0", ("web", "nginx:1"),
                                                            init=[("pg", "postgres:16", "Always"), ("seed", "postgres:16", None)])]}),
                             self.cfg()["backup"]["dumps"])
        self.assertEqual([t["key"] for t in found], ["app/web-0/pg.sql"])
        rec = self.run_dumps()
        self.assertTrue(rec["dumps"]["app/web-0/pg.sql"]["ok"])
        self.assertEqual(rec["inventory"], [["app/web-0/cache", "redis:7"], ["app/web-0/pg", "postgres:16"]])
        self.assertIn("app/web-0/cache (redis:7)", dump.verdict(self.cfg())[1])

    def test_names_are_taken_exactly_as_listed(self):
        self.pods(PODS[:1])
        with open(os.path.join(self.d, "names-shop-postgres-0"), "wb") as f:
            f.write(b"app\n app\napp \n  \na\x0bb\nc\xc2\x85d\n\xff\n\\xff\n\xfe\nx\r\na?b\na\\nb\n")
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual([k for k in self.files() if "/postgres/" in k], ["shop/postgres-0/postgres/app.sql"])
        refused = sorted(k[len("shop/postgres-0/postgres/"):-len(".sql")] for k, d in rec["dumps"].items() if not d["ok"])
        # every one apart: the byte ff and the text \xff, a?b and a<LF>b as the query lists it (a\nb)
        self.assertEqual(refused, sorted(["? app", "?app ", "?  ", "?a\\x0bb", "?c\\xc2\\x85d", "?\\xff", "?\\x5cxff",
                                          "?\\xfe", "?x\\x0d", "?a?b", "?a\\x5cnb"]))
        self.assertEqual(self.execs(), 1 + 1 + 1)                          # list, globals, app once

    def test_the_postgres_query_keeps_every_name_apart(self):
        # the escape the help's and the example's query make (a backslash twice, a line break as
        # backslash-n), and what hb makes of its rows
        try:
            import sqlite3
        except ImportError:
            self.skipTest("no sqlite3")
        import re
        import tomllib
        with open(os.path.join(os.path.dirname(__file__), os.pardir, "hb.toml.example")) as f:
            ex = f.read()
        block = ex[ex.index("# # Postgres (the official image)"):ex.index("\n[restore]")]
        rule = tomllib.loads("\n".join(line[2:] if line.startswith("# ") else line.lstrip("#")
                                        for line in block.splitlines()))["backup"]["dumps"][0]
        sql = re.search(r'-c "([^"]+)"', rule["each"][2]).group(1)
        doc = dump.__doc__
        block = doc[doc.index("  [backup]"):doc.index("images  the image")]
        help_rule = tomllib.loads("\n".join(line[2:] for line in block.splitlines()))["backup"]["dumps"][0]
        self.assertEqual(re.search(r'-c "([^"]+)"', help_rule["each"][2]).group(1), sql)   # the help's is the same
        db = sqlite3.connect(":memory:")
        db.create_function("chr", 1, chr)
        db.execute("create table pg_database (datname text, datallowconn bool, datistemplate bool)")
        names = ["safe", "a?b", "a\nb", "a\\nb"]                        # a line break, then backslash-n
        db.executemany("insert into pg_database values (?, ?, ?)",
                       [(n, True, False) for n in names] + [("template1", True, True), ("closed", False, False)])
        rows = [r[0] for r in db.execute(sql)]
        self.assertEqual(len(rows), 4)                                     # the four, not the template or the closed one
        self.assertEqual(dump.PG_LIST, sql)                                # and hb's own rule's is the same
        self.assertIn(sql, dump.RECIPES["postgres"][0][1][2])
        self.pods(PODS[:1])
        with open(os.path.join(self.d, "names-shop-postgres-0"), "wb") as f:
            f.write("".join(r + "\n" for r in rows).encode())
        rec = self.run_dumps(self.each_cfg())
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/safe.sql"]["ok"])
        refused = {k for k, d in rec["dumps"].items() if not d["ok"]}
        self.assertEqual(len(refused), 3)

    def test_a_dump_never_writes_over_another_on_its_way(self):
        # the part file of app.partial would be app.partial.partial, the dump of a database app.partial
        self.pods(PODS[:1])
        self.touch("names-shop-postgres-0", "app.partial\napp\n")
        cfg = self.cfg(dumps=[{"images": ["postgres"], "each": EACH, "command": PER_DB, "suffix": ".partial"}])
        self.run_dumps(cfg)
        self.assertEqual(self.read("shop/postgres-0/postgres/app.partial.partial"),
                         f"-- dump of shop/postgres-0/postgres: {' '.join(PER_DB)} app.partial\n")
        self.assertEqual(self.read("shop/postgres-0/postgres/app.partial"), f"-- dump of shop/postgres-0/postgres: {' '.join(PER_DB)} app\n")
        self.touch("faildb-shop-postgres-0-app")                           # and when the second one fails
        rec = self.run_dumps(cfg)
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/app.partial.partial"]["ok"])
        self.assertEqual(self.files(), ["hb-dump.json", "shop/postgres-0/postgres/app.partial.partial"])

    def test_the_first_run_with_each_keeps_what_the_old_rule_owed(self):
        self.pods(PODS[:1])
        self.touch("fail-shop-postgres-0")                                 # the old rule's dump has failed 40 h
        self.run_dumps()
        self.aged(40)
        old = dump.read_record()["dumps"][SHOP]["first_seen"]
        self.touch("listfail-shop-postgres-0")                             # the new rule's list fails too
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"], old)
        self.assertEqual(dump.verdict(self.each_cfg(), now=time.time() + 11 * 3600)[0], 2)
        # a list that works: its databases owe from the old dump's time, until they have their own
        self.pods(PODS[:1])
        self.run_dumps()
        self.aged(40)
        os.unlink(os.path.join(self.d, "listfail-shop-postgres-0"))
        rec = self.run_dumps(self.each_cfg())                              # fail-: every dump in the pod fails
        self.assertLess(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["first_seen"], time.time() - 39 * 3600)
        self.assertEqual(dump.verdict(self.each_cfg(), now=time.time() + 11 * 3600)[0], 2)
        os.unlink(os.path.join(self.d, "fail-shop-postgres-0"))
        rec = self.run_dumps(self.each_cfg())                              # good now, and the old key is gone
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["ok"])
        self.assertNotIn(SHOP, rec["dumps"])
        self.assertEqual(dump.verdict(self.each_cfg())[0], 0)

    def test_a_list_that_failed_hands_its_debt_to_the_databases_it_then_lists(self):
        self.pods(PODS[:1])
        self.touch("fail-shop-postgres-0")                                 # 1: the old rule's dump fails, 40 h
        self.run_dumps()
        self.aged(40)
        self.touch("listfail-shop-postgres-0")                             # 2: the new rule's list fails
        self.run_dumps(self.each_cfg())
        self.aged(5)
        os.unlink(os.path.join(self.d, "listfail-shop-postgres-0"))        # 3: it lists, every dump fails
        rec = self.run_dumps(self.each_cfg())
        self.assertNotIn("shop/postgres-0/postgres/*.sql", rec["dumps"])
        self.assertLess(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["first_seen"], time.time() - 44 * 3600)
        self.assertIsNone(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["last_ok"])
        self.assertEqual(dump.verdict(self.each_cfg(), now=time.time() + 6 * 3600)[0], 2)
        # partly good: the one that dumped is good, the one that didn't still owes from then
        self.touch("names-shop-postgres-0", "app\nkeycloak\n")
        os.unlink(os.path.join(self.d, "fail-shop-postgres-0"))
        self.touch("faildb-shop-postgres-0-keycloak")
        rec = self.run_dumps(self.each_cfg())
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["ok"])
        self.assertLess(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["first_seen"], time.time() - 44 * 3600)

    def test_a_database_found_after_a_failed_list_owes_from_when_it_failed(self):
        self.pods(PODS[:1])
        self.touch("names-shop-postgres-0", "app\n")
        self.run_dumps(self.each_cfg())                                    # app known and good
        self.touch("listfail-shop-postgres-0")
        rec = self.run_dumps(self.each_cfg())                              # the list fails, app is owed, and the list
        outage = rec["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"]
        self.aged(50)
        self.run_dumps(self.each_cfg())
        os.unlink(os.path.join(self.d, "listfail-shop-postgres-0"))
        self.touch("names-shop-postgres-0", "app\nkeycloak\n")           # back, with keycloak, which fails
        self.touch("faildb-shop-postgres-0-keycloak")
        rec = self.run_dumps(self.each_cfg())
        kc = rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]
        self.assertEqual((kc["first_seen"], kc["last_ok"]), (outage - 50 * 3600, None))
        self.assertTrue(rec["dumps"]["shop/postgres-0/postgres/app.sql"]["ok"])
        self.assertEqual(dump.verdict(self.each_cfg())[0], 2)

    def test_a_database_found_after_the_pods_went_unlisted_owes_from_then(self):
        self.pods(PODS[:1])
        self.touch("names-shop-postgres-0", "app\n")
        self.run_dumps(self.each_cfg())                                    # app good: its list leaves no entry
        self.touch("names-shop-postgres-0", "keycloak\n")
        self.touch("faildb-shop-postgres-0-keycloak")
        self.touch("fail-list")
        rec = self.run_dumps(self.each_cfg())                              # pods unlisted: the list goes unread
        outage = rec["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"]
        self.aged(50)
        self.run_dumps(self.each_cfg())                                    # still unlisted: from the same time
        self.assertEqual(dump.read_record()["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"], outage - 50 * 3600)
        self.assertEqual(dump.verdict(self.each_cfg())[0], 2)
        os.unlink(os.path.join(self.d, "fail-list"))
        rec = self.run_dumps(self.each_cfg())                              # back: keycloak, failing, owes from then
        kc = rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]
        self.assertEqual((kc["first_seen"], kc["last_ok"]), (outage - 50 * 3600, None))
        self.assertEqual(dump.verdict(self.each_cfg())[0], 2)

    def test_a_rule_given_each_while_the_pods_are_unlisted_keeps_the_time(self):
        self.pods(PODS[:1])
        cfg = self.cfg(dumps=[{"images": ["postgres"], "command": GLOBALS, "suffix": ".globals.sql"}])
        self.run_dumps(cfg)                                                # the roles only, good
        each = self.cfg(dumps=[{"images": ["postgres"], "each": EACH, "command": PER_DB}])
        self.touch("names-shop-postgres-0", "keycloak\n")
        self.touch("faildb-shop-postgres-0-keycloak")
        self.touch("fail-list")
        rec = self.run_dumps(each)                                         # its first run: pods unlisted
        self.assertIn("shop/postgres-0/postgres/*.sql", rec["dumps"])
        outage = rec["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"]
        self.aged(50)
        self.run_dumps(each)
        self.assertEqual(dump.verdict(each)[0], 2)
        os.unlink(os.path.join(self.d, "fail-list"))
        rec = self.run_dumps(each)                                         # back: keycloak fails, from the outage on
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"]["first_seen"], outage - 50 * 3600)
        self.assertEqual(dump.verdict(each)[0], 2)

    def test_an_old_rules_debt_carries_through_an_unlisted_first_run(self):
        self.pods(PODS[:1])
        self.touch("fail-shop-postgres-0")                                 # the old rule's dump fails, 40 h
        self.run_dumps()
        self.aged(40)
        old = dump.read_record()["dumps"][SHOP]["first_seen"]
        self.touch("fail-list")                                            # the first run with each: pods unlisted
        rec = self.run_dumps(self.each_cfg())
        self.assertEqual(rec["dumps"]["shop/postgres-0/postgres/*.sql"]["first_seen"], old)

    def test_a_database_never_inherits_a_good_dump(self):
        self.pods(PODS[:1])
        first = self.run_dumps()                                           # the old rule's dump is good
        self.aged(20)
        self.touch("faildb-shop-postgres-0-keycloak")
        rec = self.run_dumps(self.each_cfg())
        kc, app = rec["dumps"]["shop/postgres-0/postgres/keycloak.sql"], rec["dumps"]["shop/postgres-0/postgres/app.sql"]
        self.assertIsNone(kc["last_ok"])                                   # never dumped: no last good dump
        self.assertEqual(kc["first_seen"], first["dumps"][SHOP]["last_ok"] - 20 * 3600)   # owed from the old good one
        self.assertEqual(app["last_ok"], rec["ts"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            dump.do_status(self.each_cfg())
        self.assertIn("database keycloak does not exist (last good: never)", out.getvalue())

    def test_a_changed_suffix_never_hands_one_databases_history_to_another(self):
        # app.audit with .sql and app with .audit.sql are both app.audit.sql
        self.pods(PODS[:1])
        self.touch("names-shop-postgres-0", "app.audit\n")
        self.run_dumps(self.cfg(dumps=[{"images": ["postgres"], "each": EACH, "command": PER_DB}]))
        self.touch("names-shop-postgres-0", "app\n")
        self.touch("faildb-shop-postgres-0-app")
        rec = self.run_dumps(self.cfg(dumps=[{"images": ["postgres"], "each": EACH, "command": PER_DB, "suffix": ".audit.sql"}]))
        d = rec["dumps"]["shop/postgres-0/postgres/app.audit.sql"]
        self.assertEqual((d["name"], d["last_ok"], d["first_seen"]), ("app", None, rec["ts"]))

    def test_a_dump_never_ends_well_after_its_time(self):
        # its output closed, the process lingers past the time: timed out, not good
        fd = os.open(os.path.join(self.d, "out"), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            t0 = time.monotonic()
            rc, err, stop, size = dump.stream(["sh", "-c", "printf x; exec >&- 2>&-; sleep 0.5"], fd, 100, timeout=0.2)
        finally:
            os.close(fd)
        self.assertTrue((stop or "").startswith("timed out"), (rc, stop))
        self.assertLess(time.monotonic() - t0, 0.45)

    def test_a_box_without_backups_hears_its_dumps_stay_there(self):
        cfg = self.cfg()
        self.pods(PODS[:3])                                                # three good dumps
        self.run_dumps(cfg)
        self.assertRegex(dump.verdict(cfg)[1], r"^ok: 3 dumps made 0 h ago, [0-9.]+ MB$")
        cfg["backup"]["paths"], cfg["backup"]["repo"] = [], "/srv/restic"
        self.assertIn("isn't in backup.paths", dump.verdict(cfg)[1])
        cfg["backup"]["repo"] = ""
        self.assertEqual(dump.verdict(cfg), (1, "warn: the dumps stay on this box (no backup.repo yet)"))
        cfg["backup"]["paths"] = [self.state]                              # Codex 10 Dec: paths alone copy nothing
        self.assertEqual(dump.verdict(cfg), (1, "warn: the dumps stay on this box (no backup.repo yet)"))
        cfg["backup"]["elsewhere"] = "the provider's nightly backups"             # the whole disk is, the dumps with it
        rc, line = dump.verdict(cfg)
        self.assertEqual(rc, 0, line)
        self.assertRegex(line, r"^ok: 3 dumps made 0 h ago, [0-9.]+ MB; off the box with the provider's nightly backups$")
        cfg["backup"]["repo"], cfg["backup"]["paths"] = "/srv/restic", []  # hb's own backup: its paths count again
        self.assertIn("isn't in backup.paths", dump.verdict(cfg)[1])

    def test_the_timer_stands_aside_where_hb_backup_dumps(self):
        ran = []
        c = copy.deepcopy(config.DEFAULTS)
        timer = ["active"]
        with mock.patch.object(dump.os, "geteuid", lambda: 0), \
                mock.patch.object(dump.config, "load", lambda: c), \
                mock.patch.object(dump, "do_run", lambda cfg: ran.append(1) or 0), \
                mock.patch.object(dump.util, "run", lambda *cmd, **kw: (0 if timer[0] == "active" else 3, timer[0] + "\n", "")
                                  if cmd[:3] == ("systemctl", "is-active", "hb-backup.timer") else (1, "", "")), \
                contextlib.redirect_stdout(io.StringIO()):
            c["backup"]["repo"] = "s3:somewhere"
            self.assertEqual(dump.main(["hb-dump", "run", "--timer"]), 0)
            self.assertEqual(ran, [])
            timer[0] = "inactive"                                           # Codex 10 Dec: a repository, no backups
            self.assertEqual(dump.main(["hb-dump", "run", "--timer"]), 0)
            self.assertEqual(ran, [1])
            ran.clear()
            self.assertEqual(dump.main(["hb-dump", "run"]), 0)                 # by hand, or the backup's: runs
            c["backup"]["repo"] = ""
            self.assertEqual(dump.main(["hb-dump", "run", "--timer"]), 0)     # a box without backups
            self.assertEqual(ran, [1, 1])

    def test_a_retry_gets_only_what_is_left_of_the_time(self):
        calls, clock = [], [1000.0]

        def into(part, cmd, limit, over=None, timeout=None, env=None, creds=None):
            calls.append(timeout)
            clock[0] += 7
            return (-15, "", None, 0) if len(calls) == 1 else (0, "", None, 5)
        with mock.patch.object(dump, "into", into), mock.patch.object(dump.time, "monotonic", lambda: clock[0]):
            self.assertEqual(dump.into_twice("p", ["x"], 10, timeout=10), (0, "", None, 5, "killed by SIGTERM"))
            self.assertEqual(calls, [10, 3])
            calls.clear()
            self.assertEqual(dump.into_twice("p", ["x"], 10, timeout=5), (-15, "", None, 0, None))
            self.assertEqual(calls, [5])                                   # no time left: no second try
            broke = "error: error reading from error stream: websocket: close 1006"
            calls.clear()
            with mock.patch.object(dump, "into", lambda *a, **k: (calls.append(k.get("env")), (1, broke, None, 0))[1]), \
                    mock.patch.object(dump.time, "sleep", lambda s: None):
                self.assertEqual(dump.into_twice("p", [*dump.KUBECTL, "exec"], 10, timeout=dump.STREAM_WAIT + 60)[4],
                                 "lost its kubectl stream")
                self.assertEqual(len(calls), 2)
                calls.clear()                                              # less than the wait left: once
                self.assertIsNone(dump.into_twice("p", [*dump.KUBECTL, "exec"], 10, timeout=dump.STREAM_WAIT - 1)[4])
                self.assertIsNone(dump.into_twice("p", ["docker", "exec"], 10, timeout=600)[4])   # not kubectl's
                self.assertEqual(len(calls), 2)
                broke = 'error: unable to upgrade connection: container not found ("postgresql")'   # Codex 10 Dec:
                calls.clear()                                                                       # for good
                self.assertIsNone(dump.into_twice("p", [*dump.KUBECTL, "exec"], 10, timeout=dump.STREAM_WAIT + 60)[4])
                self.assertEqual(len(calls), 1)
            # a server on the box: never a second try (what was checked before the first may not hold)
            calls.clear()
            t = {"prefix": [], "command": ["x"], "started": (300, "500")}
            self.assertEqual(dump.dump_one(t, os.path.join(self.d, "out", "x.rdb"), 10, timeout=10)[0],
                             "killed by SIGTERM")
            self.assertEqual(calls, [10])

    def test_rules_with_each_and_the_ignore_list_are_checked(self):
        self.assertIsNone(dump.rules_problem([{"images": ["postgres"], "each": EACH, "command": PER_DB},
                                              {"images": ["postgres"], "command": GLOBALS, "suffix": ".globals.sql"}]))
        self.assertIn("each must be a list", dump.rules_problem([{"images": ["postgres"], "each": "psql", "command": PER_DB}]))
        self.assertIn("each must be a list", dump.rules_problem([{"images": ["postgres"], "each": [], "command": PER_DB}]))
        self.assertIn("with suffix '.sql' is already in rule 1",
                      dump.rules_problem([{"images": ["postgres"], "each": EACH, "command": PER_DB},
                                          {"images": ["postgres"], "command": GLOBALS}]))
        # app.audit with .sql, app with .audit.sql: both app.audit.sql
        self.assertIn("suffix '.audit.sql' and rule 1's '.sql' could name the same file",
                      dump.rules_problem([{"images": ["postgres"], "each": EACH, "command": PER_DB},
                                          {"images": ["postgres", "x"], "each": EACH, "command": PER_DB, "suffix": ".audit.sql"}]))
        self.assertIsNone(dump.rules_problem([{"images": ["postgres"], "each": EACH, "command": PER_DB},
                                              {"images": ["mysql"], "each": EACH, "command": PER_DB, "suffix": ".audit.sql"},
                                              {"images": ["postgres"], "command": GLOBALS, "suffix": ".audit.sql"}]))
        b = self.cfg()["backup"]
        self.assertIsNone(dump.settings_problem(b))
        for bad in ("redis", ["docker.io/redis"], [""], [1]):
            b["dumps_ignore"] = bad
            self.assertIn("backup.dumps_ignore", dump.settings_problem(b) or "", bad)

    def test_the_examples_parse_and_pass(self):
        import tomllib
        doc = dump.__doc__
        block = doc[doc.index("  [backup]"):doc.index("images  the image")]
        b = tomllib.loads("\n".join(line[2:] for line in block.splitlines()))["backup"]
        self.assertIsNone(dump.rules_problem(b["dumps"]))
        self.assertEqual(len(b["dumps"]), 2)
        with open(os.path.join(os.path.dirname(__file__), os.pardir, "hb.toml.example")) as f:
            ex = f.read()
        tomllib.loads(ex)
        block = ex[ex.index("# # Postgres (the official image)"):ex.index("\n[restore]")]
        rules = tomllib.loads("\n".join(line[2:] if line.startswith("# ") else line.lstrip("#")
                                         for line in block.splitlines()))["backup"]["dumps"]
        self.assertIsNone(dump.rules_problem(rules))
        self.assertEqual([r["images"] for r in rules], [["postgres"], ["postgres"], ["mariadb"]])

    # --- what a container sends is bounded ------------------------------------------------------

    def test_a_run_takes_at_most_dumps_max_mb(self):
        self.pods(PODS[:3])
        self.touch("big-shop-postgres-0", "600000")
        self.touch("big-team-a-postgresql-0", "600000")
        d = self.run_dumps(self.cfg(max_mb=1))["dumps"]
        self.assertEqual((d[SHOP]["ok"], d[SHOP]["bytes"]), (True, 600000))
        self.assertEqual(d[TEAM_A]["error"], "stopped at 0.4 MB, all that was left of backup.dumps_max_mb")
        self.assertTrue(d[TEAM_B]["ok"])                                  # small: it fits in what's left
        self.assertEqual(self.files(), ["hb-dump.json", SHOP, TEAM_B])    # nothing of the stopped one
        self.touch("big-shop-postgres-0", "1000000")                      # exactly all of it
        d = self.run_dumps(self.cfg(max_mb=1))["dumps"]
        self.assertTrue(d[SHOP]["ok"])
        for key in (TEAM_A, TEAM_B):
            self.assertEqual(d[key]["error"], "not run: this run's dumps took all of backup.dumps_max_mb (1 MB)")
        self.assertEqual(self.execs(), 3 + 1)                             # team-a and team-b weren't run

    def test_error_output_is_never_kept_whole(self):
        self.pods(PODS[:2])
        self.touch("noisy-shop-postgres-0", str(64 << 20))
        self.touch("noisy-team-a-postgresql-0", str(1 << 20))
        self.touch("fail-team-a-postgresql-0")
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss          # KiB
        d = self.run_dumps()["dumps"]
        grew = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - peak
        self.assertTrue(d[SHOP]["ok"])                                    # 64 MiB of warnings, then a good dump
        self.assertLess(grew, 16 << 10)                                   # under 16 MiB more, at its peak
        self.assertEqual(d[TEAM_A]["error"], "exit 1: pg_dump: error: connection failed")    # its end is kept

    def test_a_dump_never_takes_the_disk_under_min_free(self):
        self.pods(PODS[:1])
        with mock.patch.object(dump, "disk_room", return_value=0):
            d = self.run_dumps()["dumps"]
        self.assertEqual(d[SHOP]["error"], "not run: the disk has under 10% free")
        self.assertEqual(self.execs(), 0)
        # 100 MiB with 10 MiB + 4 KiB free: room for 4 KiB. A 1 MiB dump, far below one look at
        # the disk per SPACE_EVERY, is stopped before it takes the disk under 10% free.
        self.touch("big-shop-postgres-0", str(1 << 20))
        fs = os.statvfs_result((4096, 4096, 25600, 2561, 2561, 0, 0, 0, 0, 255))
        with mock.patch.object(dump.os, "statvfs", return_value=fs):
            self.assertEqual(dump.disk_room(self.state), 4096)
            d = self.run_dumps()["dumps"]
        self.assertEqual(d[SHOP]["error"], "stopped: the disk would have under 10% free")
        self.assertEqual(self.files(), ["hb-dump.json"])
        # what others write meanwhile: the disk is measured again every SPACE_EVERY bytes
        self.touch("big-shop-postgres-0", "1000000")
        with mock.patch.object(dump, "SPACE_EVERY", 100000), \
                mock.patch.object(dump, "disk_room", side_effect=[10**9, 10**9, 10**9, 0]):
            d = self.run_dumps()["dumps"]                 # before it, at its start, twice while it writes
        self.assertEqual(d[SHOP]["error"], "stopped: the disk would have under 10% free")
        self.assertEqual(self.files(), ["hb-dump.json"])
        with mock.patch.object(dump, "MIN_FREE_PERCENT", 0):
            self.assertGreater(dump.disk_room(self.state), 0)
        with mock.patch.object(dump, "MIN_FREE_PERCENT", 101):
            self.assertLessEqual(dump.disk_room(self.state), 0)

    # --- a run cut short between its two renames --------------------------------------------------

    def cut_swap(self):
        """A run that stops after moving the folder aside, before its own takes its place."""
        real = os.rename

        def rename(src, dst):
            if src == dump.folder() + ".new" and dst == dump.folder():
                raise KeyboardInterrupt
            return real(src, dst)
        with mock.patch.object(dump.os, "rename", side_effect=rename), self.assertRaises(KeyboardInterrupt):
            self.run_dumps()
        self.assertFalse(os.path.exists(dump.folder()))

    def test_a_cut_swap_keeps_the_history_of_a_failing_dump(self):
        self.pods(PODS[:1])
        self.touch("fail-shop-postgres-0")
        self.run_dumps()
        self.aged(72)                                                      # failing for 72 h
        self.cut_swap()
        self.assertEqual(dump.verdict(self.cfg())[0], 2)                   # the finished run's record counts
        self.run_dumps()                                                   # finishes that swap first
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 2, line)
        self.assertLess(dump.read_record()["dumps"][SHOP]["first_seen"], time.time() - 70 * 3600)
        self.assertFalse(os.path.exists(dump.folder() + ".new"))
        self.assertFalse(os.path.exists(dump.folder() + ".old"))

    def test_after_a_cut_swap_the_disk_holds_two_generations_at_most(self):
        self.pods(PODS[:1])
        self.run_dumps()
        self.cut_swap()                                   # left: dumps.old (run 1), dumps.new (run 2)
        seen, real = [], dump.dump_one

        def spy(t, dest, limit, timeout):                 # what's on disk while run 3 dumps
            seen.append(sorted(os.path.basename(p) for p in (dump.folder(), dump.folder() + ".new", dump.folder() + ".old")
                               if os.path.exists(p)))
            return real(t, dest, limit, timeout)
        with mock.patch.object(dump, "dump_one", spy):
            self.run_dumps()
        self.assertEqual(seen, [["dumps", "dumps.new"]])  # run 2's dumps, recovered, and run 3's own
        self.assertEqual(self.files(), ["hb-dump.json", SHOP])

    def test_a_cut_swap_with_an_unreadable_new_record_goes_back_to_the_run_before(self):
        self.pods(PODS[:1])
        self.touch("fail-shop-postgres-0")
        self.run_dumps()
        self.aged(72)
        self.cut_swap()
        with open(os.path.join(dump.folder() + ".new", "hb-dump.json"), "w") as f:
            f.write("{")                                                   # lost in a power cut
        self.assertIsNotNone(dump.read_record())                           # the run before's record
        self.run_dumps()
        self.assertLess(dump.read_record()["dumps"][SHOP]["first_seen"], time.time() - 70 * 3600)
        self.assertEqual(dump.verdict(self.cfg())[0], 2)

    # --- the verdict ---------------------------------------------------------------------------

    def aged(self, hours):
        """Move the last run's record back by hours."""
        path = os.path.join(dump.folder(), "hb-dump.json")
        with open(path) as f:
            rec = json.load(f)
        shift = hours * 3600
        rec["ts"] -= shift
        for d in rec["dumps"].values():
            d["first_seen"] -= shift
            d["last_ok"] = d["last_ok"] and d["last_ok"] - shift
        with open(path, "w") as f:
            json.dump(rec, f)

    def test_verdicts(self):
        self.assertEqual(dump.verdict(self.cfg(dumps=[])), (0, "ok: not configured (backup.dumps and backup.dumps_auto are empty)"))
        self.assertEqual(dump.verdict(self.cfg(dumps=[{"images": "x"}]))[0], 2)
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 1)
        self.assertIn("no dumps yet", line)
        self.pods(PODS[:3])
        self.run_dumps()
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 0, line)
        self.assertRegex(line, r"^ok: 3 dumps made 0 h ago, 0\.0 MB$")
        cfg = self.cfg(paths=("/etc",))
        cfg["backup"]["repo"] = "/srv/restic"
        rc, line = dump.verdict(cfg)
        self.assertEqual(rc, 1)
        self.assertIn("/dumps isn't in backup.paths", line)

    def test_a_failure_warns_and_fails_once_it_lasts(self):
        self.pods(PODS[:3])
        self.run_dumps()
        self.touch("fail-team-b-postgresql-0")
        self.aged(24)
        self.run_dumps()                                   # night two: team-b fails
        rc, line = dump.verdict(self.cfg())
        self.assertEqual((rc, line), (1, "warn: 1 of 3 dumps failed (sudo hb dump status)"))
        self.aged(24)                                      # night three fails as well: 50 h on, fail
        self.run_dumps()
        rc, line = dump.verdict(self.cfg(), now=time.time() + 2 * 3600)
        self.assertEqual(rc, 2, line)
        self.assertEqual(line, "fail: 1 dump without a good run for 50 h or more (sudo hb dump status)")

    def test_a_new_database_that_never_dumps_fails_after_fail_hours(self):
        self.touch("fail-shop-postgres-0")
        self.pods(PODS[:1])
        self.run_dumps()
        self.assertEqual(dump.verdict(self.cfg())[0], 1)
        self.aged(20)
        self.run_dumps()
        self.assertEqual(dump.verdict(self.cfg(), now=time.time() + 25 * 3600)[0], 1)    # first seen 45 h before
        self.assertEqual(dump.verdict(self.cfg(), now=time.time() + 31 * 3600)[0], 1)    # an old run: counted to it
        self.aged(20)
        self.run_dumps()
        self.assertEqual(dump.verdict(self.cfg(), now=time.time() + 11 * 3600)[0], 2)

    def test_runs_that_stop_only_warn_here(self):
        self.pods(PODS[:2])
        self.touch("fail-shop-postgres-0")
        self.run_dumps()
        self.aged(100)                                     # no run for days: hb backup check fails for it
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 1, line)
        self.assertTrue(line.startswith("warn: last dump run 100 h ago; 1 of 2 dumps failed"), line)

    def test_nothing_matched_and_a_failed_listing_warn(self):
        self.pods(PODS[-1:])
        self.run_dumps()
        self.assertEqual(dump.verdict(self.cfg()),
                         (1, "warn: backup.dumps matched no container (sudo hb dump list)"))
        self.touch("fail-list")
        self.run_dumps()
        self.assertEqual(dump.verdict(self.cfg()), (1, "warn: the pods couldn't be listed (sudo hb dump status)"))



# --- the box's own servers -------------------------------------------------------------------------

OWN_NS, OTHER_NS = "pid:[4026531836]", "pid:[4026532999]"
OWN_MNT, OTHER_MNT = "mnt:[4026531841]", "mnt:[4026532888]"
OWN_NET, OTHER_NET = "net:[4026531840]", "net:[4026532777]"


class PeerTest(unittest.TestCase):
    def test_the_listener_of_a_socket_is_asked_of_the_kernel(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(d + "/listening.sock")
            sock.listen()
            self.assertEqual(dump.peer(d + "/listening.sock"), os.getpid())
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(d + "/bound.sock")                                   # bound, nobody listening
            self.assertIsNone(dump.peer(d + "/bound.sock"))
        self.assertIsNone(dump.peer(d + "/listening.sock"))                # closed since
        self.assertIsNone(dump.peer(d + "/nothing.sock"))

    def test_a_listener_whose_queue_is_full_is_waited_for(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with socket.socket(socket.AF_UNIX) as sock, socket.socket(socket.AF_UNIX) as waiting:
            sock.bind(d + "/busy.sock")
            sock.listen(0)                                                 # one waiting connection, no more
            waiting.connect(d + "/busy.sock")
            with self.assertRaises(BlockingIOError):                       # full, as a busy server's is
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.setblocking(False)
                    probe.connect(d + "/busy.sock")
            timer = threading.Timer(0.3, lambda: sock.accept()[0].close())  # the server gets to it
            timer.start()
            self.addCleanup(timer.cancel)
            self.assertEqual(dump.peer(d + "/busy.sock"), os.getpid())


class HostTest(unittest.TestCase):
    """The servers the box runs itself, from a /proc made for the test."""

    def setUp(self):
        self.state = temp_state(self)
        self.addCleanup(shutil.rmtree, self.state, True)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.proc = os.path.join(self.d, "proc")
        for name, value in (("PROC", self.proc), ("ENGINES", {}), ("KUBECTL", [os.path.join(self.d, "no-kubectl")]),
                            ("ROOT_UID", os.getuid()), ("SAFE_PATH", os.path.join(self.d, "bin")),
                            ("LOGIN_DEFS", os.path.join(self.d, "login.defs")), ("TRUST_TOP", self.d)):
            self.addCleanup(setattr, dump, name, getattr(dump, name))
            setattr(dump, name, value)
        accounts = {26: "postgres", 27: "mysql", 100: "redis", 0: "root"}
        real = dump.pwd.getpwuid

        def getpwuid(uid):
            if uid in accounts:
                return mock.Mock(pw_name=accounts[uid], pw_dir=f"/var/lib/{accounts[uid]}" if uid else "/root",
                                 pw_uid=uid, pw_gid=os.getgid())
            return real(uid)
        patcher = mock.patch.object(dump.pwd, "getpwuid", getpwuid)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.listeners = {}                     # a socket file's (dev, inode): the pid listening on it
        patcher = mock.patch.object(dump, "peer", self.peer)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.inode = 1000
        os.makedirs(os.path.join(self.proc, "self", "ns"))                 # hb's own
        for kind, ns in (("pid", OWN_NS), ("mnt", OWN_MNT), ("net", OWN_NET)):
            os.symlink(ns, os.path.join(self.proc, "self", "ns", kind))
        self.process(1, "/usr/lib/systemd/systemd", uid=0, comm="systemd")

    def ident(self, path):
        st = os.stat(self.d + path)
        return st.st_dev, st.st_ino

    def peer(self, path):
        """Who listens on what path reaches, as the kernel would say (see listeners)."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return self.listeners.get((st.st_dev, st.st_ino)) if stat.S_ISSOCK(st.st_mode) else None

    def bind(self, path, pid=None):
        """A socket file at path below the test's folder; pid listens on it when given."""
        os.makedirs(os.path.dirname(self.d + path), exist_ok=True)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(self.d + path)
        if pid is not None:
            self.listeners[self.ident(path)] = pid

    def program(self, path, mode=0o755, text="#!/bin/sh\nexit 0\n"):
        """A program at path below the test's folder; its full path."""
        full = self.d + path
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        os.chmod(full, mode)
        return full

    def process(self, pid, exe, uid=26, ppid=1, comm=None, title=None, ns=OWN_NS, unix=(), tcp=(), tcp6=(),
                cgroup="0::/system.slice/x.service", mnt=OWN_MNT, net=OWN_NET, abstract=()):
        """A process in the made /proc: what it runs, as whom, in which namespaces, and what it
        listens on (unix: socket paths, made below the test's folder; tcp: (hex address, port))."""
        d = os.path.join(self.proc, str(pid))
        for sub in ("fd", "ns", "net"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        os.symlink(exe, os.path.join(d, "exe"))
        os.symlink("/", os.path.join(d, "root"))                           # what it sees: the same files
        for kind, value in (("pid", ns), ("mnt", mnt), ("net", net)):
            os.symlink(value, os.path.join(d, "ns", kind))
        comm = comm or os.path.basename(exe)
        nspid = f"{pid}\t7" if ns == OTHER_NS else str(pid)                # a container's has its own pid too
        files = {"status": f"Name:\t{comm}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nNSpid:\t{nspid}\n",
                 "stat": f"{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 " + "0 " * 12 + "500 0\n",   # started at 500
                 "comm": comm + "\n", "cmdline": (title or exe) + "\0", "cgroup": cgroup + "\n"}
        lines = {"unix": ["Num       RefCount Protocol Flags    Type St Inode Path"], "tcp": ["  sl  local_address ..."],
                 "tcp6": ["  sl  local_address ..."]}
        for path in unix:
            self.inode += 1
            if not os.path.lexists(self.d + path):                         # it bound it: it listens there
                self.bind(path, pid)
            os.symlink(f"socket:[{self.inode}]", os.path.join(d, "fd", str(self.inode)))
            lines["unix"].append(f"0000000000000000: 00000002 00000000 00010000 0001 01 {self.inode} {self.d + path}")
        for name in abstract:                                              # @name: no file
            self.inode += 1
            os.symlink(f"socket:[{self.inode}]", os.path.join(d, "fd", str(self.inode)))
            lines["unix"].append(f"0000000000000000: 00000002 00000000 00010000 0001 01 {self.inode} @{name}")
        lines["unix"].append(f"0000000000000000: 00000003 00000000 00000000 0001 03 {self.inode + 500} /run/other.sock")
        for name, entries in (("tcp", tcp), ("tcp6", tcp6)):
            for addr, port in entries:
                self.inode += 1
                os.symlink(f"socket:[{self.inode}]", os.path.join(d, "fd", str(self.inode)))
                lines[name].append(f"   0: {addr}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
                                   f"    26        0 {self.inode} 1 0000000000000000 100 0 0 10 0")
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        for name, text in lines.items():
            with open(os.path.join(d, "net", name), "w") as f:
                f.write("\n".join(text) + "\n")

    def box(self):
        """Postgres (two clusters, a worker each), MariaDB, Debian's Redis; and what isn't the box's."""
        pg = self.program("/usr/lib/postgresql/18/bin/postgres")
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/lib/postgresql/18/bin/{tool}")
        self.process(100, pg, unix=["/run/postgresql/.s.PGSQL.5432", "/tmp/.s.PGSQL.5432"], tcp=[("0100007F", 5432)])
        self.process(101, pg, ppid=100)                                    # its checkpointer
        self.process(110, pg, unix=["/run/postgresql/.s.PGSQL.5433"])
        self.process(111, pg, ppid=110)
        maria = self.program("/usr/sbin/mariadbd")
        dumper = self.program("/bin/mariadb-dump", text="#!/bin/sh\necho '  --system=name  Dump system tables'\n")
        self.program("/bin/mariadb")
        self.process(200, maria, uid=27, unix=["/run/mysqld/mysqld.sock"], tcp=[("00000000", 3306)])
        rdb = self.program("/usr/bin/redis-check-rdb")                     # Debian's: redis-server links to it
        self.program("/usr/bin/redis-cli")
        self.process(300, rdb, uid=100, comm="redis-server", title="redis-server 127.0.0.1:6379",
                     tcp=[("0100007F", 6379)], tcp6=[("00000000000000000000000001000000", 6379)])
        # not the box's: a sentinel, a check, a login user's own, a container's, a program others may write
        self.process(301, rdb, uid=100, comm="redis-sentinel", title="redis-sentinel *:26379 [sentinel]",
                     tcp=[("00000000", 26379)])
        self.process(302, rdb, uid=100, comm="redis-server", title="redis-server *:26380 [sentinel]")
        self.process(303, rdb, uid=0, comm="redis-check-rdb", title="redis-check-rdb /var/lib/redis/dump.rdb")
        self.process(400, rdb, uid=1001, comm="redis-server", tcp=[("0100007F", 6391)])
        self.process(500, pg, ns=OTHER_NS, unix=["/var/lib/docker/x/.s.PGSQL.5432"])
        self.process(600, self.program("/opt/pg/postgres", mode=0o775))
        self.process(700, "/usr/bin/bash", uid=0, comm="bash")
        return dumper

    def test_the_box_s_own_servers_and_nothing_else(self):
        self.box()
        found, why = dump.server_processes()
        self.assertIsNone(why)
        self.assertEqual([(pid, flavour, name) for pid, flavour, _, _, name in found],
                         [(100, "postgres", "postgres"), (110, "postgres", "postgres"), (200, "mariadb", "mariadbd"),
                          (300, "redis", "redis")])

    def test_where_each_listens_and_how_hb_dumps_it(self):
        self.box()
        with mock.patch.object(dump, "redis_conf", lambda pid, name: None):
            places, why = dump.host_places()
        self.assertIsNone(why)
        p = {x["where"]: x for x in places}
        # by their port when it isn't the usual one: the same names whatever else runs
        self.assertEqual(sorted(p), ["_host/mariadb", "_host/postgres", "_host/postgres-5433", "_host/redis"])
        pg = p["_host/postgres"]
        bindir = self.d + "/usr/lib/postgresql/18/bin"
        # as the server's own account, the client itself (no runuser between: a timeout stops it)
        self.assertEqual((pg["prefix"], pg["as"][:2]), ([], [26, os.getgid()]))
        self.assertEqual(pg["env"]["HOME"], "/var/lib/postgres")
        conn = ["-h", self.d + "/run/postgresql", "-p", "5432"]                    # not the /tmp one
        self.assertEqual(pg["recipe"], [
            (".sql", [f"{bindir}/psql", "-X", "-A", "-t", "-w", *conn, "-d", "postgres", "-c", dump.PG_LIST],
             [f"{bindir}/pg_dump", "-w", *conn, "-d"]),                            # the server's own version's
            (".globals.sql", None, [f"{bindir}/pg_dumpall", "-w", *conn, "-l", "postgres", "--globals-only"])])
        maria = p["_host/mariadb"]
        # the socket, whatever root's option files say (protocol=tcp and a host would go elsewhere)
        sock = ["--protocol=SOCKET", "--host=localhost", f"--socket={self.d}/run/mysqld/mysqld.sock"]
        self.assertEqual((maria["prefix"], maria["env"]["HOME"]), ([], "/root"))   # root, by its socket login
        self.assertEqual([(s, e, c[:4]) for s, e, c in maria["recipe"]], [
            (".sql", [f"{self.d}/bin/mariadb", *sock, "--local-infile=0", "-N", "-B", "-e", dump.MY_LIST],
             [f"{self.d}/bin/mariadb-dump", *sock]),
            (".users.sql", None, [f"{self.d}/bin/mariadb-dump", *sock])])
        self.assertNotIn(dump.MY_GTID, maria["recipe"][0][2])                      # MariaDB's has no such option
        self.assertEqual(maria["recipe"][1][2][-1], "--system=users")
        r = p["_host/redis"]
        self.assertEqual(r["recipe"], [(".rdb", None, [self.d + "/usr/bin/redis-cli", "-h", "127.0.0.1", "-p", "6379",
                                                       "--rdb", "-"])])
        self.assertEqual(r["label"], self.d + "/usr/bin/redis-server (pid 300)")
        self.assertNotIn("REDISCLI_AUTH", r["env"])
        targets = dump.targets(places, [], ["postgres", "mysql", "redis"])
        self.assertEqual([t["key"] for t in targets], [
            "_host/mariadb.users.sql", "_host/mariadb/*.sql", "_host/postgres-5433.globals.sql", "_host/postgres-5433/*.sql",
            "_host/postgres.globals.sql", "_host/postgres/*.sql", "_host/redis.rdb"])
        self.assertEqual([t["key"] for t in dump.targets(places, [], ["redis"])], ["_host/redis.rdb"])
        # an older MariaDB's dump tool has no --system: no users file of its own (mysql.sql has them)
        with open(self.d + "/bin/mariadb-dump", "w") as f:
            f.write("#!/bin/sh\necho '  --tab=name'\n")
        with mock.patch.object(dump, "redis_conf", lambda pid, name: None):
            places, _ = dump.host_places()
        self.assertEqual([s for s, _, _ in [x for x in places if x["image"] == "mariadb"][0]["recipe"]], [".sql"])

    def test_a_server_hb_cant_reach_owes_its_dumps_saying_why(self):
        pg = self.program("/usr/bin/postgres")
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/bin/{tool}")
        self.process(100, pg, unix=["/tmp/x/.s.PGSQL.5432"])               # where anyone may put one
        os.chmod(self.d + "/tmp/x", 0o777)
        self.process(200, self.program("/usr/sbin/mariadbd"), uid=27, unix=["/run/mysqld/mysqld.sock"])  # no client
        places, _ = dump.host_places()
        nowhere = "it listens on no socket hb can reach (only root or its account may have put one there)"
        self.assertEqual({p["where"]: p["why"] for p in places}, {
            "_host/postgres": nowhere,
            "_host/mariadb": "mariadb or mysql and mariadb-dump or mysqldump aren't there (root's alone)"})
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        b["dumps_auto"] = ["postgres", "mysql"]
        rec = dump.dump_all(b)
        self.assertEqual(sorted((k, d["error"]) for k, d in rec["dumps"].items()), [
            ("_host/mariadb.users.sql", "mariadb or mysql and mariadb-dump or mysqldump aren't there (root's alone)"),
            ("_host/mariadb/*.sql", "mariadb or mysql and mariadb-dump or mysqldump aren't there (root's alone)"),
            ("_host/postgres.globals.sql", nowhere), ("_host/postgres/*.sql", nowhere)])

    def test_a_server_hb_cant_look_at_is_never_left_out_unsaid(self):
        # root without CAP_SYS_PTRACE (a container's) can't read another account's /proc/<pid>/exe
        self.process(200, "/usr/sbin/mariadbd", uid=27)
        real = dump.program
        with mock.patch.object(dump, "program", lambda pid: (None, "Permission denied") if pid == 200 else real(pid)):
            self.assertEqual(dump.host_places(), (None, "pid 200 (mariadbd) can't be looked at: Permission denied"))
            b = copy.deepcopy(config.DEFAULTS)["backup"]
            b["dumps_auto"] = ["mysql"]
            rec = dump.dump_all(b)
        self.assertEqual(rec["errors"], {"host": "pid 200 (mariadbd) can't be looked at: Permission denied"})
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["backup"].update(dumps_auto=["mysql"], paths=[self.state], repo="/srv/restic")
        self.assertEqual(dump.verdict(cfg), (1, "warn: the box's servers couldn't be listed (sudo hb dump status)"))
        with mock.patch.object(dump, "program", lambda pid: (None, None)):     # gone: nothing to say
            self.assertEqual(dump.host_places(), ([], None))

    def test_redis_password_from_the_config_its_unit_starts_it_with(self):
        conf = self.program("/etc/redis/redis.conf", text='port 6379\nrequirepass "old"\ninclude ' + self.d + '/etc/redis/conf.d/*.conf\n')
        self.program("/etc/redis/conf.d/a.conf", text="requirepass 'it\\'s \"x\"'\n")
        self.assertEqual(dump.requirepass(conf), 'it\'s "x"')              # the last one, as Redis reads it
        for text, value in (('"a b\\x41\\n"', ["a bA\n"]), ("plain rest", ["plain", "rest"]), ("'a\\nb'", ["a\\nb"]),
                            ('""', [""])):
            self.assertEqual(dump.split_args(text), value, text)
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, cgroup="0::/system.slice/redis-server.service",
                     tcp=[("0100007F", 6379)])
        real = dump.util.run

        def run(*cmd, **kw):
            if cmd[:2] == ("systemctl", "show"):
                return 0, (f"{{ path=/usr/bin/redis-server ; argv[]=/usr/bin/redis-server {conf} --supervised systemd "
                           "--daemonize no ; ignore_errors=no ; start_time=[n/a] }\n"), ""
            return real(*cmd, **kw)
        with mock.patch.object(dump.util, "run", run):
            self.assertEqual(dump.unit_of(300), "redis-server.service")
            self.assertEqual(dump.redis_conf(300, "redis"), conf)
        with mock.patch.object(dump, "redis_conf", lambda pid, name: conf):
            self.process(301, self.program("/usr/bin/valkey-server"), uid=100, tcp=[("0100007F", 6380)])
            self.program("/usr/bin/valkey-cli")
            places, _ = dump.host_places()
        self.assertEqual([p["env"].get("REDISCLI_AUTH") for p in places if p["image"] == "valkey"], ['it\'s "x"'])

    def test_a_socket_others_could_have_put_there_never_gets_the_password(self):
        rdb = self.program("/usr/bin/redis-server")
        self.program("/usr/bin/redis-cli")
        self.process(300, rdb, uid=100, unix=["/run/redis/redis.sock"], tcp=[("0100007F", 6379)])

        def conn():
            with mock.patch.object(dump, "redis_conf", lambda pid, name: None):
                places, _ = dump.host_places()
            return places[0]["why"] or places[0]["recipe"][0][2][1:-2]
        self.assertEqual(conn(), ["-s", self.d + "/run/redis/redis.sock"])
        os.chmod(self.d + "/run/redis", 0o777)                              # anyone may put one there
        self.assertEqual(conn(), ["-h", "127.0.0.1", "-p", "6379"])
        os.chmod(self.d + "/run/redis", 0o1777)                             # sticky, as /tmp: no one else can move it
        self.assertEqual(conn(), ["-s", self.d + "/run/redis/redis.sock"])
        os.chmod(self.d + "/run/redis", 0o755)
        real = os.lstat

        def lstat(path):                                                   # a login user's socket at its path
            st = list(real(path))
            if path.endswith("redis.sock"):
                st[stat.ST_UID] = 4242
            return os.stat_result(st)
        with mock.patch.object(dump.os, "lstat", lstat):
            self.assertEqual(conn(), ["-h", "127.0.0.1", "-p", "6379"])
        # a server with files of its own (a private /tmp): what its path reaches in hb's view is
        # another's; in a network of its own, no port
        shutil.rmtree(os.path.join(self.proc, "300"))
        self.process(300, rdb, uid=100, unix=["/tmp/r/redis.sock"], tcp=[("0100007F", 6379)], mnt=OTHER_MNT, net=OTHER_NET)
        self.assertEqual(conn(), ["-s", self.d + "/tmp/r/redis.sock"])               # the one it listens on
        self.listeners[self.ident("/tmp/r/redis.sock")] = 999
        self.assertEqual(conn(), "it listens on no socket hb can reach (only root or its account may have put one there)")

    def test_each_server_keeps_its_name_whatever_else_runs(self):
        pg = self.program("/usr/bin/postgres")
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/bin/{tool}")

        def names():
            return [(p["where"], p["why"]) for p in dump.host_places()[0]]
        self.process(100, pg, unix=["/run/postgresql/.s.PGSQL.5433"])
        self.assertEqual(names(), [("_host/postgres-5433", None)])         # alone, but not on the usual port
        self.process(110, pg, unix=["/run/postgresql/.s.PGSQL.5432"])
        self.assertEqual(names(), [("_host/postgres", None), ("_host/postgres-5433", None)])
        self.process(120, pg, unix=["/run/pg-two/.s.PGSQL.5432"])          # the same port, sockets apart
        why = "2 servers would share _host/postgres (pids 110, 120): hb tells them apart by their port alone"
        self.assertEqual(names(), [("_host/postgres", why), ("_host/postgres", why), ("_host/postgres-5433", None)])
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        b["dumps_auto"] = ["postgres"]
        with mock.patch.object(dump, "dump_one", lambda t, dest, limit, timeout=0: (None, 5, None)), \
                mock.patch.object(dump, "list_databases", lambda t, scratch, timeout=0: ([b"app"], None)):
            rec = dump.dump_all(b)
        self.assertEqual(sorted((k, d["error"]) for k, d in rec["dumps"].items()), [
            ("_host/postgres-5433.globals.sql", None), ("_host/postgres-5433/app.sql", None),
            ("_host/postgres.globals.sql", why), ("_host/postgres/*.sql", why)])   # owed, never one for the other

    def test_mariadb_or_mysql_by_the_program_s_file_never_run(self):
        ran = os.path.join(self.d, "ran")
        mysqld = self.program("/usr/sbin/mysqld", text=f"#!/bin/sh\ntouch {ran}\n# 10.3.39-MariaDB-0+deb10u2\n")
        self.process(200, mysqld, uid=27)

        def flavours():
            return [flavour for _, flavour, _, _, _ in dump.server_processes()[0]]
        self.assertEqual(flavours(), ["mariadb"])
        with open(mysqld, "w") as f:
            f.write(f"#!/bin/sh\ntouch {ran}\n# 8.4.13 MySQL Community Server - GPL\n")
        self.assertEqual(flavours(), ["mysql"])
        self.assertFalse(os.path.exists(ran))

    def test_what_hb_runs_as_root_only_root_can_change(self):
        cli = self.program("/opt/redis/bin/redis-cli")
        self.assertEqual(dump.tool(["redis-cli"], self.d + "/opt/redis/bin"), cli)
        os.chmod(self.d + "/opt", 0o775)                                    # others may swap the folder below
        self.assertIsNone(dump.tool(["redis-cli"], self.d + "/opt/redis/bin"))
        os.chmod(self.d + "/opt", 0o755)
        shared = self.program("/shared/redis-cli")
        os.chmod(self.d + "/shared", 0o777)
        os.makedirs(self.d + "/usr/local/bin")
        os.symlink(shared, self.d + "/usr/local/bin/redis-cli")             # a link into a folder anyone writes
        self.assertIsNone(dump.tool(["redis-cli"], self.d + "/usr/local/bin"))

    def test_mysqls_dumps_load_on_their_own_and_a_failing_help_is_said(self):
        self.process(200, self.program("/usr/sbin/mysqld", text="#!/bin/sh\n# 8.4.13\n"), uid=27,
                     unix=["/run/mysqld/mysqld.sock", "/run/mysqld/mysqlx.sock"], tcp=[("00000000", 33060)])
        self.program("/bin/mysql")
        dumper = self.program("/bin/mysqldump", text="#!/bin/sh\necho '  --set-gtid-purged[=name]'\n")
        p = dump.host_places()[0][0]
        self.assertEqual((p["where"], p["why"], p["port"]), ("_host/mysql", None, None))   # not X protocol's
        self.assertEqual([s for s, _, _ in p["recipe"]], [".sql"])
        self.assertIn("--set-gtid-purged=OFF", p["recipe"][0][2])
        self.assertIn(f"--socket={self.d}/run/mysqld/mysqld.sock", p["recipe"][0][2])
        with open(dumper, "w") as f:
            f.write("#!/bin/sh\necho broken >&2\nexit 9\n")
        self.assertEqual(dump.host_places()[0][0]["why"], f"{dumper} --help: broken")

    def test_a_login_user_s_process_or_a_container_s_never_stops_the_look(self):
        # root without CAP_SYS_PTRACE: who runs it, and where, are read from its status first
        self.process(400, "/home/u/redis-server", uid=1001, comm="redis-server")
        self.process(500, "/usr/bin/postgres", ns=OTHER_NS, comm="postgres")
        real = dump.program
        with mock.patch.object(dump, "program", lambda pid: (None, "Permission denied") if pid in (400, 500) else real(pid)):
            self.assertEqual(dump.host_places(), ([], None))
        dump.PROC = os.path.join(self.d, "no-proc")
        self.assertEqual(dump.host_places(), (None, f"{dump.PROC} can't be read: No such file or directory"))

    def test_a_redis_config_never_holds_the_run_up_and_keeps_its_bytes(self):
        os.makedirs(self.d + "/etc/redis/conf.d")
        os.mkfifo(self.d + "/etc/redis/conf.d/stuck.conf")                 # no one writes it: a read would wait
        conf = self.program("/etc/redis/redis.conf",
                            text=f'requirepass "a\\xffb"\ninclude {self.d}/etc/redis/conf.d/*.conf\n')
        self.assertEqual(os.fsencode(dump.requirepass(conf)), b"a\xffb")     # the byte, not its UTF-8
        with open(conf, "wb") as f:
            f.write(b"requirepass caf\xe9\n")                               # not UTF-8: as written
        self.assertEqual(os.fsencode(dump.requirepass(conf)), b"caf\xe9")
        with open(conf, "w") as f:
            f.write('requirepass "a\\x00b"\n')
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, tcp=[("0100007F", 6379)])
        self.program("/usr/bin/redis-cli")
        with mock.patch.object(dump, "redis_conf", lambda pid, name: conf):
            self.assertEqual(dump.host_places()[0][0]["why"], f"its requirepass (in {conf}) holds a NUL, which hb can't pass on")

    def test_a_server_that_restarted_since_the_look_isnt_dumped(self):
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, tcp=[("0100007F", 6379)])
        self.program("/usr/bin/redis-cli")
        stat_file = os.path.join(self.proc, "300", "stat")
        with open(stat_file, "w") as f:
            f.write("300 (redis-server) S 1 300 300 0 -1 4194560 " + "0 " * 12 + "777 0\n")   # started at 777
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        b["dumps_auto"] = ["redis"]
        real = dump.look_everywhere

        def look_then_restart(last):
            found = real(last)
            with open(stat_file, "w") as f:                                # another process with pid 300 now
                f.write("300 (sh) S 1 300 300 0 -1 4194560 " + "0 " * 12 + "999 0\n")
            return found
        ran = []
        with mock.patch.object(dump, "redis_conf", lambda pid, name: None), \
                mock.patch.object(dump, "look_everywhere", look_then_restart), \
                mock.patch.object(dump, "dump_one", lambda *a, **k: ran.append(a) or (None, 5, None)):
            rec = dump.dump_all(b)
        self.assertEqual(ran, [])
        self.assertEqual(rec["dumps"]["_host/redis.rdb"]["error"], "not run: its server (pid 300) stopped since hb looked")
        self.assertIsNone(dump.restarted({"started": (300, dump.started(300)), "endpoint": ["tcp", "127.0.0.1", 6379]}))
        # the same process, its port moved (Redis 7.2 does, by CONFIG SET): another may have it now
        self.assertEqual(dump.restarted({"started": (300, dump.started(300)), "endpoint": ["tcp", "127.0.0.1", 6380]}),
                         "not run: its server (pid 300) no longer listens where hb looked")
        self.bind("/run/r.sock", 300)
        here = {"started": (300, dump.started(300)), "endpoint": ["unix", self.d + "/run/r.sock"]}
        self.assertIsNone(dump.restarted(here))
        self.listeners[self.ident("/run/r.sock")] = 301                    # another took the path over since
        self.assertEqual(dump.restarted(here), "not run: its server (pid 300) no longer listens where hb looked")
        def restart_meanwhile(path):                                       # it exited while hb waited, and a
            with open(stat_file, "w") as f:                                # new one got its pid and its path
                f.write("300 (redis-server) S 1 300 300 0 -1 4194560 " + "0 " * 12 + "888 0\n")
            return 300
        self.listeners[self.ident("/run/r.sock")] = 300
        with open(stat_file, "w") as f:
            f.write("300 (redis-server) S 1 300 300 0 -1 4194560 " + "0 " * 12 + "777 0\n")
        with mock.patch.object(dump, "peer", restart_meanwhile):
            self.assertEqual(dump.restarted({**here, "started": (300, "777")}),
                             "not run: its server (pid 300) stopped since hb looked")
        os.unlink(stat_file)                                               # gone: never taken for the same one
        self.assertEqual(dump.restarted({"started": (300, None), "endpoint": ["tcp", "127.0.0.1", 6379]}),
                         "not run: its server (pid 300) stopped since hb looked")
        with mock.patch.object(dump.pwd, "getpwuid", side_effect=KeyError(100)), \
                mock.patch.object(dump, "redis_conf", lambda pid, name: "/etc/redis/redis.conf"):   # no name: said
            self.assertEqual(dump.server_place(300, "redis", self.d + "/usr/bin/redis-server", 100, "redis")["why"],
                             "its account (uid 100) has no name")

    def test_links_are_followed_one_at_a_time_through_folders_only_root_writes(self):
        real = self.program("/usr/bin/redis-cli")
        os.makedirs(self.d + "/deploy")
        os.chmod(self.d + "/deploy", 0o777)                                # another account's to change
        os.symlink(real, self.d + "/deploy/cli")                           # ... back into /usr/bin
        os.makedirs(self.d + "/opt/bin")
        os.symlink(self.d + "/deploy/cli", self.d + "/opt/bin/redis-cli")
        self.assertIsNone(dump.tool(["redis-cli"], self.d + "/opt/bin"))
        os.chmod(self.d + "/deploy", 0o755)
        # run by the path checked, its links kept: a wrapper (Debian's pg_wrapper) reads its own name
        self.assertEqual(dump.tool(["redis-cli"], self.d + "/opt/bin"), self.d + "/opt/bin/redis-cli")

    def test_a_server_whose_program_an_update_removed_is_still_found(self):
        old = self.program("/usr/bin/postgres (deleted)")                  # the running file, as /proc shows it
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/bin/{tool}")
        self.process(100, old, unix=["/run/postgresql/.s.PGSQL.5432"])
        found, _ = dump.server_processes()
        self.assertEqual([(pid, prog) for pid, _, prog, _, _ in found], [(100, self.d + "/usr/bin/postgres")])
        self.assertEqual([(p["where"], p["why"]) for p in dump.host_places()[0]], [("_host/postgres", None)])

    def test_a_server_keeps_its_name_when_hb_cant_use_its_socket(self):
        pg = self.program("/usr/bin/postgres")
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/bin/{tool}")
        self.process(100, pg, unix=["/run/pg/.s.PGSQL.5433"])
        self.assertEqual([(p["where"], p["why"]) for p in dump.host_places()[0]], [("_host/postgres-5433", None)])
        os.chmod(self.d + "/run/pg", 0o777)
        self.assertEqual([(p["where"], p["why"]) for p in dump.host_places()[0]], [
            ("_host/postgres-5433", "it listens on no socket hb can reach (only root or its account may have put one there)")])

    def test_a_redis_config_read_as_redis_reads_it(self):
        d = self.d + "/etc/redis"
        conf = self.program("/etc/redis/redis.conf", text='requirepass "old"\ninclude conf.d/*.conf\n')
        os.makedirs(d + "/conf.d")
        with open(d + "/conf.d/a.conf", "w") as f:
            f.write('requirepass ""\n')                                   # emptied: no password
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, tcp=[("0100007F", 6379)])
        os.symlink(d, os.path.join(self.proc, "300", "cwd"))                # relative: from its working folder
        self.assertEqual(dump.server_password(300, 100, conf), (None, None))
        with open(d + "/conf.d/a.conf", "w") as f:
            f.write('requirepass "a\u2028b"\n')                           # one line, whatever Unicode says
        self.assertEqual(dump.server_password(300, 100, conf), ("a\u2028b", None))
        for i in range(dump.INCLUDES_MAX + 1):
            open(f"{d}/conf.d/x{i:03}.conf", "w").close()
        self.assertEqual(dump.server_password(300, 100, conf),
                         (None, f"an include in its config names over {dump.INCLUDES_MAX} files"))
        with mock.patch.object(dump, "CONF_SECONDS", 0.3), \
                mock.patch.object(dump, "requirepass", lambda *a: time.sleep(30)):   # a stuck read
            self.assertEqual(dump.server_password(300, 100, conf), (None, f"its config ({conf}) couldn't be read in 0.3 s"))

    def test_of_two_servers_naming_one_socket_path_the_one_listening_has_it(self):
        rdb = self.program("/usr/bin/redis-server")
        self.program("/usr/bin/redis-cli")
        self.process(300, rdb, uid=100, unix=["/run/redis/redis.sock"], tcp=[("0100007F", 6379)])

        def conns():
            with mock.patch.object(dump, "redis_conf", lambda pid, name: None):
                places, _ = dump.host_places()
            return {p["where"]: p["why"] or p["recipe"][0][2][1:-2] for p in places}
        sock = self.d + "/run/redis/redis.sock"
        self.assertEqual(conns(), {"_host/redis": ["-s", sock]})
        self.process(301, rdb, uid=100, unix=["/run/redis/redis.sock"], tcp=[("0100007F", 6380)])
        os.unlink(sock)                                                    # it took the path over, as Redis does
        self.bind("/run/redis/redis.sock", 301)
        self.assertEqual(conns(), {"_host/redis": ["-h", "127.0.0.1", "-p", "6379"], "_host/redis-6380": ["-s", sock]})

    def test_what_the_restart_check_says_once_is_what_counts(self):
        place = {"source": "host", "where": "_host/redis", "image": "redis", "label": "redis", "why": None,
                 "prefix": [], "env": None, "fields": {}, "started": (300, "500"),
                 "endpoint": ["tcp", "127.0.0.1", 6379]}
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        b["dumps_auto"] = ["redis"]
        for each in (None, ["list"]):                                      # a dump, a list
            ran, answers = [], iter(["not run: it moved"])                 # back where it was when asked again
            with mock.patch.object(dump, "look_everywhere",
                                   lambda last: ([{**place, "recipe": [(".rdb", each, ["cli"])]}], {})), \
                    mock.patch.object(dump, "restarted", lambda t: next(answers, None)), \
                    mock.patch.object(dump, "dump_one", lambda *a, **k: ran.append(a) or (None, 5, None)), \
                    mock.patch.object(dump, "list_databases", lambda *a: (["db"], None)):
                rec = dump.dump_all(b)
            self.assertEqual(ran, [], each)
            self.assertEqual({d["error"] for d in rec["dumps"].values()}, {"not run: it moved"}, each)

    def test_the_package_s_config_is_where_its_server_sees_it(self):
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, cgroup="0::/user.slice", tcp=[("0100007F", 6379)])
        theirs = os.path.join(self.d, "its-root")
        os.makedirs(theirs + "/etc/hbtestredis")
        open(theirs + "/etc/hbtestredis/hbtestredis.conf", "w").close()
        self.assertIsNone(dump.redis_conf(300, "hbtestredis"))
        os.unlink(os.path.join(self.proc, "300", "root"))
        os.symlink(theirs, os.path.join(self.proc, "300", "root"))
        self.assertEqual(dump.redis_conf(300, "hbtestredis"), "/etc/hbtestredis/hbtestredis.conf")
        os.unlink(theirs + "/etc/hbtestredis/hbtestredis.conf")             # a link in its root, to a file there alone
        open(theirs + "/etc/hbtestredis/active.conf", "w").close()
        os.symlink("/etc/hbtestredis/active.conf", theirs + "/etc/hbtestredis/hbtestredis.conf")
        self.assertEqual(dump.redis_conf(300, "hbtestredis"), "/etc/hbtestredis/hbtestredis.conf")
        os.unlink(theirs + "/etc/hbtestredis/hbtestredis.conf")            # a link to it/: a folder or nothing
        os.symlink("/etc/hbtestredis/active.conf/", theirs + "/etc/hbtestredis/hbtestredis.conf")
        self.assertIsNone(dump.redis_conf(300, "hbtestredis"))
        open(theirs + "/etc/hbtestredis.conf", "w").close()                # the next place it looks
        self.assertEqual(dump.redis_conf(300, "hbtestredis"), "/etc/hbtestredis.conf")
        os.unlink(theirs + "/etc/hbtestredis/active.conf")
        os.unlink(theirs + "/etc/hbtestredis.conf")
        self.assertIsNone(dump.redis_conf(300, "hbtestredis"))

    def test_the_run_s_time_is_counted_after_the_wait_for_a_listener(self):
        place = {"source": "host", "where": "_host/redis", "image": "redis", "label": "redis", "why": None,
                 "prefix": [], "env": None, "fields": {}, "started": (300, "500"),
                 "endpoint": ["unix", "/run/redis.sock"]}
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        b["dumps_auto"] = ["redis"]
        for each in (None, ["list"]):                                      # a dump, a list
            clock, ran = [1000.0], []

            def slow(t):                                                   # its queue full till past the end
                clock[0] += dump.RUN_SECONDS
                return None
            with mock.patch.object(dump, "look_everywhere",
                                   lambda last: ([{**place, "recipe": [(".rdb", each, ["cli"])]}], {})), \
                    mock.patch.object(dump.time, "monotonic", lambda: clock[0]), \
                    mock.patch.object(dump, "restarted", slow), \
                    mock.patch.object(dump, "dump_one", lambda *a, **k: ran.append(a) or (None, 5, None)), \
                    mock.patch.object(dump, "list_databases", lambda *a: ran.append(a) or (["db"], None)):
                rec = dump.dump_all(b)
            self.assertEqual(ran, [], each)
            self.assertEqual({d["error"] for d in rec["dumps"].values()},
                             {f"not run: this run had used up its {dump.RUN_SECONDS / 3600:g} h"}, each)

    def test_a_socket_counts_when_the_server_itself_listens_on_it(self):
        rdb = self.program("/usr/bin/redis-server")
        self.program("/usr/bin/redis-cli")
        self.process(300, rdb, uid=100, unix=["/run/iso/redis.sock"])

        def conn():
            with mock.patch.object(dump, "redis_conf", lambda pid, name: None):
                places, _ = dump.host_places()
            return places[0]["why"] or places[0]["recipe"][0][2][1:-2]
        nowhere = "it listens on no socket hb can reach (only root or its account may have put one there)"
        iso = self.d + "/run/iso/redis.sock"
        self.assertEqual(conn(), ["-s", iso])
        # its path a link to another server's socket (in hb's view, or below a root of its own)
        self.bind("/run/shared/redis.sock", 999)
        os.unlink(iso)
        os.symlink(self.d + "/run/shared/redis.sock", iso)
        self.assertEqual(conn(), nowhere)
        self.listeners[self.ident("/run/shared/redis.sock")] = 300          # a link to its very own: fine
        self.assertEqual(conn(), ["-s", self.d + "/run/shared/redis.sock"])
        # its own, but by another name (Postgres' port is read off the name)
        self.bind("/run/shared/other.sock", 300)
        os.unlink(iso)
        os.symlink(self.d + "/run/shared/other.sock", iso)
        self.assertEqual(conn(), nowhere)
        # systemd listens for it (started by its socket): not the server itself
        os.unlink(iso)
        self.bind("/run/iso/redis.sock", 1)
        self.assertEqual(conn(), nowhere)

    def test_a_server_listening_on_nothing_yet_holds_its_name(self):
        pg = self.program("/usr/bin/postgres")
        for tool in ("psql", "pg_dump", "pg_dumpall"):
            self.program(f"/usr/bin/{tool}")
        self.process(100, pg)                                              # restarting: not bound yet
        self.assertEqual(dump.host_places(), (None, f"{self.d}/usr/bin/postgres (pid 100) listens on nothing (starting or stopping?)"))
        shutil.rmtree(os.path.join(self.proc, "100"))
        self.process(100, pg, abstract=["/run/pg/.s.PGSQL.5433"])           # an abstract socket alone: up
        self.assertEqual([(p["where"], p["why"]) for p in dump.host_places()[0]], [
            ("_host/postgres-5433", "it listens on no socket hb can reach (only root or its account may have put one there)")])
        shutil.rmtree(os.path.join(self.proc, "100"))
        my = self.program("/usr/sbin/mysqld")
        for tool in ("mysql", "mysqldump"):
            self.program(f"/bin/{tool}")
        self.process(100, my, uid=27, unix=["/run/mysqld/mysqld.sock"])    # skip-networking: a socket alone
        self.assertEqual([(p["where"], p["why"]) for p in dump.host_places()[0]], [("_host/mysql", None)])

    def test_the_config_reader_holds_nothing_of_hb_s_and_says_how_it_ended(self):
        conf = self.program("/etc/redis/redis.conf", text="requirepass x\n")
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, tcp=[("0100007F", 6379)])
        raw = os.open(self.d + "/lock", os.O_CREAT | os.O_RDWR, 0o600)     # hb's lock, say
        held = fcntl.fcntl(raw, fcntl.F_DUPFD, 10)                         # above the child's answer (3)
        os.close(raw)
        lock = (os.fstat(held).st_dev, os.fstat(held).st_ino)
        saved = os.dup(0)
        os.dup2(held, 0)                                                   # and on 0: hb started without stdin
        try:
            def still(*a):
                found = []
                for fd in (0, held):
                    try:
                        st = os.fstat(fd)
                        found.append("held" if (st.st_dev, st.st_ino) == lock else "-")
                    except OSError:
                        found.append("-")
                return ",".join(found)
            asked = []
            with mock.patch.object(dump, "requirepass", still), \
                    mock.patch.object(dump.os, "getgrouplist", lambda *a: asked.append(os.getpid()) or [os.getgid()]):
                self.assertEqual(dump.server_password(300, 100, conf), ("-,-", None))
            self.assertEqual(asked, [os.getpid()])                         # the box's groups, before its root

            def half(*a):                                                  # a part said, then a crash
                os.write(3, b"=par")
                os._exit(1)
            with mock.patch.object(dump, "requirepass", half):
                self.assertEqual(dump.server_password(300, 100, conf), (None, f"its config ({conf}) couldn't be read"))
            with mock.patch.object(dump.os, "fork", side_effect=BlockingIOError(11, "Resource temporarily unavailable")):
                self.assertEqual(dump.server_password(300, 100, conf),
                                 (None, "its config couldn't be read: Resource temporarily unavailable"))
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(held)

    def test_the_config_reader_takes_the_server_s_own_groups(self):
        self.process(300, self.program("/usr/bin/redis-server"), uid=100, tcp=[("0100007F", 6379)])
        account = dump.pwd.getpwuid(100)
        with mock.patch.object(dump.os, "getgrouplist", lambda *a: [4242]):
            self.assertEqual(dump.process_groups(300, account), (os.getgid(), [4242]))   # unknown: the box's
            with open(os.path.join(self.proc, "300", "status"), "a") as f:
                f.write("Gid:\t993\t994\t994\t994\nGroups:\t994 1001 \n")
            self.assertEqual(dump.process_groups(300, account), (994, [994, 1001]))      # what it runs with
            with open(os.path.join(self.proc, "300", "status"), "w") as f:
                f.write("Uid:\t100\t100\t100\t100\nGid:\t993\t994\t994\t994\nGroups:\n")
            self.assertEqual(dump.process_groups(300, account), (994, []))

    def test_a_redis_config_line_as_redis_parts_it(self):
        self.assertEqual(dump.split_args('requirepass prefix" two"'), ["requirepass", "prefix two"])
        self.assertEqual(dump.split_args("requirepass 'it\\'s'"), ["requirepass", "it's"])
        self.assertEqual(dump.split_args('requirepass "a\\x41\\n"'), ["requirepass", "aA\n"])
        self.assertEqual(dump.split_args('requirepass "a\\xff"'), ["requirepass", "a\udcff"])   # the byte kept
        self.assertIsNone(dump.split_args('requirepass "open'))                 # Redis refuses these lines
        self.assertIsNone(dump.split_args('requirepass "a"b'))
        self.assertEqual(dump.split_args("requirepass\ta\u2028b"), ["requirepass", "a\u2028b"])
        d = self.d + "/etc/redis"
        conf = self.program("/etc/redis/redis.conf", text="requirepass first\ninclude /etc/redis/1.conf\n")
        for i in range(1, dump.CONF_DEPTH + 2):                            # includes deeper than hb reads
            with open(f"{d}/{i}.conf", "w") as f:
                f.write(f"include {d}/{i + 1}.conf\n" if i <= dump.CONF_DEPTH else "requirepass deep\n")
        with open(conf, "w") as f:
            f.write(f"requirepass first\ninclude {d}/1.conf\n")
        with self.assertRaisesRegex(ValueError, "deep"):
            dump.requirepass(conf)
        with open(conf, "w") as f:
            f.write("requirepass first\n" + "#" * (dump.CONF_BYTES) + "\nrequirepass later\n")
        with self.assertRaisesRegex(ValueError, "over 1024 KB"):
            dump.requirepass(conf)

    def test_a_server_on_the_box_nothing_dumps_is_noted(self):
        self.box()
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["backup"].update(dumps_auto=["postgres"], paths=[self.state], repo="/srv/restic")
        with mock.patch.object(dump, "redis_conf", lambda pid, name: None), \
                mock.patch.object(dump, "dump_one", lambda t, dest, limit, timeout=0: (None, 5, None)), \
                mock.patch.object(dump, "list_databases", lambda t, scratch, timeout=0: ([b"app"], None)):
            rec = dump.dump_all(cfg["backup"])
        self.assertEqual(sorted(rec["dumps"]), ["_host/postgres-5433.globals.sql", "_host/postgres-5433/app.sql",
                                                "_host/postgres.globals.sql", "_host/postgres/app.sql"])
        self.assertEqual(rec["dumps"]["_host/postgres/app.sql"]["where"], "_host/postgres")
        self.assertEqual(dump.verdict(cfg), (1, "warn: 2 database servers on the box no rule dumps, "
                                                "_host/mariadb (mariadb) and more (sudo hb dump list)"))
        cfg["backup"]["dumps_ignore"] = ["redis"]                          # a cache: as its image would be
        cfg["backup"]["dumps_auto"].append("mysql")
        self.assertEqual(dump.verdict(cfg)[0], 0)


# --- docker's and podman's containers --------------------------------------------------------------

# docker: `ps` lists {d}/ps (id, name, state; with -q the ids alone, or {d}/ps-q; fails when {d}/fail-ps exists);
# `container inspect` prints {d}/inspect.json (then exits with {d}/inspect-rc's code, if there);
# `exec ID ...` logs its arguments and prints a dump naming the container
DOCKER = """#!/bin/sh
d={d}
case "$1" in
  --version) echo "Docker version 29.1.0, build x" ;;
  ps) [ -e "$d/fail-ps" ] && {{ echo "Cannot connect to the Docker daemon" >&2; exit 1; }}
      case "$*" in *" -q"*) if [ -e "$d/ps-q" ]; then cat "$d/ps-q"; else cut -f1 "$d/ps"; fi ;; *) cat "$d/ps" ;; esac ;;
  container) echo "$*" > "$d/inspect.args"; cat "$d/inspect.json"
             [ -e "$d/inspect-rc" ] && {{ echo "Error response from daemon: something" >&2; exit "$(cat "$d/inspect-rc")"; }} ;;
  exec) echo "$*" >> "$d/exec.log"; id="$2"; shift 2
        case "$*" in *"psql"*) printf 'app\\n'; exit 0 ;; *"mariadb"*"-e"*) printf 'shop\\n'; exit 0 ;; esac
        echo "-- dump of $id: $*" ;;
esac
"""


def container(cid, name, image, status="running"):
    return {"Id": cid, "Name": "/" + name, "Config": {"Image": image}, "State": {"Status": status}}


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.state = temp_state(self)
        self.addCleanup(shutil.rmtree, self.state, True)
        d = self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(f"{d}/docker", "w") as f:
            f.write(DOCKER.format(d=d))
        os.chmod(f"{d}/docker", 0o755)
        os.makedirs(os.path.join(d, "proc"))                               # no process on the box
        for name, value in (("ENGINES", {"docker": [f"{d}/docker"]}), ("PROC", os.path.join(d, "proc")),
                            ("KUBECTL", [os.path.join(d, "no-kubectl")])):
            self.addCleanup(setattr, dump, name, getattr(dump, name))
            setattr(dump, name, value)
        patcher = mock.patch.object(dump, "engine_on", lambda engine: not os.path.exists(f"{d}/down"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.containers([container("aa11", "shop-db", "postgres:17-alpine"),
                         container("bb22", "cache", "docker.io/library/redis:7"),
                         container("cc33", "wp-db", "mariadb:11.4"),
                         container("dd44", "web", "nginx:1"),
                         container("ee55", "my.db", "mysql:8.4"),
                         container("ff66", "old-pg", "postgres:16", status="paused")])

    def containers(self, items, inspect=None):
        """What ps lists; inspect answers for inspect (those listed when None)."""
        with open(f"{self.d}/ps", "w") as f:
            f.write("".join(f"{c['Id']}\t{c['Name'][1:]}\t{c['State']['Status']}\n" for c in items))
        with open(f"{self.d}/inspect.json", "w") as f:
            json.dump(items if inspect is None else inspect, f)

    def cfg(self, auto=("postgres", "mysql", "redis"), dumps=()):
        c = copy.deepcopy(config.DEFAULTS)
        c["backup"].update(dumps_auto=list(auto), dumps=list(dumps), paths=[self.state], repo="/srv/restic")
        return c

    def test_running_containers_by_their_names(self):
        places, why = dump.engine_places("docker")
        self.assertIsNone(why)
        self.assertEqual([(p["where"], p["why"], p["prefix"][-2:]) for p in places], [
            ("_docker/shop-db", None, ["exec", "aa11"]), ("_docker/cache", None, ["exec", "bb22"]),
            ("_docker/wp-db", None, ["exec", "cc33"]), ("_docker/web", None, ["exec", "dd44"]),
            ("_docker/my.db", "a name hb won't use in a file name", ["exec", "ee55"]),
            ("_docker/old-pg", "container paused", ["exec", "ff66"])])

    def test_hb_s_own_rules_for_the_official_images(self):
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(sorted((k, d["ok"]) for k, d in rec["dumps"].items()), [
            ("_docker/cache.rdb", True),
            ("_docker/my.db/*.sql", False),                                # a name hb won't use
            ("_docker/old-pg.globals.sql", False), ("_docker/old-pg/*.sql", False),          # paused: owed
            ("_docker/shop-db.globals.sql", True), ("_docker/shop-db/app.sql", True),
            ("_docker/wp-db.users.sql", True), ("_docker/wp-db/shop.sql", True)])
        with open(os.path.join(dump.folder(), "_docker/shop-db/app.sql")) as f:
            self.assertIn("pg_dump -w", f.read())
        with open(os.path.join(dump.folder(), "_docker/shop-db/app.sql")) as f:
            self.assertTrue(f.read().rstrip().endswith("sh app"))           # the name, last
        with open(f"{self.d}/exec.log") as f:
            self.assertTrue(all(line.startswith("exec ") for line in f))
        self.assertEqual(rec["inventory"], [["_docker/cache", "docker.io/library/redis:7"],
                                            ["_docker/my.db", "mysql:8.4"], ["_docker/old-pg", "postgres:16"],
                                            ["_docker/shop-db", "postgres:17-alpine"], ["_docker/wp-db", "mariadb:11.4"]])

    def test_a_rule_for_an_image_takes_over_from_hb_s_own(self):
        rule = {"images": ["postgres"], "command": ["pg_dumpall"], "suffix": ".all.sql"}
        found = dump.targets(dump.engine_places("docker")[0], [rule], ["postgres"])
        self.assertEqual([(t["key"], t["command"]) for t in found], [("_docker/old-pg.all.sql", ["pg_dumpall"]),
                                                                     ("_docker/shop-db.all.sql", ["pg_dumpall"])])
        cfg = self.cfg(auto=["postgres"])
        dump.dump_all(cfg["backup"])
        self.assertEqual(dump.verdict(cfg)[1], "warn: 2 of 4 dumps failed (sudo hb dump status); "
                                               "3 database containers no rule dumps, _docker/cache "
                                               "(docker.io/library/redis:7) and more (sudo hb dump list)")

    def test_an_engine_that_cant_be_asked_owes_what_it_had(self):
        first = dump.dump_all(self.cfg()["backup"])
        open(f"{self.d}/fail-ps", "w").close()
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(rec["errors"], {"docker": "docker ps: Cannot connect to the Docker daemon"})
        d = rec["dumps"]["_docker/shop-db/app.sql"]
        self.assertEqual((d["ok"], d["error"], d["last_ok"]), (False, "docker's containers couldn't be listed", first["ts"]))
        self.assertIn("_docker/old-pg/*.sql", rec["dumps"])                # its list, unread
        self.assertEqual(rec["inventory"], first["inventory"])
        self.assertEqual(dump.verdict(self.cfg()), (1, "warn: docker's containers couldn't be listed (sudo hb dump status)"))
        os.unlink(f"{self.d}/fail-ps")
        open(f"{self.d}/down", "w").close()                                # stopped since: still owed
        dump.engine_on = lambda engine: False
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(rec["errors"], {"docker": "docker isn't running"})
        self.assertFalse(rec["dumps"]["_docker/cache.rdb"]["ok"])
        out = io.StringIO()
        umask = os.umask(0o022)
        os.umask(umask)
        self.addCleanup(os.umask, umask)                                   # do_run sets the process's
        with contextlib.redirect_stdout(out):
            self.assertEqual(dump.do_run(self.cfg()), 1)
        self.assertIn("docker's containers couldn't be listed: docker isn't running", out.getvalue())

    def test_a_stopped_container_it_dumped_stays_owed_until_removed(self):
        items = [container("aa11", "shop-db", "postgres:17-alpine"), container("bb22", "cache", "redis:7")]
        self.containers(items)
        first = dump.dump_all(self.cfg()["backup"])
        items[0]["State"]["Status"] = "exited"
        job = container("cc33", "pg-job", "postgres:17", status="exited")    # never seen running: not one
        self.containers(items + [job])
        rec = dump.dump_all(self.cfg()["backup"])
        d = rec["dumps"]["_docker/shop-db/app.sql"]
        self.assertEqual((d["ok"], d["error"], d["last_ok"]), (False, "container exited", first["ts"]))
        self.assertFalse(any(k.startswith("_docker/pg-job") for k in rec["dumps"]))
        with open(f"{self.d}/inspect.args") as f:
            self.assertNotIn("cc33", f.read())
        self.assertTrue(dump.dump_all(self.cfg()["backup"])["dumps"]["_docker/shop-db/app.sql"]["error"])   # still
        self.containers(items[1:] + [job])                                 # removed: no longer owed
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(sorted(rec["dumps"]), ["_docker/cache.rdb"])

    def test_a_container_by_its_own_name_and_never_one_not_seen_running(self):
        items = [container("aa11", "db", "postgres:17-alpine")]
        self.containers(items)
        dump.dump_all(self.cfg()["backup"])
        with open(f"{self.d}/ps", "w") as f:                               # stopped, a link's name beside its own
            f.write("aa11\tdb,web/db\texited\nbb22\tnew\tstopped\ncc33\tother\tinitialized\ndd44\tgoing\tstopping\n")
        items[0]["State"]["Status"] = "exited"
        with open(f"{self.d}/inspect.json", "w") as f:
            json.dump(items + [container("bb22", "new", "postgres:17", "stopped"),
                               container("dd44", "going", "postgres:17", "stopping")], f)
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(rec["dumps"]["_docker/db/app.sql"]["error"], "container exited")
        with open(f"{self.d}/inspect.args") as f:
            self.assertEqual(f.read().split()[2:], ["aa11", "dd44"])       # podman's stopped, initialized: unseen

    def test_a_container_inspect_couldnt_answer_for_is_unknown_not_gone(self):
        items = [container("aa11", "shop-db", "postgres:17-alpine"), container("bb22", "cache", "redis:7")]
        self.containers(items)
        dump.dump_all(self.cfg()["backup"])
        self.containers(items, inspect=items[1:])
        with open(f"{self.d}/inspect-rc", "w") as f:
            f.write("1")
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual(rec["errors"], {"docker": "docker container inspect: Error response from daemon: something"})
        self.assertEqual(rec["dumps"]["_docker/shop-db/app.sql"]["error"], "docker's containers couldn't be listed")
        with open(f"{self.d}/ps-q", "w") as f:                             # removed in between: gone
            f.write("bb22\n")
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual((rec["errors"], sorted(rec["dumps"])), ({}, ["_docker/cache.rdb"]))

    def test_forget_takes_what_is_gone_for_good_out_of_the_record(self):
        dump.dump_all(self.cfg()["backup"])
        open(f"{self.d}/fail-ps", "w").close()                             # docker can't be asked: all owed
        dump.dump_all(self.cfg()["backup"])

        def forget(*wheres):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = dump.do_forget(list(wheres))
            return rc, out.getvalue()
        self.assertEqual(forget("_docker/shop-db"),
                         (0, "forgot _docker/shop-db\n3 dumps no longer owed; the next run looks again\n"))
        rec = dump.read_record()
        self.assertFalse(any(k.startswith("_docker/shop-db") for k in rec["dumps"]))
        self.assertNotIn(["_docker/shop-db", "postgres:17-alpine"], rec["inventory"])
        self.assertIn("docker", rec["errors"])                             # the rest still owed
        rec["errors"]["podman"] = "podman ps: something"                   # another engine's: not forgotten
        dump.util.write_json(os.path.join(dump.folder(), "hb-dump.json"), rec)
        self.assertEqual(forget("_docker/")[0], 0)
        self.assertEqual(dump.read_record()["errors"], {"podman": "podman ps: something"})
        del rec["errors"]["podman"]
        rec = {**dump.read_record(), "errors": {}}
        dump.util.write_json(os.path.join(dump.folder(), "hb-dump.json"), rec)
        self.assertEqual(dump.verdict(self.cfg()), (1, "warn: no database found to dump (sudo hb dump list)"))
        self.assertEqual(forget("_docker"), (1, "the last run's record has nothing at _docker\n"))
        os.unlink(f"{self.d}/fail-ps")
        open(f"{self.d}/down", "w").close()                                # uninstalled: not looked at again
        self.assertEqual(dump.dump_all(self.cfg()["backup"])["errors"], {})

    def test_forget_keeps_what_it_couldnt_remove_and_says_so(self):
        dump.dump_all(self.cfg()["backup"])
        real = os.unlink

        def unlink(path, *a, **k):
            if path.endswith("cache.rdb"):
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)
        out = io.StringIO()
        with mock.patch.object(dump.os, "unlink", unlink), contextlib.redirect_stdout(out):
            self.assertEqual(dump.do_forget(["_docker/cache"]), 1)
        self.assertIn("NOT FORGOTTEN (its file stays): _docker/cache.rdb: Permission denied", out.getvalue())
        self.assertNotIn("forgot _docker/cache", out.getvalue())
        rec = dump.read_record()
        self.assertIn("_docker/cache.rdb", rec["dumps"])
        self.assertIn("_docker/cache", [w for w, _ in dump.recorded_inventory(rec)])

    def test_forget_never_clears_what_a_stuck_place_owed(self):
        globals_, app = "_docker/shop-db.globals.sql", "_docker/shop-db/app.sql"
        real = os.unlink

        def unlink(path, *a, **k):
            if path.endswith(app):
                raise PermissionError(1, "Operation not permitted")       # immutable, say
            return real(path, *a, **k)

        def forget():
            with mock.patch.object(dump.os, "unlink", unlink), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dump.do_forget(["_docker/shop-db"]), 1)
            return dump.read_record()["dumps"]
        dump.dump_all(self.cfg()["backup"])
        rec = dump.read_record()
        self.assertEqual(sorted(k for k, d in rec["dumps"].items() if d["where"] == "_docker/shop-db"), [globals_, app])
        rec["dumps"][globals_].update(ok=False, error="it failed", last_ok=None, first_seen=1)   # overdue, no file
        os.unlink(os.path.join(dump.folder(), globals_))
        dump.util.write_json(os.path.join(dump.folder(), "hb-dump.json"), rec)
        after = forget()
        self.assertEqual((after[globals_]["error"], after[globals_]["first_seen"]), ("it failed", 1))   # still overdue
        self.assertTrue(after[app]["ok"])
        # a good dump whose file this forget took, beside one that stays: owed again, since its last good one
        dump.dump_all(self.cfg()["backup"])
        last_ok = dump.read_record()["dumps"][globals_]["last_ok"]
        after = forget()
        self.assertEqual((after[globals_]["ok"], after[globals_]["last_ok"], after[globals_]["error"]),
                         (False, last_ok, "its file went with an hb dump forget that couldn't finish"))
        self.assertFalse(os.path.exists(os.path.join(dump.folder(), globals_)))
    def test_forget_stopped_halfway_leaves_nothing_counted_good(self):
        dump.dump_all(self.cfg()["backup"])
        real, calls = dump.util.write_json, []

        def write(path, rec):
            calls.append(path)
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return real(path, rec)
        with mock.patch.object(dump.util, "write_json", write), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(OSError):
                dump.do_forget(["_docker/shop-db"])
        dumps = dump.read_record()["dumps"]
        self.assertEqual({dumps[k]["ok"] for k in ("_docker/shop-db.globals.sql", "_docker/shop-db/app.sql")}, {False})
        self.assertFalse(os.path.exists(os.path.join(dump.folder(), "_docker/shop-db/app.sql")))

    def test_forget_puts_its_mark_on_the_disk_before_it_removes(self):
        dump.dump_all(self.cfg()["backup"])
        events, real_unlink, real_fsync = [], os.unlink, os.fsync

        def fsync(fd):
            events.append(("fsync", os.readlink(f"/proc/self/fd/{fd}")))
            return real_fsync(fd)

        def unlink(path, *a, **k):
            events.append(("unlink", path))
            return real_unlink(path, *a, **k)
        with mock.patch.object(dump.os, "fsync", fsync), mock.patch.object(dump.os, "unlink", unlink), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dump.do_forget(["_docker/cache"]), 0)
        first = next(i for i, (kind, path) in enumerate(events) if kind == "unlink" and path.endswith("cache.rdb"))
        synced = [path for kind, path in events[:first] if kind == "fsync"]
        self.assertIn(os.path.realpath(os.path.join(dump.folder(), "hb-dump.json")), synced)
        self.assertIn(os.path.realpath(dump.folder()), synced)

    def test_forget_takes_a_good_dump_s_file_with_it(self):
        dump.dump_all(self.cfg()["backup"])
        path = os.path.join(dump.folder(), "_docker/cache.rdb")
        self.assertTrue(os.path.exists(path))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dump.do_forget(["_docker/cache", "_docker/shop-db"]), 0)
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.join(dump.folder(), "_docker/shop-db")))   # its folder too
        self.assertTrue(os.path.exists(os.path.join(dump.folder(), "_docker/wp-db.users.sql")))

    def test_known_images_dont_pile_up_while_another_place_fails(self):
        dump.PROC = os.path.join(self.d, "no-proc")                        # the box's servers can't be listed
        for name in ("app-a", "app-b", "app-c"):
            self.containers([container("aa11", "db", f"registry.example/{name}:1")])
            rec = dump.dump_all(self.cfg(dumps=[{"images": [name], "command": ["dump-it"]}])["backup"])
            self.assertEqual(list(rec["errors"]), ["host"])
        self.assertEqual(rec["known"], ["app-c"])

    def test_a_box_without_an_engine_or_a_cluster_looks_at_neither(self):
        dump.ENGINES = {"docker": [os.path.join(self.d, "no-docker")]}
        dump.engine_on = mock.MagicMock(side_effect=lambda e: dump.shutil.which(dump.ENGINES[e][0]) is not None)
        rec = dump.dump_all(self.cfg()["backup"])
        self.assertEqual((rec["errors"], rec["dumps"], rec["inventory"]), ({}, {}, []))
        self.assertEqual(dump.verdict(self.cfg()), (1, "warn: no database found to dump (sudo hb dump list)"))

    def test_docker_is_asked_only_when_it_runs_and_is_docker(self):
        fresh = load_tool("dump")                                           # its engine_on, not setUp's stand-in
        fresh.ENGINES = {"docker": [f"{self.d}/docker"], "podman": [f"{self.d}/docker"]}
        fresh.PROC = os.path.join(self.d, "proc")

        def daemon(pid, comm, uid):
            os.makedirs(f"{fresh.PROC}/{pid}", exist_ok=True)
            with open(f"{fresh.PROC}/{pid}/comm", "w") as f:
                f.write(comm + "\n")
            with open(f"{fresh.PROC}/{pid}/status", "w") as f:
                f.write(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        daemon(10, "dockerd", 1001)                                         # a user's own (rootless): not root's
        self.assertFalse(fresh.engine_on("docker"))                         # a socket-started one isn't started
        daemon(11, "dockerd", 0)
        self.assertTrue(fresh.engine_on("docker"))
        with open(f"{self.d}/docker", "w") as f:                            # podman's stand-in: podman is asked itself
            f.write('#!/bin/sh\necho "podman version 5.8.9"\n')
        self.assertFalse(fresh.engine_on("docker"))
        fresh.PODMAN_STORAGE = (os.path.join(self.d, "storage"),)
        fresh.STORAGE_CONF = (os.path.join(self.d, "storage.conf"),)
        with mock.patch.object(fresh.os, "geteuid", lambda: 0):
            self.assertFalse(fresh.engine_on("podman"))                     # root's, never used: nothing set up
            os.makedirs(fresh.PODMAN_STORAGE[0])
            self.assertTrue(fresh.engine_on("podman"))
            os.rmdir(fresh.PODMAN_STORAGE[0])                              # moved elsewhere by its storage.conf
            with open(fresh.STORAGE_CONF[0], "w") as f:
                f.write(f'[storage]\ndriver = "overlay"\n  graphroot = "{self.d}/srv-containers"\nrunroot="/run/nowhere"\n')
            self.assertFalse(fresh.engine_on("podman"))
            os.makedirs(f"{self.d}/srv-containers")
            self.assertTrue(fresh.engine_on("podman"))


class AutoSettingsTest(unittest.TestCase):
    def test_dumps_auto_is_checked(self):
        b = copy.deepcopy(config.DEFAULTS)["backup"]
        self.assertIsNone(dump.settings_problem(b))
        b["dumps_auto"] = ["postgres", "mysql", "redis"]
        self.assertIsNone(dump.settings_problem(b))
        for bad, word in (("mysql", "must be a list"), (["mongo"], "'mongo' isn't one of postgres, mysql, redis"),
                          ([1], "must be a list")):
            b["dumps_auto"] = bad
            self.assertIn(word, dump.settings_problem(b) or "", bad)

    def test_the_recipes_shell_fails_saying_why(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        def run(command, env=(), tools=()):
            for name, text in dict(tools).items():
                with open(f"{d}/{name}", "w") as f:
                    f.write(text)
                os.chmod(f"{d}/{name}", 0o755)
            return subprocess.run(command, env={"PATH": f"{d}:/usr/bin:/bin", **dict(env)}, capture_output=True, text=True)
        # a password file that can't be read stops it, saying so (never a login without it)
        each = dump.RECIPES["postgres"][0][1]
        r = run(each, {"POSTGRES_PASSWORD_FILE": f"{d}/nope"}, {"psql": '#!/bin/sh\necho "pw=$PGPASSWORD"\n'})
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"the password file {d}/nope can't be read", r.stderr)
        with open(f"{d}/pw", "w") as f:
            f.write("s3 cret\n")
        self.assertEqual(run(each, {"POSTGRES_PASSWORD_FILE": f"{d}/pw"}).stdout, "pw=s3 cret\n")
        # MariaDB's users: a --help that fails is a failed dump, never the note that stands for one
        users = dump.RECIPES["mariadb"][-1][2]
        r = run(users, tools={"mariadb-dump": '#!/bin/sh\n[ "$1" = --help ] && exit 9\necho dumped\n'})
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("mariadb-dump --help: exit 9", r.stderr)
        fake = '#!/bin/sh\ncase "$1" in --help) echo "{}";; --version) echo v;; *) echo "dumped $*";; esac\n'
        self.assertEqual(run(users, tools={"mariadb-dump": fake.format("  --system=name")}).stdout,
                         "dumped -uroot --system=users\n")
        r = run(users, tools={"mariadb-dump": fake.format("  --tab=name")})
        self.assertEqual((r.returncode, r.stdout), (0, "-- v: no --system=users, the users are in mysql.sql\n"))
        os.unlink(f"{d}/mariadb-dump")                                     # an older MariaDB's name alone
        r = run(users, tools={"mysqldump": fake.format("  --tab=name")})
        self.assertEqual((r.returncode, r.stdout), (0, "-- v: no --system=users, the users are in mysql.sql\n"))
        # MySQL's dumps (mysqldump's) carry no GTIDs: each file loads on its own; MariaDB has no such option
        self.assertIn("--set-gtid-purged=OFF", dump.RECIPES["mysql"][0][2][2])
        self.assertNotIn("--set-gtid-purged", dump.RECIPES["mariadb"][0][2][2])

    def test_the_recipes_are_commands_and_the_images_known(self):
        for name, recipe in dump.RECIPES.items():
            for suffix, each, command in recipe:
                self.assertTrue(dump.is_command(command) and (each is None or dump.is_command(each)), name)
                self.assertRegex(suffix, dump.SUFFIX.pattern)
        self.assertLessEqual(set(dump.AUTO_IMAGES), dump.DATABASE_IMAGES)
        self.assertEqual(set(dump.FLAVOURS.values()), set(dump.AUTO))
        self.assertEqual(dump.source_of("_docker/x"), "docker")
        self.assertEqual(dump.source_of("_host/redis"), "host")
        self.assertEqual(dump.source_of("shop/postgres-0/postgres"), "k8s")


if __name__ == "__main__":
    unittest.main()
