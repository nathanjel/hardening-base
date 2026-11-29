"""hb-dump: which containers get dumped, what a run leaves in /var/lib/hb/dumps, and the verdict."""
import contextlib
import copy
import io
import json
import os
import resource
import shutil
import stat
import sys
import tempfile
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
        self.pods(PODS)

    def pods(self, items):
        with open(f"{self.d}/pods.json", "w") as f:
            json.dump({"items": items}, f)

    def cfg(self, dumps=None, paths=("/etc", "/var/lib/hb"), max_mb=None):
        c = copy.deepcopy(config.DEFAULTS)
        c["backup"]["dumps"] = [{"images": ["postgres", "postgresql"], "command": PG}] if dumps is None else dumps
        c["backup"]["paths"] = [p.replace("/var/lib/hb", self.state) for p in paths]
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
        found = dump.targets({"items": PODS}, self.cfg()["backup"]["dumps"])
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
        found = dump.targets({"items": [PODS[0], PODS[0]]}, self.cfg()["backup"]["dumps"])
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
        found = dump.targets({"items": [pod("app", "web-0", ("web", "nginx:1"),
                                            init=[("pg", "postgres:16", "Always"), ("seed", "postgres:16", None)])]},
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

    def test_a_retry_gets_only_what_is_left_of_the_time(self):
        calls, clock = [], [1000.0]

        def into(part, cmd, limit, over=None, timeout=None):
            calls.append(timeout)
            clock[0] += 7
            return (-15, "", None, 0) if len(calls) == 1 else (0, "", None, 5)
        with mock.patch.object(dump, "into", into), mock.patch.object(dump.time, "monotonic", lambda: clock[0]):
            self.assertEqual(dump.into_twice("p", ["x"], 10, timeout=10), (0, "", None, 5, "killed by SIGTERM"))
            self.assertEqual(calls, [10, 3])
            calls.clear()
            self.assertEqual(dump.into_twice("p", ["x"], 10, timeout=5), (-15, "", None, 0, None))
            self.assertEqual(calls, [5])                                   # no time left: no second try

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
        self.assertEqual(dump.verdict(self.cfg(dumps=[])), (0, "ok: not configured (backup.dumps is empty)"))
        self.assertEqual(dump.verdict(self.cfg(dumps=[{"images": "x"}]))[0], 2)
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 1)
        self.assertIn("no dumps yet", line)
        self.pods(PODS[:3])
        self.run_dumps()
        rc, line = dump.verdict(self.cfg())
        self.assertEqual(rc, 0, line)
        self.assertRegex(line, r"^ok: 3 dumps made 0 h ago, 0\.0 MB$")
        rc, line = dump.verdict(self.cfg(paths=("/etc",)))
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


if __name__ == "__main__":
    unittest.main()
