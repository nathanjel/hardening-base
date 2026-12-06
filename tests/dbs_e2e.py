"""hb dump against real databases in docker (and podman) containers, from this box: each one's
dumps are made as hb dump run makes them (backup.dumps_auto), then loaded into a fresh server
from the same image and compared with what was there.

  python3 tests/dbs_e2e.py          needs docker (and the images below; podman's part runs where
                                    podman is). Run by tests/dbs-e2e.sh docker.

Only containers this run starts are looked at (a label of its own), and they are removed when it
ends. Exit 0 when every check passed."""
import copy
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tools import load_tool  # noqa: E402
from hbkit import config, util  # noqa: E402

dump = load_tool("dump")
RUN = uuid.uuid4().hex[:8]
LABEL = f"hb-dbs-e2e={RUN}"
PG, MARIADB, MYSQL = "postgres:17-alpine", "mariadb:11.4", "mysql:8.4"
REDIS, REDIS6, VALKEY = "redis:7-alpine", "redis:6.2-alpine", "valkey/valkey:8-alpine"
started = {"docker": [], "podman": []}
failures = []


def sh(*cmd, input=None, check=True, timeout=300):
    p = subprocess.run(cmd, capture_output=True, text=True, input=input, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd[:6])}...: exit {p.returncode}: {p.stderr.strip()[-500:]}")
    return p.stdout


def expect(what, ok, detail=""):
    print(f"  {'ok  ' if ok else 'FAIL'} {what}" + (f": {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(what)


def start(name, image, *args, env=(), engine="docker", create_only=False):
    full = f"hbe2e-{RUN}-{name}"
    cmd = [engine, "create" if create_only else "run", *([] if create_only else ["-d"]), "--name", full,
           "--label", LABEL, *[f"-e{e}" for e in env], image, *args]
    sh(*cmd)
    started[engine].append(full)
    return full


def wait(container, *probe, engine="docker", seconds=120):
    """Until probe answers in the container. The official database images first run a server of
    their own to set up, on its socket alone, then stop it: a probe over TCP waits for the real one."""
    end = time.time() + seconds
    while time.time() < end:
        if subprocess.run([engine, "exec", container, *probe], capture_output=True).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError(f"{container} never answered {' '.join(probe)}")


def psql(c, sql, db="postgres", user="app"):
    return sh("docker", "exec", "-i", c, "psql", "-v", "ON_ERROR_STOP=1", "-AtX", "-U", user, "-d", db, input=sql).strip()


def my(c, sql, pw="rootpw", client="mariadb", force=False):
    return sh("docker", "exec", "-i", "-e", f"MYSQL_PWD={pw}", c, client, "-uroot", "-N", "-B",
              *(["--force"] if force else []), input=sql, check=not force).strip()


def rcli(c, *args, auth=None, engine="docker", cli="redis-cli"):
    env = ["-e", f"REDISCLI_AUTH={auth}"] if auth else []
    return sh(engine, "exec", *env, c, cli, *args).strip()


def wrapper(engine, d):
    """The engine, its ps answering for this run's containers alone."""
    path = os.path.join(d, engine)
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\nif [ "$1" = ps ]; then shift; exec {engine} ps --filter "label={LABEL}" "$@"; fi\n'
                f'exec {engine} "$@"\n')
    os.chmod(path, 0o755)
    return [path]


def main():
    work = tempfile.mkdtemp(prefix="hb-dbs-e2e-")
    util.STATE = os.path.join(work, "state")
    os.makedirs(util.STATE)
    engines = {"docker": wrapper("docker", work)}
    if shutil.which("podman"):
        engines["podman"] = wrapper("podman", work)
    # the engines alone: no cluster, and not this box's own servers (/proc stays: dockerd is looked for there)
    dump.ENGINES, dump.KUBECTL = engines, [os.path.join(work, "no-kubectl")]
    dump.host_places = lambda: ([], None)
    try:
        print("== starting the databases")
        pg = start("pg", PG, env=["POSTGRES_USER=app", "POSTGRES_PASSWORD=apppw"])
        mdb = start("mdb", MARIADB, env=["MARIADB_ROOT_PASSWORD=rootpw", "MARIADB_DATABASE=shop"])
        gtid = ["--gtid-mode=ON", "--enforce-gtid-consistency=ON"]      # each database's file must load on its own
        mys = start("my", MYSQL, *gtid, env=["MYSQL_ROOT_PASSWORD=rootpw", "MYSQL_DATABASE=shop"])
        myr = start("myrandom", MYSQL, env=["MYSQL_RANDOM_ROOT_PASSWORD=yes"])        # no password hb can know
        rd = start("redis", REDIS, "redis-server", "--requirepass", "s3 cret", env=["REDIS_PASSWORD=s3 cret"])
        rd6 = start("redis6", REDIS6)
        vk = start("valkey", VALKEY)
        pvk = start("pvalkey", "docker.io/" + VALKEY, engine="podman") if "podman" in engines else None
        wait(pg, "pg_isready", "-h", "127.0.0.1", "-U", "app")
        wait(mdb, "sh", "-c", 'MYSQL_PWD=rootpw mariadb -h127.0.0.1 --protocol=TCP -uroot -e "select 1"')
        wait(mys, "sh", "-c", 'MYSQL_PWD=rootpw mysql -h127.0.0.1 --protocol=TCP -uroot -e "select 1"', seconds=180)
        wait(rd, "sh", "-c", "redis-cli -a 's3 cret' --no-auth-warning ping | grep -q PONG")
        for c in (rd6, vk):
            wait(c, "sh", "-c", "redis-cli ping | grep -q PONG")
        if pvk:
            wait(pvk, "valkey-cli", "ping", engine="podman")

        print("== putting data in")
        psql(pg, "create table t (id int primary key, s text); insert into t select g, md5(g::text) "
                 "from generate_series(1, 2000) g; create role reader login password 'r'; grant select on t to reader;",
             db="app")
        psql(pg, 'create database "shop.eu"')
        psql(pg, "create table orders (id serial primary key, total numeric); insert into orders (total) "
                 "select g * 1.5 from generate_series(1, 300) g;", db="shop.eu")
        my(mdb, "use shop; create table t (id int primary key, s text); "
                "insert into t select seq, md5(seq) from seq_1_to_1500; "
                "create procedure n() select count(*) from t; "
                "create user u@'%' identified by 'x'; grant select on shop.* to u@'%';")
        my(mys, "use shop; create table t (id int primary key, s text); "
                "insert into t values (1, 'a'), (2, 'b\\nc'), (3, null); "
                "create database shop2; create table shop2.t (id int primary key); insert into shop2.t values (1), (2);",
           client="mysql")
        for i in range(200):
            rcli(rd, "set", f"k{i}", f"v{i}", auth="s3 cret")
        rcli(rd, "hset", "h", "a", "1", "b", "2", auth="s3 cret")
        rcli(rd, "rpush", "l", "x", "y", "z", auth="s3 cret")
        rcli(rd, "zadd", "z", "1", "one", "2", "two", auth="s3 cret")
        rcli(rd, "set", "ttl", "soon", "EX", "3600", auth="s3 cret")
        rcli(rd, "-n", "1", "set", "other", "db1", auth="s3 cret")
        rcli(rd6, "set", "six", "6")
        rcli(vk, "set", "vk", "valkey")
        if pvk:
            rcli(pvk, "set", "pvk", "podman", engine="podman", cli="valkey-cli")

        print("== hb dump, as hb dump run does it")
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["backup"].update(dumps_auto=["postgres", "mysql", "redis"], paths=[util.STATE])
        rec = dump.dump_all(cfg["backup"])
        d = rec["dumps"]
        for k in sorted(d):
            print(f"    {k:60} {'ok' if d[k]['ok'] else 'FAILED ' + str(d[k]['error'])} {d[k]['bytes']}")
        folder = dump.folder()
        w = {c: f"_docker/{c}" for c in (pg, mdb, mys, myr, rd, rd6, vk)}
        want = [f"{w[pg]}/app.sql", f"{w[pg]}/postgres.sql", f"{w[pg]}/shop.eu.sql", f"{w[pg]}.globals.sql",
                f"{w[mdb]}/mysql.sql", f"{w[mdb]}/shop.sql", f"{w[mdb]}.users.sql",
                f"{w[mys]}/mysql.sql", f"{w[mys]}/shop.sql", f"{w[mys]}/shop2.sql",
                f"{w[rd]}.rdb", f"{w[rd6]}.rdb", f"{w[vk]}.rdb"]
        if pvk:
            want.append(f"_podman/{pvk}.rdb")
        for k in want:
            expect(f"{k} dumped", k in d and d[k]["ok"] and os.path.getsize(os.path.join(folder, k)) > 0,
                   str(d.get(k, {}).get("error")))
        bad = d.get(f"{w[myr]}/*.sql", {})
        expect("a MySQL whose root password hb can't know fails, saying so",
               not bad.get("ok", True) and "Access denied" in str(bad.get("error")), str(bad))
        expect("nothing else", set(d) == set(want) | {f"{w[myr]}/*.sql"}, str(sorted(set(d) - set(want))))
        expect("dumps are root's (the run's user's) alone",
               all(os.stat(os.path.join(folder, k)).st_mode & 0o077 == 0 for k in want if os.path.exists(os.path.join(folder, k))))
        rc, line = dump.verdict(cfg)
        print(f"    check: {line}")
        expect("the check warns about the failed one alone", rc == 1 and "1 of" in line and "failed" in line, line)

        print("== loading each dump into a fresh server from the same image")
        f = lambda k: os.path.join(folder, k)       # noqa: E731
        pg2 = start("pg2", PG, env=["POSTGRES_USER=app", "POSTGRES_PASSWORD=other"])
        mdb2 = start("mdb2", MARIADB, env=["MARIADB_ROOT_PASSWORD=rootpw2"])
        mys2 = start("my2", MYSQL, *gtid, env=["MYSQL_ROOT_PASSWORD=rootpw2"])
        wait(pg2, "pg_isready", "-h", "127.0.0.1", "-U", "app")
        with open(f(f"{w[pg]}.globals.sql")) as g:
            sh("docker", "exec", "-i", pg2, "psql", "-AtX", "-U", "app", "-d", "postgres", input=g.read())  # app exists: an error, then on
        psql(pg2, 'create database "shop.eu"')
        for db in ("app", "shop.eu"):
            with open(f(f"{w[pg]}/{db}.sql")) as g:
                psql(pg2, g.read(), db=db)
        q = "select count(*), md5(string_agg(s, ',' order by id)) from t"
        expect("postgres: app's rows", psql(pg, q, db="app") == psql(pg2, q, db="app"))
        q = "select count(*), sum(total) from orders"
        expect("postgres: shop.eu's rows", psql(pg, q, db="shop.eu") == psql(pg2, q, db="shop.eu"))
        expect("postgres: the roles and grants", psql(pg2, "select has_table_privilege('reader', 't', 'select')", db="app") == "t")

        wait(mdb2, "sh", "-c", 'MYSQL_PWD=rootpw2 mariadb -h127.0.0.1 --protocol=TCP -uroot -e "select 1"')
        with open(f(f"{w[mdb]}.users.sql")) as g:
            my(mdb2, g.read(), pw="rootpw2", force=True)            # root is there already: on past it
        with open(f(f"{w[mdb]}/shop.sql")) as g:
            my(mdb2, g.read(), pw="rootpw")                         # root's password came with the users
        q = "select count(*), sum(crc32(concat(id, s))) from shop.t"
        expect("mariadb: shop's rows", my(mdb, q) == my(mdb2, q))
        expect("mariadb: its routine", my(mdb2, "select count(*) from information_schema.routines where routine_schema = 'shop'") == "1")
        expect("mariadb: the user and grant", "SELECT ON `shop`.*" in my(mdb2, "show grants for u@'%'"))

        wait(mys2, "sh", "-c", 'MYSQL_PWD=rootpw2 mysql -h127.0.0.1 --protocol=TCP -uroot -e "select 1"', seconds=180)
        with open(f(f"{w[mys]}/shop.sql")) as g:
            my(mys2, g.read(), pw="rootpw2", client="mysql")
        q = "select count(*), sum(crc32(concat(id, coalesce(s, '-')))) from shop.t"
        expect("mysql: shop's rows", my(mys, q, client="mysql") == my(mys2, q, pw="rootpw2", client="mysql"))
        with open(f(f"{w[mys]}/shop2.sql")) as g:                       # a second one from a GTID server, into the same
            my(mys2, g.read(), pw="rootpw2", client="mysql")
        expect("mysql: two databases' files load into one server (GTIDs on)",
               my(mys2, "select count(*) from shop2.t", pw="rootpw2", client="mysql") == "2")
        with open(f(f"{w[mys]}/mysql.sql")) as g:
            expect("mysql: mysql.sql holds the users", "INSERT INTO `user`" in g.read())

        for src, image, auth, checks in ((rd, REDIS, "s3 cret", [("get", "k7"), ("hget", "h", "b"), ("lrange", "l", "0", "-1"),
                                                                  ("zscore", "z", "two"), ("dbsize",), ("-n", "1", "get", "other")]),
                                         (rd6, REDIS6, None, [("get", "six")]), (vk, VALKEY, None, [("get", "vk")])):
            copy_ = start(src.rsplit("-", 1)[1] + "2", image, create_only=True)
            sh("docker", "cp", f(f"_docker/{src}.rdb"), f"{copy_}:/data/dump.rdb")
            sh("docker", "start", copy_)
            wait(copy_, "sh", "-c", "redis-cli ping | grep -q PONG")
            for c in checks:
                a, b = rcli(src, *c, auth=auth), rcli(copy_, *c)
                expect(f"{image}: {' '.join(c)}", a == b and a != "", f"{a!r} != {b!r}")
            if src == rd:
                ttl = int(rcli(copy_, "ttl", "ttl"))
                expect("redis: a key's time to live", 0 < ttl <= 3600, str(ttl))
        if pvk:
            pvk2 = start("pvalkey2", "docker.io/" + VALKEY, engine="podman", create_only=True)
            sh("podman", "cp", f(f"_podman/{pvk}.rdb"), f"{pvk2}:/data/dump.rdb")
            sh("podman", "start", pvk2)
            wait(pvk2, "valkey-cli", "ping", engine="podman")
            a, b = (rcli(c, "get", "pvk", engine="podman", cli="valkey-cli") for c in (pvk, pvk2))
            expect("podman's valkey: its key", a == b == "podman", f"{a!r} != {b!r}")

        print("== a container hb dumped, stopped: owed until it is removed")
        sh("docker", "stop", rd6)
        if pvk:
            sh("podman", "stop", pvk)
        d = dump.dump_all(cfg["backup"])["dumps"]
        stopped = [f"{w[rd6]}.rdb"] + ([f"_podman/{pvk}.rdb"] if pvk else [])
        for k in stopped:
            expect(f"{k}: owed", k in d and d[k]["error"] == "container exited", str(d.get(k)))
        expect("the others still dumped", all(d[k]["ok"] for k in want if k not in stopped))
    finally:
        for engine, names in started.items():
            if names:
                subprocess.run([engine, "rm", "-f", *names], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    print(f"== {'all checks passed' if not failures else f'{len(failures)} FAILED: ' + ', '.join(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
