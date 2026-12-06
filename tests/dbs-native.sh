#!/usr/bin/env bash
# tests/dbs-native.sh — hb dump against the database servers a box runs itself, in a container
# of the distribution with its own packages (tests/dbs-e2e.sh builds it and runs this as root):
# Postgres, MariaDB or MySQL, and Redis or Valkey, each started as its service would start it
# (without systemd), given some data; then hb dump run with backup.dumps_auto, and every dump
# loaded into a second server (or database) and compared. A Redis run by a login user is no box's
# server: it must be left alone. Root needs CAP_SYS_PTRACE, as on a box (docker run --cap-add
# SYS_PTRACE), to see the servers' programs. Exit 0 when every check passed.
set -uo pipefail
HB=${HB:-/hb}
. /etc/os-release
bad=0
ok() { echo "  ok   $1"; }
fail() { echo "  FAIL $1"; bad=1; }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }
same() { if [ "$2" = "$3" ] && [ -n "$2" ]; then ok "$1"; else fail "$1: '$2' != '$3'"; fi; }
up() {  # up WHAT COMMAND...: wait until it answers
  local what=$1; shift
  for _ in $(seq 120); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  echo "  FAIL $what never came up"; exit 1
}
pg() { local port=$1; shift; runuser -u postgres -- psql -X -A -t -v ON_ERROR_STOP=1 -h "$PGDIR" -p "$port" "$@"; }

echo "== $PRETTY_NAME: starting the servers"
# Postgres: Debian's clusters (two, on 5432 and 5433), or one as postgresql-setup makes it
if [ -d /usr/lib/postgresql ]; then
  PGDIR=/run/postgresql
  install -d -o postgres -g postgres -m 2775 /run/postgresql
  ver=$(ls /usr/lib/postgresql | sort -n | tail -1)
  pg_ctlcluster "$ver" main start
  pg_createcluster "$ver" second --start >/dev/null
  PGPORTS="5432 5433"
else
  PGDIR=/run/postgresql
  install -d -o postgres -g postgres -m 755 /run/postgresql
  runuser -u postgres -- initdb -D /var/lib/pgsql/data --auth-local=peer --auth-host=scram-sha-256 >/dev/null
  runuser -u postgres -- pg_ctl -D /var/lib/pgsql/data -l /var/lib/pgsql/server.log -w start >/dev/null
  PGPORTS=5432
fi
for p in $PGPORTS; do up "postgres $p" pg "$p" -d postgres -c "select 1"; done

# MariaDB or MySQL, root by its unix socket login
if command -v mariadbd >/dev/null || [ -x /usr/libexec/mariadbd ]; then
  MY=mariadb; MYD=$(command -v mariadbd || echo /usr/libexec/mariadbd)
  [ -d /var/lib/mysql/mysql ] || mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null 2>&1
else
  MY=mysql; MYD=$(command -v mysqld)
  [ -d /var/lib/mysql/mysql ] || "$MYD" --initialize-insecure --user=mysql >/dev/null 2>&1
fi
install -d -o mysql -g mysql /run/mysqld
"$MYD" --user=mysql >/var/log/hb-test-mysqld.log 2>&1 &
up "$MY" "$MY" -e "select 1"

# Redis or Valkey, from its package's config, with a password there (quoted as Redis reads it)
for s in valkey-server redis-server redis6-server; do command -v "$s" >/dev/null && { RS=$s; break; }; done
name=${RS%-server}; conf=/etc/$name/$name.conf; hbname=${name%%[0-9]*}     # redis6: hb says redis
user=$(stat -c %U "/var/lib/$name")
install -d -o "$user" /run/"$name" /var/log/"$name"
case "$name" in
  redis) printf '%s\n' 'requirepass "pa ss\"q"' >> "$conf"; RPW='pa ss"q' ;;
  valkey) install -d /etc/valkey/modules; printf '%s\n' "requirepass 'vk\\'pw'" > /etc/valkey/modules/hb-test.conf
          grep -q '^include /etc/valkey/modules' "$conf" || echo 'include /etc/valkey/modules/*.conf' >> "$conf"; RPW="vk'pw" ;;
  *) echo 'requirepass s3cret' >> "$conf"; RPW=s3cret ;;
esac
CLI=$(command -v "$name-cli")
(cd "/var/lib/$name" && runuser -u "$user" -- "$RS" "$conf" --daemonize yes >/dev/null)
up "$name" env REDISCLI_AUTH="$RPW" "$CLI" ping
# a login user's own one, not the box's
useradd -m hbtestbob 2>/dev/null
(cd /tmp && runuser -u hbtestbob -- "$RS" --port 6391 --save "" --daemonize yes >/dev/null)

echo "== putting data in"
pg 5432 -d postgres -c "create database app" -c "create role reader login password 'r'" >/dev/null
pg 5432 -d app -c "create table t (id int primary key, s text)" \
  -c "insert into t select g, md5(g::text) from generate_series(1, 2000) g" -c "grant select on t to reader" >/dev/null
[ "$PGPORTS" = "5432" ] || pg 5433 -d postgres -c "create database other" >/dev/null
"$MY" -e "create database shop; create table shop.t (id int primary key, s text);
  insert into shop.t values (1, 'a'), (2, 'b\\nc'), (3, null), (4, repeat('x', 5000));
  create user u@localhost identified by 'x'; grant select on shop.* to u@localhost;"
for i in $(seq 100); do echo "set k$i v$i"; done | REDISCLI_AUTH="$RPW" "$CLI" >/dev/null
REDISCLI_AUTH="$RPW" "$CLI" hset h a 1 b 2 >/dev/null
# Its config, changed since it started (its account may): hb reads it with the account's rights,
# so not root's own file (another password), and a FIFO never holds it up
install -m 600 /dev/null /root/hb-other.conf && echo 'requirepass not-this-one' > /root/hb-other.conf
mkfifo -m 666 /tmp/hb-fifo.conf
printf '%s\n' 'include /root/hb-other.conf' 'include /tmp/hb-fifo.conf' >> "$conf"

echo "== hb dump"
export HB_CONFIG=/tmp/hb-test.toml HB_STATE=/tmp/hb-state
mkdir -p "$HB_STATE"
cat > "$HB_CONFIG" <<EOF
[backup]
paths = ["$HB_STATE"]
dumps_auto = ["postgres", "mysql", "redis"]
EOF
"$HB/hb" dump list; echo "(list: exit $?)"
"$HB/hb" dump run; echo "(run: exit $?)"
"$HB/hb" dump status
D=$HB_STATE/dumps
P=_host/postgres                                         # on the usual port: by its name alone
if [ "$PGPORTS" != "5432" ]; then
  check "the second cluster's dumps beside, by its port" '[ -s $D/_host/postgres-5433/other.sql ] && [ -s $D/_host/postgres-5433.globals.sql ]'
fi
for f in "$P/app.sql" "$P/postgres.sql" "$P.globals.sql" "_host/$MY/shop.sql" "_host/$MY/mysql.sql" "_host/$hbname.rdb"; do
  check "$f" '[ -s "$D/$f" ]'
done
if [ "$MY" = mariadb ]; then check "_host/mariadb.users.sql" '[ -s "$D/_host/mariadb.users.sql" ] && grep -q "CREATE USER .u.@.localhost." "$D/_host/mariadb.users.sql"'; fi
check "nothing failed, nothing left out" '"$HB/hb" dump check | grep -q "^ok: "'
check "the login user's own server left alone" '! grep -q "_host/$hbname-" "$D/hb-dump.json"'
check "dumps are root's alone" '[ -z "$(find "$D" -perm /077 -type f)" ]'

echo "== loading the dumps"
if [ "$PGPORTS" = "5432" ]; then
  install -d -o postgres /tmp/pg2
  runuser -u postgres -- initdb -D /tmp/pg2/data >/dev/null
  runuser -u postgres -- pg_ctl -D /tmp/pg2/data -o "-p 5433 -k /run/postgresql" -l /tmp/pg2/log -w start >/dev/null
fi
runuser -u postgres -- psql -X -q -h "$PGDIR" -p 5433 -d postgres < "$D/$P.globals.sql" >/dev/null 2>&1   # postgres is there: on past it
pg 5433 -d postgres -c "create database app_r" >/dev/null
pg 5433 -d app_r < "$D/$P/app.sql" >/dev/null
q="select count(*), md5(string_agg(s, ',' order by id)) from t"
same "postgres: app's rows" "$(pg 5432 -d app -c "$q")" "$(pg 5433 -d app_r -c "$q")"
same "postgres: the role and its grant" "$(pg 5433 -d app_r -c "select has_table_privilege('reader', 't', 'select')")" t
sed 's/`shop`/`shop_r`/g' "$D/_host/$MY/shop.sql" | "$MY" || fail "$MY: shop.sql didn't load"
q="select count(*), sum(crc32(concat(id, coalesce(s, '-')))) from"
same "$MY: shop's rows" "$("$MY" -N -B -e "$q shop.t")" "$("$MY" -N -B -e "$q shop_r.t")"
install -d -o "$user" /tmp/r2 && cp "$D/_host/$hbname.rdb" /tmp/r2/dump.rdb && chown "$user" /tmp/r2/dump.rdb
(cd /tmp/r2 && runuser -u "$user" -- "$RS" --port 6390 --dir /tmp/r2 --dbfilename dump.rdb --save "" --daemonize yes >/dev/null)
up "$name copy" "$CLI" -p 6390 ping
same "$name: a key" "$(REDISCLI_AUTH="$RPW" "$CLI" get k42)" "$("$CLI" -p 6390 get k42)"
same "$name: a hash" "$(REDISCLI_AUTH="$RPW" "$CLI" hget h b)" "$("$CLI" -p 6390 hget h b)"
same "$name: every key" "$(REDISCLI_AUTH="$RPW" "$CLI" dbsize)" "$("$CLI" -p 6390 dbsize)"

echo "== $PRETTY_NAME: $([ $bad = 0 ] && echo "all checks passed" || echo "SOME CHECKS FAILED")"
exit $bad
