#!/usr/bin/env bash
# tests/dbs-e2e.sh WHERE — hb dump against real databases (backup.dumps_auto), each dump loaded
# into a fresh server and compared:
#   docker                 from this box: Postgres, MariaDB, MySQL, Redis and Valkey containers
#                          (docker, and podman where it is), tests/dbs_e2e.py
#   ubuntu|ubuntu-mysql|fedora|al2023
#                          the servers a box runs itself, from the distribution's own packages, in
#                          its container image (tests/dbs-native.sh, as root): Ubuntu 26.04 with
#                          Postgres (two clusters), MariaDB and Redis, or with MySQL and Valkey;
#                          Fedora 44 with Postgres, MariaDB and Valkey; Amazon Linux 2023 with
#                          Postgres 17, MariaDB 11.8 and Redis 6
# Leaves one local image per distribution, hb-WHERE-dbs (on hb-DISTRO-test from
# tests/container.sh where there is one), and no container. Only git's files go in.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  docker) exec python3 tests/dbs_e2e.py ;;
  ubuntu) base=hb-ubuntu-test; get='apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends postgresql mariadb-server redis-server && rm -rf /var/lib/apt/lists/*' ;;
  ubuntu-mysql) base=hb-ubuntu-test; get='apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends postgresql mysql-server valkey-server && rm -rf /var/lib/apt/lists/*' ;;
  fedora) base=fedora:44; get='dnf install -y -q python3 procps-ng util-linux findutils iproute hostname diffutils which tar gzip shadow-utils git postgresql-server postgresql mariadb-server valkey && dnf clean all' ;;
  al2023) base=hb-al2023-test; get='dnf install -y -q postgresql17-server mariadb118-server redis6 && dnf clean all' ;;
  *) echo "usage: tests/dbs-e2e.sh docker|ubuntu|ubuntu-mysql|fedora|al2023" >&2; exit 2 ;;
esac
run=$(command -v docker || command -v podman) || { echo "needs docker or podman" >&2; exit 2; }
if [ "$base" != fedora:44 ] && ! "$run" image inspect "$base" >/dev/null 2>&1; then
  tests/container.sh "${1%-mysql}" >/dev/null || true             # builds $base (its own run's result aside)
fi
image="hb-$1-dbs"
"$run" build -q -t "$image" - >/dev/null <<<"FROM $base
RUN $get"
git ls-files -co --exclude-standard -z | tar --null -T - -cz |
"$run" run --rm -i --cap-add SYS_PTRACE "$image" bash -c 'mkdir /hb && tar xz -C /hb && exec bash /hb/tests/dbs-native.sh'
