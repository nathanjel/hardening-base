"""hb configuration: built-in defaults overlaid by one host TOML file.

The host file is the first that exists of: $HB_CONFIG, /etc/hb/hb.toml,
<repo>/hb.toml. Defaults are chosen so that a missing key never changes
anything on the system: empty lists, and "" for "not managed". What root runs
from a hook (sshd's and sudo's PAM files, fail2ban, systemd) has no HB_CONFIG:
it reads SYSTEM_FILE, else its own tree's hb.toml.
"""
import copy
import os
import tomllib

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
SYSTEM_FILE = "/etc/hb/hb.toml"

DEFAULTS = {
    "harden": {
        "remove_accounts": [],
        "remove_files": [],
        "permit_root_login": "",
        "sysctl": [],
        "llmnr": "",
        "x11_forwarding": "",
        "journal_max_use": "",
        "admins": [],
        "admin_group": "hb-admins",
        "admin_sudo_minutes": 60,
        "admin_sudo_shared": True,
        "admin_groups": [],
        "admin_not_in": [],
        "admin_shell": "/bin/bash",
        "nopasswd_allowed": [],
    },
    "k8s": {
        "flavour": "microk8s",
        "nodeport_addresses": [],
        "token_off_namespaces": [],
        "freeze_certs": False,
        "cluster_agent_bind": "",
        "keep_restarting": [],
        "linger_root": False,
        "memory_reserved": "",
        "memory_evict_below": "",
        "block_metadata": False,
    },
    "health": {
        "containers": [],
        "urls": [],
        "mounts": [],
        "registry": "",
        "asterisk_container": "",
        "disk_warn_pct": 80,
        "disk_fail_pct": 90,
        "reboot_fail_days": 7,
        "cert_warn_days": 14,
        "nvme_wear_warn_pct": 80,
        "pod_grace_minutes": 15,   # a pod or node not Ready this long counts as down (deploys, reboots: less)
        "units_ignore": [],        # globs: failed systemd units known to fail, not counted
        # globs: folders, locations or config files a web server is meant to list (the stock icons
        # folders; users' public_html, listed only where UserDir is on)
        "listings_allowed": ["/usr/share/apache2/icons", "/usr/share/httpd/icons", "/home/*/public_html"],
        "release_warn_days": 90,   # warn this long before the release's end of support
        "obsolete_allowed": [],    # globs: installed packages no repository has, kept on purpose
        "mac": "enforcing",        # SELinux or AppArmor at least: "enforcing", "permissive" or "off"
    },
    "snapshot": {
        "dir": "/.hb-snapshots",
        "keep_days": 14,
    },
    "install": {
        "timers": [],
    },
    "notify": {
        "name": "",
        "sms_command": [],
        "sms_fallback": [],
        "sms_per_day": 5,
        "repeat_hours": 24,
        "retry_minutes": 60,
    },
    "alerts": {
        "mdadm": False,
        "smartd": False,
    },
    "backup": {
        "repo": "",
        "elsewhere": "",        # what backs the disk up when hb backup doesn't, e.g. "the provider's nightly backups"
        "password_file": "/etc/hb/secrets/restic-password",
        "require_mount": "",
        "paths": [],
        "exclude": [],
        "exclude_if_present": [".hb-nobackup"],
        "keep_daily": 7,
        "keep_weekly": 5,
        "keep_monthly": 12,
        "warn_hours": 26,
        "fail_hours": 50,
        "repo_warn_pct": 80,     # a repository that is a folder: its disk this full warns
        "repo_fail_pct": 95,     # ... and fails (the next backup may not fit)
        "read_data_percent": 10,
        "restic_version": "",   # "": the restic on PATH; a version: restic's own release, by hb install
        "restic_sha256": "",
        "dumps": [],            # hb dump: databases dumped before each backup
        "dumps_auto": [],       # hb dump: postgres, mysql, redis: found and dumped by hb's own rules
        "dumps_ignore": [],     # hb dump: databases that need no dump (a cache, say)
        "dumps_max_mb": 10240,  # all of one run's dumps together
    },
    "restore": {
        "sample_files": 200,
        "max_file_mb": 200,
        "must_have": ["/etc/hb/hb.toml", "/var/lib/hb/state"],
        "drill_days": 92,
        "dumps": [],            # dumps (as hb dump names them) the drill loads into a throwaway Postgres
    },
    "rebuild": {
        # copied from the snapshot's /etc and /usr/local where the box has none
        "files": ["/etc/yum.repos.d/*.repo", "/etc/pki/rpm-gpg/*", "/etc/docker/daemon.json",
                  "/usr/local/bin/*", "/usr/local/sbin/*"],
        "data": [],     # empty: backup.paths without /etc, /usr/local and hb's own state
        # made by microk8s and its add-ons; every other namespace is yours
        "skip_namespaces": ["kube-system", "kube-public", "kube-node-lease", "ingress", "cert-manager",
                            "container-registry", "metallb-system", "observability"],
    },
    "inventory": {
        "drift_ignore": [],     # regexes; drift lines matching one are left out
    },
    "disk": {
        "show_gb": 2,
        # where a big folder untouched for stale_days is worth a mention
        "stale_roots": ["/home", "/root", "/srv", "/opt", "/var/tmp", "/var/lib/hb/backup"],
        "stale_days": 30,
        "stale_gb": 1,
        "stale_ignore": [],     # globs: the folder and everything under it
        "skip": [],             # folders never walked (hb's snapshots never are)
    },
    "clean": {
        "dry_run": True,
        "users": [],
        "project_roots": [],
        "idle_days": 14,
        "venv_idle_days": 90,
        "build_dirs": ["target", "build", "dist", "__pycache__", ".pytest_cache",
                       ".mypy_cache", "cmake-build-*", "node_modules"],
        "cache_idle_days": 30,
        "docker": False,
        "docker_container_days": 7,
        "docker_image_days": 14,
        "docker_build_cache": "15GB",
        "heavy_weekday": 6,
        # microk8s' registry addon on hostpath-storage; "" to not watch a registry
        "registry_dir": "/var/snap/microk8s/common/default-storage/container-registry-registry-claim-*",
        "registry_warn": "10GB",
    },
    "wg": {
        "interface": "wg0",
        "address": "",
        "port": 51820,
        "endpoint": "",
        "peers": [],
    },
    "fw": {
        "revert_minutes": 5,
        "zones": {},
    },
    "probe": {
        "host": "",
        "expect_tcp": [],
    },
    "ssh": {
        "keys": [],
        "codes": False,
        "key_only_from": [],
        "forwarding": True,     # false: no agent, TCP, X11 or socket forwarding (a box running unreviewed code)
        "revert_minutes": 5,
    },
    "report": {
        "key": "",              # the watching box's public key (hb watch key there): it may read this box's checks
        "from": [],             # the networks it connects from, e.g. ["198.51.100.10/32"]
    },
    "watch": {
        "boxes": [],            # [{name, address, host_key[, port]}]: boxes whose checks this box reads
        "stale_minutes": 45,    # no answer, or results this old: a fail (a reboot is a warn)
    },
    "totp": {
        "issuer": "",
    },
    "breakglass": {
        "user": "",
        "uid": 4700,
        "host": "",
        "note": "",
        "test_days": 180,
    },
    "fail2ban": {
        "enabled": False,
        "maxretry": 5,
        "findtime_minutes": 10,
        "bantime_minutes": 60,
        "mode": "aggressive",
        "known_days": 1,
        "notify_days": 30,
        "ignoreip": [],
    },
    "share": {
        "user": "",
        "shares": [],
        "accept_sources_allowed": [],   # networks a zone that accepts everything may hold (smbd's lists keep them out)
    },
    "webshell": {
        "user": "",
        "port": 7681,
        "host": "",
        "ingress_from": [],
        "ingress_class": "public",
        "namespace": "default",
        "issuer": "",
        "middlewares": "",
        "max_hours": 12,
        "public_login": "both",         # "keys": the public address takes passkeys only, no password
    },
    "upgrade": {
        "enabled": False,
        "start": "04:30",       # hb-upgrade.timer's first run; then every 30 minutes before window_end
        "window_end": "07:00",
        "snaps": [],
        "refresh_snaps": True,
        "snapshot_days": 3,
        "force_after_days": 0,
        "release": "",
        "security_only": False,
        "bug_fixes": False,     # Debian, Ubuntu: unattended-upgrades takes <codename>-updates too
        "repos": [],
        "after": [],
        "extra": [],            # [{repo, packages}]: these packages take every update from that repo too
        "reboot": "idle",
        "agent_grace": 15,      # minutes a coding agent gets between the notice and the reboot
    },
    "busy": {
        "idle_minutes": 60,
        "max_load": 2.0,
        "processes": ["make", "cargo", "rustc", "cc1", "cc1plus", "go", "gradle", "mvn", "npm", "pytest",
                      "buildkitd", "dnf", "rpm"],
        "ports": [],            # local TCP ports: busy while a connection to one is up (a build server's)
    },
    "digest": {
        "reminders": [],
    },
    "certs": {
        "files": [],            # globs of certificate files (PEM or DER): each certificate in them counts
        "crls": [],             # CRLs: files or http(s) URLs
        "warn_days": 21,
        "fail_days": 7,
        "crl_warn_days": 3,     # less time than this to a CRL's next update warns; less than a day fails
        "crl_max_age_hours": 0,  # a CRL signed longer ago than this warns (its signer stopped); 0: off
        "cert_manager": False,  # cert-manager's Certificates in the cluster (microk8s)
    },
    "audit": {
        "enabled": False,
        "controls": "iso27001",  # name ISO/IEC 27001:2022 Annex A controls in the report; "" leaves them out
        "keep_days": 400,        # day records kept (a month's report needs its days; a year and a bit)
        "title": "",             # the report's heading; empty: the host name
    },
    "integrity": {
        "enabled": False,
        "allow": ["/boot/efi", "/boot/efi/*"],   # globs: files known to differ (vfat keeps no modes)
        "config_files": False,  # true: changed config files count too (hb inventory notes them already)
        "sums": [],             # lists of SHA-256 hashes (sha256sum's format, full paths) for files no package has
        "system_allow": [],     # globs: files and folders in system folders known to be open to others
        "web_writable_allowed": [],   # globs: served folders the web server writes on purpose (cache, uploads)
    },
    "secrets": {
        "enabled": False,
        # walked, each on its own filesystem; a path listed here is walked even when skip covers it
        "paths": ["/etc", "/opt", "/srv", "/root", "/home", "/var", "/usr/local", "/tmp", "/mnt", "/media"],
        # never walked: container and package stores, caches, logs (big, and no one's secrets)
        "skip": ["/var/lib/containerd", "/var/lib/docker", "/var/lib/containers", "/var/lib/snapd", "/var/snap",
                 "/var/cache", "/var/log", "/var/lib/rpm", "/var/lib/dpkg", "/var/lib/apt", "/var/lib/dnf",
                 "/var/lib/kubelet"],
        "allow": [],            # globs: files meant to be readable by others
        "names": [],            # globs: more file names that are secrets
        "markers": [],          # regular expressions: more content that is a secret
        "groups": "note",       # "warn": a secret its group or an ACL entry can read warns
        "max_kb": 64,           # files up to this size are read for their content
        "archive_mb": 50,       # archives up to this size have their members looked at
    },
    "machines": {
        "label": "",            # the Node label (any value) that makes a Node a machine; "": none
        # only brings nsenter; busybox 1.37.0, its multi-arch index
        "image": "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec",
        "remove_accounts": [],  # accounts that should be gone from the machines (a cloud image's default user)
        "upgrade": False,       # each machine's nightly upgrade (hb-machines.timer), with [upgrade]'s settings
        "busy_pods": [],        # label selectors: a running pod one picks means someone works on that machine
        "busy_pod_names": [],   # namespace/name patterns of such pods, e.g. "kube-system/helper-*"
        "busy_annotations": [],  # Node annotation key prefixes: one there means someone works on the machine
        "window": "01:45-03:45",  # when the nightly run upgrades and reboots (this host's time)
        "reboot": "never",      # "window": reboots due happen in the window, unattended
    },
}


def candidates():
    env = os.environ.get("HB_CONFIG")
    return [env] if env else [SYSTEM_FILE, os.path.join(REPO, "hb.toml")]


def path():
    """The host file in use, or None when there is none (defaults only)."""
    for p in candidates():
        if os.path.isfile(p):
            return p
    return None


def read_host_file():
    p = path()
    if not p:
        return {}
    with open(p, "rb") as f:
        return tomllib.load(f)


def _merge(base, over):
    for key, val in over.items():
        if isinstance(base.get(key), dict) and isinstance(val, dict):
            _merge(base[key], val)
        else:
            base[key] = val


def load():
    cfg = copy.deepcopy(DEFAULTS)
    _merge(cfg, read_host_file())
    return cfg


def get(cfg, dotted):
    """Value at a dotted key such as "k8s.nodeport_addresses"; KeyError if absent."""
    node = cfg
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(dotted)
        node = node[part]
    return node


# whole-number defaults the tools read as any number (hb certs' thresholds, hb disk's sizes)
ANY_NUMBER = {"certs.warn_days", "certs.fail_days", "certs.crl_warn_days", "certs.crl_max_age_hours",
              "disk.show_gb", "disk.stale_gb"}


def wrong_types(data, defaults=DEFAULTS, prefix=""):
    """Settings whose type isn't their default's, as "key: what it should be": a list written
    as a string, for one, which an allowlist reads letter by letter (Codex review 10 Dec). A
    decimal default takes a whole number too; unknown keys are unknown_keys'."""
    found = []
    for key, val in data.items():
        if key not in defaults:
            continue
        d, name = defaults[key], prefix + key
        if isinstance(d, dict):
            if not isinstance(val, dict):
                found.append(f"{name}: a table, not {val!r}")
            elif d:
                found += wrong_types(val, d, f"{name}.")
            continue
        if isinstance(d, bool):
            ok, want = isinstance(val, bool), "true or false"
        elif isinstance(d, int) and name in ANY_NUMBER:
            ok, want = isinstance(val, (int, float)) and not isinstance(val, bool), "a number"
        elif isinstance(d, int):
            ok, want = isinstance(val, int) and not isinstance(val, bool), "a whole number"
        elif isinstance(d, float):
            ok, want = isinstance(val, (int, float)) and not isinstance(val, bool), "a number"
        elif isinstance(d, str):
            ok, want = isinstance(val, str), "a string"
        elif isinstance(d, list):
            ok, want = isinstance(val, list), "a list"
        else:
            continue
        if not ok:
            found.append(f"{name}: {want}, not {val!r}")
    return found


def unknown_keys(data, defaults=DEFAULTS, prefix=""):
    """Dotted keys in a host file that hb doesn't know, usually typos. A table
    whose default is empty ({}, such as fw.zones) holds names the user picks;
    the tool that reads it checks what's inside."""
    found = []
    for key, val in data.items():
        if key not in defaults:
            found.append(prefix + key)
        elif isinstance(val, dict) and isinstance(defaults[key], dict) and defaults[key]:
            found += unknown_keys(val, defaults[key], f"{prefix}{key}.")
    return found
