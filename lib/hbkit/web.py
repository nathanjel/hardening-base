"""The box's web servers as their enabled config says: which files that is, what they serve, and
which accounts run them (Apache's, nginx's, PHP-FPM's pools). Read only; hb health's listings
check and hb integrity's web check share it."""
import glob
import os
import pwd
import re

from hbkit import distro, util

TOP = "/"                                    # the tests' stand-in for /
# The enabled config, as Debian and Ubuntu lay it out and as Fedora and Amazon Linux do
APACHE_FILES = ("etc/apache2/apache2.conf", "etc/apache2/mods-enabled/*.conf", "etc/apache2/conf-enabled/*.conf",
                "etc/apache2/sites-enabled/*.conf",
                "etc/httpd/conf/httpd.conf", "etc/httpd/conf.modules.d/*.conf", "etc/httpd/conf.d/*.conf")
NGINX_FILES = ("etc/nginx/nginx.conf", "etc/nginx/conf.d/*.conf", "etc/nginx/sites-enabled/*", "etc/nginx/default.d/*.conf")
FPM_FILES = ("etc/php/*/fpm/pool.d/*.conf", "etc/php-fpm.d/*.conf")
WEB_UNITS = {"Apache": ("apache2", "httpd"), "nginx": ("nginx",)}
UNIT_STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance"}


def files(patterns, top=None):
    out = []
    for pattern in patterns:
        out += sorted(p for p in glob.glob(os.path.join(top or TOP, pattern)) if os.path.isfile(p))
    return out


def name(path, top=None):
    """A path as it is under / (the tests' stand-in left out)."""
    return "/" + os.path.relpath(path, top or TOP)


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return None


def running(units, run=None):
    """Whether systemd runs one of these units; True when it can't say (no systemctl, no systemd)."""
    rc, out, _ = (run or util.run)("systemctl", "is-active", *units, timeout=30)
    states = out.split()
    if rc == 127 or not states or not set(states) <= UNIT_STATES:
        return True
    return "active" in states or "reloading" in states


def lines(text):
    """Apache's directive lines: stripped, comments and blanks left out."""
    return [s for s in (ln.strip() for ln in text.splitlines()) if s and not s.startswith("#")]


def unquote(word):
    return word.strip().strip("\"'")


def apache(top=None):
    """(served [(folder, how)], accounts {name}) of Apache's enabled config."""
    served, accounts = [], set()
    envvars = read(os.path.join(top or TOP, "etc/apache2/envvars")) or ""
    env = dict(re.findall(r"^\s*export\s+(APACHE_RUN_USER|APACHE_RUN_GROUP)=(\S+)", envvars, re.M))
    for path in files(APACHE_FILES, top):
        for s in lines(read(path) or ""):
            words = s.split()
            key = words[0].lower()
            if key == "documentroot" and len(words) > 1:
                served.append((unquote(words[1]), "DocumentRoot"))
            elif key in ("alias", "scriptalias") and len(words) > 2:
                served.append((unquote(words[2]), f"{words[0]} {unquote(words[1])}"))
            elif key == "user" and len(words) > 1:
                user = unquote(words[1])
                m = re.fullmatch(r"\$\{(\w+)\}", user)
                accounts.add(env.get(m.group(1), "") if m else user)
    if not accounts:
        accounts.add("www-data" if distro.family() == distro.DEBIAN else "apache")
    return served, {a for a in accounts if a}


def nginx(top=None):
    """(served [(folder, how)], accounts {name}) of nginx's enabled config."""
    served, accounts = [], set()
    for path in files(NGINX_FILES, top):
        text = re.sub(r"#[^\n]*", "", read(path) or "")
        for m in re.finditer(r"(?:(?<=[;{}])|^)\s*(root|alias|user)\s+([^;{}]+);", text, re.M):
            word = m.group(2).split()[0] if m.group(2).split() else ""
            if m.group(1) == "user":
                accounts.add(unquote(word))
            elif word:
                served.append((unquote(word), f"nginx {m.group(1)}"))
    if not accounts:
        accounts.add("www-data" if distro.family() == distro.DEBIAN else "nginx")
    return served, accounts


def fpm_accounts(top=None):
    """The accounts PHP-FPM's pools run PHP as."""
    out = set()
    for path in files(FPM_FILES, top):
        for m in re.finditer(r"^\s*user\s*=\s*(\S+)", read(path) or "", re.M):
            out.add(unquote(m.group(1)))
    return out


def servers(top=None, run=None):
    """(served [(folder, how)], accounts {name}) of the web servers systemd runs, with PHP-FPM's
    pool accounts beside theirs (it runs the PHP they serve). Nothing when none runs."""
    served, accounts = [], set()
    for server, read_config, patterns in (("Apache", apache, APACHE_FILES), ("nginx", nginx, NGINX_FILES)):
        if files(patterns, top) and running(WEB_UNITS[server], run):
            s, a = read_config(top)
            served += s
            accounts |= a
    if served:
        accounts |= fpm_accounts(top)
    seen, unique = set(), []
    for folder, how in served:
        if folder.startswith("/") and folder not in seen:
            seen.add(folder)
            unique.append((folder, how))
    return unique, accounts


def ids(accounts):
    """(uids, gids) of these accounts: each one's own and every group it is in. Unknown names
    are left out."""
    uids, gids = set(), set()
    for account in accounts:
        try:
            pw = pwd.getpwnam(account)
        except KeyError:
            continue
        uids.add(pw.pw_uid)
        gids |= set(os.getgrouplist(account, pw.pw_gid))
    return uids, gids
