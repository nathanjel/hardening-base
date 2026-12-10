"""The box's web servers as their enabled config says: which files that is, what they serve, and
which accounts run them (Apache's, nginx's, PHP-FPM's pools). Read only; hb health's listings
check and hb integrity's web check share it."""
import fnmatch
import glob
import grp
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


def apache_words(line):
    """Apache's words, as ap_getword_conf splits them and substring_conf decodes them: whitespace
    between words; a word that starts with " or ' runs to the matching quote; a backslash before
    another backslash, or before that quote inside it, stands for that character, and any other
    backslash is kept as written ("/srv/team\archive"; Codex review 10 Dec)."""
    out, i, n = [], 0, len(line)
    while i < n:
        while i < n and line[i].isspace():
            i += 1
        if i >= n:
            break
        quote = line[i] if line[i] in "\"'" else None
        if quote:
            i += 1
        word = []
        while i < n and (line[i] != quote if quote else not line[i].isspace()):
            if line[i] == "\\" and i + 1 < n and (line[i + 1] == "\\" or (quote and line[i + 1] == quote)):
                i += 1
            word.append(line[i])
            i += 1
        out.append("".join(word))
        i += 1 if quote else 0
    return out


def unquote(word):
    return word.strip().strip("\"'")


def nginx_statements(text):
    """nginx's statements, as its parser reads them: [(line, end, words)], end one of ; { },
    words without their quotes. A # starts a comment only outside quotes ("/srv/Team #2" is a
    path), and ; { } end a statement only there too (Codex review 10 Dec)."""
    out, words, word, quote, start, line = [], [], None, None, 1, 1
    i, n = 0, len(text)

    def end_word():
        nonlocal word
        if word is not None:
            words.append("".join(word))
            word = None
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
        if c == "\\" and i + 1 < n:
            # nginx: a backslash makes the next character literal; then \" \' \\ stand for it,
            # \t \r \n for a tab, return, newline, and any other pair is kept as written
            nxt = text[i + 1]
            if word is None:
                if not words:
                    start = line
                word = []
            word.append({"t": "\t", "r": "\r", "n": "\n"}.get(nxt, nxt) if nxt in "\"'\\trn" else "\\" + nxt)
            if nxt == "\n":
                line += 1
            i += 2
            continue
        if quote:
            if c == quote:
                quote = None
            else:
                word.append(c)
        elif c in "\"'" and word is None:
            if not words:
                start = line
            quote, word = c, []
        elif c == "#" and word is None:
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c in ";{}":
            end_word()
            out.append((start, c, words))
            words = []
        elif c.isspace():
            end_word()
        else:
            if word is None:
                if not words:
                    start = line
                word = []
            word.append(c)
        i += 1
    return out


# modules Debian's and Fedora's Apache are built with (apache2 -l, httpd -l): <IfModule> holds for them
BUILT_IN = {"fedora": {"core.c", "core_module", "http_core.c", "http_module", "mod_so.c", "so_module"}}
BUILT_IN["debian"] = BUILT_IN["fedora"] | {"mod_watchdog.c", "watchdog_module", "mod_log_config.c", "log_config_module",
                                           "mod_logio.c", "logio_module", "mod_version.c", "version_module",
                                           "mod_unixd.c", "unixd_module"}


def source_names(so):
    """The source name <IfModule> knows a loaded module by, from its file: mod_ssl.so is mod_ssl.c,
    an MPM's mod_mpm_event.so is event.c, PHP's libphp8.3.so mod_php.c (libphp7.so mod_php7.c)."""
    base = os.path.basename(so)
    if not base.endswith(".so"):
        return set()
    base = base[:-3]
    if base.startswith("mod_mpm_"):
        return {base[len("mod_mpm_"):] + ".c"}
    m = re.fullmatch(r"libphp(\d?)[\d.]*", base)
    if m:
        return {"mod_php.c"} | ({f"mod_php{m.group(1)}.c"} if m.group(1) in ("5", "7") else set())
    return {base + ".c"}
MAIN = {"apache": ("etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf"), "nginx": ("etc/nginx/nginx.conf",)}
FIXED = {"apache": APACHE_FILES, "nginx": NGINX_FILES}
FILES_AT_MOST = 1000                         # files read; past them, a read says it's incomplete


class Reader:
    """A server's config read as it reads it: includes expanded where they stand. .items are
    [(file, line, words)] for Apache (${VAR} expanded, blocks whose condition is false left out),
    [(file, line, end, words)] for nginx; .files are the files read; .problem is why the read
    isn't whole ("" when it is): a file it couldn't read, an include naming an undefined
    variable, more files than FILES_AT_MOST (Codex review 10 Dec)."""

    def __init__(self, kind, top=None):
        self.kind, self.top, self.items, self.files, self.problems = kind, top or TOP, [], [], []
        self.server_root, self.skip = None, []       # skip: [(its kind, whether its block is read)]
        # Apache's environment (envvars' exports: for ${NAME} only) and its defines (Define, and -D
        # on its command line: Debian's APACHE_ARGUMENTS, Fedora's OPTIONS; for <IfDefine> and
        # ${NAME} both); modules: those LoadModule loaded so far, and those built in
        envvars = read(os.path.join(self.top, "etc/apache2/envvars")) or ""
        self.env = dict(re.findall(r"^\s*export\s+(\w+)=['\"]?([^'\"\s]*)", envvars, re.M))
        args = " ".join(re.findall(r"^\s*(?:export\s+)?(?:APACHE_ARGUMENTS|OPTIONS)=['\"]?([^'\"\n]*)",
                                   envvars + "\n" + (read(os.path.join(self.top, "etc/sysconfig/httpd")) or ""), re.M))
        self.defines = {d: "" for d in re.findall(r"-D\s*(\w+)", args)}
        main = None
        for m in MAIN[kind]:                 # the first there; one it may not even look at counts too
            try:
                os.stat(os.path.join(self.top, m))
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                self.problems.append(f"couldn't read {name(os.path.join(self.top, m), self.top)} (run with sudo)")
            main = m
            break
        fedora = main == "etc/httpd/conf/httpd.conf" or (main is None and distro.family() != distro.DEBIAN)
        self.modules = set(BUILT_IN["fedora" if fedora else "debian"])
        if kind == "apache" and fedora:      # httpd.service starts it with -DFOREGROUND (Codex review 10 Dec)
            self.defines["FOREGROUND"] = ""
        fallback = [] if main else files(FIXED[kind], self.top)
        self.found = bool(main or fallback)          # a config there, read or not
        if main and not self.problems:       # what the main file includes, and nothing else
            self.server_root = "/" + os.path.dirname(os.path.dirname(main)) if "httpd" in main else "/" + os.path.dirname(main)
            self.read(os.path.join(self.top, main), ())
        elif not main:                       # no main file: the enabled folders, as a fallback
            for path in fallback:
                self.read(path, ())

    @property
    def complete(self):
        return not self.problems

    @property
    def problem(self):
        return self.problems[0] if self.problems else ""

    def under(self, path):
        return os.path.join(self.top, path.lstrip("/"))

    def expand(self, word):
        """${NAME} from the defines, then the environment, as Apache looks them up; None when one
        is neither."""
        missing = []

        def one(m):
            if m.group(1) in self.defines:
                return self.defines[m.group(1)]
            if m.group(1) in self.env:
                return self.env[m.group(1)]
            missing.append(m.group(1))
            return m.group(0)
        out = re.sub(r"\$\{(\w+)\}", one, word)
        return None if missing else out

    def reading(self):
        return all(on for _, on in self.skip)

    def condition(self, kind, arg):
        """Whether an <IfDefine>, <IfModule>, <IfFile> block is read (a module: loaded above it, or
        built in); <IfVersion> and others are taken as true."""
        neg = arg.startswith("!")
        arg = arg[1:] if neg else arg
        if kind == "ifdefine":
            on = arg in self.defines
        elif kind == "ifmodule":
            on = arg in self.modules
        elif kind == "iffile":
            on = os.path.exists(self.under(arg if arg.startswith("/") else os.path.join(self.server_root or "/", arg)))
        else:
            return True
        return on != neg

    def read(self, path, active):
        if path in active:                   # a loop: Apache refuses it too
            return
        if len(self.files) >= FILES_AT_MOST:
            if not any(p.startswith("more than") for p in self.problems):
                self.problems.append(f"more than {FILES_AT_MOST} files")
            return
        text = read(path)
        if text is None:
            self.problems.append(f"couldn't read {name(path, self.top)} (run with sudo)")
            return
        self.files.append(path)
        if self.kind == "apache":
            for n, raw in enumerate(text.splitlines(), 1):
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                w = apache_words(s)
                m = re.fullmatch(r"<\s*(/?)\s*(If\w+)\s*(.*?)>?", s, re.I)
                if m:                        # a condition: its block is read when it holds
                    if m.group(1):
                        if self.skip:
                            self.skip.pop()
                    else:
                        self.skip.append((m.group(2).lower(), self.reading() and
                                          self.condition(m.group(2).lower(), m.group(3).strip().strip("\"'"))))
                    continue
                if not self.reading():
                    continue
                key = w[0].lower()
                if key in ("include", "includeoptional") and len(w) > 1:
                    pattern = self.expand(w[1])
                    if pattern is None or "${" in pattern:
                        self.problems.append(f"{name(path, self.top)}:{n} includes {w[1]}, a variable hb doesn't know")
                    else:
                        self.include(pattern, self.server_root or "/etc/apache2", active + (path,))
                    continue
                w = [self.expand(x) or x for x in w]      # at its line: a Define built from another
                if key == "define" and len(w) > 1:
                    self.defines[w[1]] = w[2] if len(w) > 2 else ""
                    continue
                if key == "undefine" and len(w) > 1:
                    self.defines.pop(w[1], None)
                    continue
                if key == "loadmodule" and len(w) > 2:    # by its name, and its source's (mod_ssl.c)
                    self.modules |= {w[1]} | source_names(w[2])
                if key == "serverroot" and len(w) > 1:
                    self.server_root = w[1]
                self.items.append((path, n, w))
        else:
            for line, end, w in nginx_statements(text):
                if end == ";" and w[:1] == ["include"] and len(w) > 1:
                    self.include(w[1], self.server_root or "/etc/nginx", active + (path,))
                    continue
                self.items.append((path, line, end, w))

    def include(self, pattern, root, active):
        """A pattern's files at the include's place: relative to the server root, globs sorted,
        a folder's entries sorted and a subfolder read where it sorts (as Apache reads them)."""
        full = self.under(pattern if pattern.startswith("/") else os.path.join(root, pattern))
        for m in (self.wildcard(full) if glob.has_magic(full) else [full]):
            self.read_any(m, active)

    def wildcard(self, full):
        """A pattern's matches, a folder at a time, each sorted (as Apache reads them; a leading
        dot only matched by one). glob would pass over a folder it may not read without a word
        (Codex review 10 Dec): that one is said."""
        paths = ["/"]
        for part in full.split("/"):
            if not part:
                continue
            nxt = []
            for p in paths:
                if not glob.has_magic(part):
                    nxt.append(os.path.join(p, part))
                    continue
                try:
                    names = sorted(os.listdir(p))
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError:
                    self.problems.append(f"couldn't read {name(p, self.top)} (run with sudo)")
                    continue
                nxt += [os.path.join(p, x) for x in names
                        if fnmatch.fnmatchcase(x, part) and (part.startswith(".") or not x.startswith("."))]
            paths = nxt
        return [p for p in paths if os.path.lexists(p)]

    def read_any(self, path, active):
        try:                                 # a link to where it may not look: said, not passed over
            os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError:
            self.problems.append(f"couldn't read {name(path, self.top)} (run with sudo)")
            return
        if os.path.isdir(path):
            try:
                names = sorted(os.listdir(path))
            except OSError:
                self.problems.append(f"couldn't read {name(path, self.top)} (run with sudo)")
                return
            for entry in names:
                self.read_any(os.path.join(path, entry), active)
        elif os.path.isfile(path):
            self.read(path, active)


def apache(top=None):
    """(served [(folder, how)], accounts {name}, groups {name}, problem) of Apache's config."""
    r = Reader("apache", top)
    served, accounts, groups = [], set(), set()

    def value(word):                         # the reader expanded what it knew; a ${X} left is unknown
        return "" if re.search(r"\$\{\w+\}", word) else word
    root = r.server_root or "/etc/apache2"
    for _, _, w in r.items:
        key = w[0].lower()
        if key == "serverroot" and len(w) > 1:
            root = w[1]
        elif key == "documentroot" and len(w) > 1:
            served.append((w[1] if w[1].startswith("/") else os.path.join(root, w[1]), "DocumentRoot"))
        elif key in ("alias", "scriptalias") and len(w) > 2:
            served.append((w[2] if w[2].startswith("/") else os.path.join(root, w[2]), f"{w[0]} {w[1]}"))
        elif key == "user" and len(w) > 1:
            accounts.add(value(w[1]))
        elif key == "group" and len(w) > 1:
            groups.add(value(w[1]))
    if not accounts:
        accounts.add("www-data" if distro.family() == distro.DEBIAN else "apache")
    return served, {a for a in accounts if a}, {g for g in groups if g}, r.problem


def nginx(top=None):
    """(served [(folder, how)], accounts {name}, groups {name}, problem) of nginx's config."""
    r = Reader("nginx", top)
    served, accounts, groups = [], set(), set()
    for _, _, end, w in r.items:
        if end != ";" or len(w) < 2:
            continue
        if w[0] == "user":
            accounts.add(w[1])
            if len(w) > 2:
                groups.add(w[2])
        elif w[0] in ("root", "alias"):
            served.append((w[1], f"nginx {w[0]}"))
    if not accounts:
        accounts.add("www-data" if distro.family() == distro.DEBIAN else "nginx")
    return served, accounts, groups, r.problem


def fpm_accounts(top=None):
    """(accounts, groups) PHP-FPM's pools run PHP as: a pool's group needn't be its user's own."""
    accounts, groups = set(), set()
    for path in files(FPM_FILES, top):
        text = read(path) or ""
        accounts |= {unquote(m.group(1)) for m in re.finditer(r"^\s*user\s*=\s*(\S+)", text, re.M)}
        groups |= {unquote(m.group(1)) for m in re.finditer(r"^\s*group\s*=\s*(\S+)", text, re.M)}
    return accounts, groups


def servers(top=None, run=None):
    """(served [(folder, how)], accounts {name}, groups {name}, problem) of the web servers
    systemd runs, with PHP-FPM's pools beside theirs (it runs the PHP they serve). Nothing when
    none runs; problem says why a config wasn't read whole ("" when it was)."""
    served, accounts, groups, problems = [], set(), set(), []
    for server, read_config, kind in (("Apache", apache, "apache"), ("nginx", nginx, "nginx")):
        if Reader(kind, top).found and running(WEB_UNITS[server], run):
            s, a, g, problem = read_config(top)
            served += s
            accounts |= a
            groups |= g
            if problem:
                problems.append(f"{server}'s config: {problem}")
    if served:
        a, g = fpm_accounts(top)
        accounts |= a
        groups |= g
    seen, unique = set(), []
    for folder, how in served:
        if folder.startswith("/") and folder not in seen:
            seen.add(folder)
            unique.append((folder, how))
    return unique, accounts, groups, "; ".join(problems)


def ids(accounts, groups=()):
    """(uids, gids) of these accounts: each one's own and every group it is in, and the groups
    named for them (a worker's configured group). Unknown names are left out."""
    uids, gids = set(), set()
    for group in groups:
        if re.fullmatch(r"#\d+", group):          # Apache's numeric spelling (Codex review 10 Dec)
            gids.add(int(group[1:]))
            continue
        try:
            gids.add(grp.getgrnam(group).gr_gid)
        except KeyError:
            pass
    for account in accounts:
        try:
            pw = pwd.getpwuid(int(account[1:])) if re.fullmatch(r"#\d+", account) else pwd.getpwnam(account)
        except (KeyError, ValueError):
            if re.fullmatch(r"#\d+", account):    # no name for it: its uid still counts
                uids.add(int(account[1:]))
            continue
        account = pw.pw_name
        uids.add(pw.pw_uid)
        gids |= set(os.getgrouplist(account, pw.pw_gid))
    return uids, gids
