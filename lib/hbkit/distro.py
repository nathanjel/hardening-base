"""Facts about the distribution, in one place: what hb does differently on a box with rpm (Fedora,
Amazon Linux) and one with dpkg (Debian, Ubuntu). Tools ask here rather than each looking for
itself. Python 3.9 (Amazon Linux's python3), stdlib only.
"""
import fnmatch
import glob
import os
import re

ROOT = os.environ.get("HB_DISTRO_ROOT", "")     # tests: a folder standing in for /
REDHAT, DEBIAN = "redhat", "debian"


def _read(path):
    try:
        with open(ROOT + path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _nonempty_file(path):
    try:
        return os.path.getsize(ROOT + path) > 0
    except OSError:
        return False


def _nonempty_dir(path):
    try:
        return bool(os.listdir(ROOT + path))
    except OSError:
        return False


def package_db():
    """"dpkg" or "rpm": the package database this box keeps (the one that is filled in, so an rpm
    tool installed on Debian doesn't count), or None."""
    if _nonempty_file("/var/lib/dpkg/status"):
        return "dpkg"
    if _nonempty_dir("/usr/lib/sysimage/rpm") or _nonempty_dir("/var/lib/rpm"):
        return "rpm"
    return None


def verify_command(db):
    """The command that checks every installed package's files against the package database, its
    report one line per file that differs, in rpm's verify format (dpkg writes the same one).
    rpm: no dependency check, none of the packages' own verify scripts (a nightly root job runs no
    package-supplied code), no modification times (a touched file isn't a changed one)."""
    return {"rpm": ["rpm", "-Va", "--nodeps", "--noscripts", "--nomtime"],
            "dpkg": ["dpkg", "--verify"]}.get(db)


def owner_command(db, path):
    """The command that names the package a file belongs to."""
    return {"rpm": ["rpm", "-qf", "--qf", "%{NAME}\n", path], "dpkg": ["dpkg", "-S", path]}.get(db)


def modes_command(db, path):
    """The command that lists, for the package(s) owning path, each file's packaged mode (decimal,
    with its type bits) and name; None where the database keeps no modes (dpkg)."""
    return {"rpm": ["rpm", "-qf", "--qf", "[%{FILEMODES} %{FILENAMES}\n]", path]}.get(db)


def owners_command(db):
    """The command that lists every installed package's files, one per line: the path, the owner,
    the group and the mode (decimal, with its type bits) it was packaged with, tab-separated. None
    where the database keeps no owners or modes (dpkg: a package's are in its .deb alone)."""
    return {"rpm": ["rpm", "-qa", "--qf", "[%{FILENAMES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEMODES}\n]"]}.get(db)


def db_folders(db):
    """Where the package database lives (Fedora's rpm: /usr/lib/sysimage/rpm, with /var/lib/rpm a
    link to it; Amazon Linux 2023's: /var/lib/rpm itself)."""
    return {"rpm": ("/usr/lib/sysimage/rpm", "/var/lib/rpm"), "dpkg": ("/var/lib/dpkg",)}.get(db, ())


def list_command(db):
    """The command that lists the installed packages with their versions, one per line."""
    return {"rpm": ["rpm", "-qa"], "dpkg": ["dpkg-query", "-W", "-f", "${Package} ${Version} ${Architecture}\n"]}.get(db)


# Package tools a running transaction shows as: a verify then would see half-installed packages,
# and a reboot would leave them so. By process name; unattended-upgrade by its command line (pgrep
# -f): cut to 15 characters, its name is also unattended-upgrade-shutdown's, which waits for the
# shutdown the whole time the box is up (unattended-upgrades.service).
PACKAGE_TOOLS = ("dnf", "dnf5", "yum", "rpm", "microdnf", "apt", "apt-get", "aptitude", "dpkg")
PACKAGE_TOOL_LINES = (("unattended-upgrade", r"/unattended-upgrade( |$)"),)


def package_tool_running(run):
    """The package tool that runs now, or None. run: how commands run (hbkit.util.run)."""
    for name in PACKAGE_TOOLS:
        rc, out, _ = run("pgrep", "-x", name)
        if rc == 0 and out.strip():
            return name
    for name, pattern in PACKAGE_TOOL_LINES:
        rc, out, _ = run("pgrep", "-f", pattern)
        if rc == 0 and out.strip():
            return name
    return None


SSHD_RUN_DIR = "/run/sshd"


def sshd_ready(run):
    """Call before running sshd as root (sshd -t, sshd -T). Debian's and Ubuntu's sshd won't run as
    root without its privilege separation folder, /run/sshd: tmpfiles makes it at boot, and
    ssh.service takes it away whenever it stops (on Ubuntu, where ssh.socket listens and starts
    sshd at the next connection, that's any time). So it's made again as the box's own packages
    declare it (tmpfiles.d); where none does (Fedora's and Amazon Linux's sshd keep it elsewhere),
    nothing happens. run: how commands run (hbkit.util.run)."""
    if os.geteuid() == 0 and not os.path.isdir(ROOT + SSHD_RUN_DIR):
        run("systemd-tmpfiles", "--create", f"--prefix={SSHD_RUN_DIR}")


def ssh_socket_ports(run):
    """The ports ssh.socket listens on, sorted, where it listens (Ubuntu since 22.10); None where it
    doesn't. sshd then takes its connections on the socket's ports, not on its own: a generator
    makes them from sshd_config at boot and at systemctl daemon-reload, never at sshd's reload."""
    rc, out, _ = run("systemctl", "is-active", "ssh.socket")
    if rc != 0 or out.strip() != "active":
        return None
    rc, out, _ = run("systemctl", "show", "ssh.socket", "-P", "Listen")
    ports = {int(p) for p in re.findall(r":(\d+) \(Stream\)", out)} if rc == 0 else set()
    return [str(p) for p in sorted(ports)] or None


# --- the family: what hb does differs by it, not by the distribution's name ------------------

def family_of(ident, like=""):
    """"debian" (Debian, Ubuntu, ...), "redhat" (Fedora, Amazon Linux, RHEL, ...) or None, from
    os-release's ID and ID_LIKE."""
    words = {ident, *like.split()}
    if words & {"debian", "ubuntu"}:
        return DEBIAN
    if words & {"fedora", "rhel", "centos", "amzn"}:
        return REDHAT
    return None


def os_release():
    """{KEY: value} from /etc/os-release (else /usr/lib/os-release)."""
    text = _read("/etc/os-release") or _read("/usr/lib/os-release")
    return {m.group(1): m.group(2).strip('"\'') for m in re.finditer(r'^([A-Z_]+)=(.*)$', text, re.M)}


def family():
    """This box's family: by os-release, else by the package database it keeps."""
    osr = os_release()
    fam = family_of(osr.get("ID", ""), osr.get("ID_LIKE", ""))
    return fam or {"dpkg": DEBIAN, "rpm": REDHAT}.get(package_db())


def install_command(fam):
    """Installs packages by name (hb's hints, and what hb install says to run)."""
    return {REDHAT: ["dnf", "install", "-y"], DEBIAN: ["apt-get", "install", "-y"]}.get(fam)


def admin_group(fam):
    """The group the distribution's own sudoers lets run anything (with a password)."""
    return {REDHAT: "wheel", DEBIAN: "sudo"}.get(fam)


def manual_packages_command(fam):
    """Lists the packages installed on purpose (not as another's dependency), one name per line."""
    return {REDHAT: ["dnf", "repoquery", "--userinstalled", "--queryformat", "%{name}\n"],
            DEBIAN: ["apt-mark", "showmanual"]}.get(fam)


def repos_command(fam):
    """Lists the package sources in use."""
    return {REDHAT: ["dnf", "repolist", "--enabled"], DEBIAN: ["apt-cache", "policy"]}.get(fam)


# What a family's packages make someone else's, or open to a group, in the system folders on
# purpose, where its package database keeps no owners or modes (dpkg's doesn't; rpm's does, and
# hb integrity asks it instead): passed only exactly so. (globs, owner, group, mode, a folder?,
# its group must have no one in it)
SHIPPED_OPEN = {
    DEBIAN: (
        (("/usr/bin/at",), "daemon", "daemon", 0o6755, False, False),                # at: setuid daemon
        (("/usr/lib/mysql/plugin/auth_pam_tool_dir",), "mysql", "root", 0o700, True, False),  # MariaDB's PAM helper
        (("/etc/landscape",), "root", "landscape", 0o775, True, False),              # Ubuntu's landscape-common
        # policy: a folder a package makes in /usr/local is root:staff 2775 (staff's members could
        # put programs ahead of /usr/bin in root's PATH, so no one should be in it)
        (("/usr/local", "/usr/local/*"), "root", "staff", 0o2775, True, True),
    ),
}


# --- dpkg: files the box keeps out on purpose ----------------------------------------------

def dpkg_filters():
    """[(include, pattern)] from dpkg's path-exclude and path-include options (a minimized image's
    /etc/dpkg/dpkg.cfg.d/excludes: no man pages, no docs), in the order dpkg reads them:
    dpkg.cfg.d's files sorted, then dpkg.cfg."""
    out = []
    for path in sorted(glob.glob(ROOT + "/etc/dpkg/dpkg.cfg.d/*")) + [ROOT + "/etc/dpkg/dpkg.cfg"]:
        try:
            with open(path, errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for m in re.finditer(r"^\s*(?:--)?path-(exclude|include)[=\s]\s*(\S+)\s*$", text, re.M):
            out.append((m.group(1) == "include", m.group(2)))
    return out


def dpkg_excluded(path, filters):
    """Whether dpkg leaves path out when it installs (so dpkg --verify reports it missing): the last
    filter that matches decides, as in dpkg; * matches across /."""
    keep = True
    for include, pattern in filters:
        if fnmatch.fnmatchcase(path, pattern):
            keep = include
    return not keep


# --- Debian: whether a reboot is due ----------------------------------------------------------

def boot_kernel():
    """The kernel version the next boot starts on a Debian box: what /boot/vmlinuz (Ubuntu) or
    /vmlinuz (Debian) points at, which the kernel packages keep on the newest; or None."""
    for link in ("/boot/vmlinuz", "/vmlinuz"):
        try:
            target = os.readlink(ROOT + link)
        except OSError:
            continue
        m = re.fullmatch(r"vmlinuz-(.+)", os.path.basename(target))
        if m:
            return m.group(1)
    return None


def kernel_installed_at(version):
    """When that kernel's package was installed (its dpkg file list's time), or None."""
    times = [os.path.getmtime(p) for p in glob.glob(ROOT + f"/var/lib/dpkg/info/linux-image*-{glob.escape(version)}.list")]
    return max(times) if times else None


def reboot_required():
    """(whether the packages asked for a reboot, the packages that did) from /run/reboot-required,
    which Debian's and Ubuntu's packages write after an update that needs one."""
    if not os.path.exists(ROOT + "/run/reboot-required"):
        return False, []
    return True, sorted(set(_read("/run/reboot-required.pkgs").split()))


MDADM_CONF = {REDHAT: "/etc/mdadm.conf", DEBIAN: "/etc/mdadm/mdadm.conf"}
SMARTD_CONF = {REDHAT: "/etc/smartmontools/smartd.conf", DEBIAN: "/etc/smartd.conf"}
SMARTD_UNIT = {REDHAT: "smartd", DEBIAN: "smartmontools"}     # Debian's smartd is an alias enable refuses


if __name__ == "__main__":      # for hb's bash tools: lib/hb.sh asks here
    import sys
    fam = family()
    answers = {"family": fam, "package-db": package_db(), "mdadm-conf": MDADM_CONF.get(fam),
               "smartd-conf": SMARTD_CONF.get(fam), "smartd-unit": SMARTD_UNIT.get(fam)}
    if len(sys.argv) != 2 or sys.argv[1] not in answers:
        print("usage: distro.py " + "|".join(answers), file=sys.stderr)
        sys.exit(2)
    print(answers[sys.argv[1]] or "")
