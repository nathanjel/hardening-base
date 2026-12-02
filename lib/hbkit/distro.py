"""Facts about the distribution, in one place: what hb does differently on a box with rpm (Fedora,
Amazon Linux) and one with dpkg (Debian, Ubuntu). Tools ask here rather than each looking for
itself. Python 3.9 (Amazon Linux's python3), stdlib only.
"""
import os

ROOT = os.environ.get("HB_DISTRO_ROOT", "")     # tests: a folder standing in for /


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


def list_command(db):
    """The command that lists the installed packages with their versions, one per line."""
    return {"rpm": ["rpm", "-qa"], "dpkg": ["dpkg-query", "-W", "-f", "${Package} ${Version} ${Architecture}\n"]}.get(db)


# Package tools a running transaction shows as: a verify then would see half-installed packages.
PACKAGE_TOOLS = ("dnf", "dnf5", "yum", "rpm", "microdnf", "apt", "apt-get", "aptitude", "dpkg",
                 "unattended-upgr")
