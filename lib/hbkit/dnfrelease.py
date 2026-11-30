"""The Amazon Linux release hb upgrades to, shared by hb upgrade (this host) and hb machines (the
cluster's worker machines), so both count and take updates from the same release.

Amazon Linux 2023 serves each release as its own repository snapshot (2023.12.20261102, ...), and
dnf stays on the installed one unless --releasever names another. The installed system-release
isn't the release a box is on in practice: with security advisories only (upgrade.security_only),
system-release itself rarely has one, so it stays behind while the packages move on. upgrade.release
"latest" therefore asks the repositories for the newest release, every time.
"""
import re

from hbkit import util

RELEASE = re.compile(r"[0-9]{4}\.[0-9]+\.[0-9]{8}")      # Amazon Linux 2023: 2023.12.20261102


def repo_args(cfg):
    repos = cfg["upgrade"]["repos"]
    if not repos:
        return []
    return ["--disablerepo=*"] + [f"--enablerepo={r}" for r in repos] + \
           [f"--setopt={r}.skip_if_unavailable=False" for r in repos]


def resolve(cfg, run=None):
    """(the --releasever to pass, "" for none; or None, why it can't be used). run: how commands
    run, as util.run (default) answers: hb machines passes one that runs them on a machine, which
    then asks its own repositories and is compared with its own installed release."""
    run = run or util.run
    want = cfg["upgrade"]["release"]
    if not want:
        return "", None
    rc, out, _ = run("rpm", "-q", "--qf", "%{VERSION}\n", "system-release")
    have = out.strip() if rc == 0 and RELEASE.fullmatch(out.strip()) else ""
    if want != "latest":                               # a pinned release: never another major version either
        if not have:
            return None, f"release {want} pinned, but the installed one is unknown: not moving"
        if want.split(".")[0] != have.split(".")[0]:
            return None, f"pinned release {want} is another major version than {have}: not moving"
        return want, None
    rc, out, err = run("dnf", "repoquery", "-q", "--refresh", "--releasever=latest", *repo_args(cfg),
                            "--latest-limit=1", "--qf", "%{version}\n", "system-release", timeout=600)
    found = {line.strip() for line in out.splitlines() if RELEASE.fullmatch(line.strip())}
    if rc or len(found) != 1:
        why = (err.strip().splitlines() or [f"exit {rc}"])[-1][:160] if rc else f"{len(found)} answers"
        return None, f"can't tell the newest release ({why})"
    newest = found.pop()
    if not have:
        return None, f"newest release {newest}, but the installed one is unknown: not moving"
    if newest.split(".")[0] != have.split(".")[0]:
        return None, f"newest release {newest} is another major version than {have}: not moving"
    return newest, None


def upgrade_command(cfg, release):
    """The dnf upgrade upgrade.* asks for, on release ("" for none)."""
    cmd = ["dnf", "upgrade", "--refresh", "-y", *repo_args(cfg)]
    cmd += [f"--releasever={release}"] if release else []
    return cmd + (["--security"] if cfg["upgrade"]["security_only"] else [])
