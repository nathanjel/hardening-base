"""A change that undoes itself unless confirmed, for hb fw and hb ssh.

begin() saves the files a change will touch and starts a transient systemd
timer that runs `hb <tool> revert --timer`; only then does the tool write
anything. confirm() stops the timer. restore() puts the saved files back,
with the owner and mode each had (deleting the ones that didn't exist before);
reloading the service is the tool's job. The state sits in /var/lib/hb/<tool>/pending.json.

A change that could lock people out is confirmed only from an SSH connection that began after it
was made: that connection got in through the new settings. applied() records the moment (the
boot's id and the seconds since boot) once the tool has made its change; confirm() then looks for
the sshd that took this session's connection and compares when it began.
"""
import os
import shutil
import time

from . import util


class Guard:
    def __init__(self, tool):
        self.tool = tool
        self.unit = f"hb-{tool}-revert"

    @property
    def path(self):
        return os.path.join(util.state_dir(self.tool), "pending.json")

    def pending(self):
        """The waiting change, or None."""
        return util.read_json(self.path, None) if os.path.exists(self.path) else None

    def begin(self, paths, minutes, description, **extra):
        """Save paths, start the timer, record the change; (pending, None) or (None, error)."""
        run_id = os.environ.get("HB_RUN") or time.strftime("%Y%m%d-%H%M%S")
        backup = os.path.join(util.STATE, "backup", run_id)
        files, owners = {}, {}
        for path in paths:
            files[path] = None
            if os.path.exists(path):
                files[path] = backup + path
                os.makedirs(os.path.dirname(files[path]), mode=0o700, exist_ok=True)
                shutil.copy2(path, files[path])
                st = os.stat(path)
                owners[path] = [st.st_uid, st.st_gid, st.st_mode & 0o7777]   # copy2 keeps the mode, not the owner
        util.run("systemctl", "reset-failed", f"{self.unit}.timer", f"{self.unit}.service")
        rc, _, err = util.run("systemd-run", f"--unit={self.unit}", f"--on-active={minutes}min",
                              "--timer-property=AccuracySec=1s", f"--description=hb {self.tool}: {description}",
                              util.HB, self.tool, "revert", "--timer")
        if rc != 0:
            return None, f"cannot start the revert timer ({err.strip()})"
        pend = {"run": run_id, "files": files, "owners": owners, "until": time.time() + minutes * 60, **extra}
        util.write_json(self.path, pend)
        return pend, None

    def stop_timer(self):
        """(ok, error text)."""
        rc, _, err = util.run("systemctl", "stop", f"{self.unit}.timer")
        return rc == 0, err.strip()

    def applied(self, pend):
        """Record that the change is in place, and when: a confirm must come from later. First a
        moment for sshd to finish a reload (systemctl returns once SIGHUP is sent), then until no
        connection waits in sshd's accept queue: one that does got through before the change, and
        its sshd would be born after the moment recorded."""
        time.sleep(SETTLE)
        deadline = time.monotonic() + DRAIN_SECONDS
        waiting = listen_queue()
        while waiting and time.monotonic() < deadline:    # until none (0), or it can't be told (None)
            time.sleep(0.5)
            waiting = listen_queue()
        pend["applied"] = {**moment(), "waiting": waiting}
        util.write_json(self.path, pend)
        return pend

    def confirm(self, without_new_login=False, unit="sshd"):
        """Stop the timer and forget the change: (pending, None), (None, None) or (None, error). Only
        from an SSH connection that began after the change, unless without_new_login: then the
        pending record says what wasn't checked ("unchecked")."""
        pend = self.pending()
        if pend is None:
            return None, None
        why = new_login_problem(pend, unit)
        if why and not without_new_login:
            return None, (f"not confirmed: {why}.\nConfirm from a NEW SSH connection, opened after apply, outside "
                          "tmux or screen: that it lets you in is what confirming says. If that can't be done (the "
                          "console is the only way in, or you checked another way):\n"
                          f"  sudo hb {self.tool} confirm --without-new-login")
        if why:
            pend["unchecked"] = why
        ok, err = self.stop_timer()
        if not ok:
            return None, f"could not stop the revert timer: {err}"
        os.unlink(self.path)
        return pend, None

    def restore(self, pend):
        """Put the saved files back and forget the change."""
        owners = pend.get("owners") or {}                 # recorded since 3 Dec 2026
        for path, saved in pend["files"].items():
            if saved:
                shutil.copy2(saved, path)
                if path in owners:
                    uid, gid, mode = owners[path]
                    if (os.stat(path).st_uid, os.stat(path).st_gid) != (uid, gid):
                        os.chown(path, uid, gid)
                    os.chmod(path, mode)
            elif os.path.exists(path):
                os.unlink(path)
        if os.path.exists(self.path):
            os.unlink(self.path)


def proc():
    return os.environ.get("HB_PROC", "/proc")


SETTLE = 1.0          # seconds for sshd to finish a reload after systemctl returns
DRAIN_SECONDS = 10.0  # at most this long waiting for connections begun before the change


def listening_on(listener, local):
    """Whether a connection to local (ADDRESS:PORT) is one for the socket listening on listener: the
    same port, and the same address, or any address of the listener's family (as ss shows them:
    0.0.0.0 IPv4, and IPv4 as an IPv6 socket shows it; [::] IPv6 alone; *, a dual-stack socket,
    both)."""
    l_addr, _, l_port = listener.rpartition(":")
    addr, _, p = local.rpartition(":")
    if p != l_port:
        return False
    l_addr = l_addr.split("%")[0]
    if l_addr == "*":
        return True
    if l_addr == "[::]":
        return addr.startswith("[") and not addr.startswith("[::ffff:")
    if l_addr == "0.0.0.0":
        return not addr.startswith("[") or addr.startswith("[::ffff:")
    return l_addr == addr


def listen_queue(unit="sshd"):
    """Connections to the sshd service begun before now that it hasn't taken yet: those waiting in
    the accept queues of the sockets its main process listens on (ss: Recv-Q), and those still half
    open (SYN-RECV) to the same addresses. None when that can't be told: ss fails, or no listening
    socket is the service's (with socket activation and no sshd running, systemd alone holds it)."""
    main = service_pid(unit)
    rc, out, _ = util.run("ss", "-Hltnp", timeout=5)
    rows = [line.split() for line in out.splitlines() if f"pid={main}," in line] if rc == 0 and main > 0 else []
    if not rows:
        return None
    rc, out, _ = util.run("ss", "-Htn", "state", "syn-recv", timeout=5)
    if rc != 0:
        return None
    try:
        half_open = sum(1 for line in out.splitlines() if any(listening_on(row[3], line.split()[2]) for row in rows))
        return sum(int(row[1]) for row in rows) + half_open
    except (IndexError, ValueError):
        return None


def service_pid(unit):
    """The main process of a systemd service, or 0."""
    rc, out, _ = util.run("systemctl", "show", "-p", "MainPID", "--value", unit, timeout=30)
    try:
        return int(out.strip()) if rc == 0 else 0
    except ValueError:
        return 0


def namespaces():
    """The time and PID namespaces this runs in: a container's clock or processes aren't the box's."""
    out = []
    for ns in ("time", "pid"):
        try:
            out.append(os.readlink(os.path.join(proc(), "self", "ns", ns)))
        except OSError:
            out.append("")
    return " ".join(out)


def moment():
    """Now, as the kernel counts it: {"boot_id", "uptime" (seconds since boot), "ns"}; empty values
    when they can't be read."""
    out = {"boot_id": "", "uptime": None, "ns": namespaces()}
    try:
        with open(os.path.join(proc(), "sys/kernel/random/boot_id")) as f:
            out["boot_id"] = f.read().strip()
        with open(os.path.join(proc(), "uptime")) as f:
            out["uptime"] = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return out


def process(pid):
    """(comm, parent pid, start in seconds since boot) of pid, from /proc/PID/stat; None if gone."""
    try:
        with open(os.path.join(proc(), str(pid), "stat")) as f:
            text = f.read()
        comm = text[text.index("(") + 1:text.rindex(")")]
        rest = text[text.rindex(")") + 2:].split()      # from field 3 (state) on
        return comm, int(rest[1]), int(rest[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def cmdline(pid):
    try:
        with open(os.path.join(proc(), str(pid), "cmdline"), "rb") as f:
            return f.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


SSHD = ("sshd", "sshd-session")      # OpenSSH 9.8 on: the listener stays sshd, each connection sshd-session
MULTIPLEXERS = ("tmux", "screen", "SCREEN", "zellij", "dtach", "abduco")


def connection(listener):
    """(pid, start) of the sshd that took this session's SSH connection, or (None, why not). From this
    process up: the sshd listener (its parent is PID 1, its title says [listener], its pid listener,
    the service's) forks one process per TCP connection when it accepts it, before anyone has
    logged in: the one directly below it. (For a login other than root it forks a session child
    after login, lower down: not the one.) A terminal multiplexer on the way is refused: whoever
    attaches to it may have come in any way at all."""
    chain, pid = [], "self"
    while pid != 1 and len(chain) < 200:
        p = process(pid)
        if p is None:
            return None, f"process {pid} above this one can't be read"
        chain.append((pid,) + p)
        pid = p[1]
        if pid == 0:
            return None, "the process tree above this one doesn't reach PID 1"
    for (_, _, _, child), (_, comm, _, start) in zip(chain, chain[1:]):
        if start > child:                 # a parent younger than its child: a reused pid, read mid-change
            return None, "the processes above this one changed while they were read"
    for i, (pid, comm, ppid, _) in enumerate(chain):
        if comm.split(":")[0] in MULTIPLEXERS:
            return None, f"this shell runs in {comm.split(':')[0]}, which anyone attached to it shares"
        if comm in SSHD and ppid == 1:
            if "[listener]" not in cmdline(pid):
                return None, f"sshd {pid} above this shell isn't the listener (a connection started some other way)"
            if pid != listener:
                return None, f"sshd {pid} above this shell isn't the sshd service's listener ({listener}): another sshd"
            if i == 0 or chain[i - 1][1] not in SSHD:
                return None, "no per-connection sshd below the listener"
            return (chain[i - 1][0], chain[i - 1][3]), None
    if any(comm in SSHD for _, comm, _, _ in chain):
        return None, "the sshd above this shell doesn't lead to the listener"
    return None, ("no SSH connection above this shell (a console login, or tmux or screen, whose server isn't "
                  "below the connection that started it)")


def new_login_problem(pend, unit="sshd"):
    """None when this session's SSH connection, through the listener of unit, began after the
    change was made, else why not."""
    applied = pend.get("applied") or {}
    if not applied.get("boot_id") or applied.get("uptime") is None:
        return "this change was made by an hb that didn't record when (or couldn't), so a new login can't be told"
    if applied.get("waiting") != 0:
        return ("when the change was made, connections were still waiting for sshd (or that couldn't be "
                "told), and one of them could look new")
    now = moment()
    if now["boot_id"] != applied["boot_id"]:
        return "the change was made before the box last started"
    if now["ns"] != applied.get("ns"):
        return "this runs in another time or PID namespace (a container) than the change was made in"
    listener = service_pid(unit)
    if listener <= 0:
        return f"the {unit} service has no main process to check the connection against"
    conn, why = connection(listener)
    if why:
        return why
    if conn[1] <= applied["uptime"]:
        return "this SSH connection was opened before the change was made"
    return None


def until_text(pend):
    return time.strftime("%H:%M", time.localtime(pend["until"]))
