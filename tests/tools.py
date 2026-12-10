"""Load a tool script (tools/hb-*) as a module, with hb's state in a temp dir.

Importing this also gives the test run a temp folder of its own: everything the tests make with
tempfile, and whatever the hb tools they start make in $TMPDIR, goes in it, and it is removed
when the run ends, so a run leaves nothing behind in /tmp."""
import atexit
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
sys.path.insert(0, os.path.join(REPO, "lib"))
from hbkit import util  # noqa: E402

# a short name: tmux's socket path, under it, has to fit in 108 bytes
RUN_TMP = tempfile.mkdtemp(prefix="hb-tests-")
tempfile.tempdir = RUN_TMP
os.environ["TMPDIR"] = RUN_TMP


def _remove_run_tmp():
    def unblock(func, path, _exc):
        # a test may leave a folder without write or search permission for its owner
        try:
            os.chmod(os.path.dirname(path), 0o700)
            if os.path.isdir(path) and not os.path.islink(path):
                os.chmod(path, 0o700)
            func(path)
        except (OSError, TypeError):    # Python 3.14 may pass os.open, which needs flags: the next pass
            pass
    handler = {"onexc": unblock} if sys.version_info >= (3, 12) else {"onerror": unblock}
    shutil.rmtree(RUN_TMP, **handler)
    if os.path.isdir(RUN_TMP):      # what's still there (a folder chmod couldn't open): one more pass
        shutil.rmtree(RUN_TMP, ignore_errors=True)


atexit.register(_remove_run_tmp)


def load_tool(name):
    path = os.path.join(REPO, "tools", f"hb-{name}")
    loader = importlib.machinery.SourceFileLoader(f"hb_{name}", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def temp_state(testcase):
    """Point hbkit.util at a fresh state dir for the length of one test."""
    d = tempfile.mkdtemp()
    old = util.STATE
    util.STATE = d
    testcase.addCleanup(setattr, util, "STATE", old)
    return d


LISTENER = ("sshd", 1.0, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups")


def ssh_session(conn, user="alice"):
    """This process's parents in an SSH login whose connection was accepted `conn` seconds after boot:
    a shell, the session child (born at login), the per-connection sshd, the listener."""
    return [("bash", conn + 2, "-bash"), ("sshd-session", conn + 1, f"sshd-session: {user}@pts/0"),
            ("sshd-session", conn, f"sshd-session: {user} [priv]"), LISTENER]


class FakeProc:
    """A /proc of our own for hbkit.guard (HB_PROC): the boot's id, the uptime, and this process's
    parents as given ((comm, start seconds since boot, cmdline), nearest first; the last one's
    parent is PID 1). Also: no settling wait, an empty accept queue (queue: what listen_queue
    says), and the sshd service's main process the last parent (service)."""
    TCK = os.sysconf("SC_CLK_TCK")

    def __init__(self, testcase, parents, uptime=100.0, boot="boot-1"):
        from hbkit import guard
        self.d = tempfile.mkdtemp()
        old = os.environ.get("HB_PROC")
        os.environ["HB_PROC"] = self.d
        testcase.addCleanup(lambda: os.environ.pop("HB_PROC") if old is None else os.environ.update(HB_PROC=old))
        self.queue, self.service = 0, 0
        self.real = {name: getattr(guard, name) for name in ("listen_queue", "service_pid")}
        for name, value in (("SETTLE", 0), ("DRAIN_SECONDS", 0), ("listen_queue", lambda: self.queue),
                            ("service_pid", lambda unit: self.service)):
            testcase.addCleanup(setattr, guard, name, getattr(guard, name))
            setattr(guard, name, value)
        self.set(uptime=uptime, boot=boot)
        self.parents(parents)

    def set(self, uptime=None, boot=None):
        if uptime is not None:
            self._write("uptime", f"{uptime:.2f} 1.00\n")
        if boot is not None:
            self._write("sys/kernel/random/boot_id", boot + "\n")

    def parents(self, parents):
        """This process (started a second after its parent) and its parents; the sshd service's
        main process is the last one, unless set otherwise."""
        pids = ["self"] + [900001 + i for i in range(len(parents))]
        procs = [("python3", (parents[0][1] + 1) if parents else 0.0, "python3")] + list(parents)
        for i, (comm, start, cmd) in enumerate(procs):
            ppid = pids[i + 1] if i + 1 < len(pids) else 1
            rest = ["S", str(ppid)] + ["0"] * 17 + [str(round(start * self.TCK))] + ["0"] * 10
            self._write(f"{pids[i]}/stat", f"{pids[i] if i else os.getpid()} ({comm}) " + " ".join(rest) + "\n")
            self._write(f"{pids[i]}/cmdline", cmd.replace(" ", "\0") + "\0")
        self.service = pids[-1] if parents else 0

    def namespaces(self, time_ns, pid_ns):
        """This process's time and PID namespaces, as /proc/self/ns shows them."""
        os.makedirs(os.path.join(self.d, "self", "ns"), exist_ok=True)
        for name, target in (("time", time_ns), ("pid", pid_ns)):
            link = os.path.join(self.d, "self", "ns", name)
            if os.path.lexists(link):
                os.remove(link)
            os.symlink(target, link)

    def _write(self, rel, text):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
