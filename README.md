# hardening-base (`hb`)

**Harden, back up and look after a Linux server, with code you can read in an afternoon.**

`hb` is one command in front of about thirty small tools, written in bash and standard-library
Python with no third-party packages. You describe the box in one file, `hb.toml`. Each tool
shows what it would change before it changes anything. After that, timers keep the box patched,
backed up and checked, and tell you in the morning what happened overnight.

```
hb on web-1, checked 10 Dec 07:15: 1 of 41 need attention
  WARN  certs              /etc/letsencrypt/live/example.org/cert.pem: CN=example.org: until 2026-12-28 (18 days left)
last night: upgrade: 6 packages, rebooted 04:52 (6.18.3 → 6.18.4); backup last backup 3 h ago (hb digest)
```
<sup>The login banner: every check, refreshed every 15 minutes. A check that fails twice in a row can text you.</sup>

## What it does

- **Doors.** SSH by key only, with keys only root can change, and a 6-digit code from the
  internet. Personal admin accounts whose `sudo` asks for that code. A firewall and WireGuard,
  applied with a timer that undoes the change unless you confirm it from a new SSH connection.
  fail2ban that won't ban you, and a printed break-glass kit for one trusted person.
- **Upkeep.** Nightly updates, with a reboot only when one is needed and nobody is working.
  Snaps are held so they don't refresh at a random hour. Cleanup of build output and caches.
- **Safety net.** Encrypted restic backups, with each database dumped by its own tools first.
  A quarterly drill restores a sample and compares it byte for byte. A state dump that
  `hb rebuild` turns back into a box.
- **Eyes.** Health, certificates, package integrity, readable secrets, disk growth, what
  changed on the box, a morning digest, and monthly evidence for an auditor.
- **Optional plug-ins.** microk8s hardening, a cluster's worker machines, Windows shares and a
  browser shell over WireGuard, and watching other boxes running hb.

Settings left out of `hb.toml` change nothing: an empty `hb.toml` manages nothing, and every
check only reads.

## Quick start: look before you change anything

```sh
sudo git clone https://github.com/nathanjel/hardening-base /usr/local/src/hardening-base
cd /usr/local/src/hardening-base
printf '[install]\ntimers = []\n' | sudo tee hb.toml
sudo ./hb install needs        # the programs hb runs here, and their packages
sudo ./hb install apply        # root's copy in /opt/hb, `hb` on the PATH, no timers yet
sudo hb check                  # one line per tool
```

Then adopt the tools one at a time, in the order the [installation manual](docs/INSTALL.md) gives.

## Documentation

| | |
|---|---|
| [Installation manual](docs/INSTALL.md) | every part of hb, required and optional, in the order to set it up |
| [Operations manual](docs/OPERATIONS.md) | the daily look, what runs when, answering a warning, changes, updates, restores |
| [People manual](docs/PEOPLE.md) | adding a person (a second admin, say), sudo by code, new keys and phones, removing someone |
| [hb.toml builder](docs/hb-toml.html) | one page, opened in your browser from the checkout (it works offline): fill in `hb.toml` section by section, or paste one to check and edit it |
| [hb.toml.example](hb.toml.example) | every setting, with its default and what it does |
| [Amazon Linux 2023](docs/AL2023.md) · [Rebuild runbook](docs/RUNBOOK-rebuild.md) | platform notes; from a blank box back to a working one |

The phase runbooks (`docs/PHASE1.md` to `PHASE9.md`) record how the first box was set up, step by step.

## How it behaves

- **Plan first.** Tools that change the system share `status`, `plan` (changes nothing),
  `apply` (asks before each item) and `check` (one line: exit 0 ok, 1 warn, 2 fail).
- **Nothing is lost.** Whatever hb changes is first copied to `/var/lib/hb/backup/<run>/`.
- **No lockouts.** `hb ssh` and `hb fw` changes undo themselves after a few minutes unless
  confirmed from a new SSH connection: hb checks that it began after the change.
- **Root runs root's code.** Timers run a root-owned copy in `/opt/hb`, so nothing running as a
  user can change what root runs.
- **Nobody is disturbed.** Reboots, snap refreshes and pod restarts wait until nobody is
  working: no recent typing, no calls, no builds, low load.

## Platforms

Fedora (tested on 44), Amazon Linux 2023 and Ubuntu 26.04 are tested, the last two on real
boxes and in containers. Debian follows Ubuntu's code paths but hasn't been tested. hb needs
Python 3.11 or newer; on Amazon Linux it uses a `python3.N` installed beside the system's
3.9. btrfs adds snapshots before upgrades and backups; other filesystems work without them.

## Tests

```sh
python3 -B -m unittest discover -s tests        # about a thousand tests
tests/container.sh ubuntu                       # the same on Ubuntu's userland (docker or podman)
tests/container.sh al2023                       # and on Amazon Linux 2023's
```

MIT licensed, see [LICENSE](LICENSE). One vendored data file: the EFF wordlist for
passphrases (CC BY 3.0).
