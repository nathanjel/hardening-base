# hardening-base (`hb`)

An admin toolkit for one Linux server you work on remotely: many small tools
behind one `hb` command, bash and stdlib Python only, no third-party libraries
(one vendored data file: the EFF wordlist for passphrases, CC BY 3.0).
It targets Fedora/RHEL-family hosts (dnf, firewalld, btrfs), with an optional
microk8s plug-in, and runs on Amazon Linux 2023 too ([docs/AL2023.md](docs/AL2023.md)). Nothing about a particular host lives in the repo: that goes
in `hb.toml` and `local/`, both git-ignored.

The goal is a box that is hardened, backed up and maintained by code you can
read in an afternoon. The planned pieces are WireGuard access, SSH with TOTP, a
small browser shell, a break-glass kit, encrypted restic backups, idle-aware
upgrades and cleanup jobs. They arrive in phases.

    hb <tool> <verb>     e.g. sudo ./hb k8s plan
    hb check             one line per tool, then a count that names the tools with nothing to check here

## Status

Phases 1 to 8 are written and applied on the first box (runbooks:
[docs/PHASE1.md](docs/PHASE1.md), [docs/PHASE2.md](docs/PHASE2.md),
[docs/PHASE3.md](docs/PHASE3.md), [docs/PHASE4.md](docs/PHASE4.md),
[docs/PHASE5.md](docs/PHASE5.md), [docs/PHASE6.md](docs/PHASE6.md), [docs/PHASE7.md](docs/PHASE7.md), [docs/PHASE8.md](docs/PHASE8.md)). Phase 9
([docs/PHASE9.md](docs/PHASE9.md)) hardens them after an outside review. Start from `hb.toml.example`, which lists every
key, as `hb.toml` in the checkout. `sudo ./hb install apply` then copies the code
to `/opt/hb` (root's, so nothing running as your user can change what root's
timers run) and the config to `/etc/hb/hb.toml`. Before that, it lists every program hb
runs and the dnf package it comes in, sorted into three kinds:
- **mandatory:** hb itself needs it.
- **needed:** a tool your `hb.toml` sets up needs it.
- **needed later / optional:** nothing here needs it yet, or it only adds something.

`sudo hb install needs` shows the same list later; `hb install status` gives it as one line.

| Tool | Job |
|---|---|
| `hb-config` | read and validate `hb.toml` (bash tools call `hb config get KEY`) |
| `hb-install` | the programs hb needs here (`hb install needs`), root-owned copy in `/opt/hb`, `/etc/hb/hb.toml`, systemd units and timers |
| `hb-harden` | unwanted accounts, stray files and folders, root login over SSH, NOPASSWD audit, kernel settings, LLMNR |
| `hb-k8s` | microk8s: NodePorts on localhost only, no service-account tokens in app pods, no certificate reissue that restarts every container, cluster agent on localhost, daemons that keep retrying after a failure |
| `hb-wg` | WireGuard endpoint for your PCs: config from `hb.toml`, each PC keeps its own private key |
| `hb-fw` | firewalld zones from `hb.toml`, applied with a revert timer you cancel from a new session; firewalld alone (fails while ufw is switched on as well; on Debian and Ubuntu firewalld starts as it's installed, letting in ssh alone, so set the zones first and apply straight after) |
| `hb-probe` | stdlib-only outside scan (TCP and a few UDP services) to run from another network |
| `hb-ssh` | who may log in and how: root-owned keys from `hb.toml`, one allowed group, key plus code from the internet and key only over WireGuard, no forwarding on a box that runs unreviewed code, a report account another box's `hb watch` reads this one's checks through (its shell prints them, nothing else); applied with a revert timer, and checked against what sshd itself says it would do (`sshd -T`); on Ubuntu, where `ssh.socket` starts sshd, also that the socket listens where sshd's config says |
| `hb-totp` | the code behind the key: RFC 6238 codes from an authenticator app and single-use recovery codes, checked by PAM through `pam_exec` |
| `hb-webshell` | your shell (tmux) in a browser: over WireGuard always, from the internet only for a window you open (`hb webshell open 2h`); own password and code, rate limits, stdlib daemon, pinned xterm.js |
| `hb-upgrade` | nightly dnf upgrade (security only and one repository if you like, plus named packages from another, such as snapd from a COPR) and held snap refresh, a pre-upgrade snapshot, a reboot only when needed and nobody is working (`busy.d`), never while a package tool runs; on Debian and Ubuntu unattended-upgrades installs (moved to just before hb's window; the release's bug fixes too if you like), and hb checks that it does, reports what it did (a failed run, a half-installed package) and reboots |
| `hb-digest` | the morning summary: last night's upgrade, backup and cleanup, what changed on the box, warnings, dated reminders; one line in the banner |
| `hb-share` | Windows drive letters over WireGuard: Samba on the tunnel interface only, SMB 3.1.1 with signing, one user |
| `hb-breakglass` | a rescue account and a printable kit for one trusted person: passphrase-protected key, recovery codes, console password, its own restic key; logging in to it sends an SMS |
| `hb-fail2ban` | fail2ban's sshd jail from `hb.toml`, kept from banning you: failed codes don't count, an address that logged in within a day is never banned, an SMS when one that logged in within a month is; `hb fail2ban unban ADDRESS` |
| `hb-snapshot` | read-only btrfs snapshots of `/` before risky changes |
| `hb-secrets` | private keys, passwords and tokens someone besides their owner can read: by name and by content (PEM keys, kubeconfigs, `.env`, `wp-config.php`, `.htpasswd`, ...), inside archives too; who can read each (everyone fails, a group or ACL is a note); nightly, report only |
| `hb-certs` | certificates (files, chains, cert-manager's) and CRLs (files or URLs) that run out, and a CRL whose signer stopped |
| `hb-health` | reboot pending, the release's end of support and packages no repository updates, SELinux or AppArmor weaker than wanted, RAID, NVMe wear, btrfs, disk, the box running out of memory (what the kernel killed), systemd units that failed and stayed failed, folders a web server lists (Apache's `Options Indexes`, nginx's `autoindex on`), mounts, containers, k8s (a pod or node not Ready counts after a grace, a Job's pods by the Job), sites and certificates, registry, SIP trunk |
| `hb-integrity` | every installed program and library checked against its package (`rpm -Va`, or `dpkg --verify` on Debian and Ubuntu): changed content, size, owner, mode or capabilities fails, a missing file warns; config files and docs aside; programs no package has, against a list of their SHA-256 hashes; system folders (`/etc`, `/usr`, `/boot`) root's alone; nightly; a package's newer config left beside yours by an upgrade (`.dpkg-dist`, `.rpmnew`) warns until merged; code a web server serves that its own account could change (unless written there on purpose) warns |
| `hb-status` | runs every check every 15 minutes, writes the login banner, passes changes to hb-notify |
| `hb-watch` | other boxes' checks, read every 15 minutes over SSH through their report account (pinned host key, an account there that prints its checks and nothing else, no agent or forwarding), one line per box with the worst of its checks, so a box with no SMS route of its own texts through this one's; a box that stops answering warns, then fails; what a box says is taken as untrusted text |
| `hb-notify` | events for the banner; failures also as SMS through any command you name (rate-limited), with a second route for when the first is down (`hooks/sms-supervoip`) |
| `hb-alerts` | mdadm and smartd report through hb-notify, no mail server needed |
| `hb-audit` | monthly evidence for an auditor: logins, sudo, refused access, bans, boots, every hb job's result and each check's day noted every 6 hours (the journal doesn't keep a month), then sealed on the 1st into a report by area with ISO/IEC 27001:2022 Annex A controls named; each report holds the hash of the one before |
| `hb-backup` | restic from a read-only btrfs snapshot, plus a state dump for rebuilding; each run notes what it covered (missing paths, live reads, mounts and subvolumes left out); a repository on a disk warns from 80% full |
| `hb-dump` | the box's databases dumped by their own tools before each backup, wherever they run: its own servers, its docker and podman containers, and the cluster's pods on any node. `backup.dumps_auto` dumps every Postgres (each database and the roles), MySQL or MariaDB (each database, MariaDB's users as portable SQL) and Redis or Valkey (a snapshot) it finds, logging in as each expects (the server's own account, root's socket login, the official images' passwords); `backup.dumps` rules dump other images their own way, with `each` every database in it, one file each. A dump that fails shows in the check, and so does a database nothing dumps; what a place had stays owed while it can't be looked at, until `hb dump forget` says it's gone for good. A box without backups gets the dumps nightly from `hb-dump.timer` |
| `hb-restore` | files back from the backup (into a folder, or over the live ones after a yes), and a quarterly drill that restores a random sample and compares it byte for byte with the live files, and loads the Postgres dumps `restore.dumps` names into a throwaway Postgres; every drill's result is kept |
| `hb-clean` | build output in idle projects, stale caches, Docker leftovers; dry-run first. Measures the image registry, never cleans it |
| `hb-disk` | what's eating the disk: the biggest folders, what grew since last week, big folders nobody has touched in a month; reports only |
| `hb-inventory` | the state dump a rebuild needs (packages, snaps, accounts, units, every Kubernetes object you made, ...), written before each backup (or nightly by its own timer on a box without backups), and what changed since the one before: new packages, accounts, listening ports, SSH keys, sudoers, firewall rules, Kubernetes objects (in the morning digest) |
| `hb-rebuild` | sets up a fresh box from the newest snapshot: files, packages, snaps, accounts, data, microk8s add-ons, Kubernetes objects, units; only ever adds. See [docs/RUNBOOK-rebuild.md](docs/RUNBOOK-rebuild.md) |
| `hb-machines` | the cluster's worker machines, through the cluster and never SSH: `status` looks at each through a short-lived pod on its Node (release, kernels, a reboot due, the advisories waiting, its snaps' hold, accounts that should be gone); `plan`/`apply` remove those accounts as they went from the host (forced past container processes that share the uid, never past others; the uid reserved) and hold the snaps; `upgrade`/`run` (nightly) run hb upgrade's dnf upgrade on each as a systemd unit of its own there, wait for it and list what changed; `reboot` cordons (noting why), waits for work started before, deletes the pods, reboots, waits for a new boot and the pods, and lifts only its own cordon, by hand or in a nightly window when a machine is settled; each machine's night is in the digest; the Nodes come from a label |
| `phase0/inventory.sh` | the read-only survey hb starts from on a new box (Fedora or AL2023, bare metal or EC2, any kubeconfig) |

## Conventions

- Item tools (`harden`, `k8s`, `wg`, `install`, `alerts`, `breakglass`) share four verbs: `status`, `plan` (changes nothing),
  `apply [--yes]` (asks before each item) and `check` (one line; exit 0 ok, 1 pending, 2 broken).
  See `lib/hb.sh`.
- Anything changed is first copied to `/var/lib/hb/backup/<run>/`.
- Changes that could lock you out (`fw`, `ssh`) undo themselves after a few minutes unless
  confirmed from a new session (`lib/hbkit/guard.py`).
- `busy.d/` scripts say when now is a bad moment to disrupt things: a call in progress, recent typing
  in a terminal or the web shell, load, builds, a client connected to a build server's port
  (`busy.ports`), a tmux pane running more than a shell, hb's own jobs, `hb upgrade hold`. Each prints
  why and exits 1 when busy; `hb upgrade` and `hb k8s` wait for all of them.
  Pod restarts consult them, and reboots will too.
- Python tools run as `python3 -IB`: isolated mode, no bytecode written. They need Python 3.11 or newer;
  on an older `/usr/bin/python3` they re-run themselves on the newest `/usr/bin/python3.N` (`lib/hbkit/start.py`).
- Defaults never change anything; only what `hb.toml` lists gets touched.
- `hooks/` holds what other programs call (mdadm, smartd); `units/` the systemd units.

Tests: `python3 -B -m unittest discover -s tests`; on Amazon Linux 2023's and Ubuntu 26.04's userland: `tests/al2023.sh`, `tests/ubuntu.sh` (docker or podman), which also have hb harden make an admin who answers the real sudo with a code (sudo-rs and classic sudo on Ubuntu)

MIT licensed, see [LICENSE](LICENSE).
