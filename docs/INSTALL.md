# Installing hb

This manual sets up every part of hb on one box, in the order that keeps you safe: first hb
only watches, then it looks after updates and backups, and only then does it change who can
log in. Each part is marked:

- **Required:** hb doesn't work without it.
- **Recommended:** what most boxes want.
- **Optional:** only if you need what it does, or have what it manages (a cluster, RAID, other boxes).

Take the parts one at a time, a day or more apart on a box that matters, and read `hb check`
before moving on. [hb.toml.example](../hb.toml.example) lists every setting with its default;
[the hb.toml builder](hb-toml.html) fills them in section by section and checks the result.

## Contents

| Step | Part | Tools | |
|---|---|---|---|
| 0 | [Look first](#0-look-first) | `phase0/inventory.sh` | Optional |
| 1 | [Install hb, watching only](#1-install-hb-watching-only) | `hb install`, `hb config` | **Required** |
| 2 | [Banner, digest and texts](#2-banner-digest-and-texts) | `hb status`, `hb digest`, `hb notify`, `hb inventory`, `hb disk` | Recommended |
| 3 | [Nightly updates](#3-nightly-updates) | `hb upgrade`, `busy.d` | Recommended |
| 4 | [Backups and database dumps](#4-backups-and-database-dumps) | `hb backup`, `hb dump`, `hb restore` | Recommended |
| 5 | [Watchers](#5-watchers) | `hb health`, `hb certs`, `hb secrets`, `hb integrity`, `hb audit` | Recommended; `audit` optional |
| 6 | [A private way in: WireGuard and the firewall](#6-a-private-way-in-wireguard-and-the-firewall) | `hb wg`, `hb fw`, `hb probe` | Optional |
| 7 | [Your admin account and its code](#7-your-admin-account-and-its-code) | `hb harden` (admins), `hb totp` | Recommended |
| 8 | [SSH](#8-ssh) | `hb ssh` | Recommended |
| 9 | [Host settings](#9-host-settings) | `hb harden` | Recommended |
| 10 | [The break-glass kit](#10-the-break-glass-kit) | `hb breakglass` | Recommended |
| 11 | [fail2ban](#11-fail2ban) | `hb fail2ban` | Optional |
| 12 | [Kubernetes (microk8s)](#12-kubernetes-microk8s) | `hb k8s`, `hb machines` | Optional |
| 13 | [Disk alerts](#13-disk-alerts) | `hb alerts` | Optional |
| 14 | [Cleanup](#14-cleanup) | `hb clean` | Optional |
| 15 | [Windows shares and the web shell](#15-windows-shares-and-the-web-shell) | `hb share`, `hb webshell` | Optional |
| 16 | [Watching other boxes](#16-watching-other-boxes) | `hb watch`, `[report]` | Optional |
| 17 | [Finish](#17-finish) | `hb check`, `hb probe`, `hb rebuild` | Recommended |

Adding people after this, a second admin for example: [PEOPLE.md](PEOPLE.md).

## Before you start

- **A supported box:** Fedora (tested on 44), Amazon Linux 2023 or Ubuntu 26.04, with `sudo`,
  `git` and Python 3.11 or newer. Amazon Linux's `python3` is 3.9: install one beside it
  (`sudo dnf install python3.13`) and hb uses that.
- **Another way in.** Find the provider's console and rescue boot before step 6 and know how to
  use them. Steps 6 and 8 undo themselves if you don't confirm them, but know the way back anyway.
- **A terminal you won't lose.** Work in tmux, and keep a second session open while you change
  SSH or the firewall. The confirm that keeps such a change must come from a NEW SSH connection,
  opened after the apply, and not from a tmux or screen window: hb checks, and refuses otherwise.
  When the console is the only way in, `confirm --without-new-login` skips that check.
- **An authenticator app** on your phone, for step 7: any app that does RFC 6238 codes (Aegis,
  2FAS, Google or Microsoft Authenticator, a password manager).

### The loop every step uses

hb reads one file, `/etc/hb/hb.toml`. You never edit that copy: you edit `hb.toml` in the
checkout, and `hb install apply` copies it into place. So every change goes like this:

```sh
cd /usr/local/src/hardening-base
sudoedit hb.toml                # change the settings
# check this file before it goes in (a typo or a wrong type stops here), then copy code and
# config into place, timers on or off:
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb TOOL plan               # what would change (changes nothing)
sudo hb TOOL apply              # asks before each item; --yes doesn't ask
sudo hb TOOL check              # one line: ok, warn or fail
```

Check the file before installing it: every hb tool reads the installed copy. `hb install`
checks it too and changes nothing when it fails, but checking first shows the error before
anything else runs. Every `hb` command needs `sudo`,
except `hb status`, the banner.

`install.timers` names the timers that run. Each step below adds to it; the full list is in
[step 17](#17-finish).

## 0. Look first

*Optional.* `phase0/inventory.sh` surveys a Fedora or Amazon Linux box without changing
anything: packages, services, listening ports, accounts, sudo rules, SSH settings, disks,
certificates, the cluster if there is one, the cloud instance's role. It never collects
password hashes, private keys, Kubernetes Secrets or instance credentials.

```sh
cp phase0/inventory.sh ~/hb-inventory.sh   # from the checkout (step 1), or straight from GitHub
sudo bash ~/hb-inventory.sh                # its report lands in ~/out/, yours and readable by you only
```

Read it before writing `hb.toml`: it shows what the box already does that hb would touch,
such as a cloud image's default account, a NOPASSWD sudo rule, or another job that installs
updates.

## 1. Install hb, watching only

**Required.** hb runs from a root-owned copy in `/opt/hb`, so nothing running as a user can
change what root's timers run. Clone it where only root can write too:

```sh
sudo git clone https://github.com/nathanjel/hardening-base /usr/local/src/hardening-base
cd /usr/local/src/hardening-base
printf '[install]\ntimers = []\n' | sudo tee hb.toml
sudo ./hb install needs         # every program hb runs and its package: mandatory, needed, later, optional
```

Install what `needs` lists as mandatory, then:

```sh
sudo ./hb install plan          # code, link, config, units
sudo ./hb install apply
sudo hb check                   # one line per tool
```

What this does:
- copies the code to `/opt/hb` and links `/usr/local/bin/hb` to it;
- copies `hb.toml` to `/etc/hb/hb.toml` (root's, mode 600);
- installs the systemd units without enabling any timer.

With an empty `hb.toml`, every tool manages nothing and every `status`, `plan` and `check`
only reads. Look around: `sudo hb health status`, `sudo hb harden plan`,
`sudo hb upgrade status`.

The checkout and `hb.toml` are yours to keep in step: `hb install check` (and the banner)
says when the installed copy differs from the checkout. Keep notes about the box in `local/`
in the checkout; git ignores it, and `hb.toml`.

## 2. Banner, digest and texts

**Recommended.** hb's own eyes and voice: the login banner, the morning digest, and texts
when something fails.

```toml
[install]
timers = ["hb-status", "hb-digest", "hb-inventory", "hb-disk"]

[notify]
name = "web-1"                          # how this box's texts start; default: its short host name
sms_command = ["/usr/local/bin/send-sms", "+15550100"]   # gets the text on stdin; exits 0 once queued
# sms_fallback = [...]                  # a second route, used when the first fails
```

- `hb-status` runs every check every 15 minutes, writes the login banner and passes changes
  to `hb notify`. A check that fails twice in a row becomes a text, at most
  `notify.sms_per_day` a day.
- `hb-digest` writes the morning summary at 06:45.
- `hb-inventory` writes the state dump nightly at 05:45 and notes what changed (new packages,
  accounts, ports, keys). With backups (step 4) the backup writes it instead.
- `hb-disk` scans the disks on Sundays.

`notify.sms_command` is any command that takes the text on stdin. Leave it empty and you get
the banner and the digest only. `hooks/sms-supervoip` is an example of a direct route through
an SMS provider's API, useful as `sms_fallback` when the first route depends on something
that can fail with the box.

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb notify test             # a test text, if sms_command is set
sudo hb status refresh          # the banner now, instead of in 15 minutes
hb status                       # what you'll see at login
```

## 3. Nightly updates

**Recommended.** `hb upgrade` patches the box each night and reboots only when a reboot is
needed and nobody is working.

```toml
[install]
timers = ["hb-status", "hb-digest", "hb-inventory", "hb-disk", "hb-upgrade"]

[upgrade]
enabled = true
start = "04:30"                 # the window; the timer retries every 30 minutes until window_end
window_end = "07:00"
reboot = "idle"                 # or "never": hb only says a reboot is waiting
# security_only = true          # dnf: security advisories only
# snaps = ["microk8s"]          # snaps held from auto-refresh, refreshed here when idle

[busy]
idle_minutes = 60               # someone typed within this long: busy
max_load = 2.0
```

What a night does depends on the distribution:
- **Fedora, Amazon Linux:** a btrfs snapshot (if `/` is btrfs, kept `upgrade.snapshot_days`),
  `dnf upgrade`, then `upgrade.after` restarts (a test first), then the snap refresh and a
  reboot when idle. On Amazon Linux, `release = "latest"` moves to each new release; without
  it the box stays on the release it has.
- **Ubuntu:** unattended-upgrades installs, as the distribution sets it up, and hb moves its
  timer to 45 minutes before `start`. hb then looks at what it did and reboots when needed
  and idle. `bug_fixes = true` takes the release's bug fixes too, not only security updates.

"Busy" means any `busy.d` check says so: typing in a terminal within `busy.idle_minutes`, high
load, a build, a tmux, screen or herdr pane running more than a shell, a call, a backup, `hb upgrade hold`.
A build, load or an open editor only delays a reboot, to the end of the window.
Coding agents (Claude Code, Codex, agy) are told before a reboot and get time to finish
(`upgrade.agent_grace`; [PHASE6](PHASE6.md) has the details).

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb upgrade plan            # Ubuntu: unattended-upgrades in place, its timer moved
sudo hb upgrade apply
sudo hb upgrade now             # one run now, watched; it asks before a reboot
```

If the box already has an update job of its own (a timer or a cron job someone set up), turn
it off when hb's takes over: two jobs fight over the package lock. Ubuntu's unattended-upgrades
stays: hb works with it.

## 4. Backups and database dumps

**Recommended.** Encrypted, deduplicated backups with restic, each database dumped by its own
tools first.

```toml
[install]
timers = ["hb-status", "hb-digest", "hb-disk", "hb-upgrade",
          "hb-backup", "hb-backup-maintain", "hb-restore"]

[backup]
repo = "/mnt/backup/restic"     # a disk or share; or "s3:https://s3.<region>.amazonaws.com/<bucket>/hb"
# require_mount = "/mnt/backup" # refuse to run when this isn't mounted
paths = ["/etc", "/root", "/home", "/usr/local", "/var/lib/hb", "/srv"]
exclude = ["/home/*/.cache", "node_modules"]
dumps_auto = ["postgres", "mysql", "redis"]   # every one hb finds: on the box, docker, podman, the cluster
```

`/var/lib/hb` belongs in `paths`: it holds the database dumps and the state dump that a
rebuild needs. `hb-inventory` drops out of the timers: the backup writes the state dump
itself before each run.

restic itself comes first: `sudo dnf install restic` on Fedora, `sudo apt install restic` on
Ubuntu. Amazon Linux has no package: there `backup.restic_version` and `backup.restic_sha256`
have `hb install` fetch restic's own release, its SHA-256 checked (see the bullet below).

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb backup init             # the repository and its password, /etc/hb/secrets/restic-password
sudo hb dump list               # the databases found, and any that nothing would dump
sudo hb backup dry-run          # what would be stored, without storing it
sudo hb backup run
sudo hb restore drill           # restore a sample, compare it byte for byte
```

**Copy the password file off the box now,** into a password manager, say. Without it nobody can
read the backup. (The break-glass kit in step 10 gets a restic key of its own.)

The timers: the backup at 04:00, maintenance (prune, check, and a read-back of part of the
data in the first week of the month) on Saturdays, the drill quarterly.

- **On S3:** restic finds the credentials itself; on EC2 that's the instance role. See
  [AL2023.md](AL2023.md#backups-to-s3) for the bucket rights, and for versioning, which keeps
  a broken-into box from deleting its own backups.
- **No restic package** (Amazon Linux): set `backup.restic_version` and `backup.restic_sha256`,
  and `hb install` puts restic's own release in `/usr/local/bin`.
- **Database rules:** `dumps_auto` logs in the way each server expects (Postgres as its own
  account, MySQL and MariaDB as root by socket, containers by their official images'
  passwords). Anything else gets a `[[backup.dumps]]` rule; see the end of `[backup]` in
  `hb.toml.example`. On a box with microk8s, `restore.dumps` names Postgres dumps the drill also
  loads into a throwaway database, in a pod of its own.

**If something else backs the disk up** (a provider's nightly backups, say), skip the
repository and say so; hb still dumps the databases nightly, so that backup carries them:

```toml
[install]
timers = ["hb-status", "hb-digest", "hb-inventory", "hb-disk", "hb-upgrade", "hb-dump"]

[backup]
elsewhere = "the provider's nightly backups"
dumps_auto = ["mysql"]
```

## 5. Watchers

**Recommended**, except `audit`, which is **optional**. These only read and report; none of
them changes a file.

```toml
# install.timers: the ones so far, plus "hb-secrets" and "hb-integrity" ("hb-audit" with [audit])

[health]
urls = ["https://example.org/"]                 # must answer over verified TLS
containers = []                                 # docker containers that must run
mounts = []
# mac = "permissive"                            # say so when SELinux or AppArmor is weaker on purpose
# units_ignore = ["cloud-init-main.service"]    # failed units known to fail

[certs]
files = ["/etc/letsencrypt/live/*/cert.pem"]
crls = []

[secrets]
enabled = true

[integrity]
enabled = true
web_writable_allowed = []                       # folders a site writes on purpose: uploads, cache

[audit]
enabled = false                                 # true: monthly evidence for an auditor
```

| Tool | What it watches | When |
|---|---|---|
| `hb health` | a reboot waiting, the release's end of support, packages no repository has, SELinux or AppArmor, RAID, NVMe wear, btrfs, disk space, the box running out of memory, failed units, folders a web server lists, mounts, containers, sites, the cluster | every 15 minutes, with `hb-status` |
| `hb certs` | certificates and CRLs that run out | every 15 minutes |
| `hb secrets` | private keys, passwords and tokens that someone besides their owner can read | nightly 03:30 |
| `hb integrity` | programs and libraries changed since their package installed them; system folders others can write; config left behind by upgrades; site code the web server's own account could change | nightly 02:30 |
| `hb audit` | logins, sudo, refused access, bans, boots, jobs and checks, sealed each month into a report | every 6 hours |

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb secrets scan            # the first scans by hand; then nightly
sudo hb integrity scan
sudo hb check
```

The first scans of an older box usually find something. Fix it, or name what is meant to be
so (`secrets.allow`, `integrity.allow`, `integrity.system_allow`, `health.obsolete_allowed`):
an allowlist entry is a decision written down.

## 6. A private way in: WireGuard and the firewall

**Optional**, though most boxes on the open internet want the firewall. WireGuard gives your
own PCs a tunnel to the box. Over it, SSH can take a key alone (step 8), and the shares and the
web shell (step 15) are reachable. On a cloud instance with security groups in front, think
twice before adding firewalld as well.

```toml
[wg]
address = "10.77.0.1/24"        # the box's tunnel address
endpoint = "vpn.example.org"    # the name your PCs dial
peers = ["desk 10.77.0.2 <the PC's public key>"]

[fw.zones.public]
services = ["ssh", "http", "https", "wireguard"]

[fw.zones.wg]
interfaces = ["wg0"]
services = ["ssh"]

[probe]
host = "example.org"
expect_tcp = [22, 80, 443]
```

Where firewalld already runs, start the zones from what the box has: `sudo hb fw export public`
prints a zone in this form. On Ubuntu, firewalld usually isn't installed yet, and it lets in SSH
alone the moment it is: write the zones first, then install it and apply them in one line
(below). ufw must be off there (`sudo ufw disable`). `hb wg` installs WireGuard's tools itself,
with dnf or apt.

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb wg apply                # package, key, config, interface
sudo hb wg peer desk            # the lines the PC pastes into its WireGuard app
sudo hb fw plan                 # (Ubuntu without firewalld: skip it; there's nothing to compare yet)
sudo hb fw apply                # starts a 5-minute undo timer
#   on Ubuntu without firewalld, in its place: sudo apt-get install -y firewalld && sudo hb fw apply
# from a NEW SSH connection (opened after the apply, not in tmux), over the internet and over the tunnel:
sudo hb fw confirm
sudo hb probe                   # the scan to run from outside, on another network
```

- **Each PC keeps its own private key:** in its WireGuard app, "Add empty tunnel", and its
  public key goes into `wg.peers`.
- **If the new session can't get in,** do nothing: the old zones come back by themselves.
- **On a box running microk8s,** a new address (the tunnel's) makes microk8s reissue its
  certificate and restart every container. `hb wg` refuses until `k8s.freeze_certs = true` is
  applied: do that part of [step 12](#12-kubernetes-microk8s) first.

## 7. Your admin account and its code

**Recommended.** A personal account whose `sudo` asks for a 6-digit code from your phone
instead of a password, so a stolen password alone opens nothing.

```toml
[harden]
admins = ["alice"]                  # made with no password if it doesn't exist
# admin_groups = ["systemd-journal"] # groups admins are put in
# admin_not_in = ["docker"]         # groups that are root without sudo: admins are taken out
# admin_sudo_shared = false         # required on Ubuntu's sudo-rs; see below

[ssh]
keys = ["alice ssh-ed25519 AAAA... alice@laptop"]
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb harden plan                 # only admins is set so far
sudo hb harden apply
sudo hb totp enrol alice            # scan the QR code, type a code; keep the 10 recovery codes
```

What `admins` does: the account exists and is in the group `hb-admins` (and nobody else is).
`/etc/sudoers.d/10-hb-admins` lets the group run anything, and `/etc/pam.d/sudo` asks members
for their code. After a code, sudo stays open for `admin_sudo_minutes` (60). With
`admin_sudo_shared`, that covers all of the admin's sessions; without it, only the terminal it
was typed in. Five wrong codes in 15 minutes lock the account's codes for 15 minutes, and
that sends a text.

- **Ubuntu 26.04** uses sudo-rs, which keeps sudo open per terminal only: set
  `admin_sudo_shared = false` (apply refuses otherwise), or switch the box to classic sudo.
- **A QR code** needs `qrencode`; without it, `enrol` prints the key to type into the app.
- **Coming from a cloud image's default account** (`ec2-user`, `ubuntu`, `fedora`): make your
  own admin here and keep the default account in `ssh.keys` for now. Step 9 removes it, from a
  session of your own admin, once you have logged in as alice and her `sudo` works. Before
  that, leave every session of the default account (tmux included), and end what's left from
  alice's session: `sudo loginctl terminate-user ec2-user`. hb doesn't remove an account that
  still runs something.

Test `sudo -v` as alice once she can log in (after step 8).

## 8. SSH

**Recommended.** Who may log in, and how: keys only, from files only root can change, and with
`ssh.codes`, a code after the key from the internet.

```toml
[ssh]
keys = ["alice ssh-ed25519 AAAA... alice@laptop"]   # every login, every key
codes = false                       # turn on in a second pass, once keys alone work
key_only_from = ["10.77.0.0/24"]    # networks where the key alone is enough (the tunnel)
```

Apply it in two passes, keys first:

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb ssh plan
sudo hb ssh apply                   # starts the undo timer (ssh.revert_minutes, 5)
# from a NEW SSH connection (opened after the apply, not in tmux), as each account you use:
sudo hb ssh confirm
```

Then set `codes = true`, enrol everyone in `ssh.keys` (`sudo hb totp enrol USER`), and apply
and confirm again. From the internet, sshd then asks for the code at a prompt that says
`Password:`; type the 6 digits or a recovery code.

What changes: keys move to `/etc/ssh/authorized_keys/<user>` (root's files; `~/.ssh/authorized_keys`
is no longer read), only members of the group `hb-ssh` may log in, passwords are off, and
`/etc/pam.d/sshd` takes the code instead of a password. Before it reloads sshd, hb asks sshd
itself (`sshd -T`) what it would do for each user and network, and refuses on any difference.

- **apply refuses** when you have no key in `ssh.keys`, when someone listed isn't enrolled
  (with `codes`), or when a folder above the key files isn't root's alone.
- **Sessions already open stay open.** If the new session can't get in, do nothing; the old
  files come back by themselves, or `sudo hb ssh revert` in a session you still have.
- **Amazon Linux:** hb turns off EC2 Instance Connect's key command. Don't apply `hb ssh` where
  Instance Connect is used.
- **A box that runs code nobody reviewed** (a build machine): `forwarding = false`, so root
  there can't use a visitor's SSH agent or connection.

## 9. Host settings

**Recommended.** The rest of `hb harden`: settings that close doors.

```toml
[harden]
admins = ["alice"]
remove_accounts = ["ec2-user"]          # the cloud image's default account
remove_files = ["/etc/sudoers.d/90-cloud-init-users"]   # its NOPASSWD rule
permit_root_login = "no"
x11_forwarding = "no"
llmnr = "no"
journal_max_use = "2G"
sysctl = ["net.ipv4.conf.*.send_redirects = 0", "kernel.yama.ptrace_scope = 1"]
nopasswd_allowed = []                   # NOPASSWD rules kept on purpose, written exactly
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb harden plan
sudo hb harden apply                    # from a session of your own admin, not the account being removed
```

- **Order matters, and hb enforces it.** A sudo file goes only once sudo by code can take over:
  hb's rule in place and you (the one running `sudo`) an enrolled admin. An account is never
  removed while you came from it, or while it has processes outside containers. A removed
  account's home is kept as a tarball in `/var/lib/hb/backup/<run>/` (an account whose home
  can't be archived isn't removed); copy anything you need from it first all the same.
- **Root login:** `"no"` only once you log in as your admin. A box reached as root today wants
  steps 7 and 8 first.
- **NOPASSWD:** every rule that skips the password fails the check, unless it is in a file being
  removed, or written in `nopasswd_allowed` and only root can change what it runs.
- **Before removing an account,** take its line out of `ssh.keys` and apply `hb ssh` (and
  confirm): `hb ssh` fails on a key for an account that doesn't exist.

## 10. The break-glass kit

**Recommended.** A rescue account and a printed kit for one trusted person, for when you can't
get in: a passphrase-protected key, the account's password, recovery codes for the code prompt,
and the password of a restic key of its own.

```toml
[breakglass]
user = "rescue"
host = "example.org"                    # the name the kit connects to
note = "Provider login: in the safe. Call Bob: +1 555 0100."
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb breakglass apply                # the account (password locked) and its login alert
sudo hb ssh apply                       # lets the rescue account in through hb-ssh
# from a NEW SSH connection (opened after the apply, not in tmux):
sudo hb ssh confirm
sudo hb breakglass kit                  # ~/hb-kit-DATE: rescue.key, kit.html, kit.txt
```

Copy the folder to your PC and delete it on the box (`hb check` reminds you). Print
`kit.html`, put `rescue.key` and `kit.html` on a USB stick, and test it once from a PC that has
only the stick and the page. A login of the rescue account sends a text when its first session
starts (a second login while one is still open sends none, and texts depend on
`notify.sms_command` and `notify.sms_per_day`); `sudo hb breakglass status` shows the login
either way. Log out of every rescue session, seal the kit and hand it over.

A new kit (`hb breakglass kit` again) retires the old one: key, password, codes and restic key.
hb keeps track of the old restic key until it is gone: if removing it fails, `hb breakglass check`
warns and `sudo hb breakglass status` names it, until the next kit removes it or you do
(`sudo hb backup restic key remove ID`; status then sees it gone).

## 11. fail2ban

**Optional.** fail2ban's SSH jail, kept from banning you: wrong codes don't count (hb totp
limits those itself), an address that logged in within a day is never banned, and a ban of one
that logged in within a month sends a text with the unban command.

```toml
[fail2ban]
enabled = true
ignoreip = ["203.0.113.0/24"]           # never banned
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb fail2ban apply                  # installs fail2ban where it's missing
```

Take it after step 8: wrong codes stop counting only once hb's code check is in place.

## 12. Kubernetes (microk8s)

**Optional**, for a box running microk8s.

```toml
[k8s]
nodeport_addresses = ["127.0.0.0/8"]    # NodePorts on localhost only
token_off_namespaces = ["web"]          # pods that never call the Kubernetes API
freeze_certs = true                     # no API certificate reissue (and restart of everything) when an address appears
cluster_agent_bind = "127.0.0.1:25000"  # the join agent, unused on one box
keep_restarting = ["kubelite", "k8s-dqlite", "containerd"]
# memory_reserved = "2Gi"               # memory pods can't take from the cluster itself
# block_metadata = true                 # a cloud instance: pods can't reach the instance role

[upgrade]
snaps = ["microk8s"]                    # held; refreshed by hb when idle

[health]
registry = "http://localhost:32000/v2/"

[certs]
cert_manager = true
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb k8s plan
sudo hb k8s apply
```

Items that need a restart to take effect (`nodeport_live`, `tokens_live`, `memory_live`) say so,
and hb restarts pods only when nobody is busy. `hb dump`'s `dumps_auto` already covers databases
running in pods.

**Worker machines** (other Nodes the cluster runs on) are looked after through the cluster,
never over SSH: `[machines]` with the label their launcher puts on each Node, then
`sudo hb machines status`. With `upgrade = true` and `reboot = "window"`, each is upgraded and,
when settled, rebooted in a nightly window. Add `hb-machines` to the timers.

## 13. Disk alerts

**Optional**, for a box with RAID or disks smartd can read. `hb alerts` installs smartmontools
with dnf or apt, and finds mdadm's and smartd's files where the distribution keeps them.

```toml
[alerts]
mdadm = true                            # RAID events through hb notify
smartd = true                           # installs smartd; drive health and temperature
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb alerts apply
sudo mdadm --monitor --scan --oneshot --test    # a test event
sudo hb notify events
```

## 14. Cleanup

**Optional.** Frees disk from what can be rebuilt: build folders in idle git projects, old
cache entries, Docker leftovers. It starts in report-only mode.

```toml
# install.timers: the ones so far, plus "hb-clean"

[clean]
dry_run = true                          # read a week of reports, then false
users = ["alice"]
project_roots = ["/home/alice/src"]
docker = false
```

`hb clean report` shows what the nightly run would remove. Set `dry_run = false` once the
reports look right.

## 15. Windows shares and the web shell

**Optional**, both need WireGuard (step 6), and each serves one user. `hb share` installs Samba
with dnf or apt. Debian's and Ubuntu's package starts its services on install, so there hb masks
them first, and `smbd` starts only once its unit, `smb.conf` and the firewall are checked. hb
checks again before each start or restart it makes. If a check fails, hb stops `smbd`, masks it
again, and says why. Other drop-ins for `smbd` (in `/etc/systemd/system/smbd.service.d/`) aren't
allowed there, and neither are firewall rules that might let 445 in from outside the tunnel:
rich rules that open it, zones that accept everything, ports given by name. A mask you set yourself stays yours: hb
reports it and leaves it.

```toml
[share]
user = "alice"
shares = ["work ~/work"]                # map \\10.77.0.1\work as a drive

[webshell]
user = "alice"                          # your shell (tmux) in a browser, http://10.77.0.1:7681
# host = "shell.example.org"            # a public window you open: hb webshell open 2h (needs microk8s' ingress)

[fw.zones.wg]
interfaces = ["wg0"]
services = ["ssh"]
ports = ["445/tcp", "7681/tcp"]
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb fw apply                        # the ports, in the tunnel's zone only
# from a NEW SSH connection over the tunnel (opened after the apply, not in tmux):
sudo hb fw confirm
sudo hb share apply
sudo hb share password                  # the share's own password
sudo hb webshell apply
sudo hb webshell password               # the web shell's password and authenticator entry
```

With `webshell.host` set, a USB key or a phone can log you in at the public address:
`sudo hb webshell open 30m`, then `sudo hb webshell key add usb`
([PHASE5](PHASE5.md), section 8).

## 16. Watching other boxes

**Optional.** One box reads the checks of others over SSH, through an account on each that can
only print them, and texts for them all. A box without an SMS route of its own then still
reaches you.

On the watching box:

```sh
sudo hb watch key                       # makes its key; prints the [report] lines for each box
```

On each watched box, paste those lines and apply SSH:

```toml
[report]
key = "ssh-ed25519 AAAA... hb-watch@watcher"
from = ["198.51.100.10/32"]             # the watching box's address
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb ssh apply                       # makes the account hb-report
# from a NEW SSH connection (opened after the apply, not in tmux):
sudo hb ssh confirm
```

Back on the watching box, name each one with its host key (its
`/etc/ssh/ssh_host_ed25519_key.pub`):

```toml
[watch]
boxes = [{ name = "web-2", address = "198.51.100.20", host_key = "ssh-ed25519 AAAA..." }]
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb watch status
```

`hb watch status` shows one line per box, the worst of its checks; the banner shows it as
`watch.web-2`.

## 17. Finish

**Recommended.** A box with every recommended part has timers like these:

```toml
[install]
timers = ["hb-status", "hb-digest", "hb-disk", "hb-upgrade", "hb-backup", "hb-backup-maintain",
          "hb-restore", "hb-secrets", "hb-integrity"]
# without hb backup: "hb-inventory" and "hb-dump" instead of the three backup timers
# optional: "hb-audit", "hb-clean", "hb-machines"
```

| Timer | When |
|---|---|
| `hb-status` | every 15 minutes, from 3 minutes after boot |
| `hb-clean` | 02:00 |
| `hb-integrity` | 02:30 |
| `hb-dump`, `hb-secrets` | 03:30 |
| `hb-backup` | 04:00 |
| `hb-upgrade` | `upgrade.start` (04:30), then every 30 minutes until `upgrade.window_end` |
| `hb-inventory` | 05:45 |
| `hb-digest` | 06:45 |
| `hb-disk` | Sundays 03:15 |
| `hb-backup-maintain` | Saturdays 01:30 |
| `hb-restore` | the 15th of January, April, July and October, 02:30 |
| `hb-audit` | every 6 hours |
| `hb-machines` | every 15 minutes; acts only in `machines.window` |

Then:

```sh
sudo hb check                           # every tool: ok, or a line that says why not
sudo hb probe                           # run the command it prints from another network
sudo hb rebuild plan                    # on this running box: "nothing to do" proves the backup holds what a rebuild needs
```

Keep a copy of `hb.toml` and the restic password off the box. From here on, the
[operations manual](OPERATIONS.md) takes over.
