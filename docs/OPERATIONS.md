# Running a box with hb

Once [installed](INSTALL.md), hb mostly runs itself: it patches, backs up and checks the box
every night and tells you what needs you. This manual covers the regular work: the daily look,
answering a warning, changing settings, updating hb, updates and reboots, getting files back,
and what to do now and then.

Adding or removing people is in [PEOPLE.md](PEOPLE.md). Every `hb` command needs `sudo`, except
`hb status`, the banner.

## Contents

- [The daily look](#the-daily-look)
- [What runs when](#what-runs-when)
- [Answering a warning or a failure](#answering-a-warning-or-a-failure)
- [Changing a setting](#changing-a-setting)
- [Updating hb itself](#updating-hb-itself)
- [Updates and reboots](#updates-and-reboots)
- [Backups and getting files back](#backups-and-getting-files-back)
- [Access chores](#access-chores)
- [Now and then](#now-and-then)
- [When something goes wrong](#when-something-goes-wrong)
- [Where things are](#where-things-are)

## The daily look

**The banner.** Every SSH login shows it; `hb status` prints it again, and anyone may run it:

```
hb on web-1, checked 10 Dec 07:15: 1 of 41 need attention
  WARN  backup             last good backup 30 h ago
last night: upgrade: 6 packages, rebooted 04:52 (6.18.3 → 6.18.4); backup failed (hb digest)
recent events (hb notify events for more):
  10 Dec 04:10  warn  backup: last good backup 30 h ago
```

The first line counts the checks (`hb health`'s count one by one) and lists those that warn or
fail. "last night" is the digest's short line; recent events are what changed in the last day.

**The digest**, written at 06:45: `sudo hb digest` shows it in full. It has last night's upgrade,
backup and cleanup, the worker machines' night, every check that warns or fails, the events,
what changed on the box (new packages, accounts, ports, keys), the disk scan and your
reminders.

**All checks now:** `sudo hb check` runs every tool's check and prints one line each, then a
count. Exit 0 means all ok, 1 a warning, 2 a failure.

**Texts.** A check that fails on two refreshes in a row (half an hour) sends a text, at most once
a day for the same check and `notify.sms_per_day` in all. A warning shows only in the banner.
`sudo hb notify events` lists what was sent and recorded; `sudo hb notify flush` retries texts that
couldn't go out.

What to do with each level:
- **fail:** today. Something is broken, or will be soon: a backup missed two nights, a certificate
  about to run out, a changed system program.
- **warn:** this week. Something wants a decision: a reboot waiting, a disk filling, a file
  others can read.
- **"ok: not configured":** that tool has nothing to do here. `hb check` lists these at the end, so
  a tool you meant to use and didn't configure doesn't pass unnoticed.

## What runs when

Only the timers in `install.timers` run. The night, with the default times:

| Time | Timer | What |
|---|---|---|
| every 15 min | `hb-status` | every check, the banner, texts; also `hb watch` and the `hb notify` retries |
| 01:30 Sat | `hb-backup-maintain` | prune old snapshots, check the repository; in the first week of the month, read part of the data back |
| 01:45-03:45 | `hb-machines` | worker machines: upgrades, then reboots due (`machines.window`) |
| 02:00 | `hb-clean` | build output, caches, Docker leftovers (a report only, while `clean.dry_run`) |
| 02:30 | `hb-integrity` | every package's files against the package database |
| 02:30, 15 Jan/Apr/Jul/Oct | `hb-restore` | the restore drill |
| 03:15 Sun | `hb-disk` | the disk scan |
| 03:30 | `hb-secrets` | readable secrets |
| 03:30 | `hb-dump` | database dumps, on a box without `hb backup` |
| 04:00 | `hb-backup` | state dump, database dumps, then the backup |
| 04:30-07:00 | `hb-upgrade` | updates, then a snap refresh and a reboot when idle; retried every 30 minutes while busy |
| 05:45 | `hb-inventory` | the state dump, on a box without `hb backup` |
| 06:45 | `hb-digest` | the morning summary |
| every 6 h | `hb-audit` | the day's evidence; on the 1st, the month's report |

Each job's log is in the journal: `journalctl -u hb-backup` (or `hb-upgrade`, ...).

## Answering a warning or a failure

Start with the tool's own report, which says more than its one line: `sudo hb TOOL status` for
most tools (`hb health status`, `hb backup status`, `hb upgrade status`, ...), and
`sudo hb TOOL show` for `digest`, `disk`, `secrets` and `integrity`, which report their last scan.

| Check | Usually | What to do |
|---|---|---|
| `install` | `pending code` or `config`: the checkout differs from what's installed | `cd` to the checkout, read what changed (`sudo git log`, `sudo git diff`), then check and install it, as in [Changing a setting](#changing-a-setting) |
| `config` | an unknown key (a typo) or a wrong type (`"yes"` for `true`, a string for a list) | fix `hb.toml` in the checkout, then check and install it, as in [Changing a setting](#changing-a-setting). A wrong type fails on purpose: an allowlist written as a string would match everything |
| `health.reboot` | a new kernel waits for a reboot | the upgrade window reboots when idle; to do it now, `sudo systemctl reboot`. With `upgrade.reboot = "never"` it's always yours to do |
| `health.disk` | a filesystem past `disk_warn_pct` | `sudo hb disk` (what grew, what's stale), `sudo hb clean plan` |
| `health.units` | a systemd unit failed and stayed failed | `systemctl status UNIT`, fix it, then `sudo systemctl reset-failed UNIT`. Known to fail and harmless: `health.units_ignore` |
| `health.memory` | the kernel killed processes for memory | which ones: `hb health status`; check that what was killed came back (databases, the pod network) |
| `health.release` | the release's end of support is near or past | plan the release upgrade; hb doesn't do those |
| `health.listings` | a web server lists a folder's files | turn off `Indexes` / `autoindex` there, or name it in `health.listings_allowed` |
| `upgrade` | the update failed, or a restart step after it (`upgrade.after`) did | `sudo hb upgrade status`. Fix the cause and run `sudo hb upgrade now`; for a step you dealt with yourself, `sudo hb upgrade forget UNIT`. Until then nothing refreshes or reboots |
| `backup` | the last good backup is too old, or it didn't cover a path | `sudo hb backup status`, `journalctl -u hb-backup`. A missing path: fix the path or `backup.paths`. A full disk under the repository: prune, or a bigger disk |
| `dump` | a database dump failed, or a database nothing dumps | `sudo hb dump status`. A database that is gone for good: `sudo hb dump forget WHERE`. One that needs no dump (a cache): `backup.dumps_ignore` |
| `restore` | the drill found a mismatch, or is overdue | `sudo hb restore status`. A mismatch is serious: the backup doesn't hold what it should |
| `certs` | a certificate or CRL runs out soon | renew it. Let's Encrypt renews 30 days ahead, so a warning at 21 days means renewal has failed for 9 |
| `secrets` | a key, password or token others can read | `sudo hb secrets` names the file and who can read it: `chmod o-r FILE`, or change its group. Meant to be readable: `secrets.allow` |
| `integrity` | a program or library differs from its package | treat it as a possible break-in until you know why. `sudo hb integrity` names the package; compare (`rpm -V PKG`, `dpkg --verify PKG`), look at `sudo hb inventory drift` and the journal, then reinstall the package (`dnf reinstall`, `apt reinstall`). Known and harmless: `integrity.allow` |
| `integrity` (config) | an upgrade left `.rpmnew` or `.dpkg-dist` beside your config | merge what's new into your file, then delete the leftover |
| `integrity` (web) | the web server's account could rewrite the site's code | give the code to another owner; folders the site writes on purpose go in `integrity.web_writable_allowed` |
| `totp` | few recovery codes left, someone not enrolled, the clock not synchronised | `sudo hb totp codes USER`; `sudo hb totp enrol USER`; check `timedatectl` |
| `breakglass` | a kit folder still on the box, or the kit not used for `test_days` | move the folder off the box; test the kit |
| `fail2ban` | the jail isn't running what hb wrote | `sudo hb fail2ban status`, then `sudo hb fail2ban apply` |
| `notify` | a text went by the fallback route, or was dropped | look at the first route (`notify.sms_command`); `sudo hb notify events` |
| `watch.BOX` | another box warns or fails, or doesn't answer | log in there and run `sudo hb check` |
| `k8s`, `machines` | a pod or node not Ready past the grace, a machine's reboot waiting | `sudo hb k8s status`, `sudo hb machines status` |

A check line that starts `fail: the check broke` is hb itself failing: run that tool's check by
hand to see the error, and report it.

## Changing a setting

Always in the checkout's `hb.toml`, never in `/etc/hb/hb.toml` (the next install overwrites it):

```sh
cd /usr/local/src/hardening-base
sudoedit hb.toml
# typos and wrong types stop here, before it goes in; then it is copied into place:
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb TOOL plan               # what the change would do
sudo hb TOOL apply
```

Tools that only read (`health`, `certs`, `backup`, ...) pick the change up at their next run; no
apply is needed. To turn a timer on or off, change `install.timers`, then check and install.
[The hb.toml builder](hb-toml.html) reads your file, checks it and lets you edit it as a form.

## Updating hb itself

```sh
cd /usr/local/src/hardening-base
sudo git pull
sudo git log --oneline ORIG_HEAD..   # what came in
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb check
```

New settings default to "don't touch", so an update changes behaviour only where a commit says it
fixes or tightens something hb already manages. Read the log before you install. A new tool shows
as `ok: not configured` until you set it up. `sudo hb install needs` shows any program a new version
needs.

## Updates and reboots

```sh
sudo hb upgrade status          # last night, what changed, a reboot waiting, the exact update command
sudo hb upgrade now             # one run now, outside the window; asks before a reboot
sudo hb upgrade hold 8h         # no reboot or snap refresh for 8 hours (the box counts as busy)
sudo hb upgrade hold off
sudo hb upgrade agents          # the Claude Code, Codex and agy sessions here, and how hb tells each of a reboot
sudo hb upgrade agents test PID # send one a harmless message, and see whether it is read
```

- **A reboot waits** for an idle box, within the night's window. At its end (06:57, or 06:30 on a box
  without coding agents) it comes even if a build runs, an editor is open in tmux or a coding agent
  that was told still works. Only these stop it then, until the next night: `hb upgrade hold`, typing
  in a terminal within `busy.idle_minutes`, a call, a backup, a package tool. Something must run
  through the night: `sudo hb upgrade hold 12h`. After 7 days of waiting the check warns;
  `upgrade.force_after_days` reboots anyway after that many, unless there is a hold.
- **A failed update** stops the night's snap refresh and reboot. `hb upgrade status` says why.
  An `upgrade.after` step that keeps failing (a config test after an upgrade, say) stays pending
  until it passes or you run `sudo hb upgrade forget UNIT`.
- **Snaps** in `upgrade.snaps` are held. hb refreshes them when idle, or never with
  `refresh_snaps = false`; then refresh them yourself at a moment you choose:
  `sudo snap refresh microk8s`.
- **Release upgrades** (Fedora 44 to 45, Ubuntu 26.04 to 28.04) are yours: hb warns as the
  release's end of support nears. On Amazon Linux, `upgrade.release = "latest"` follows each new
  release; a pinned one stays until you change it.
- **Worker machines:** `sudo hb machines status` shows each one's release, kernel and waiting
  reboot. `sudo hb machines upgrade` and `sudo hb machines reboot MACHINE` run by hand; with
  `machines.reboot = "window"` the nightly window does it when the machine is settled.

## Backups and getting files back

```sh
sudo hb backup status                       # recent runs, what the last one covered, the snapshots
sudo hb restore list                        # the snapshots
sudo hb restore ls /etc/nginx               # what the newest holds under a path
sudo hb restore get /etc/nginx/nginx.conf   # into a new folder under /var/tmp, root's
sudo hb restore get /srv/app --from 4f2a9c1e --to /var/tmp/app-old
```

Without `--to`, `get` makes a new folder each time. `--to DIR` makes DIR, or uses it when it is
root's alone and empty; one that already holds files asks first (files with the same names are
replaced), and one someone else owns or can write to, or a link, is refused, as is a path through
a link or with `..` in it: name the folder as it really is. `--to /` restores
over the live files, after its own question. Compare and copy what you need by hand, if you can,
rather than restoring over the live files.

**A database:** its dump is a file like any other, under `/var/lib/hb/dumps` (`sudo hb dump status`
names them). Get it back, then load it with the database's own tools:

```sh
sudo hb restore get /var/lib/hb/dumps/_host/postgres/shop.sql     # prints the folder it made
sudo -u postgres createdb shop_restored
sudo cat /var/tmp/hb-restore-.../var/lib/hb/dumps/_host/postgres/shop.sql | sudo -u postgres psql -d shop_restored
```

Load it next to the live database first, and compare, before replacing anything.

**Any restic command** runs against the repository with `sudo hb backup restic ...`, for example
`sudo hb backup restic snapshots` or `sudo hb backup restic stats latest`.

**The whole box,** onto a new one: [RUNBOOK-rebuild.md](RUNBOOK-rebuild.md).

## Access chores

People's keys, codes and sudo: [PEOPLE.md](PEOPLE.md). The rest:

| Chore | How |
|---|---|
| A firewall change | `sudo hb fw export ZONE` shows a zone as it is; edit `[fw.zones.ZONE]`, install, `sudo hb fw apply`, then `sudo hb fw confirm` from a NEW SSH connection, outside tmux |
| A ban to lift | `sudo hb fail2ban unban ADDRESS`, from another address or over WireGuard |
| A new PC on WireGuard | its public key into `wg.peers`, install, `sudo hb wg apply`, then `sudo hb wg peer NAME` prints what it pastes |
| The web shell from the internet | `sudo hb webshell open 2h`; it closes by itself, or `sudo hb webshell close`. After 20 wrong passwords in an hour, passwords are locked: `sudo hb webshell unlock` (keys go on working) |
| A key for the web shell | `sudo hb webshell open 30m`, then `sudo hb webshell key add usb` (or `phone`): open its link on a computer. A lost one: `sudo hb webshell key remove NAME` ([PHASE5](PHASE5.md), section 8) |
| A new break-glass kit | `sudo hb breakglass kit`: after the kit was used, once a year, or when its holder changes. The old one stops working; its restic key is kept track of until it's gone: `sudo hb breakglass status` names one still to remove |

## Now and then

| When | What |
|---|---|
| Each morning | the banner; the digest when the banner says something happened |
| Each week | `sudo hb disk`; `sudo hb clean report` while cleanup is report-only |
| Each month, after the 1st | with `hb audit`: read `sudo hb audit show`, the month's report |
| Each quarter, after the 15th | the drill ran: `sudo hb restore status` |
| Every 6 months | test the break-glass kit (`hb check` reminds you after `breakglass.test_days`) |
| Once a year | a new kit; check that the copies of the restic password and `hb.toml` off the box still open the backup |

`digest.reminders` puts a dated chore in the banner and the digest from its date on:
`reminders = ["2027-03-01 renew the support contract"]`. Remove the line once it's done.

## When something goes wrong

- **A change to SSH or the firewall locked you out:** wait `revert_minutes` (5); the old files come
  back by themselves. Sessions already open stay open.
- **Other ways in:** over WireGuard (the key alone, where `ssh.key_only_from` says so); a recovery
  code at the code prompt; the provider's console with the rescue account's password; the
  break-glass kit; the provider's rescue boot.
- **hb broke something:** everything it changed is copied first to `/var/lib/hb/backup/<run>/`,
  under the same path. Each tool's rollback is in its runbook (`docs/PHASE*.md`).
- **A timer should stop for now:** take it out of `install.timers`, then check and install.
  `sudo hb upgrade hold 24h` pauses reboots and snap refreshes only.
- **hb itself fails:** the check says `the check broke`. Run that tool from the checkout
  (`sudo ./hb TOOL status`) to see the error.
- **A broken `hb.toml` got installed** (by hand, or by an hb from before `hb install` checked it):
  every tool stops at the installed copy. Fix the checkout's file and run `sudo ./hb install apply`
  from the checkout: it reads the checkout's file, and installs it once it passes the check.

## Where things are

| Path | What |
|---|---|
| `/usr/local/src/hardening-base` | the checkout: code, `hb.toml`, your notes in `local/` |
| `/opt/hb` | the installed copy, root's; timers run this |
| `/etc/hb/hb.toml` | the installed configuration (from the checkout's) |
| `/etc/hb/secrets/` | the restic password, TOTP secrets (`totp/<user>`), WireGuard and watch keys; root only |
| `/var/lib/hb/` | state, root only: `backup/<run>/` (copies of what hb changed), `dumps/`, `state/` (the state dump), `digest/`, `audit/`, and one folder per tool |
| `/run/motd.d/hb` | the login banner |
| `journalctl -u hb-TOOL` | each timer's log |
