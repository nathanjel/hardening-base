# Phase 6: upkeep

Phase 6 keeps the box current without you: upgrades every night, a reboot only
when one is needed and nobody is working, a morning digest, and the cleanup
and backup jobs moving from trial to routine. Keep a filled-in copy of this
runbook in `local/`.

| Piece | Tool | What changes on the system |
|---|---|---|
| Snap holds | `hb upgrade apply` | `snap refresh --hold` for `upgrade.snaps` (no more refreshes at random hours) |
| Nightly upgrade | `hb-upgrade.timer` (04:30, retried every 30 minutes until `upgrade.window_end`) | dnf upgrades; snaps refresh; a reboot when needed and idle; a read-only snapshot of `/` first |
| Morning digest | `hb-digest.timer` (06:45) | `/var/lib/hb/digest/`; one line in the login banner |
| Idle checks | `busy.d/` | nothing; they only answer "busy?" |

**How a night goes.** At 04:30 `hb upgrade run` takes a read-only snapshot
of `/` (kept `upgrade.snapshot_days`; with 0 there is none, and the backup
at 04:00 is the way back), runs `dnf upgrade --refresh -y`, then
refreshes the held snaps, only if the box is idle, and reboots. A reboot happens
only when `dnf needs-restarting -r` asks for one (or a newer kernel is
installed). While busy, the next run at 05:00, 05:30 ... tries again. At the end
of the window the reboot comes even if work is left open, unless one of the
reasons below stops it: then the next night tries again. Each step happens at
most once a night.

**Idle** means every `busy.d` check passes. A reboot closes security holes, so
work that was left open only delays it, within the window:

| Check | Busy when | At the window's end |
|---|---|---|
| `hold` | `hb upgrade hold 8h` is in effect | stops the reboot |
| `sessions` | someone typed in a terminal (SSH, console, a tmux, screen or herdr pane) or the web shell within `busy.idle_minutes` | stops it |
| `asterisk-calls` | a call is up, or Asterisk can't be asked | stops it |
| `jobs` | one of hb's own jobs is running: the backup, its maintenance, the dumps, the cleanup, the restore drill | stops it |
| a check of your own in `busy.d` | it says so | stops it |
| `agents` | a coding agent (Claude Code, Codex, agy) works, has commands running, or can't be asked | no, once it was told (below) |
| `terminals` | a pane of tmux, screen or herdr runs something other than a shell at its prompt: an editor, a job, a script. Programs that only show something (btop, top, less, `tail`) don't count | no |
| `builds` | a process in `busy.processes` runs (make, cargo, pytest, ...), or an image build | no |
| `load` | the 5-minute load average is at or above `busy.max_load` | no |
| `connections` | a client is connected to one of `busy.ports` | no |

The window's end is 06:57 on a box with agent sessions, and the last run (06:30) on
one without. A package tool (dnf, rpm, apt) that is running always stops it. So save
your files when you leave: an editor left open in tmux delays the reboot to the end
of the window, and ends with it. To keep the box up for something that must run through
the night, use `sudo hb upgrade hold 12h`. A reboot that has waited 7 days shows
in `hb check` and in capitals in the digest. With `upgrade.force_after_days` set,
it then happens even when busy, but not during a hold.

**Coding agents** are told before a reboot. When one is due and nobody is there
(no typing, call or backup), hb tells every session of Claude Code, Codex and
agy, idle ones too: a reboot comes, `/tmp` goes with it, finish or stop at a safe
point. An open question is cancelled for that, never answered. Then hb waits:

- The box reboots once every session has read the notice, had
  `upgrade.agent_grace` (15 minutes) and finished, and nothing else is busy.
- At the end of the window (06:57 for `window_end = "07:00"`) it reboots even
  if an agent that was told still works. Who does is reminded 15 minutes before.
- What the table says stops it, still does. The agents hear then that it is
  called off, and the next night tries again.
- A session hb has no way to tell (agy outside herdr, Claude Code that skips
  permission prompts without `"crossSessionInbound": "accept"` in its settings)
  means no notice and no reboot. `hb check` names it from the first night.

`hb upgrade agents` lists the sessions and how hb would tell each;
`hb upgrade agents test PID` sends one a harmless message and says whether it
was read. `hb upgrade hold 1h` calls off a reboot that is being waited for.
`hb upgrade now` tells the agents too, and reboots when their time is over, 17
minutes after your yes, whatever they do and whoever types meanwhile. It waits up
to 15 minutes longer for a call, for a backup that began since, or for an agent that
read the notice late and hasn't finished; if that isn't enough, it calls the reboot
off. hb saves nothing for the agents, and a session that was told stays stopped after
the reboot until you resume it.

**The digest** at 06:45 reads what's already collected (every check, last
night's upgrade, the event log) and writes a page to `/var/lib/hb/digest/` and
a line to the banner: `last night: upgrade: 12 packages, rebooted 04:41 (...);
backup ...; cleanup ...`. `digest.reminders` ("YYYY-MM-DD text") show there
from their date on, for dated chores like the ones below.

**Risk.** Low to moderate: unattended upgrades and reboots. The snapshot and
that night's backup let you go back; the idle checks keep a reboot away from
your work; `hb upgrade hold` keeps one away from a planned evening.

## 0. Before you start

In `hb.toml`: `upgrade.enabled = true`, `upgrade.snaps`, and `"hb-upgrade"`
and `"hb-digest"` in `install.timers`. Optionally `digest.reminders`.

## 1. Install

    sudo ./hb install apply       # code, config, the two new timers

## 2. Hold the snaps

    sudo hb upgrade plan
    sudo hb upgrade apply

## 3. A first upgrade, watched

    sudo hb upgrade status        # ends with what keeps the box busy right now
    sudo hb upgrade now           # snapshot, dnf upgrade, then asks about snaps and a reboot

Say no to the snap refresh and the reboot if now isn't a good moment: the
night run does them when the box is idle.

## 4. The first digest

    sudo hb digest run

The banner shows its "last night" line from then on.

## 5. Later, dated chores

- After a week of cleanup reports: read `sudo hb clean report`, set
  `clean.dry_run = false`, `sudo ./hb install apply`.
- After two clean weeks of restic: disable the old backup job and delete its
  archives when you're satisfied.
- Old snapshots: `sudo hb snapshot prune`.

Put them in `digest.reminders` with their dates.

**The image registry** is measured, not cleaned. Its images are
multi-platform indexes, and garbage collection in registry 2.8 breaks kept
ones when asked to remove untagged manifests. So `hb clean` reports its size
(`registry: 1.3 GB, 4 images, 23 tags, 267 manifests`), the digest carries
it, and `hb check` warns once it passes `clean.registry_warn` (10GB). If it
ever does, delete old tags by hand or build the cleanup then.

## Living with it

- Planning an evening of work that mustn't be interrupted at 04:30?
  `sudo hb upgrade hold 1d` (`off` to lift it early).
- `sudo hb upgrade status` says what keeps the box busy right now.
- A failed `dnf upgrade` is a failing check: an SMS after two refreshes.
- Fedora release upgrades stay manual.

## Rolling back

    sudo systemctl disable --now hb-upgrade.timer hb-digest.timer
    sudo snap refresh --unhold <snaps>

Take them out of `install.timers` so `hb install` doesn't enable them again.
A bad upgrade: boot the previous kernel from the boot menu (IPMI console), or
copy files back from `/.hb-snapshots/upgrade-<date>/`.
