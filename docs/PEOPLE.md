# People: adding someone, sudo, and removing them

How to give a person a login on a box hb looks after, let them use `sudo`, replace a key or a
phone, and take it all away again. The examples add **bob** as a second admin beside **alice**.

Each change follows the loop from the [installation manual](INSTALL.md#the-loop-every-step-uses):
edit `hb.toml` in the checkout, check and install it, then the tool's `plan` and `apply`. "Check
and install" is, from the checkout:

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
```

## Contents

- [The accounts hb knows](#the-accounts-hb-knows)
- [What the person needs](#what-the-person-needs)
- [Adding a second admin](#adding-a-second-admin)
- [Adding someone without sudo](#adding-someone-without-sudo)
- [Giving sudo to an existing account](#giving-sudo-to-an-existing-account)
- [Taking sudo away](#taking-sudo-away)
- [A new key or a new computer](#a-new-key-or-a-new-computer)
- [A new phone, lost codes, a locked code](#a-new-phone-lost-codes-a-locked-code)
- [Removing a person](#removing-a-person)
- [The break-glass kit's holder](#the-break-glass-kits-holder)

## The accounts hb knows

| Kind | Set by | Logs in with | sudo |
|---|---|---|---|
| **Admin** | `harden.admins` (and a line in `ssh.keys`) | key, then a code from the internet if `ssh.codes` | yes, with their code instead of a password |
| **SSH user** | an account you make, and a line in `ssh.keys` | key, then a code if `ssh.codes` | no |
| **Rescue** | `breakglass.user` | the kit: key with a passphrase, a recovery code, a password | yes, with its password; a login texts you when its first session starts |
| **hb-report** | `report.key` (step 16 of the install) | another box's key, from its address only | no; it can only print this box's checks |

Only accounts in the group `hb-ssh` may log in over SSH: everyone in `ssh.keys`, the rescue
account and `hb-report`. `hb ssh` keeps the group in step with `hb.toml`. Other accounts
(services, databases) can't log in over SSH at all.

## What the person needs

- **An SSH key they made themselves,** on their own computer. Only the public half is sent to
  you; the private half never leaves their machine:
  ```sh
  ssh-keygen -t ed25519 -C "bob@laptop"       # then send ~/.ssh/id_ed25519.pub
  ```
- **An authenticator app on their phone,** when `ssh.codes` is on or they will be an admin: any
  RFC 6238 app (Aegis, 2FAS, Google or Microsoft Authenticator, a password manager).
- **The WireGuard app,** if the box has a tunnel (`[wg]`) and they should use it.
- **Time with you once,** about ten minutes, for the code: its secret is shown on your screen.

## Adding a second admin

**1. hb.toml.** Add bob to the admins, and his key:

```toml
[harden]
admins = ["alice", "bob"]

[ssh]
keys = [
  "alice ssh-ed25519 AAAA... alice@laptop",
  "bob ssh-ed25519 AAAA... bob@laptop",
]
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb config check
```

**2. The account.** `hb harden` makes it with no password, puts it in `hb-admins` and
`harden.admin_groups`, and takes it out of `harden.admin_not_in` (groups such as `docker` that
give root without sudo):

```sh
sudo hb harden plan             # admins: will make bob, ...
sudo hb harden apply
```

**3. His code.** With bob present, in person or on a call where he sees only this terminal:

```sh
sudo hb totp enrol bob
```

It shows a QR code (with `qrencode` installed), or a key to type. That is bob's secret: show it
to him alone, and clear the screen afterwards. He scans it into his app, then types the 6-digit
code the app shows, which proves it worked. hb then prints 10 **recovery codes**. Each works
once at the code prompt, in place of the 6 digits. They are bob's: give them to him privately,
for his password manager or paper, and don't keep a copy.

**4. His login.** `hb ssh` writes his key into `/etc/ssh/authorized_keys/bob` (root's) and adds
him to `hb-ssh`:

```sh
sudo hb ssh plan
sudo hb ssh apply               # the undo timer starts: 5 minutes
```

Bob logs in now, from the internet: his key, then his code at the prompt that says `Password:`.
Each code works once, and enrolling used the one on his screen: he waits for the app to show
the next one.
Over WireGuard, if `ssh.key_only_from` lists the tunnel, the key alone is enough. Once he is in,
you or he confirm, from a NEW SSH connection (opened after the apply, not a tmux window):

```sh
sudo hb ssh confirm
```

If bob can't get in, do nothing: the previous files come back by themselves, and you can try
again.

**5. His sudo.** Bob checks it, with a code he hasn't used yet (the next one the app shows):

```sh
sudo -k; sudo -v                # asks "[sudo] code for bob:" (sudo-rs on Ubuntu: "Password:"), the 6 digits
```

After a code, sudo stays open for `harden.admin_sudo_minutes` (60) since his last sudo: in all
his sessions with `admin_sudo_shared`, otherwise in that terminal only. `sudo -K` closes it.
Five wrong codes in 15 minutes refuse every answer for 15 minutes and send you a text.

**6. A tunnel, if the box has one.** In his WireGuard app bob chooses "Add empty tunnel" and sends
you the public key it shows:

```toml
[wg]
peers = ["desk 10.77.0.2 AAAA...=", "bob-laptop 10.77.0.3 BBBB...="]
```

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb wg apply
sudo hb wg peer bob-laptop      # send bob these lines; they hold no private key
```

**7. Check.**

```sh
sudo hb check                   # harden, ssh and totp ok
sudo hb totp status             # bob: app + 10 recovery codes
```

The shares and the web shell (`[share]`, `[webshell]`) serve one user each; they are not for a
second person.

## Adding someone without sudo

hb doesn't make plain accounts; make it yourself, with no password:

```sh
sudo useradd -m -s /bin/bash carol
```

Then add her key to `ssh.keys`. With `ssh.codes`, enrol her (`sudo hb totp enrol carol`, as in
step 3 above) before applying, or `hb ssh apply` refuses. Then check and install `hb.toml`,
`sudo hb ssh apply`, a first login over a NEW SSH connection, and `sudo hb ssh confirm`.

Don't put her in groups that are root by another name: `docker`, `microk8s`, `lxd`, `disk`.

## Giving sudo to an existing account

Add the account to `harden.admins`, check and install `hb.toml`, then `sudo hb harden apply`.
It joins `hb-admins`, and leaves the groups in `harden.admin_not_in`. If it isn't enrolled yet,
`sudo hb totp enrol NAME` (sudo refuses it until then; apply says so).

Its password stays as it was, for the console. SSH never takes a password, and its sudo asks for
the code from now on, never the password. If an older sudo rule for it exists elsewhere (a file
in `/etc/sudoers.d`), `hb harden plan` names it: remove that file (`harden.remove_files`) so
only hb's rule applies.

## Taking sudo away

Take the name out of `harden.admins`, check and install `hb.toml`, then:

```sh
sudo hb harden apply                # the account leaves hb-admins (the last admin: see below)
sudo loginctl terminate-user NAME   # then its sessions end
sudo -l -U NAME                     # what it may still run with sudo: nothing listed, no sudo
```

Ending the sessions is part of it: a login that was open still carries the group it had, and
classic sudo goes by the groups of the session it runs in, so with a sudo still open there it
could go on. A root shell already open (`sudo -i`) ends with the session too. The person can log
in again at once, as an SSH user without sudo.

Two cases need more:
- **The last admin.** With `harden.admins` empty, hb stops managing admins and changes nothing:
  the group, its member and its sudo rule stay. In place of `sudo hb harden apply` above, take
  the member out by hand first, `sudo gpasswd -d NAME hb-admins`, then end the sessions. Or leave
  one admin listed.
- **Other ways to sudo.** hb's group is one; the account may have another (the distribution's
  `wheel` or `sudo` group, a file in `/etc/sudoers.d`): `sudo -l -U NAME` names it.

The account, its key and its code stay; it keeps logging in as an SSH user.

## A new key or a new computer

Add the new key as another line for the same user, and keep the old one until the new one works:

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb ssh apply
# log in with the new key, a NEW SSH connection, then:
sudo hb ssh confirm
```

Then remove the old line, and apply and confirm again.

**A lost or stolen computer:** remove its key at once (apply, confirm). Then look for logins
with it: with `hb audit` on, `sudo hb audit report` lists every login with its key's
fingerprint, and so does the journal (`journalctl -u sshd -g 'Accepted publickey for bob'`; on Ubuntu the unit is `ssh`). If
the computer had a WireGuard tunnel, remove its peer too (`sudo hb wg apply`).

## A new phone, lost codes, a locked code

| Situation | What to do |
|---|---|
| A new phone | `sudo hb totp enrol bob` again, with bob present. The old app's codes stop working |
| A lost phone | the same, at once. Until then, bob logs in with a recovery code, or over WireGuard with his key alone |
| Few recovery codes left (`hb totp check` warns) | `sudo hb totp codes bob`: 10 new ones, and the old ones stop working |
| Five wrong codes | every answer is refused for 15 minutes, a right one too. Wait; a text told you it happened |
| Codes never work | the box's clock: `timedatectl` must say "System clock synchronized: yes" (`hb totp check` warns otherwise) |

Bob can't enrol himself: until he has a code, his sudo refuses him. An admin always runs `enrol`.

## Removing a person

**1. Look first.** What runs as them, or lives outside their home?

```sh
pgrep -a -u bob                                     # their processes
sudo crontab -l -u bob                              # their cron jobs
sudo find / -xdev -user bob -not -path '/home/bob/*' 2>/dev/null | head
```

Move what should stay to another owner, and copy what you need from their home: hb keeps it as a
tarball when the account goes (and doesn't remove an account whose home it couldn't archive), but
a copy of your own is the one you know works.

**2. hb.toml.** Take them out of every list, and mark the account for removal:

```toml
[harden]
admins = ["alice"]
remove_accounts = ["bob"]

[ssh]
keys = ["alice ssh-ed25519 AAAA... alice@laptop"]

[wg]
peers = ["desk 10.77.0.2 AAAA...="]
```

Also look for them in `clean.users`, `share.user` and `webshell.user`.

**3. Close the door first.** No new logins, then end the open ones:

```sh
sudo env HB_CONFIG="$PWD/hb.toml" ./hb config check && sudo ./hb install apply
sudo hb ssh apply                   # removes /etc/ssh/authorized_keys/bob, takes bob out of hb-ssh
# from a NEW SSH connection (opened after the apply, not in tmux):
sudo hb ssh confirm
sudo loginctl terminate-user bob    # ends bob's sessions, and what runs in them
sudo hb wg apply                    # if bob had a tunnel
```

**4. The account.**

```sh
sudo hb harden plan                 # will delete: bob (/home/bob, ...)
sudo hb harden apply                # out of hb-admins, then deleted; home kept in /var/lib/hb/backup/<run>/home-bob.tar.gz
sudo rm /etc/hb/secrets/totp/bob    # the code's secret; hb totp keeps it otherwise
```

hb doesn't delete an account while it has processes on the host, or the account you came from.
Leave the name in `remove_accounts`: should the account appear again, `hb harden check` says so.

**5. What they knew.** Change each secret they saw:
- the break-glass kit, if they held it or saw it: `sudo hb breakglass kit`, then
  `sudo hb backup restic key list` shows one key from `hb-kit` (remove an older one by its ID);
- the restic password, if they saw `/etc/hb/secrets/restic-password`. A new key first, then the
  file, then the old key goes (restic won't remove the key it was opened with):
  ```sh
  sudo hb backup restic key list        # the key marked * opens it today: note its ID
  NEW=/etc/hb/secrets/restic-password.new
  sudo sh -c "umask 077; head -c 32 /dev/urandom | base64 > $NEW"
  sudo hb backup restic key add --new-password-file "$NEW" \
    && sudo hb backup restic --password-file "$NEW" key list \
    && sudo mv "$NEW" /etc/hb/secrets/restic-password
  sudo hb backup restic key list        # the new key is marked * now; only then:
  sudo hb backup restic key remove OLD-ID
  ```
  The password file moves only once the new key was added and opens the repository. Then
  replace the copy you keep off the box;
- the web shell's password (`sudo hb webshell password`), the shares' (`sudo hb share password`),
  and any application's passwords and tokens they had;
- their keys on other boxes and services.

**6. Check:** `sudo hb check`.

## The break-glass kit's holder

The rescue account isn't anyone's daily login: it is for the one trusted person who holds the
kit. When that person changes, or the kit was used, make a new one; the old one stops working
(its key, password, recovery codes and restic key):

```sh
sudo hb breakglass kit
sudo hb backup restic key list          # one key from hb-kit: if the old one is still there, remove it by its ID
```

Copy the folder off the box, print the page, test the kit once, seal it and hand it over (the
[installation manual](INSTALL.md#10-the-break-glass-kit) has the steps).
