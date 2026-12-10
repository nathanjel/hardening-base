#!/usr/bin/env bash
# tests/sudo-e2e.sh — hb harden's admins item end to end, through this box's own sudo and PAM: run
# as root by tests/container.sh, in a throwaway container only (it makes accounts, writes
# /etc/hb/hb.toml, /etc/pam.d/sudo and /etc/sudoers.d). An admin answers sudo (and sudo -i) with
# their code from hb totp; a wrong code fails; an account in the distribution's admin group still
# answers with its password. On Ubuntu it runs twice: with sudo-rs, the default, then with classic
# sudo switched in (update-alternatives), where sudo can also stay open across sessions. Then alice
# leaves the admins: a session she opened while in the group (setpriv, with the groups she had
# then) has no open sudo left and her code no longer works there, and on classic sudo hb harden
# status names it. Last, harden.admins = []: refused through bob's sudo (his rule asks a password,
# and --yes can't give one), done through dora's (NOPASSWD: ALL of her own).
# Exit 0 when every step held.
set -u
[ "$(id -u)" = 0 ] && { [ -e /run/.containerenv ] || [ -e /.dockerenv ]; } || { echo "a container's root only" >&2; exit 2; }
src="$(cd "$(dirname "$0")/.." && pwd)"
bad=0
ok() { echo "  ok: $*"; }
no() { echo "  FAILED: $*"; bad=1; }

# hb harden runs the code checker only from a tree root alone can change: the installed copy
rm -rf /opt/hb && cp -a "$src" /opt/hb && chown -R root:root /opt/hb && chmod -R go-w /opt/hb
hb=/opt/hb/hb
mkdir -p /etc/hb
config() { printf '[harden]\nadmins = ["alice"]\n%s\n' "$*" > /etc/hb/hb.toml; chmod 644 /etc/hb/hb.toml; }
admins() { "$hb" harden status 2>&1 | awk '$2 == "admins"'; }
SECRET=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
# code — the code for now, with alice's secret file written afresh (each step works once)
code() {
  mkdir -p -m 700 /etc/hb/secrets/totp
  printf '{"secret": "%s", "codes": [], "last_step": 0}\n' "$SECRET" > /etc/hb/secrets/totp/alice
  chmod 600 /etc/hb/secrets/totp/alice
  python3 -c 'import sys, time; sys.path.insert(0, "/opt/hb/lib"); from hbkit import otp
print(otp.hotp(otp.b32key(sys.argv[1]), int(time.time()) // otp.STEP))' "$SECRET"
}
# as USER INPUT ARGS... — sudo -S ARGS as USER (no terminal), INPUT on stdin; prints what the command
# printed (sudo's prompt and errors go to /tmp/as.err, its last line shown on a failure)
as() { local u="$1" in="$2"; shift 2; printf '%s\n' "$in" | runuser -u "$u" -- sudo -S "$@" 2>/tmp/as.err; }
err() { tail -1 /tmp/as.err | sed 's/^.*: //'; }

group="$(python3 -c 'import sys; sys.path.insert(0, "/opt/hb/lib"); from hbkit import distro
print(distro.admin_group(distro.family()))')"
useradd -m -s /bin/bash bob && echo 'bob:bob-password' | chpasswd && usermod -aG "$group" bob

# last_ones — harden.admins = [], run through sudo from a shell of the caller's own (as a login
# would be): bob's rule asks for a password, which --yes can't give, so alice stays; dora's rule
# asks none, so alice leaves and hb's rule goes. Then alice back for the next round.
last_ones() {
  id dora >/dev/null 2>&1 || useradd -m -s /bin/bash dora
  echo 'dora ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/50-dora && chmod 440 /etc/sudoers.d/50-dora
  printf '[harden]\nadmins = []\n' > /etc/hb/hb.toml
  runuser -u bob -- bash -c 'echo bob-password | sudo -S /opt/hb/hb harden apply --yes; :' > /tmp/apply 2>&1
  if id -nG alice | tr ' ' '\n' | grep -qx hb-admins && grep -q "sudo doesn't let you (bob)" /tmp/apply; then
    ok "harden.admins = [] through bob's sudo with --yes: refused (his rule asks a password)"
  else no "bob's teardown: $(tail -4 /tmp/apply)"; fi
  runuser -u dora -- bash -c 'sudo -n /opt/hb/hb harden apply --yes; :' > /tmp/apply 2>&1
  if ! id -nG alice | tr ' ' '\n' | grep -qx hb-admins && [ ! -e /etc/sudoers.d/10-hb-admins ]; then
    ok "harden.admins = [] through dora's sudo: alice out, hb's rule gone"
  else no "dora's teardown: $(tail -6 /tmp/apply)"; fi
  rm -f /etc/sudoers.d/50-dora
  config "admin_sudo_shared = false"                 # alice back, for the next round
  "$hb" harden apply --yes > /tmp/apply 2>&1
}

round() {
  echo "-- $(LC_ALL=C sudo --version | head -1)"
  local prompt
  local rs=0
  LC_ALL=C sudo --version | head -1 | grep -q '^sudo-rs' && rs=1
  if [ $rs = 1 ]; then
    config ""                                       # admin_sudo_shared = true, the default
    case "$(admins)" in *"this box's sudo is sudo-rs"*) ok "sharing across sessions refused on sudo-rs" ;;
      *) no "sudo-rs with admin_sudo_shared: $(admins)" ;; esac
  fi
  config "admin_sudo_shared = false"
  "$hb" harden apply --yes > /tmp/apply 2>&1
  code > /dev/null
  case "$(admins)" in ok*) ok "admins: $(admins | cut -c22-)" ;;
    *) no "admins after apply: $(admins)"; tail -20 /tmp/apply ;; esac
  for f in /etc/pam.d/sudo /etc/pam.d/sudo-i; do
    grep -q 'hb-totp verify' "$f" && echo "  ($f has hb's lines)"
  done
  [ "$(as alice "$(code)" id -un)" = root ] && ok "alice: the code" || no "alice with the code: $(err)"
  prompt="$(tail -1 /tmp/as.err)"; echo "  (the prompt: ${prompt%% })"     # after a first-time lecture
  [ "$(as alice 000000 id -un)" != root ] && ok "alice: a wrong code fails" || no "alice got in with a wrong code"
  [ "$(as alice bob-password id -un)" != root ] && ok "alice: a password fails" || no "alice got in with a password"
  [ "$(as alice "$(code)" -i id -un)" = root ] && ok "alice: the code, sudo -i" || no "alice, sudo -i: $(err)"
  [ "$(as alice 000000 -i id -un)" != root ] && ok "alice: a wrong code fails, sudo -i" || no "alice got in with a wrong code, sudo -i"
  [ "$(as bob bob-password id -un)" = root ] && ok "bob ($group): the password" || no "bob with the password: $(err)"
  if [ $rs = 0 ]; then                              # classic sudo: open across sessions
    config "admin_sudo_shared = true"
    "$hb" harden apply --yes > /tmp/apply 2>&1
    case "$(admins)" in *"for all of their sessions"*) ok "shared: $(admins | cut -c22-)" ;;
      *) no "admins, shared: $(admins)" ;; esac
    runuser -u alice -- sudo -K
    as alice "$(code)" true > /dev/null
    [ "$(runuser -u alice -- sudo -n id -un 2>&1)" = root ] && ok "alice: another session rides on the code" \
      || no "alice, another session: $(runuser -u alice -- sudo -n id -un 2>&1)"
    runuser -u alice -- sudo -K
    [ "$(runuser -u alice -- sudo -n id -un 2>&1)" != root ] && ok "alice: sudo -K closes it" || no "sudo -K didn't close it"
  fi
  leaving
  last_ones
}

# leaving — alice out of harden.admins (carol in): her open sudo closes, and a session opened while
# she was in the group (her groups then, kept by the kernel; setpriv gives a process exactly those)
# can't sudo any more. The timestamp kind stays as it was throughout, and sudo is judged by its exit.
leaving() {
  local old sleeper line shared=false classic=0
  [ $rs = 0 ] && shared=true                         # classic sudo: open for all her sessions
  if [ $rs = 0 ] || [ -x /usr/bin/sudo.ws ]; then classic=1; fi   # a classic sudo installed: old sessions matter
  old="$(id -G alice | tr ' ' ',')"                  # hb-admins among them
  config "admin_sudo_shared = $shared"
  "$hb" harden apply --yes > /tmp/apply 2>&1
  as alice "$(code)" true > /dev/null               # open now
  if [ $rs = 0 ]; then
    if setpriv --reuid=alice --regid=alice --groups="$old" -- sudo -n true 2>/dev/null; then
      ok "alice's old session rides on her open sudo, before"
    else no "alice's old session, before: no open sudo"; fi
  fi
  setpriv --reuid=alice --regid=alice --groups="$old" -- sleep 600 & sleeper=$!
  printf '[harden]\nadmins = ["carol"]\nadmin_sudo_shared = %s\n' "$shared" > /etc/hb/hb.toml
  "$hb" harden apply --yes > /tmp/apply 2>&1
  id -nG alice | tr ' ' '\n' | grep -qx hb-admins && no "alice still in hb-admins: $(tail -5 /tmp/apply)" \
    || ok "alice out of hb-admins"
  if setpriv --reuid=alice --regid=alice --groups="$old" -- sudo -n true 2>/dev/null; then
    no "her old session still has an open sudo"
  else ok "her old session: no open sudo"; fi
  if code | setpriv --reuid=alice --regid=alice --groups="$old" -- sudo -S true 2>/dev/null; then
    no "her old session got in with her code"
  else ok "her old session: her code doesn't open it"; fi
  line="$("$hb" harden status 2>&1 | awk '$2 == "admin_sessions"')"
  if [ $classic = 1 ]; then
    case "$line" in *"alice, out of hb-admins"*"process $sleeper,"*) ok "status names her old session's process" ;;
      *) no "admin_sessions: $line" ;; esac
  else
    case "$line" in *"not needed (sudo-rs"*) ok "sudo-rs alone: no old sessions to end" ;; *) no "admin_sessions: $line" ;; esac
  fi
  kill "$sleeper" 2>/dev/null; wait "$sleeper" 2>/dev/null
  config "admin_sudo_shared = false"                 # alice back, for the next round
  "$hb" harden apply --yes > /tmp/apply 2>&1
}

round
if [ -x /usr/bin/sudo.ws ] && update-alternatives --set sudo /usr/bin/sudo.ws > /dev/null 2>&1; then
  case "$(admins)" in todo*"the sudo rule"*) ok "classic sudo switched in: the rule is due again" ;;
    *) no "after the switch: $(admins)" ;; esac
  round
fi
exit $bad
