#!/usr/bin/env bash
# tests/sudo-e2e.sh — hb harden's admins item end to end, through this box's own sudo and PAM: run
# as root by tests/container.sh, in a throwaway container only (it makes accounts, writes
# /etc/hb/hb.toml, /etc/pam.d/sudo and /etc/sudoers.d). An admin answers sudo (and sudo -i) with
# their code from hb totp; a wrong code fails; an account in the distribution's admin group still
# answers with its password. On Ubuntu it runs twice: with sudo-rs, the default, then with classic
# sudo switched in (update-alternatives), where sudo can also stay open across sessions.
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
}

round
if [ -x /usr/bin/sudo.ws ] && update-alternatives --set sudo /usr/bin/sudo.ws > /dev/null 2>&1; then
  case "$(admins)" in todo*"the sudo rule"*) ok "classic sudo switched in: the rule is due again" ;;
    *) no "after the switch: $(admins)" ;; esac
  round
fi
exit $bad
