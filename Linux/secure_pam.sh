#!/usr/bin/env bash
# Conservative PAM hardening for standard Debian/Ubuntu/Linux Mint local-user stacks.
# Run at a VM console with a snapshot and an existing admin session kept open.
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Run as root: sudo bash pam_hardening_complete.sh' >&2; exit 1; }
for cmd in python3 mktemp cp mv chmod chown grep; do command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }; done
source /etc/os-release
case "${ID:-}" in debian|ubuntu|linuxmint) ;; *) echo 'Unsupported OS' >&2; exit 1;; esac
for module in pam_unix.so pam_pwquality.so pam_pwhistory.so pam_faillock.so; do
  if ! find /lib /usr/lib -type f -name "$module" -print -quit 2>/dev/null | grep -q .; then
    echo "Missing $module. Install the appropriate PAM package first; no changes made." >&2
    exit 1
  fi
done
BACKUP=$(mktemp -d /root/pam-backup-XXXXXXXX)
cp -a /etc/pam.d /etc/security "$BACKUP/"
echo "Backup: $BACKUP"
WORK=$(mktemp -d /root/pam-stage-XXXXXXXX)
trap 'rm -rf "$WORK"' EXIT
# Validate and generate all proposed files before changing any live files.
python3 - "$WORK" <<'PY'
from pathlib import Path
import re,sys
w=Path(sys.argv[1]); pam=Path('/etc/pam.d')

def active(name):
    content=(pam/name).read_text()
    lines=[s.strip() for s in content.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    return content,lines

auth,al=active('common-auth')
acct,cl=active('common-account')
pwd,pl=active('common-password')
sess,sl=active('common-session')
# Accept only the standard three-rule local authentication stack.
patterns=[r'auth\s+\[success=1\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?',
          r'auth\s+requisite\s+pam_deny\.so',
          r'auth\s+required\s+pam_permit\.so']
if len(al)!=3 or any(not re.fullmatch(p,x) for p,x in zip(patterns,al)):
    raise SystemExit('Unsupported common-auth; no live files changed')
# Account stack must be the standard Debian three-rule sequence.
cpats=[r'account\s+\[success=1\s+new_authtok_reqd=done\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?',
       r'account\s+requisite\s+pam_deny\.so',
       r'account\s+required\s+pam_permit\.so']
if len(cl)!=3 or any(not re.fullmatch(p,x) for p,x in zip(cpats,cl)):
    raise SystemExit('Unsupported common-account; no live files changed')
# Standard Debian password stack: unix, deny, permit, optional pam_gnome_keyring (not accepted).
ppats=[r'password\s+\[success=1\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?',
       r'password\s+requisite\s+pam_deny\.so',
       r'password\s+required\s+pam_permit\.so']
if len(pl)!=3 or any(not re.fullmatch(p,x) for p,x in zip(ppats,pl)):
    raise SystemExit('Unsupported common-password (possibly already hardened); no live files changed')
# Existing PAM session logging must be present; don't alter session stack blindly.
if not any(re.search(r'^session\s+.*\bpam_unix\.so\b',s) for s in sl):
    raise SystemExit('common-session lacks pam_unix session logging; no live files changed')
# Preserve comments but replace active lines with verified local stack.
def replace_active(original, new):
    comments=[s for s in original.splitlines() if not s.strip() or s.lstrip().startswith('#')]
    return '\n'.join(comments + ['# Managed by pam_hardening_complete.sh'] + new) + '\n'
# Correct flow: successful pam_unix skips ONLY authfail, then executes authsucc.
# authsucc resets failure count and succeeds; failure goes through authfail (die).
auth_rules=[
 'auth requisite pam_faillock.so preauth silent',
 al[0],
 'auth [default=die] pam_faillock.so authfail',
 'auth sufficient pam_faillock.so authsucc',
 al[1],al[2]
]
acct_rules=['account required pam_faillock.so']+cl
# pam_pwquality prompts, pam_pwhistory checks reuse, pam_unix writes the same token.
unix=pl[0]
if 'use_authtok' not in unix.split(): unix += ' use_authtok'
pwd_rules=[
 'password requisite pam_pwquality.so retry=3 enforce_for_root',
 'password required pam_pwhistory.so remember=5 use_authtok enforce_for_root',
 unix,pl[1],pl[2]
]
(w/'common-auth').write_text(replace_active(auth,auth_rules))
(w/'common-account').write_text(replace_active(acct,acct_rules))
(w/'common-password').write_text(replace_active(pwd,pwd_rules))
(w/'pwquality.conf').write_text('''# Password complexity\nretry = 3\nminlen = 14\nminclass = 4\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 2\nmaxclassrepeat = 3\nenforcing = 1\nenforce_for_root = 1\n''')
(w/'faillock.conf').write_text('''# Lockout: 5 failures / 15 minutes, 30 minute unlock, including root\ndeny = 5\nfail_interval = 900\nunlock_time = 1800\neven_deny_root\nroot_unlock_time = 1800\nsilent\n''')
print('Validated standard PAM stack; staged files created.')
PY
# Backups remain available even if an installation error occurs.
rollback() {
  rc=$?
  trap - ERR
  echo "Installation failed (status $rc); restoring PAM files from $BACKUP" >&2
  for n in common-auth common-account common-password; do cp -a "$BACKUP/pam.d/$n" "/etc/pam.d/$n"; done
  for n in pwquality.conf faillock.conf; do
    if [[ -e "$BACKUP/security/$n" ]]; then cp -a "$BACKUP/security/$n" "/etc/security/$n"; else rm -f "/etc/security/$n"; fi
  done
  exit "$rc"
}
trap rollback ERR
for n in common-auth common-account common-password; do
  chown root:root "$WORK/$n"; chmod 644 "$WORK/$n"
  cp -a "$WORK/$n" "/etc/pam.d/$n"
done
for n in pwquality.conf faillock.conf; do
  chown root:root "$WORK/$n"; chmod 644 "$WORK/$n"
  cp -a "$WORK/$n" "/etc/security/$n"
done
trap - ERR
echo 'PAM password complexity, history, and root-inclusive lockout installed.'
echo 'Session logging: existing pam_unix common-session rule found; check actual journal records.'
echo 'IMPORTANT: Keep this admin session open. Test a NEW login before logging out.'
echo "Backup available at: $BACKUP"
echo 'Review: grep -nE "pam_(pwquality|pwhistory|faillock|unix)" /etc/pam.d/common-{auth,account,password,session}'
echo 'Review logs: journalctl --since today | grep -Ei "session opened|accepted password|accepted publickey"'
