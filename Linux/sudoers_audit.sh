#!/usr/bin/env bash
# Read-only cron and sudoers security audit for Debian-family Linux.
set -uo pipefail
export LC_ALL=C

if (( EUID != 0 )); then echo 'Run: sudo bash audit_cron_sudoers.sh'; exit 1; fi
findings=0
warn() { printf '\n[REVIEW] %s\n' "$1"; findings=$((findings+1)); }
section() { printf '\n========== %s ==========\n' "$1"; }
scan_cron_file() {
  local f="$1" line n=0
  [[ -f "$f" ]] || return
  echo "--- $f"
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n+1))
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" =~ (curl|wget)[[:space:]].*(\|[[:space:]]*(sh|bash)|-O[[:space:]]*/tmp/|-o[[:space:]]*/tmp/) ]] ||
       [[ "$line" =~ (bash[[:space:]]+-c|sh[[:space:]]+-c).*(/dev/tcp|nc[[:space:]]|ncat[[:space:]]) ]] ||
       [[ "$line" =~ (nc|ncat|socat)[[:space:]].*(-e[[:space:]]|EXEC:) ]] ||
       [[ "$line" =~ (chmod[[:space:]]+([0-7]*7[0-7][0-7]|[augo+]*\+s)|chown[[:space:]]+).*/etc/(passwd|shadow|sudoers|group|gshadow) ]] ||
       [[ "$line" =~ (/tmp/|/var/tmp/|/dev/shm/|/\.cache/|base64[[:space:]]+(-d|--decode)|/dev/tcp/) ]]; then
      warn "Cron $f:$n: $line"
    fi
  done < "$f"
}
section 'SYSTEM CRON FILES'
scan_cron_file /etc/crontab
if [[ -d /etc/cron.d ]]; then
  while IFS= read -r -d '' f; do scan_cron_file "$f"; done < <(find /etc/cron.d -maxdepth 1 -type f -print0 2>/dev/null)
fi
for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  [[ -d "$dir" ]] || continue
  while IFS= read -r -d '' f; do
    [[ -f "$f" ]] || continue
    echo "--- scheduled script: $f"
    scan_cron_file "$f"
    if [[ -w "$f" && ! -O "$f" ]]; then warn "Scheduled script writable by current user: $f"; fi
  done < <(find "$dir" -maxdepth 1 -type f -print0 2>/dev/null)
done
section 'USER CRONTABS'
while IFS=: read -r user _; do
  [[ -n "$user" ]] || continue
  output=$(crontab -u "$user" -l 2>/dev/null) || continue
  [[ -n "$output" ]] || continue
  echo "--- $user"
  printf '%s\n' "$output"
  while IFS= read -r line; do
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" =~ (/tmp/|/var/tmp/|/dev/shm/|/dev/tcp/|base64[[:space:]]+(-d|--decode)|curl.*\|.*(sh|bash)|wget.*\|.*(sh|bash)|nc[[:space:]].*-e) ]]; then
      warn "User $user cron: $line"
    fi
  done <<< "$output"
done < /etc/passwd
section 'SUDOERS VALIDATION'
if command -v visudo >/dev/null 2>&1; then
  visudo -c 2>&1 || warn 'Sudoers syntax validation failed'
else
  warn 'visudo not installed; cannot validate sudoers syntax'
fi
section 'SUDOERS CONTENT REVIEW'
while IFS= read -r -d '' f; do
  echo "--- $f"
  stat -c '%a %U:%G %n' "$f" 2>/dev/null || true
  perms=$(stat -c '%a' "$f" 2>/dev/null || echo 0)
  mode=$((8#$perms))
  if (( (mode & 0022) != 0 )); then warn "Group/other writable sudoers file: $f"; fi
  owner=$(stat -c '%U' "$f" 2>/dev/null || echo unknown)
  [[ "$owner" == root ]] || warn "Sudoers file not owned by root: $f"
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" =~ NOPASSWD:|!authenticate|SETENV:|!requiretty ]] ||
       [[ "$line" =~ ALL[[:space:]]*=[[:space:]]*\(ALL(:ALL)?\)[[:space:]]*(NOPASSWD:[[:space:]]*)?ALL ]]; then
      warn "Review sudoers $f: $line"
    fi
  done < "$f"
done < <( { [[ -f /etc/sudoers ]] && printf '%s\0' /etc/sudoers; [[ -d /etc/sudoers.d ]] && find /etc/sudoers.d -maxdepth 1 -type f -print0; } 2>/dev/null)
section 'SUDO GROUP MEMBERS'
getent group sudo admin wheel 2>/dev/null || true
section 'RESULT'
echo "Potential findings: $findings (heuristic; investigate before changing anything)"
echo 'Read-only audit complete.'
