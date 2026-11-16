#!/usr/bin/env bash
# Debian / Ubuntu / Linux Mint privilege and filesystem-permission audit.
# AUDIT ONLY: makes no changes.
# Usage: sudo bash suid_acl_capability_audit.sh [--show-allowed]
set -uo pipefail
export LC_ALL=C
if (( EUID != 0 )); then echo 'Run with sudo bash' >&2; exit 1; fi
SHOW_ALLOWED=0
case "${1:-}" in --show-allowed) SHOW_ALLOWED=1;; -h|--help) echo "Usage: sudo bash $0 [--show-allowed]"; exit 0;; '') ;; *) echo "Unknown option: $1" >&2; exit 1;; esac
for cmd in find stat dpkg-query dpkg awk getent; do command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }; done
findings=0; errors=0; suid_count=0; cmd_count=0; acl_count=0; cap_count=0
warn() { printf '[REVIEW] %s\n' "$*"; ((findings+=1)); }
info() { printf '[INFO] %s\n' "$*"; }
package_for_file() {
  local f="$1" line
  line=$(dpkg-query -S -- "$f" 2>/dev/null | head -n1) || return 1
  [[ "$line" == *": $f" ]] || return 1
  printf '%s\n' "${line%: $f}"
}
declare -A VERIFIED=() VERIFY_RC=()
verify_pkg() {
  local pkg="$1" out rc=0
  if [[ ! ${VERIFY_RC[$pkg]+x} ]]; then
    out=$(dpkg --verify "$pkg" 2>/dev/null) || rc=$?
    VERIFIED["$pkg"]="$out"; VERIFY_RC["$pkg"]=$rc
  fi
}
echo '=== SUID / SGID FILES ==='
while IFS= read -r -d '' f; do
  ((suid_count+=1))
  details=$(stat -c '%A %a %U:%G %n' -- "$f" 2>/dev/null) || { ((errors+=1)); continue; }
  if [[ "$f" == /snap/* ]]; then (( SHOW_ALLOWED )) && info "Snap image: $details"; continue; fi
  pkg=$(package_for_file "$f" || true)
  if [[ -z "$pkg" ]]; then warn "Unpackaged SUID/SGID: $details"; continue; fi
  verify_pkg "$pkg"
  # dpkg --verify does not always check SUID/SGID metadata. Passing is not proof of safe permissions.
  record=$(printf '%s\n' "${VERIFIED[$pkg]}" | grep -F -- " $f" | tail -n1 || true)
  if [[ -n "$record" ]]; then
    warn "Package verification flags $f ($pkg): $record"
  elif (( VERIFY_RC[$pkg] != 0 )); then
    warn "Package verification inconclusive for $f ($pkg)"
  elif (( SHOW_ALLOWED )); then
    info "Package-owned SUID/SGID (review if unexpected): $details ($pkg)"
  fi
done < <(find / -xdev -type f -perm /6000 -print0 2>/dev/null)

echo
echo '=== COMMAND OWNERSHIP / WRITABILITY ==='
uid_min=$(awk '$1=="UID_MIN" {print $2; exit}' /etc/login.defs 2>/dev/null)
[[ "$uid_min" =~ ^[0-9]+$ ]] || uid_min=1000
declare -A seen_dirs=()
for d in /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin; do
  [[ -d "$d" ]] || continue
  real=$(readlink -f -- "$d" 2>/dev/null || printf '%s' "$d")
  [[ ${seen_dirs[$real]+x} ]] && continue
  seen_dirs["$real"]=1
  while IFS= read -r -d '' f; do
    ((cmd_count+=1))
    uid=$(stat -c %u -- "$f" 2>/dev/null) || { ((errors+=1)); continue; }
    mode=$(stat -c %a -- "$f" 2>/dev/null) || { ((errors+=1)); continue; }
    if (( uid >= uid_min )); then warn "Command owned by regular UID $uid: $f"; fi
    if (( (8#$mode & 8#0022) != 0 )); then warn "Group/world-writable command ($mode): $f"; fi
  done < <(find "$real" -xdev -type f -print0 2>/dev/null)
done

echo
echo '=== ACCESS CONTROL LISTS (ACL) ==='
if command -v getfacl >/dev/null 2>&1; then
  # For /, detect extended ACL entries and named-user/group permissions.
  root_acl=$(getfacl -cp / 2>/dev/null) || { root_acl=''; ((errors+=1)); }
  if [[ -n "$root_acl" ]]; then
    root_extra=$(printf '%s\n' "$root_acl" | grep -E '^(user:[^:]|group:[^:]|mask:|default:)' || true)
    if [[ -n "$root_extra" ]]; then
      warn "Extended ACL on / (inspect before removal):"
      printf '%s\n' "$root_acl"
    else
      info 'No extended ACL entries found on /'
    fi
  fi
  # Audit critical directories; extended ACLs may be legitimate, so review rather than auto-delete.
  for path in /root /etc /etc/sudoers.d /etc/ssh /home /usr/local/bin /usr/local/sbin /opt; do
    [[ -e "$path" ]] || continue
    acl=$(getfacl -cp -- "$path" 2>/dev/null) || { ((errors+=1)); continue; }
    extra=$(printf '%s\n' "$acl" | grep -E '^(user:[^:]|group:[^:]|mask:|default:)' || true)
    if [[ -n "$extra" ]]; then
      ((acl_count+=1))
      warn "Extended ACL on $path:"
      printf '%s\n' "$acl"
    fi
  done
else
  info 'getfacl unavailable (install acl package to audit ACLs)'
  ((errors+=1))
fi

echo
echo '=== FILE CAPABILITIES ==='
if command -v getcap >/dev/null 2>&1; then
  # Scan filesystem without crossing to mounted pseudo-filesystems.
  # getcap -r reports files with assigned security.capability xattrs.
  cap_output=$(getcap -r / 2>/dev/null) || { ((errors+=1)); cap_output=''; }
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    ((cap_count+=1))
    path=${entry%% *}
    caps=${entry#* }
    if [[ "$path" == /usr/bin/vim.basic || "$path" == /usr/bin/vim || "$path" == /usr/bin/vi ]]; then
      warn "Unexpected capability on editor: $entry"
    elif [[ "$caps" == *cap_setuid* || "$caps" == *cap_setgid* || "$caps" == *cap_sys_admin* || "$caps" == *cap_dac_override* || "$caps" == *cap_dac_read_search* || "$caps" == *cap_sys_ptrace* ]]; then
      warn "High-impact file capability: $entry"
    else
      warn "File capability requires review: $entry"
    fi
  done <<< "$cap_output"
  # Explicitly inspect vim.basic in case recursive traversal omitted it.
  if [[ -e /usr/bin/vim.basic ]]; then
    vimcap=$(getcap -n /usr/bin/vim.basic 2>/dev/null || true)
    if [[ -z "$vimcap" ]]; then info 'No file capability found on /usr/bin/vim.basic'; fi
  fi
else
  info 'getcap unavailable (install libcap2-bin to audit capabilities)'
  ((errors+=1))
fi

echo
echo '=== SUMMARY ==='
printf 'SUID/SGID files inspected: %d\nCommand files inspected: %d\nSensitive-directory ACL findings: %d\nCapability entries found: %d\nTotal findings: %d\nAudit limitations/errors: %d\n' "$suid_count" "$cmd_count" "$acl_count" "$cap_count" "$findings" "$errors"
echo 'Audit only: no permissions, ACLs, capabilities, or files were changed.'
if (( errors > 0 )); then exit 1; elif (( findings > 0 )); then exit 2; else exit 0; fi
