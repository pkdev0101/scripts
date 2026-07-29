#!/usr/bin/env bash
# Audit SUID/SGID files, command ownership, and unsafe command permissions.
# Uses Debian package metadata plus a conservative allowlist.
# This script is audit-only: it DOES NOT modify permissions or files.

set -uo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
DIM='\033[2m'
RESET='\033[0m'

SHOW_ALLOWED=0
case "${1:-}" in
  --show-allowed) SHOW_ALLOWED=1 ;;
  -h|--help)
    cat <<USAGE
Usage: sudo bash $0 [--show-allowed]

Audits:
  - regular files with SUID or SGID enabled
  - command files owned by regular user accounts
  - group-writable or world-writable command files

  --show-allowed   Also print files that match installed package metadata

Exit status:
  0  No suspicious files found
  1  Script/runtime error
  2  One or more suspicious or unverifiable files found
USAGE
    exit 0
    ;;
  "") ;;
  *) echo "Unknown option: ${1}" >&2; exit 1 ;;
esac

command -v dpkg-query >/dev/null 2>&1 || {
  echo "dpkg-query is required on this Debian/Ubuntu system." >&2
  exit 1
}
command -v dpkg >/dev/null 2>&1 || {
  echo "dpkg is required on this Debian/Ubuntu system." >&2
  exit 1
}

# Secondary safety list. Package verification is the primary signal.
# This list is useful when package verification is unavailable or inconclusive.
ALLOWLIST=(
  /usr/bin/chfn
  /usr/bin/chsh
  /usr/bin/gpasswd
  /usr/bin/mount
  /usr/bin/newgrp
  /usr/bin/passwd
  /usr/bin/pkexec
  /usr/bin/su
  /usr/bin/sudo
  /usr/bin/umount
  /usr/bin/fusermount3
  /usr/bin/vmware-user-suid-wrapper
  /usr/lib/dbus-1.0/dbus-daemon-launch-helper
  /usr/lib/openssh/ssh-keysign
  /usr/lib/polkit-1/polkit-agent-helper-1
  /usr/libexec/polkit-agent-helper-1
  /usr/lib/xorg/Xorg.wrap
  /usr/sbin/pppd
  /usr/bin/expiry
  /usr/bin/chage
  /usr/bin/ssh-agent
  /usr/bin/wall
  /usr/bin/write.ul
  /usr/bin/crontab
  /usr/lib/utempter/utempter
)

is_allowlisted() {
  local candidate="$1" allowed
  for allowed in "${ALLOWLIST[@]}"; do
    [[ "$candidate" == "$allowed" ]] && return 0
  done
  return 1
}

# Cache dpkg --verify output because several SUID files can belong to one package.
declare -A VERIFY_CACHE=()
declare -A VERIFY_RC=()

verify_package() {
  local package="$1" output rc=0

  if [[ -z "${VERIFY_RC[$package]+set}" ]]; then
    output=$(dpkg --verify "$package" 2>/dev/null) || rc=$?
    VERIFY_CACHE["$package"]="$output"
    VERIFY_RC["$package"]=$rc
  fi
}

# Return the installed package that owns this exact path.
package_for_file() {
  local file="$1" line
  line=$(dpkg-query -S -- "$file" 2>/dev/null | head -n 1) || true
  [[ -n "$line" ]] || return 1

  # Remove the final ": /exact/path" portion while preserving an optional
  # architecture suffix such as package:amd64.
  printf '%s\n' "${line%: $file}"
}

# Find the dpkg verification record for one exact pathname.
verification_record_for_file() {
  local package="$1" file="$2" line
  verify_package "$package"

  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    # dpkg verification records end with the pathname. Match it exactly.
    [[ "$line" == *" $file" ]] && {
      printf '%s\n' "$line"
      return 0
    }
  done <<< "${VERIFY_CACHE[$package]}"

  return 1
}

echo -e "${CYAN}Auditing regular files with SUID or SGID enabled...${RESET}"
echo "Primary check: current file metadata versus installed Debian package metadata."
echo "No permissions will be changed."
echo

suspicious=0
verified_count=0
snap_count=0
unverifiable_count=0
total=0

while IFS= read -r -d '' file; do
  ((total+=1))
  details=$(stat -c '%A %a %U:%G %n' -- "$file" 2>/dev/null || printf 'UNKNOWN %s' "$file")

  # Snap package images are normally read-only SquashFS content. Their host-side
  # permissions should not be repaired with chmod.
  if [[ "$file" == /snap/* ]]; then
    ((snap_count+=1))
    if (( SHOW_ALLOWED )); then
      echo -e "${GREEN}[SNAP READ-ONLY]${RESET} $details"
    fi
    continue
  fi

  package=$(package_for_file "$file" || true)

  if [[ -z "$package" ]]; then
    ((suspicious+=1))
    echo -e "${RED}[UNPACKAGED SUID/SGID]${RESET} $details"
    echo -e "  ${YELLOW}Reason:${RESET} No installed Debian package owns this path."
    is_allowlisted "$file" && echo -e "  ${YELLOW}Note:${RESET} Path is allowlisted, but package ownership is missing."
    continue
  fi

  verify_package "$package"
  record=$(verification_record_for_file "$package" "$file" || true)

  if [[ -n "$record" ]]; then
    ((suspicious+=1))
    echo -e "${RED}[PACKAGE FILE MODIFIED]${RESET} $details"
    echo -e "  ${YELLOW}Package:${RESET} $package"
    echo -e "  ${YELLOW}dpkg:${RESET} $record"
    echo -e "  ${YELLOW}Reason:${RESET} Current metadata or content differs from the installed package record."
    continue
  fi

  # A nonzero dpkg --verify result without a matching pathname is inconclusive.
  # Do not silently approve the file based only on the allowlist.
  if (( ${VERIFY_RC[$package]} != 0 )); then
    ((unverifiable_count+=1))
    ((suspicious+=1))
    echo -e "${YELLOW}[VERIFY INCONCLUSIVE]${RESET} $details"
    echo -e "  ${YELLOW}Package:${RESET} $package"
    echo -e "  ${YELLOW}Reason:${RESET} dpkg --verify returned status ${VERIFY_RC[$package]}. Review manually."
    continue
  fi

  ((verified_count+=1))
  if (( SHOW_ALLOWED )); then
    if is_allowlisted "$file"; then
      echo -e "${GREEN}[PACKAGE VERIFIED / ALLOWLISTED]${RESET} $details ${DIM}($package)${RESET}"
    else
      echo -e "${GREEN}[PACKAGE VERIFIED]${RESET} $details ${DIM}($package)${RESET}"
    fi
  fi

done < <(find / -xdev -type f -perm /6000 -print0 2>/dev/null)

###############################################################################
# Command ownership and writable-permission audit
###############################################################################

echo
echo -e "${CYAN}Auditing command ownership and writable permissions...${RESET}"

UID_MIN=$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs 2>/dev/null)
[[ "$UID_MIN" =~ ^[0-9]+$ ]] || UID_MIN=1000

COMMAND_DIRS=(
  /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin
)

# Keep only directories that exist. On merged-/usr systems, /bin and /sbin may
# resolve into /usr; realpath + an associative array prevents duplicate reports.
declare -a EXISTING_COMMAND_DIRS=()
declare -A SEEN_DIRS=()
for dir in "${COMMAND_DIRS[@]}"; do
  [[ -d "$dir" ]] || continue
  canonical_dir=$(readlink -f -- "$dir" 2>/dev/null || printf '%s' "$dir")
  [[ -n "${SEEN_DIRS[$canonical_dir]+set}" ]] && continue
  SEEN_DIRS["$canonical_dir"]=1
  EXISTING_COMMAND_DIRS+=("$canonical_dir")
done

command_total=0
regular_owner_count=0
writable_command_count=0
declare -A SEEN_COMMAND_FILES=()

if (( ${#EXISTING_COMMAND_DIRS[@]} > 0 )); then
  while IFS= read -r -d '' file; do
    canonical_file=$(readlink -f -- "$file" 2>/dev/null || printf '%s' "$file")
    [[ -n "${SEEN_COMMAND_FILES[$canonical_file]+set}" ]] && continue
    SEEN_COMMAND_FILES["$canonical_file"]=1
    ((command_total+=1))

    uid=$(stat -Lc '%u' -- "$file" 2>/dev/null || printf '%s' -1)
    mode=$(stat -Lc '%a' -- "$file" 2>/dev/null || printf '%s' 0)
    details=$(stat -Lc '%A %a %U(%u):%G(%g) %n' -- "$file" 2>/dev/null || printf 'UNKNOWN %s' "$file")

    # UIDs at or above UID_MIN are normal login accounts rather than root/system
    # accounts. A command owned by one of these accounts deserves review.
    if [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= UID_MIN )); then
      ((regular_owner_count+=1))
      ((suspicious+=1))
      echo -e "${RED}[COMMAND OWNED BY REGULAR USER]${RESET} $details"
      package=$(package_for_file "$canonical_file" || package_for_file "$file" || true)
      if [[ -n "$package" ]]; then
        echo -e "  ${YELLOW}Package:${RESET} $package"
        echo -e "  ${YELLOW}Reason:${RESET} Owner UID $uid is at or above UID_MIN=$UID_MIN."
      else
        echo -e "  ${YELLOW}Reason:${RESET} Owner UID $uid is at or above UID_MIN=$UID_MIN; file is not owned by a Debian package."
      fi
    fi

    # /0022 means any group-write or other-write bit is enabled. This check is
    # independent of ownership and intentionally includes SUID/SGID files.
    if [[ "$mode" =~ ^[0-7]+$ ]] && (( (8#$mode & 8#0022) != 0 )); then
      ((writable_command_count+=1))
      ((suspicious+=1))
      echo -e "${RED}[WRITABLE COMMAND FILE]${RESET} $details"
      echo -e "  ${YELLOW}Reason:${RESET} Command is writable by its group and/or by everyone."
    fi
  done < <(find -L "${EXISTING_COMMAND_DIRS[@]}" -xdev -type f -print0 2>/dev/null)
fi

echo
echo "SUID/SGID summary: $total total, $verified_count package-verified, $snap_count read-only Snap."
echo "Command summary: $command_total checked, $regular_owner_count regular-user-owned, $writable_command_count group/world-writable."
echo "Total findings requiring review: $suspicious."

if (( unverifiable_count > 0 )); then
  echo "$unverifiable_count file(s) could not be conclusively verified."
fi

if (( suspicious > 0 )); then
  echo -e "${RED}Review every flagged file before changing it.${RESET}"
  echo "For a confirmed unauthorized special bit, preserve all other permissions with:"
  echo "  sudo chmod u-s,g-s -- /path/to/file"
  echo
  echo "To restore a modified package file from Ubuntu's package, reinstall its package:"
  echo "  sudo apt-get install --reinstall PACKAGE_NAME"
  exit 2
else
  echo -e "${GREEN}No suspicious SUID/SGID or command-permission findings were found.${RESET}"
  exit 0
fi