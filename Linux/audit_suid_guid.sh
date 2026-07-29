#!/usr/bin/env bash
# Audit SUID/SGID files and highlight entries outside a conservative allowlist.
# This script DOES NOT modify any files.

set -uo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
RESET='\033[0m'

SHOW_ALLOWED=0
[[ "${1:-}" == "--show-allowed" ]] && SHOW_ALLOWED=1

# Exact host paths commonly expected to carry SUID/SGID on Ubuntu systems.
# Adjust this list if your image/README explicitly requires additional software.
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

  # Common SGID utilities/directories may vary by Ubuntu release.
  /usr/bin/expiry
  /usr/bin/chage
  /usr/bin/ssh-agent
  /usr/bin/wall
  /usr/bin/write.ul
  /usr/bin/crontab
  /usr/lib/utempter/utempter
)

is_allowed() {
  local candidate="$1" allowed

  # Snap base images are read-only package content, not normal host binaries.
  [[ "$candidate" == /snap/* ]] && return 0

  for allowed in "${ALLOWLIST[@]}"; do
    [[ "$candidate" == "$allowed" ]] && return 0
  done
  return 1
}

echo -e "${CYAN}Auditing files with SUID or SGID set...${RESET}"
echo "No permissions will be changed."
echo

unexpected=0
allowed_count=0
total=0

while IFS= read -r -d '' file; do
  ((total+=1))
  details=$(stat -c '%A %a %U:%G %n' "$file" 2>/dev/null || printf 'UNKNOWN %s' "$file")

  if is_allowed "$file"; then
    ((allowed_count+=1))
    if (( SHOW_ALLOWED )); then
      echo -e "${GREEN}[ALLOWED]${RESET} $details"
    fi
  else
    ((unexpected+=1))
    echo -e "${RED}[UNEXPECTED]${RESET} $details"

    # Give a useful package ownership hint without changing the file.
    package=$(dpkg-query -S "$file" 2>/dev/null | head -n 1 || true)
    if [[ -n "$package" ]]; then
      echo -e "  ${YELLOW}Package:${RESET} $package"
    else
      echo -e "  ${YELLOW}Package:${RESET} not owned by an installed Debian package"
    fi
  fi
done < <(find / -xdev -type f -perm /6000 -print0 2>/dev/null)

echo
echo "Summary: $total total, $allowed_count allowed, $unexpected unexpected."

if (( unexpected > 0 )); then
  echo -e "${RED}Review every unexpected file before removing SUID/SGID.${RESET}"
  echo "For a confirmed bad file, preserve its other permissions with:"
  echo "  sudo chmod u-s,g-s /path/to/file"
  exit 2
else
  echo -e "${GREEN}No unexpected SUID/SGID files were found.${RESET}"
  exit 0
fi