#!/usr/bin/env bash
#
# tmp-proc-fstab-hardening.sh
#
# Ubuntu /etc/fstab hardening for:
#   /tmp  -> noexec,nosuid,nodev
#   /proc -> hidepid=2
#
# This script:
#   - Backs up /etc/fstab
#   - Ensures /tmp is root:root mode 1777
#   - Adds/replaces the /tmp entry in /etc/fstab
#   - Adds/replaces the /proc entry in /etc/fstab
#   - Validates /etc/fstab
#   - Remounts /tmp and /proc
#   - Verifies the final settings
#
# Run:
#   sudo bash tmp-proc-fstab-hardening.sh
#

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root or with sudo."
    exit 1
fi

FSTAB="/etc/fstab"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/fstab-hardening-backup-$TIMESTAMP"
FSTAB_BACKUP="$BACKUP_DIR/fstab"

TMP_LINE='tmpfs   /tmp    tmpfs   defaults,noexec,nosuid,nodev   0   0'
PROC_LINE='proc    /proc   proc    defaults,hidepid=2              0   0'

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

section "1. PRE-CHECK"

[[ -f "$FSTAB" ]] || {
    echo "ERROR: $FSTAB does not exist."
    exit 1
}

command -v findmnt >/dev/null 2>&1 || {
    echo "ERROR: findmnt is required."
    exit 1
}

command -v mount >/dev/null 2>&1 || {
    echo "ERROR: mount is required."
    exit 1
}

echo "Current /tmp mount:"
findmnt /tmp 2>/dev/null || true

echo
echo "Current /proc mount:"
findmnt /proc 2>/dev/null || true


section "2. BACK UP /etc/fstab"

install -d -m 700 -o root -g root "$BACKUP_DIR"
cp -a "$FSTAB" "$FSTAB_BACKUP"

echo "Backup saved to:"
echo "  $FSTAB_BACKUP"


section "3. FIX /tmp DIRECTORY PERMISSIONS"

mkdir -p /tmp
chown root:root /tmp
chmod 1777 /tmp

echo "Current /tmp permissions:"
stat -c '%A %a %U:%G %n' /tmp


section "4. UPDATE /etc/fstab"

TMP_FSTAB="$(mktemp)"
trap 'rm -f "$TMP_FSTAB"' EXIT

# Replace any existing /tmp and /proc filesystem entries.
# Preserve every unrelated line in /etc/fstab.
awk -v tmp_line="$TMP_LINE" -v proc_line="$PROC_LINE" '
BEGIN {
    tmp_done=0
    proc_done=0
}

# Keep comments and blank lines unchanged.
/^[[:space:]]*#/ || /^[[:space:]]*$/ {
    print
    next
}

# Replace any existing /tmp mount entry.
$2 == "/tmp" {
    if (!tmp_done) {
        print tmp_line
        tmp_done=1
    }
    next
}

# Replace any existing /proc mount entry.
$2 == "/proc" {
    if (!proc_done) {
        print proc_line
        proc_done=1
    }
    next
}

{
    print
}

END {
    if (!tmp_done)
        print tmp_line

    if (!proc_done)
        print proc_line
}
' "$FSTAB" > "$TMP_FSTAB"


section "5. VALIDATE NEW /etc/fstab"

if ! findmnt --verify --verbose --tab-file "$TMP_FSTAB"; then
    echo
    echo "ERROR: Proposed /etc/fstab failed validation."
    echo "No changes were applied."
    exit 1
fi

cp "$TMP_FSTAB" "$FSTAB"
chown root:root "$FSTAB"
chmod 644 "$FSTAB"

echo
echo "Updated /etc/fstab entries:"
grep -E '^[^#].*[[:space:]]/(tmp|proc)[[:space:]]' "$FSTAB" || true


section "6. RELOAD SYSTEMD"

systemctl daemon-reload


section "7. APPLY /tmp HARDENING"

# If /tmp is not currently a separate mount, mount it from fstab.
# If it is already mounted, remount it with the new fstab options.

if mountpoint -q /tmp; then
    if mount -o remount /tmp; then
        echo "/tmp remounted successfully."
    else
        echo "WARNING: Could not remount /tmp live."
        echo "The /etc/fstab entry is persistent and will apply after reboot."
    fi
else
    if mount /tmp; then
        echo "/tmp mounted successfully."
    else
        echo "WARNING: Could not mount /tmp live."
        echo "The /etc/fstab entry is persistent and will apply after reboot."
    fi
fi

chown root:root /tmp
chmod 1777 /tmp


section "8. APPLY /proc HARDENING"

if mount -o remount /proc; then
    echo "/proc remounted successfully."
else
    echo "WARNING: Could not remount /proc live."
    echo "The /etc/fstab entry is persistent and will apply after reboot."
fi


section "9. VERIFY /etc/fstab"

if ! findmnt --verify --verbose; then
    echo
    echo "ERROR: Installed /etc/fstab failed validation."
    echo "Restoring backup."

    cp -a "$FSTAB_BACKUP" "$FSTAB"
    systemctl daemon-reload

    echo "Restored:"
    echo "  $FSTAB_BACKUP"
    exit 1
fi


section "10. VERIFY /tmp"

echo "fstab entry:"
grep -E '^[^#]*[[:space:]]/tmp[[:space:]]' "$FSTAB" || true

echo
echo "mount information:"
findmnt /tmp || true

echo
echo "mount options:"
findmnt -no OPTIONS /tmp || true

echo
echo "permissions:"
stat -c '%A %a %U:%G %n' /tmp

TMP_OPTIONS="$(findmnt -no OPTIONS /tmp 2>/dev/null || true)"

for option in noexec nosuid nodev; do
    if tr ',' '\n' <<<"$TMP_OPTIONS" | grep -Fxq "$option"; then
        echo "PASS: /tmp has $option"
    else
        echo "WARNING: /tmp is missing $option"
    fi
done

TMP_MODE="$(stat -c '%a' /tmp)"
TMP_OWNER="$(stat -c '%U:%G' /tmp)"

if [[ "$TMP_MODE" == "1777" && "$TMP_OWNER" == "root:root" ]]; then
    echo "PASS: /tmp is root:root mode 1777"
else
    echo "WARNING: /tmp permissions are $TMP_OWNER mode $TMP_MODE"
fi


section "11. VERIFY /proc"

echo "fstab entry:"
grep -E '^[^#]*[[:space:]]/proc[[:space:]]' "$FSTAB" || true

echo
echo "mount information:"
findmnt /proc || true

echo
echo "mount options:"
findmnt -no OPTIONS /proc || true

PROC_OPTIONS="$(findmnt -no OPTIONS /proc 2>/dev/null || true)"

if tr ',' '\n' <<<"$PROC_OPTIONS" | grep -Fxq "hidepid=2"; then
    echo "PASS: /proc has hidepid=2"
else
    echo "WARNING: /proc does not currently show hidepid=2"
fi


section "12. FINAL /etc/fstab LINES"

echo
grep -E '^[^#]*[[:space:]]/(tmp|proc)[[:space:]]' "$FSTAB" || true


section "13. DONE"

echo "Expected /etc/fstab entries:"
echo
echo "$TMP_LINE"
echo "$PROC_LINE"
echo
echo "Backup:"
echo "  $FSTAB_BACKUP"
echo
echo "Useful verification commands:"
echo "  grep -E '[[:space:]]/(tmp|proc)[[:space:]]' /etc/fstab"
echo "  findmnt /tmp"
echo "  findmnt /proc"
echo "  stat -c '%A %a %U:%G %n' /tmp"
echo
echo "Expected:"
echo "  /tmp  -> noexec,nosuid,nodev"
echo "  /proc -> hidepid=2"
