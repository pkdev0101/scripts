#!/usr/bin/env bash
#
# tmp-local-policies-hardening.sh
#
# Ubuntu hardening for:
#
#   /tmp
#     - tmpfs
#     - noexec
#     - nosuid
#     - nodev
#     - root:root 1777
#
#   /var/tmp
#     - stays persistent
#     - root:root 1777
#     - persistent fstab self-bind mount with noexec,nosuid,nodev
#
#   /dev/shm
#     - tmpfs
#     - noexec
#     - nosuid
#     - nodev
#     - root:root 1777
#
#   /proc
#     - hidepid=2
#
#   debugfs
#     - /sys/kernel/debug restricted with mode=0700
#
#   kernel pointers
#     - kernel.kptr_restrict=2
#
# The script backs up files before modifying them and validates /etc/fstab.
#
# Run:
#   sudo bash tmp-local-policies-hardening.sh
#

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script with sudo/root."
    exit 1
fi

FSTAB="/etc/fstab"
SYSCTL_FILE="/etc/sysctl.d/99-local-kernel-hardening.conf"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/tmp-local-hardening-backup-$TIMESTAMP"

# Change these if the VM needs more temporary storage.
TMP_SIZE="${TMP_SIZE:-1G}"
SHM_SIZE="${SHM_SIZE:-512M}"

VAR_TMP_LINE="/var/tmp /var/tmp none bind,noexec,nosuid,nodev 0 0"

TMP_LINE="tmpfs   /tmp              tmpfs     defaults,noexec,nosuid,nodev,size=$TMP_SIZE,mode=1777   0 0"
SHM_LINE="tmpfs   /dev/shm          tmpfs     defaults,noexec,nosuid,nodev,size=$SHM_SIZE,mode=1777   0 0"
PROC_LINE="proc    /proc             proc      defaults,hidepid=2                                  0 0"
DEBUGFS_LINE="debugfs /sys/kernel/debug debugfs   defaults,mode=0700                                 0 0"

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

backup_file() {
    local file="$1"
    [[ -e "$file" ]] || return 0

    local name
    name="${file#/}"
    name="${name//\//_}"

    cp -a -- "$file" "$BACKUP_DIR/$name"
}

verify_dir() {
    local path="$1"
    stat -c '%A %a %U:%G %n' "$path"
}

verify_mount_option() {
    local path="$1"
    local option="$2"
    local opts

    opts="$(findmnt -no OPTIONS --target "$path" 2>/dev/null || true)"

    if tr ',' '\n' <<<"$opts" | grep -Fxq "$option"; then
        echo "PASS: $path has $option"
    else
        echo "WARNING: $path is missing $option"
    fi
}

# ------------------------------------------------------------
# 1. Preflight
# ------------------------------------------------------------

section "1. PRE-FLIGHT"

[[ -f "$FSTAB" ]] || {
    echo "ERROR: $FSTAB does not exist."
    exit 1
}

for cmd in findmnt mount mountpoint python3 sysctl; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "ERROR: Missing required command: $cmd"
        exit 1
    }
done

echo "Current mounts:"
findmnt /tmp 2>/dev/null || true
findmnt /var/tmp 2>/dev/null || true
findmnt /dev/shm 2>/dev/null || true
findmnt /proc 2>/dev/null || true
findmnt /sys/kernel/debug 2>/dev/null || true

echo
echo "Current kernel.kptr_restrict:"
sysctl kernel.kptr_restrict 2>/dev/null || true


# ------------------------------------------------------------
# 2. Backup
# ------------------------------------------------------------

section "2. BACKUPS"

install -d -m 700 -o root -g root "$BACKUP_DIR"

backup_file "$FSTAB"
backup_file "$SYSCTL_FILE"
backup_file "/etc/systemd/system/var-tmp-hardening.service"

findmnt /tmp > "$BACKUP_DIR/tmp-before.txt" 2>&1 || true
findmnt /var/tmp > "$BACKUP_DIR/var-tmp-before.txt" 2>&1 || true
findmnt /dev/shm > "$BACKUP_DIR/dev-shm-before.txt" 2>&1 || true
findmnt /proc > "$BACKUP_DIR/proc-before.txt" 2>&1 || true
findmnt /sys/kernel/debug > "$BACKUP_DIR/debugfs-before.txt" 2>&1 || true
sysctl kernel.kptr_restrict > "$BACKUP_DIR/kptr-before.txt" 2>&1 || true

echo "Backup directory:"
echo "  $BACKUP_DIR"


# ------------------------------------------------------------
# 3. Secure temp directory permissions
# ------------------------------------------------------------

section "3. TEMP DIRECTORY PERMISSIONS"

mkdir -p /tmp /var/tmp /dev/shm

chown root:root /tmp /var/tmp /dev/shm
chmod 1777 /tmp /var/tmp /dev/shm

verify_dir /tmp
verify_dir /var/tmp
verify_dir /dev/shm


# ------------------------------------------------------------
# 4. Secure debugfs mountpoint
# ------------------------------------------------------------

section "4. DEBUGFS MOUNTPOINT"

mkdir -p /sys/kernel/debug

chown root:root /sys/kernel/debug
chmod 0700 /sys/kernel/debug

verify_dir /sys/kernel/debug


# ------------------------------------------------------------
# 5. Build new /etc/fstab
# ------------------------------------------------------------

section "5. UPDATE /etc/fstab"

# Do not replace an existing dedicated filesystem or unrelated bind mount.
if ! awk '$1 !~ /^#/ && $2 == "/var/tmp" && ($1 != "/var/tmp" || $3 != "none" || $4 !~ /(^|,)bind(,|$)/) {bad=1} END {exit bad}' "$FSTAB"; then
    echo "ERROR: Existing /var/tmp fstab entry is not a self-bind mount. Review manually."
    exit 1
fi
if mountpoint -q /var/tmp; then
    parent_source="$(findmnt -n -o SOURCE --target /var)"
    tmp_source="$(findmnt -n -o SOURCE --mountpoint /var/tmp)"
    if [[ "${tmp_source%%\[*}" != "${parent_source%%\[*}" ]]; then
        echo "ERROR: /var/tmp is on a separate filesystem. Review manually."
        exit 1
    fi
fi

NEW_FSTAB="$(mktemp)"
trap 'rm -f "$NEW_FSTAB"' EXIT

# Preserve all unrelated entries.
# Replace any existing entries for:
#   /tmp
#   /var/tmp
#   /dev/shm
#   /proc
#   /sys/kernel/debug
#
# This prevents duplicates.

awk \
    -v tmp="$TMP_LINE" \
    -v vartmp="$VAR_TMP_LINE" \
    -v shm="$SHM_LINE" \
    -v proc="$PROC_LINE" \
    -v debugfs="$DEBUGFS_LINE" '
BEGIN {
    tmp_done=0
    vartmp_done=0
    shm_done=0
    proc_done=0
    debug_done=0
}

/^[[:space:]]*#/ || /^[[:space:]]*$/ {
    print
    next
}

$2 == "/tmp" {
    if (!tmp_done) {
        print tmp
        tmp_done=1
    }
    next
}

$2 == "/var/tmp" {
    if (!vartmp_done) {
        print vartmp
        vartmp_done=1
    }
    next
}

$2 == "/dev/shm" {
    if (!shm_done) {
        print shm
        shm_done=1
    }
    next
}

$2 == "/proc" {
    if (!proc_done) {
        print proc
        proc_done=1
    }
    next
}

$2 == "/sys/kernel/debug" {
    if (!debug_done) {
        print debugfs
        debug_done=1
    }
    next
}

{
    print
}

END {
    if (!tmp_done)
        print tmp

    if (!vartmp_done)
        print vartmp

    if (!shm_done)
        print shm

    if (!proc_done)
        print proc

    if (!debug_done)
        print debugfs
}
' "$FSTAB" > "$NEW_FSTAB"


# ------------------------------------------------------------
# 6. Validate proposed fstab
# ------------------------------------------------------------

section "6. VALIDATE PROPOSED /etc/fstab"

if ! findmnt --verify --verbose --tab-file "$NEW_FSTAB"; then
    echo
    echo "ERROR: Proposed /etc/fstab failed validation."
    echo "No fstab changes were applied."
    exit 1
fi

cp "$NEW_FSTAB" "$FSTAB"
chown root:root "$FSTAB"
chmod 644 "$FSTAB"

systemctl daemon-reload

echo
echo "Installed hardening entries:"
grep -E '^[^#].*[[:space:]]/(tmp|var/tmp|dev/shm|proc|sys/kernel/debug)[[:space:]]' \
    "$FSTAB" || true


# ------------------------------------------------------------
# 7. Apply /tmp
# ------------------------------------------------------------

section "7. APPLY /tmp"

if mountpoint -q /tmp; then
    if mount -o remount /tmp; then
        echo "/tmp remounted."
    else
        echo "NOTICE: Could not live-remount /tmp."
        echo "The fstab setting will apply after reboot."
    fi
else
    if mount /tmp; then
        echo "/tmp mounted."
    else
        echo "WARNING: Could not mount /tmp now."
    fi
fi

chown root:root /tmp
chmod 1777 /tmp


# ------------------------------------------------------------
# 8. Apply /dev/shm
# ------------------------------------------------------------

section "8. APPLY /dev/shm"

if mountpoint -q /dev/shm; then
    if mount -o remount /dev/shm; then
        echo "/dev/shm remounted."
    else
        echo "NOTICE: Could not live-remount /dev/shm."
        echo "The fstab setting will apply after reboot."
    fi
else
    if mount /dev/shm; then
        echo "/dev/shm mounted."
    else
        echo "WARNING: Could not mount /dev/shm now."
    fi
fi

chown root:root /dev/shm
chmod 1777 /dev/shm


# ------------------------------------------------------------
# 9. Harden /var/tmp
# ------------------------------------------------------------

section "9. HARDEN /var/tmp"

chown root:root /var/tmp
chmod 1777 /var/tmp

# Retire the legacy service without invoking its ExecStop (which unmounts
# /var/tmp). Disable future starts and remove its unit file after backup.
LEGACY_UNIT=/etc/systemd/system/var-tmp-hardening.service
if [[ -f "$LEGACY_UNIT" ]]; then
    # Stop the oneshot service without unmounting the live filesystem.
    mkdir -p /run/systemd/system/var-tmp-hardening.service.d
    printf '[Service]\nExecStop=\n' > /run/systemd/system/var-tmp-hardening.service.d/99-fstab-migration.conf
    systemctl daemon-reload
    systemctl disable --now var-tmp-hardening.service
    rm -f "$LEGACY_UNIT" /run/systemd/system/var-tmp-hardening.service.d/99-fstab-migration.conf
    rmdir /run/systemd/system/var-tmp-hardening.service.d 2>/dev/null || true
    systemctl daemon-reload
fi

if ! mountpoint -q /var/tmp; then
    mount /var/tmp
fi
mount -o remount,bind,rw,noexec,nosuid,nodev /var/tmp
chown root:root /var/tmp
chmod 1777 /var/tmp

# Verify the exact mountpoint, not the parent filesystem.
VAR_TMP_OPTIONS="$(findmnt -n -o OPTIONS --mountpoint /var/tmp)"
for flag in noexec nosuid nodev; do
    if ! tr ',' '\n' <<< "$VAR_TMP_OPTIONS" | grep -Fxq "$flag"; then
        echo "ERROR: /var/tmp is missing $flag. Review the mount and backup."
        exit 1
    fi
done
echo "/var/tmp hardened through /etc/fstab."


# ------------------------------------------------------------
# 10. Apply /proc hidepid
# ------------------------------------------------------------

section "10. APPLY /proc hidepid=2"

if mount -o remount /proc; then
    echo "/proc remounted."
else
    echo "WARNING: Could not live-remount /proc."
    echo "The fstab setting will apply after reboot."
fi


# ------------------------------------------------------------
# 11. Apply debugfs restriction
# ------------------------------------------------------------

section "11. APPLY DEBUGFS RESTRICTION"

if findmnt -t debugfs /sys/kernel/debug >/dev/null 2>&1; then

    if mount -o remount,mode=0700 /sys/kernel/debug; then
        echo "debugfs remounted with mode=0700."
    else
        echo "WARNING: Could not live-remount debugfs."
        echo "The fstab setting will apply after reboot."
    fi

else
    echo "debugfs is currently not mounted."
    echo "Leaving it unmounted is restrictive."
    echo "If it is mounted later, fstab specifies mode=0700."
fi

chown root:root /sys/kernel/debug
chmod 0700 /sys/kernel/debug


# ------------------------------------------------------------
# 12. kernel.kptr_restrict
# ------------------------------------------------------------

section "12. kernel.kptr_restrict"

cat > "$SYSCTL_FILE" <<'EOF'
# Restrict exposure of kernel pointer addresses.
kernel.kptr_restrict = 2
EOF

chown root:root "$SYSCTL_FILE"
chmod 644 "$SYSCTL_FILE"

sysctl -w kernel.kptr_restrict=2



# ------------------------------------------------------------
# 13. Validate final fstab
# ------------------------------------------------------------

section "13. FINAL /etc/fstab VALIDATION"

if ! findmnt --verify --verbose; then

    echo
    echo "ERROR: Installed /etc/fstab failed verification."
    echo "Restoring original backup."

    cp -a "$BACKUP_DIR/etc_fstab" "$FSTAB"

    systemctl daemon-reload

    echo "Restored:"
    echo "  $BACKUP_DIR/etc_fstab"

    exit 1
fi


# ------------------------------------------------------------
# 14. Verify /tmp
# ------------------------------------------------------------

section "14. VERIFY /tmp"

grep -E '^[^#]*[[:space:]]/tmp[[:space:]]' "$FSTAB" || true
findmnt /tmp || true

verify_mount_option /tmp noexec
verify_mount_option /tmp nosuid
verify_mount_option /tmp nodev

verify_dir /tmp


# ------------------------------------------------------------
# 15. Verify /var/tmp
# ------------------------------------------------------------

section "15. VERIFY /var/tmp"

findmnt /var/tmp || true

grep -E '^[^#]*[[:space:]]/var/tmp[[:space:]]' "$FSTAB"
findmnt --mountpoint /var/tmp
verify_mount_option /var/tmp noexec
verify_mount_option /var/tmp nosuid
verify_mount_option /var/tmp nodev

verify_dir /var/tmp


# ------------------------------------------------------------
# 16. Verify /dev/shm
# ------------------------------------------------------------

section "16. VERIFY /dev/shm"

grep -E '^[^#]*[[:space:]]/dev/shm[[:space:]]' "$FSTAB" || true
findmnt /dev/shm || true

verify_mount_option /dev/shm noexec
verify_mount_option /dev/shm nosuid
verify_mount_option /dev/shm nodev

verify_dir /dev/shm


# ------------------------------------------------------------
# 17. Verify /proc
# ------------------------------------------------------------

section "17. VERIFY /proc"

grep -E '^[^#]*[[:space:]]/proc[[:space:]]' "$FSTAB" || true
findmnt /proc || true

verify_mount_option /proc hidepid=2


# ------------------------------------------------------------
# 18. Verify debugfs
# ------------------------------------------------------------

section "18. VERIFY DEBUGFS"

grep -E '^[^#]*[[:space:]]/sys/kernel/debug[[:space:]]' "$FSTAB" || true

if findmnt -t debugfs /sys/kernel/debug >/dev/null 2>&1; then

    findmnt /sys/kernel/debug || true
    verify_mount_option /sys/kernel/debug mode=0700

else
    echo "debugfs is currently not mounted."
fi

verify_dir /sys/kernel/debug


# ------------------------------------------------------------
# 19. Verify kernel.kptr_restrict
# ------------------------------------------------------------

section "19. VERIFY kernel.kptr_restrict"

CURRENT_KPTR="$(sysctl -n kernel.kptr_restrict)"

if [[ "$CURRENT_KPTR" == "2" ]]; then
    echo "PASS: kernel.kptr_restrict = 2"
else
    echo "WARNING: kernel.kptr_restrict = $CURRENT_KPTR"
fi



# ------------------------------------------------------------
# 20. Final summary
# ------------------------------------------------------------

section "20. FINAL SUMMARY"

echo "Expected /etc/fstab entries:"
echo
echo "$TMP_LINE"
echo "$VAR_TMP_LINE"
echo "$SHM_LINE"
echo "$PROC_LINE"
echo "$DEBUGFS_LINE"

echo
echo "Expected temporary-directory permissions:"
echo "  /tmp      root:root 1777"
echo "  /var/tmp  root:root 1777"
echo "  /dev/shm  root:root 1777"

echo
echo "Expected kernel setting:"
echo "  kernel.kptr_restrict = 2"

echo
echo "Backup:"
echo "  $BACKUP_DIR"

echo
echo "Useful checks:"
echo
echo "  findmnt /tmp"
echo "  findmnt /var/tmp"
echo "  findmnt /dev/shm"
echo "  findmnt /proc"
echo "  findmnt /sys/kernel/debug"
echo "  sysctl kernel.kptr_restrict"
echo "  stat -c '%A %a %U:%G %n' /tmp /var/tmp /dev/shm /sys/kernel/debug"
echo
echo "DONE."
