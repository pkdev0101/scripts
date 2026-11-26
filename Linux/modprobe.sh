#!/usr/bin/env bash
# Harden unused kernel modules on Debian, Ubuntu and Linux Mint.
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
backup=$(mktemp -d /var/backups/modprobe-hardening-XXXXXXXX)
mkdir -p /etc/modprobe.d
for f in DISASTIG.conf blacklist.conf modprobe.conf; do
    if [[ -e /etc/modprobe.d/$f ]]; then
        cp -a /etc/modprobe.d/$f "$backup/"
    fi
done
set_rule() {
    local file=$1 kind=$2 module=$3 value=${4:-} tmp
    [[ -e $file ]] || install -m 644 /dev/null "$file"
    tmp=$(mktemp)
    awk -v k="$kind" -v m="$module" '{n=$2; gsub(/-/,"_",n); t=m; gsub(/-/,"_",t); if ($1==k && n==t) next; print}' "$file" > "$tmp"
    printf '%s %s%s\n' "$kind" "$module" "${value:+ $value}" >> "$tmp"
    cat "$tmp" > "$file"
    rm -f "$tmp"
    echo "Configured: $kind $module $value"
}
# Avoid disabling USB storage when attached USB block devices are present.
if lsblk -nr -o TRAN | grep -qx usb; then
    echo 'WARNING: USB block device detected; skipping usb-storage.'
else
    set_rule /etc/modprobe.d/DISASTIG.conf install usb-storage /bin/false
    set_rule /etc/modprobe.d/DISASTIG.conf blacklist usb-storage
fi
set_rule /etc/modprobe.d/blacklist.conf install cramfs /bin/true
set_rule /etc/modprobe.d/modprobe.conf install appletalk /bin/true
if findmnt -rn -t vfat,fat,msdos >/dev/null || awk '!/^\s*#/ && ($3=="vfat" || $3=="fat" || $3=="msdos") {found=1} END {exit !found}' /etc/fstab; then
    echo 'WARNING: FAT filesystem in use or configured; skipping vfat.'
else
    set_rule /etc/modprobe.d/modprobe.conf install vfat /bin/true
fi
printf '\nEffective module rules:\n'
modprobe -c | grep -E '^(install|blacklist) (usb[-_]storage|cramfs|appletalk|vfat)( |$)' || true
printf '\nCurrently loaded modules (if any):\n'
lsmod | grep -E '^(usb_storage|cramfs|appletalk|vfat)[[:space:]]' || true
printf '\nDry-run module checks:\n'
for module in usb-storage cramfs appletalk vfat; do
    echo "--- $module ---"
    modprobe -n -v "$module" || true
done
printf '\nBackups: %s\n' "$backup"
echo 'Existing loaded modules were not forcibly unloaded. Review dependencies before rebooting or unloading modules.'
echo 'Review effective rules for conflicts in other modprobe configuration files.'
