#!/usr/bin/env bash

# ============================================================
# Flatpak Audit & Hardening Script
# Ubuntu / Linux Mint
#
# Audits:
#   - Installed Flatpak apps/runtimes
#   - Remotes
#   - GPG verification
#   - System-wide overrides
#   - User overrides
#
# Can remove:
#   - filesystems=host
#   - devices=all
#   - suspicious X11 overrides
#   - unsigned/no-GPG remotes
#
# Creates backups before modification.
# ============================================================

set -u

if [[ $EUID -ne 0 ]]; then
    echo "[!] Run with sudo:"
    echo "    sudo $0"
    exit 1
fi

if ! command -v flatpak >/dev/null 2>&1; then
    echo "[*] Flatpak is not installed."
    exit 0
fi

BACKUP="/root/flatpak-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"

echo "============================================================"
echo " FLATPAK SECURITY AUDIT"
echo "============================================================"
echo
echo "[+] Backup directory: $BACKUP"
echo


# ------------------------------------------------------------
# BACKUP
# ------------------------------------------------------------

echo "[*] Backing up Flatpak configuration..."

if [[ -d /var/lib/flatpak/overrides ]]; then
    cp -a /var/lib/flatpak/overrides "$BACKUP/system-overrides"
fi

if [[ -f /var/lib/flatpak/repo/config ]]; then
    cp -a /var/lib/flatpak/repo/config "$BACKUP/repo-config"
fi

flatpak remotes --show-details > "$BACKUP/remotes.txt" 2>&1 || true
flatpak list > "$BACKUP/installed.txt" 2>&1 || true

echo "[+] Backup complete."
echo


# ------------------------------------------------------------
# INSTALLED SOFTWARE
# ------------------------------------------------------------

echo "============================================================"
echo " INSTALLED FLATPAKS"
echo "============================================================"

flatpak list || true

echo
echo "Apps:"
flatpak list --app --columns=application,origin || true

echo
echo "Runtimes:"
flatpak list --runtime --columns=application,origin || true

echo


# ------------------------------------------------------------
# REMOTES
# ------------------------------------------------------------

echo "============================================================"
echo " FLATPAK REMOTES"
echo "============================================================"

flatpak remotes --show-details || true

echo


# ------------------------------------------------------------
# OVERRIDES
# ------------------------------------------------------------

echo "============================================================"
echo " SYSTEM OVERRIDES"
echo "============================================================"

if [[ -d /var/lib/flatpak/overrides ]]; then

    for f in /var/lib/flatpak/overrides/*; do

        [[ -f "$f" ]] || continue

        echo
        echo "---------- $f ----------"
        cat "$f"

    done

else
    echo "[+] No system override directory."
fi

echo


# ------------------------------------------------------------
# FIND DANGEROUS OVERRIDES
# ------------------------------------------------------------

echo "============================================================"
echo " POTENTIALLY DANGEROUS OVERRIDES"
echo "============================================================"

grep -RniE \
'filesystems=.*host|devices=all|session-bus|system-bus|sockets=.*x11|socket=.*x11' \
/var/lib/flatpak/overrides \
2>/dev/null || true

echo


# ------------------------------------------------------------
# CLASSIFY OVERRIDES
# ------------------------------------------------------------

declare -a BAD_OVERRIDES=()

if [[ -d /var/lib/flatpak/overrides ]]; then

    for f in /var/lib/flatpak/overrides/*; do

        [[ -f "$f" ]] || continue

        name="$(basename "$f")"

        dangerous=0

        # Full host filesystem access
        if grep -Eq '^[[:space:]]*filesystems=.*host' "$f"; then
            echo "[!] HOST FILESYSTEM ACCESS: $name"
            dangerous=1
        fi

        # Access to all devices
        if grep -Eq '^[[:space:]]*devices=all' "$f"; then
            echo "[!] ALL DEVICE ACCESS: $name"
            dangerous=1
        fi

        # Explicit X11 override
        if grep -Eq '^[[:space:]]*sockets=.*x11' "$f"; then
            echo "[!] X11 OVERRIDE: $name"
            dangerous=1
        fi

        if [[ $dangerous -eq 1 ]]; then
            BAD_OVERRIDES+=("$f")
        fi

    done

fi

echo


# ------------------------------------------------------------
# UNSIGNED REMOTES
# ------------------------------------------------------------

echo "============================================================"
echo " REMOTE SIGNATURE AUDIT"
echo "============================================================"

declare -a BAD_REMOTES=()

CONFIG="/var/lib/flatpak/repo/config"

if [[ -f "$CONFIG" ]]; then

    current=""

    while IFS= read -r line; do

        if [[ "$line" =~ ^\[remote\ \"([^\"]+)\"\] ]]; then
            current="${BASH_REMATCH[1]}"
        fi

        if [[ "$line" =~ ^gpg-verify=false ]]; then

            if [[ -n "$current" ]]; then
                echo "[!] GPG verification DISABLED: $current"

                # Avoid duplicate array entries
                found=0

                for r in "${BAD_REMOTES[@]:-}"; do
                    [[ "$r" == "$current" ]] && found=1
                done

                [[ $found -eq 0 ]] && BAD_REMOTES+=("$current")
            fi

        fi

    done < "$CONFIG"

fi

if [[ ${#BAD_REMOTES[@]} -eq 0 ]]; then
    echo "[+] No unsigned system remotes detected."
fi

echo


# ------------------------------------------------------------
# USER OVERRIDES
# ------------------------------------------------------------

echo "============================================================"
echo " USER FLATPAK OVERRIDES"
echo "============================================================"

while IFS= read -r -d '' dir; do

    echo "[!] Found: $dir"

    grep -RniE \
    'filesystems=.*host|devices=all|session-bus|system-bus|sockets=.*x11' \
    "$dir" 2>/dev/null || true

done < <(
    find /home \
        -path '*/.local/share/flatpak/overrides' \
        -type d \
        -print0 2>/dev/null
)

echo


# ------------------------------------------------------------
# SUMMARY
# ------------------------------------------------------------

echo "============================================================"
echo " FINDINGS"
echo "============================================================"

echo
echo "Dangerous override candidates: ${#BAD_OVERRIDES[@]}"

for f in "${BAD_OVERRIDES[@]:-}"; do
    [[ -n "$f" ]] && echo "    $f"
done

echo
echo "Unsigned remote candidates: ${#BAD_REMOTES[@]}"

for r in "${BAD_REMOTES[@]:-}"; do
    [[ -n "$r" ]] && echo "    $r"
done

echo


# ------------------------------------------------------------
# OPTIONAL CLEANUP
# ------------------------------------------------------------

read -r -p "Remove the dangerous SYSTEM overrides listed above? [y/N] " ans

if [[ "$ans" =~ ^[Yy]$ ]]; then

    for f in "${BAD_OVERRIDES[@]:-}"; do

        [[ -f "$f" ]] || continue

        echo "[+] Removing override: $f"
        rm -f -- "$f"

    done

fi

echo


# ------------------------------------------------------------
# REMOTE CLEANUP
# ------------------------------------------------------------

for remote in "${BAD_REMOTES[@]:-}"; do

    [[ -n "$remote" ]] || continue

    echo
    echo "[!] Remote '$remote' has GPG verification disabled."

    flatpak remotes --show-details |
        grep -F "$remote" || true

    read -r -p "Remove remote '$remote'? [y/N] " ans

    if [[ "$ans" =~ ^[Yy]$ ]]; then

        echo "[+] Removing $remote..."
        flatpak remote-delete "$remote" || \
            echo "[!] Could not remove $remote automatically."

    fi

done


# ------------------------------------------------------------
# FINAL AUDIT
# ------------------------------------------------------------

echo
echo "============================================================"
echo " FINAL FLATPAK STATE"
echo "============================================================"

echo
echo "--- Remotes ---"
flatpak remotes --show-details || true

echo
echo "--- Installed ---"
flatpak list || true

echo
echo "--- Remaining system overrides ---"

if [[ -d /var/lib/flatpak/overrides ]]; then

    for f in /var/lib/flatpak/overrides/*; do

        [[ -f "$f" ]] || continue

        echo
        echo "---------- $f ----------"
        cat "$f"

    done

fi

echo
echo "============================================================"
echo " DONE"
echo " Backup: $BACKUP"
echo "============================================================"
