#!/usr/bin/env bash
set -euo pipefail

GRUB_FILE="/etc/default/grub"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/grub-backup-$STAMP"

echo "=========================================================="
echo "                   GRUB HARDENING"
echo "=========================================================="

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root:"
    echo "  sudo bash $0"
    exit 1
fi

if [[ ! -f "$GRUB_FILE" ]]; then
    echo "ERROR: $GRUB_FILE does not exist."
    exit 1
fi

# ==========================================================
# BACKUP
# ==========================================================

echo
echo "[*] Backing up GRUB configuration..."

mkdir -p "$BACKUP"
cp -a "$GRUB_FILE" "$BACKUP/grub"

if [[ -f /boot/grub/grub.cfg ]]; then
    cp -a /boot/grub/grub.cfg "$BACKUP/grub.cfg" 2>/dev/null || true
fi

echo "[+] Backup created:"
echo "    $BACKUP"

restore_backup() {
    echo
    echo "[!] Restoring original GRUB configuration..."
    cp -a "$BACKUP/grub" "$GRUB_FILE"

    if [[ -f "$BACKUP/grub.cfg" ]]; then
        cp -a "$BACKUP/grub.cfg" /boot/grub/grub.cfg 2>/dev/null || true
    fi

    echo "[+] Restore complete."
    exit 1
}

# ==========================================================
# PRESERVE EXISTING VALUES AND ADD ONLY MISSING PARAMETERS
#
# Screenshot requirement:
#   page_poison=1 must be present in GRUB_CMDLINE_LINUX
#
# Existing parameters are preserved.
# ==========================================================

echo
echo "[*] Adding required kernel parameters without overwriting existing ones..."

python3 - "$GRUB_FILE" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text()

wanted = {
    "GRUB_CMDLINE_LINUX": [
        "slab_nomerge",
        "randomize_kstack_offset=on",
        "pti=on",
        "noexec=off",
        "debugfs=off",
        "page_poison=1",
    ],
    "GRUB_CMDLINE_LINUX_DEFAULT": [
        "quiet",
        "splash",
    ],
}

for key, additions in wanted.items():
    # Match uncommented assignments only.
    pattern = re.compile(
        rf'^[ \t]*{re.escape(key)}[ \t]*=[ \t]*"([^"]*)"[ \t]*$',
        re.MULTILINE
    )
    match = pattern.search(text)

    if match:
        current = match.group(1).split()

        for item in additions:
            if item not in current:
                current.append(item)

        replacement = f'{key}="{" ".join(current)}"'
        text = pattern.sub(replacement, text, count=1)

    else:
        if not text.endswith("\n"):
            text += "\n"
        text += f'{key}="{" ".join(additions)}"\n'

# If page_poison=1 was previously placed in GRUB_CMDLINE_LINUX_DEFAULT by
# an older version of this script, remove it there so the final layout
# matches the requested configuration.
default_pattern = re.compile(
    r'^[ \t]*GRUB_CMDLINE_LINUX_DEFAULT[ \t]*=[ \t]*"([^"]*)"[ \t]*$',
    re.MULTILINE
)
m = default_pattern.search(text)

if m:
    values = [x for x in m.group(1).split() if x != "page_poison=1"]
    replacement = f'GRUB_CMDLINE_LINUX_DEFAULT="{" ".join(values)}"'
    text = default_pattern.sub(replacement, text, count=1)

path.write_text(text)
PY

# ==========================================================
# PERMISSIONS
# ==========================================================

chown root:root "$GRUB_FILE"
chmod 644 "$GRUB_FILE"

echo
echo "[+] Current GRUB command line settings:"
grep -E '^GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$GRUB_FILE" || true

# ==========================================================
# VERIFY REQUIRED PARAMETERS BEFORE REGENERATING GRUB
# ==========================================================

echo
echo "[*] Verifying required GRUB parameters..."

GRUB_LINUX_LINE="$(grep -E '^GRUB_CMDLINE_LINUX=' "$GRUB_FILE" || true)"
GRUB_DEFAULT_LINE="$(grep -E '^GRUB_CMDLINE_LINUX_DEFAULT=' "$GRUB_FILE" || true)"

REQUIRED_LINUX_PARAMS=(
    "slab_nomerge"
    "randomize_kstack_offset=on"
    "pti=on"
    "noexec=off"
    "debugfs=off"
    "page_poison=1"
)

REQUIRED_DEFAULT_PARAMS=(
    "quiet"
    "splash"
)

VERIFY_FAILED=0

for param in "${REQUIRED_LINUX_PARAMS[@]}"; do
    if grep -Fq "$param" <<< "$GRUB_LINUX_LINE"; then
        echo "PASS: GRUB_CMDLINE_LINUX contains $param"
    else
        echo "FAIL: GRUB_CMDLINE_LINUX missing $param"
        VERIFY_FAILED=1
    fi
done

for param in "${REQUIRED_DEFAULT_PARAMS[@]}"; do
    if grep -Fq "$param" <<< "$GRUB_DEFAULT_LINE"; then
        echo "PASS: GRUB_CMDLINE_LINUX_DEFAULT contains $param"
    else
        echo "FAIL: GRUB_CMDLINE_LINUX_DEFAULT missing $param"
        VERIFY_FAILED=1
    fi
done

if [[ "$VERIFY_FAILED" -ne 0 ]]; then
    echo "[!] Required GRUB parameters were not applied correctly."
    restore_backup
fi

# ==========================================================
# GENERATE GRUB CONFIG
# ==========================================================

echo
echo "[*] Regenerating GRUB configuration..."

GENERATE_OK=0

if command -v update-grub >/dev/null 2>&1; then
    if update-grub; then
        GENERATE_OK=1
    fi
elif command -v grub-mkconfig >/dev/null 2>&1; then
    if grub-mkconfig -o /boot/grub/grub.cfg; then
        GENERATE_OK=1
    fi
else
    echo "[!] Neither update-grub nor grub-mkconfig was found."
fi

if [[ "$GENERATE_OK" -ne 1 ]]; then
    echo "[!] GRUB configuration generation failed."
    restore_backup
fi

# ==========================================================
# FINAL VERIFICATION
# ==========================================================

echo
echo "=========================================================="
echo "                   GRUB SUMMARY"
echo "=========================================================="

grep -E '^GRUB_CMDLINE_LINUX(_DEFAULT)?=' "$GRUB_FILE" || true

echo
echo "[+] GRUB configuration updated successfully."
echo "[+] Backup:"
echo "    $BACKUP"
echo
echo "Expected required parameters:"
echo '  GRUB_CMDLINE_LINUX: slab_nomerge randomize_kstack_offset=on pti=on noexec=off debugfs=off page_poison=1'
echo '  GRUB_CMDLINE_LINUX_DEFAULT: quiet splash'
echo
echo "NOTE: page_poison=1 is now explicitly placed in GRUB_CMDLINE_LINUX"
echo "      to match the screenshot requirement."
echo "A reboot is required before new kernel command-line options take effect."
echo "=========================================================="
