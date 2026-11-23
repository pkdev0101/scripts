
#!/usr/bin/env bash
set -Eeuo pipefail

# Safe GRUB hardening for Linux Mint 21
# No GRUB password required.

if (( EUID != 0 )); then
    echo "Please run with sudo."
    exit 1
fi

GRUB_FILE="/etc/default/grub"
BACKUP="/etc/default/grub.backup.$(date +%Y%m%d-%H%M%S)"

# Verify required files and commands
[[ -f "$GRUB_FILE" ]] || {
    echo "GRUB configuration not found."
    exit 1
}

command -v update-grub >/dev/null || {
    echo "update-grub not found."
    exit 1
}

# Backup existing configuration
cp -a "$GRUB_FILE" "$BACKUP"
echo "Backup created: $BACKUP"

# Only add a conservative kernel hardening parameter.
# Preserve existing parameters.
python3 - "$GRUB_FILE" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text()

key = "GRUB_CMDLINE_LINUX_DEFAULT"
pattern = re.compile(
    r'^(\s*' + key + r'\s*=\s*)"([^"]*)"\s*$',
    re.MULTILINE
)

matches = list(pattern.finditer(text))

if len(matches) != 1:
    raise SystemExit(
        "Expected exactly one GRUB_CMDLINE_LINUX_DEFAULT entry."
    )

current = matches[0].group(2).split()

# Enable kernel page-table isolation where supported.
parameter = "pti=on"

if not any(x == "pti=off" for x in current):
    if parameter not in current:
        current.append(parameter)

replacement = f'{key}="{" ".join(current)}"'

text = pattern.sub(
    lambda _: replacement,
    text,
    count=1
)

path.write_text(text)
PY

# Generate GRUB configuration
if ! update-grub; then
    echo "GRUB update failed."
    echo "Restore backup if needed: $BACKUP"
    exit 1
fi

# Validate generated configuration
if ! grub-script-check /boot/grub/grub.cfg; then
    echo "GRUB syntax validation failed."
    echo "Review configuration before rebooting."
    exit 1
fi

echo "GRUB configuration updated successfully."
echo "No GRUB password was added."
echo "Backup: $BACKUP"
echo "Reboot is required for kernel parameter changes."
