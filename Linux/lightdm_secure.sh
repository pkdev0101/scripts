#!/bin/bash

# ============================================================
# COMPLETE LIGHTDM HARDENING SCRIPT
# Ubuntu / Linux Mint / Debian-based systems
#
# Handles:
#   backup-logs=true
#   allow-guest=false
#   greeter-hide-users=true
#   greeter-show-manual-login=true
#   xserver-allow-tcp=false
#   guest/autologin hardening
#   remote login hardening
#   XDMCP/VNC disabling
#   malicious LightDM systemd account-file commands
# ============================================================

set -euo pipefail

LIGHTDM_DIR="/etc/lightdm"
LIGHTDM_CONF="/etc/lightdm/lightdm.conf"
BACKUP_DIR="/root/lightdm-hardening-backup-$(date +%Y%m%d-%H%M%S)"

# ============================================================
# ROOT CHECK
# ============================================================

if [[ $EUID -ne 0 ]]; then
    echo "[!] Run with sudo:"
    echo "    sudo bash $0"
    exit 1
fi

echo
echo "============================================================"
echo "               LIGHTDM SECURITY HARDENING"
echo "============================================================"
echo

# ============================================================
# VERIFY LIGHTDM
# ============================================================

if ! command -v lightdm >/dev/null 2>&1; then
    echo "[!] LightDM does not appear to be installed."
    exit 1
fi

echo "[+] LightDM found:"
lightdm --version 2>/dev/null || true
echo

# ============================================================
# BACKUP
# ============================================================

echo "[+] Creating backup:"
echo "    $BACKUP_DIR"

mkdir -p "$BACKUP_DIR"

if [[ -d "$LIGHTDM_DIR" ]]; then
    cp -a "$LIGHTDM_DIR" "$BACKUP_DIR/lightdm"
fi

mkdir -p "$BACKUP_DIR/systemd"

echo "[+] Backup complete."
echo

# ============================================================
# CREATE LIGHTDM CONFIG IF NEEDED
# ============================================================

mkdir -p "$LIGHTDM_DIR"

if [[ ! -f "$LIGHTDM_CONF" ]]; then
    touch "$LIGHTDM_CONF"
fi

chown root:root "$LIGHTDM_DIR"
chmod 755 "$LIGHTDM_DIR"

chown root:root "$LIGHTDM_CONF"
chmod 644 "$LIGHTDM_CONF"

# ============================================================
# UPDATE LIGHTDM CONFIG
# ============================================================

echo "[+] Updating $LIGHTDM_CONF"

python3 - "$LIGHTDM_CONF" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])

try:
    text = path.read_text()
except Exception:
    text = ""

lines = text.splitlines()


def update_section(lines, section, settings):

    section_re = re.compile(
        r'^\s*\[' + re.escape(section) + r'\]\s*$',
        re.IGNORECASE
    )

    any_section_re = re.compile(r'^\s*\[.*\]\s*$')

    start = None
    end = None

    for i, line in enumerate(lines):
        if section_re.match(line):
            start = i
            break

    # --------------------------------------------------------
    # SECTION ALREADY EXISTS
    # --------------------------------------------------------

    if start is not None:

        end = len(lines)

        for i in range(start + 1, len(lines)):
            if any_section_re.match(lines[i]):
                end = i
                break

        before = lines[:start + 1]
        body = lines[start + 1:end]
        after = lines[end:]

        keys = {k.lower() for k in settings}

        cleaned_body = []

        for line in body:

            stripped = line.strip()

            if not stripped:
                cleaned_body.append(line)
                continue

            if stripped.startswith("#") or stripped.startswith(";"):
                cleaned_body.append(line)
                continue

            if "=" in line:
                key = line.split("=", 1)[0].strip().lower()

                if key in keys:
                    # Remove old version of the setting
                    continue

            cleaned_body.append(line)

        hardened = [
            "",
            "# ==================================================",
            "# Security hardening",
            "# =================================================="
        ]

        for key, value in settings.items():
            hardened.append(f"{key}={value}")

        hardened.append("")

        return before + hardened + cleaned_body + after

    # --------------------------------------------------------
    # SECTION DOES NOT EXIST
    # --------------------------------------------------------

    new = list(lines)

    if new and new[-1].strip():
        new.append("")

    new.append(f"[{section}]")
    new.append("")

    for key, value in settings.items():
        new.append(f"{key}={value}")

    new.append("")

    return new


# ============================================================
# [LightDM]
# ============================================================

lightdm_settings = {

    # Keep backup copies of LightDM logs
    "backup-logs": "true",

    # Prevent LightDM memory from being swapped where supported
    "lock-memory": "true",
}


# ============================================================
# [Seat:*]
# ============================================================

seat_settings = {

    # --------------------------------------------------------
    # DISABLE GUEST LOGIN
    # --------------------------------------------------------

    "allow-guest": "false",

    "greeter-allow-guest": "false",

    "autologin-guest": "false",

    # --------------------------------------------------------
    # HIDE USER LIST
    # --------------------------------------------------------

    "greeter-hide-users": "true",

    # Users must manually type their username
    "greeter-show-manual-login": "true",

    # --------------------------------------------------------
    # DISABLE REMOTE LOGIN OPTION
    # --------------------------------------------------------

    "greeter-show-remote-login": "false",

    # --------------------------------------------------------
    # DISABLE X SERVER TCP
    # --------------------------------------------------------

    "xserver-allow-tcp": "false",

    # --------------------------------------------------------
    # DISABLE AUTOLOGIN
    # --------------------------------------------------------

    "autologin-user": "",

    "autologin-in-background": "false",

    # --------------------------------------------------------
    # DISABLE USER SWITCHING
    # --------------------------------------------------------

    "allow-user-switching": "false",
}


# ============================================================
# XDMCP
# ============================================================

xdmcp_settings = {
    "enabled": "false"
}


# ============================================================
# LIGHTDM VNC
# ============================================================

vnc_settings = {
    "enabled": "false"
}


# ============================================================
# APPLY SETTINGS
# ============================================================

lines = update_section(
    lines,
    "LightDM",
    lightdm_settings
)

lines = update_section(
    lines,
    "Seat:*",
    seat_settings
)

lines = update_section(
    lines,
    "XDMCPServer",
    xdmcp_settings
)

lines = update_section(
    lines,
    "VNCServer",
    vnc_settings
)

path.write_text("\n".join(lines) + "\n")
PY

chown root:root "$LIGHTDM_CONF"
chmod 644 "$LIGHTDM_CONF"

echo "[+] LightDM configuration updated."
echo

# ============================================================
# FIND LIGHTDM SYSTEMD UNIT + DROP-INS
# ============================================================

echo "============================================================"
echo "        CHECKING LIGHTDM SYSTEMD CONFIGURATION"
echo "============================================================"
echo

declare -a UNIT_FILES=()

FRAGMENT="$(
    systemctl show lightdm.service \
        -p FragmentPath \
        --value 2>/dev/null || true
)"

if [[ -n "$FRAGMENT" && -f "$FRAGMENT" ]]; then
    UNIT_FILES+=("$FRAGMENT")
fi

DROPINS="$(
    systemctl show lightdm.service \
        -p DropInPaths \
        --value 2>/dev/null || true
)"

if [[ -n "$DROPINS" ]]; then

    for file in $DROPINS; do

        if [[ -f "$file" ]]; then
            UNIT_FILES+=("$file")
        fi

    done
fi

# Common locations
for file in \
    /usr/lib/systemd/system/lightdm.service \
    /lib/systemd/system/lightdm.service \
    /etc/systemd/system/lightdm.service
do

    if [[ -f "$file" ]]; then
        UNIT_FILES+=("$file")
    fi

done

# Remove duplicate paths
mapfile -t UNIT_FILES < <(
    printf '%s\n' "${UNIT_FILES[@]}" |
    awk 'NF' |
    sort -u
)

# ============================================================
# CHECK FOR MALICIOUS SYSTEMD COMMANDS
#
# Example from your screenshot:
#
# ExecStartPost=/bin/chmod 755 /etc/passwd
# ============================================================

for file in "${UNIT_FILES[@]}"; do

    [[ -f "$file" ]] || continue

    echo "[+] Inspecting:"
    echo "    $file"

    DEST="$BACKUP_DIR/systemd$file"

    mkdir -p "$(dirname "$DEST")"
    cp -a "$file" "$DEST"

    python3 - "$file" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])

try:
    lines = path.read_text().splitlines()
except Exception:
    sys.exit(0)

output = []
removed = []

# Sensitive authentication/account databases
sensitive = re.compile(
    r'/etc/(passwd|shadow|group|gshadow)\b',
    re.IGNORECASE
)

# Commands that execute during startup/shutdown
exec_directive = re.compile(
    r'^\s*Exec'
    r'(StartPre|StartPost|Stop|StopPost)'
    r'\s*=',
    re.IGNORECASE
)

for line in lines:

    if exec_directive.search(line) and sensitive.search(line):

        removed.append(line)
        continue

    output.append(line)

if removed:

    print("[!] Suspicious LightDM systemd command(s) found:")

    for line in removed:
        print("    " + line)

    print("[+] Removing suspicious command(s).")

    path.write_text("\n".join(output) + "\n")

else:

    print("[+] No suspicious account-file commands found.")
PY

    echo
done

# ============================================================
# RESTORE ACCOUNT DATABASE PERMISSIONS
# ============================================================

echo "============================================================"
echo "        RESTORING ACCOUNT FILE PERMISSIONS"
echo "============================================================"
echo

if [[ -f /etc/passwd ]]; then

    chown root:root /etc/passwd
    chmod 0644 /etc/passwd

    echo "[+] /etc/passwd -> root:root 0644"

fi


if [[ -f /etc/group ]]; then

    chown root:root /etc/group
    chmod 0644 /etc/group

    echo "[+] /etc/group  -> root:root 0644"

fi


if [[ -f /etc/shadow ]]; then

    if getent group shadow >/dev/null 2>&1; then
        chown root:shadow /etc/shadow
    else
        chown root:root /etc/shadow
    fi

    chmod 0640 /etc/shadow

    echo "[+] /etc/shadow -> 0640"

fi


if [[ -f /etc/gshadow ]]; then

    if getent group shadow >/dev/null 2>&1; then
        chown root:shadow /etc/gshadow
    else
        chown root:root /etc/gshadow
    fi

    chmod 0640 /etc/gshadow

    echo "[+] /etc/gshadow -> 0640"

fi

echo

# ============================================================
# SYSTEMD RELOAD
# ============================================================

echo "[+] Reloading systemd..."

systemctl daemon-reload

echo "[+] systemd configuration reloaded."
echo

# ============================================================
# VERIFY MALICIOUS LIGHTDM COMMAND IS GONE
# ============================================================

echo "============================================================"
echo "       VERIFYING LIGHTDM SYSTEMD UNIT"
echo "============================================================"
echo

BAD_FOUND=0

for file in "${UNIT_FILES[@]}"; do

    [[ -f "$file" ]] || continue

    if grep -En \
        '^[[:space:]]*Exec(StartPre|StartPost|Stop|StopPost)=.*(/etc/passwd|/etc/shadow|/etc/group|/etc/gshadow)' \
        "$file" 2>/dev/null
    then

        BAD_FOUND=1

    fi

done

if [[ "$BAD_FOUND" -eq 0 ]]; then

    echo "[+] No LightDM startup/shutdown commands modify account databases."

else

    echo "[!] WARNING:"
    echo "    A suspicious LightDM systemd command still exists."

fi

echo

# ============================================================
# SHOW SECURITY CONFIG
# ============================================================

echo "============================================================"
echo "              LIGHTDM.CONF SECURITY SETTINGS"
echo "============================================================"
echo

grep -nE \
'^\[|backup-logs|lock-memory|allow-guest|greeter-allow-guest|greeter-hide-users|greeter-show-manual-login|greeter-show-remote-login|xserver-allow-tcp|autologin|allow-user-switching|enabled=' \
"$LIGHTDM_CONF" || true

echo

# ============================================================
# EFFECTIVE CONFIG CHECK
# ============================================================

echo "============================================================"
echo "             EFFECTIVE LIGHTDM CONFIGURATION"
echo "============================================================"
echo

if lightdm --show-config >/tmp/lightdm-effective-config.txt 2>&1; then

    grep -Ei \
    'backup-logs|lock-memory|allow-guest|greeter-allow-guest|greeter-hide-users|greeter-show-manual-login|greeter-show-remote-login|xserver-allow-tcp|autologin|allow-user-switching|XDMCP|VNC|enabled' \
    /tmp/lightdm-effective-config.txt || true

else

    echo "[!] lightdm --show-config returned an error:"

    cat /tmp/lightdm-effective-config.txt || true

fi

rm -f /tmp/lightdm-effective-config.txt

echo

# ============================================================
# ACCOUNT FILE PERMISSIONS
# ============================================================

echo "============================================================"
echo "             ACCOUNT FILE PERMISSIONS"
echo "============================================================"
echo

stat -c '%A %a %U:%G %n' \
    /etc/passwd \
    /etc/group \
    /etc/shadow \
    /etc/gshadow 2>/dev/null || true

echo

# ============================================================
# SHOW SYSTEMD UNIT
# ============================================================

echo "============================================================"
echo "                  LIGHTDM SYSTEMD UNIT"
echo "============================================================"
echo

systemctl cat lightdm.service 2>/dev/null || true

echo

# ============================================================
# FINAL SUMMARY
# ============================================================

echo "============================================================"
echo "                LIGHTDM SECURITY SUMMARY"
echo "============================================================"
echo

echo "Backup LightDM logs:        ENABLED"
echo "Guest sessions:             DISABLED"
echo "Guest greeter option:       DISABLED"
echo "User enumeration:           DISABLED"
echo "Manual username login:      ENABLED"
echo "X server TCP:               DISABLED"
echo "Remote greeter login:       DISABLED"
echo "Guest autologin:            DISABLED"
echo "Normal autologin:           DISABLED"
echo "User switching:             DISABLED"
echo "XDMCP:                      DISABLED"
echo "LightDM VNC:                DISABLED"
echo "Systemd account-file hooks: CHECKED/CLEANED"

echo
echo "Backup directory:"
echo "    $BACKUP_DIR"

echo
echo "============================================================"
echo "                        IMPORTANT"
echo "============================================================"
echo

echo "LightDM was NOT restarted automatically."
echo
echo "To apply after saving your work:"
echo
echo "    sudo systemctl restart lightdm"
echo
echo "This WILL close your graphical session."
echo
echo "Or reboot:"
echo
echo "    sudo reboot"
echo

echo "[+] Complete."
