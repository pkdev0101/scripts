#!/usr/bin/env bash
#
# gdm-hardening.sh
#
# Ubuntu 24.04 / GDM hardening.
#
# Applies:
#   - Disable GDM user list in the greeter
#   - Disable automatic login
#   - Disable timed login
#   - Disable XDMCP / remote graphical login
#   - Write requested legacy remote-login hardening keys:
#       DisallowTCP=true
#       AllowRemoteAutoLogin=false
#       AllowRemoteRoot=false
#   - Audit and repair dangerous PAM bypass lines in GDM PAM files
#   - Preserve Ubuntu's normal common-auth/common-account/common-session stack
#   - Enable GNOME screensaver lock (requires GNOME desktop)
#   - Set GNOME session idle-delay to 15 minutes (900 seconds)
#   - Back up every file before modifying it
#
# IMPORTANT:
#   This script does NOT restart GDM, because restarting GDM can terminate
#   the current graphical session. Reboot at a safe time after verification.
#
# Run:
#   sudo bash gdm-hardening.sh
#

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root or with sudo."
    exit 1
fi

GDM_CUSTOM="/etc/gdm3/custom.conf"
GDM_GREETER="/etc/gdm3/greeter.dconf-defaults"

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/gdm-hardening-backup-$STAMP"

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

backup_file() {
    local file="$1"

    [[ -e "$file" ]] || return 0

    local safe
    safe="${file#/}"
    safe="${safe//\//_}"

    cp -a -- "$file" "$BACKUP_DIR/$safe"
}

require_file() {
    local file="$1"

    if [[ ! -f "$file" ]]; then
        echo "ERROR: Required file is missing: $file"
        exit 1
    fi
}

# ----------------------------------------------------------------------
# 1. Preflight
# ----------------------------------------------------------------------

section "1. PRE-FLIGHT"

if ! dpkg-query -W -f='${Status}\n' gdm3 2>/dev/null |
     grep -Fq 'install ok installed'; then
    echo "ERROR: gdm3 does not appear to be installed."
    exit 1
fi

require_file "$GDM_CUSTOM"

echo "GDM package:"
dpkg-query -W -f='${Package} ${Version}\n' gdm3 2>/dev/null || true

echo
echo "Display manager:"
readlink -f /etc/systemd/system/display-manager.service 2>/dev/null || true

echo
echo "Current GDM service:"
systemctl status gdm3 --no-pager 2>/dev/null | head -20 || true


# ----------------------------------------------------------------------
# 2. Backup
# ----------------------------------------------------------------------

section "2. BACKUP"

install -d -m 700 -o root -g root "$BACKUP_DIR"

backup_file "$GDM_CUSTOM"
backup_file "$GDM_GREETER"

for pam_file in \
    /etc/pam.d/gdm-password \
    /etc/pam.d/gdm-autologin \
    /etc/pam.d/gdm-launch-environment \
    /etc/pam.d/gdm-fingerprint \
    /etc/pam.d/gdm-smartcard
do
    backup_file "$pam_file"
done

echo "Backup directory:"
echo "  $BACKUP_DIR"


# ----------------------------------------------------------------------
# 3. Harden /etc/gdm3/custom.conf
# ----------------------------------------------------------------------

section "3. HARDEN /etc/gdm3/custom.conf"

python3 - "$GDM_CUSTOM" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text(errors="replace")
lines = text.splitlines()

# Settings we want in each INI section.
wanted = {
    "daemon": {
        # Disable local automatic/timed login.
        "AutomaticLoginEnable": "false",
        "TimedLoginEnable": "false",
    },

    "security": {
        # Requested hardening settings. Some are legacy GDM keys, but they
        # are retained here because the local policy/scoring may inspect them.
        "DisallowTCP": "true",
        "AllowRemoteAutoLogin": "false",
        "AllowRemoteRoot": "false",
    },

    "xdmcp": {
        # Modern effective control for GDM's remote XDMCP login service.
        "Enable": "false",
    },
}

# Parse/update the file while preserving unrelated settings/comments.
out = []
current = None
seen_sections = set()
seen_keys = {sec: set() for sec in wanted}

for line in lines:
    stripped = line.strip()

    if stripped.startswith("[") and stripped.endswith("]"):
        # Before leaving a managed section, append any missing keys.
        if current in wanted:
            for key, value in wanted[current].items():
                if key not in seen_keys[current]:
                    out.append(f"{key}={value}")

        current = stripped[1:-1].strip().lower()
        seen_sections.add(current)
        out.append(line)
        continue

    if current in wanted:
        # Match active or commented copies of managed keys.
        candidate = stripped.lstrip("#;").strip()

        if "=" in candidate:
            key = candidate.split("=", 1)[0].strip()

            if key in wanted[current]:
                if key not in seen_keys[current]:
                    out.append(f"{key}={wanted[current][key]}")
                    seen_keys[current].add(key)
                # Drop duplicate/commented copies.
                continue

    out.append(line)

# Finish last section.
if current in wanted:
    for key, value in wanted[current].items():
        if key not in seen_keys[current]:
            out.append(f"{key}={value}")

# Add missing sections.
for sec, values in wanted.items():
    if sec not in seen_sections:
        if out and out[-1] != "":
            out.append("")
        out.append(f"[{sec}]")
        for key, value in values.items():
            out.append(f"{key}={value}")

path.write_text("\n".join(out) + "\n")
PY

chown root:root "$GDM_CUSTOM"
chmod 644 "$GDM_CUSTOM"

echo "Active GDM custom.conf settings:"
grep -Ev '^[[:space:]]*(#|;|$)' "$GDM_CUSTOM" || true


# ----------------------------------------------------------------------
# 4. Disable the greeter user list
# ----------------------------------------------------------------------

section "4. DISABLE GDM GREETER USER LIST"

touch "$GDM_GREETER"

python3 - "$GDM_GREETER" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text(errors="replace").splitlines()

section_name = "org/gnome/login-screen"
wanted = {
    "disable-user-list": "true",
}

out = []
current = None
seen_section = False
seen_keys = set()

for line in lines:
    stripped = line.strip()

    if stripped.startswith("[") and stripped.endswith("]"):
        if current == section_name:
            for key, value in wanted.items():
                if key not in seen_keys:
                    out.append(f"{key}={value}")

        current = stripped[1:-1].strip()

        if current == section_name:
            seen_section = True

        out.append(line)
        continue

    if current == section_name:
        candidate = stripped.lstrip("#;").strip()

        if "=" in candidate:
            key = candidate.split("=", 1)[0].strip()

            if key in wanted:
                if key not in seen_keys:
                    out.append(f"{key}={wanted[key]}")
                    seen_keys.add(key)
                continue

    out.append(line)

if current == section_name:
    for key, value in wanted.items():
        if key not in seen_keys:
            out.append(f"{key}={value}")

if not seen_section:
    if out and out[-1] != "":
        out.append("")
    out.append("[org/gnome/login-screen]")
    out.append("disable-user-list=true")

path.write_text("\n".join(out) + "\n")
PY

chown root:root "$GDM_GREETER"
chmod 644 "$GDM_GREETER"

echo "Greeter login-screen section:"
awk '
    /^\[org\/gnome\/login-screen\]/ {
        show=1
    }

    show && /^\[/ &&
    $0 != "[org/gnome/login-screen]" {
        exit
    }

    show {
        print
    }
' "$GDM_GREETER" || true


# ----------------------------------------------------------------------
# 5. Compile/apply dconf greeter database where supported
# ----------------------------------------------------------------------

section "5. UPDATE GDM DCONF"

if command -v dconf >/dev/null 2>&1; then
    dconf update 2>/dev/null || true
fi

# Ubuntu's gdm3 package may use greeter.dconf-defaults during package
# configuration. Do not run dpkg-reconfigure automatically because it may
# prompt or change the selected display manager.
echo "Greeter configuration file updated."


# ----------------------------------------------------------------------
# 6. PAM audit/repair
# ----------------------------------------------------------------------

section "6. GDM PAM SECURITY"

PAM_FILES=(
    /etc/pam.d/gdm-password
    /etc/pam.d/gdm-autologin
    /etc/pam.d/gdm-launch-environment
    /etc/pam.d/gdm-fingerprint
    /etc/pam.d/gdm-smartcard
)

for pam_file in "${PAM_FILES[@]}"; do

    [[ -f "$pam_file" ]] || continue

    echo
    echo "Checking: $pam_file"

    # Dangerous authentication bypass patterns:
    #
    #   auth sufficient pam_permit.so
    #   auth required   pam_permit.so
    #
    # pam_permit always returns success. It should never be used as a
    # general authentication bypass in GDM login PAM stacks.
    if grep -Eq \
        '^[[:space:]]*auth[[:space:]]+(sufficient|required|requisite)[[:space:]]+pam_permit\.so([[:space:]]|$)' \
        "$pam_file"; then

        echo "WARNING: Dangerous auth pam_permit.so rule found."
        echo "Removing the authentication bypass."

        sed -Ei \
            '/^[[:space:]]*auth[[:space:]]+(sufficient|required|requisite)[[:space:]]+pam_permit\.so([[:space:]]|$)/d' \
            "$pam_file"
    fi

    # pam_debug with auth may be useful for debugging but should not replace
    # normal authentication on a hardened login stack.
    if grep -Eq \
        '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_debug\.so' \
        "$pam_file"; then

        echo "WARNING: auth sufficient pam_debug.so found."
        sed -Ei \
            '/^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_debug\.so/d' \
            "$pam_file"
    fi

    chown root:root "$pam_file"
    chmod 644 "$pam_file"

    echo "Active PAM lines:"
    grep -Ev '^[[:space:]]*(#|$)' "$pam_file" || true
done


# ----------------------------------------------------------------------
# 7. Validate primary GDM password PAM stack
# ----------------------------------------------------------------------

section "7. VALIDATE gdm-password PAM"

GDM_PAM="/etc/pam.d/gdm-password"

if [[ -f "$GDM_PAM" ]]; then

    # The normal GDM password login must eventually use the system's real
    # authentication/account/session policy rather than pam_permit.
    if grep -Eq \
        '^[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)' \
        "$GDM_PAM"; then
        echo "PASS: gdm-password includes common-auth."
    else
        echo "WARNING: gdm-password does not contain '@include common-auth'."
        echo "Do NOT automatically replace the file; compare it with the"
        echo "installed gdm3 package's expected PAM configuration first."
    fi

    if grep -Eq \
        '^[[:space:]]*@include[[:space:]]+common-account([[:space:]]|$)' \
        "$GDM_PAM"; then
        echo "PASS: gdm-password includes common-account."
    else
        echo "WARNING: gdm-password does not contain '@include common-account'."
    fi

    if grep -Eq \
        '^[[:space:]]*@include[[:space:]]+common-session([[:space:]]|$)' \
        "$GDM_PAM"; then
        echo "PASS: gdm-password includes common-session."
    else
        echo "WARNING: gdm-password does not contain '@include common-session'."
    fi

    if grep -Eq \
        '^[[:space:]]*auth[[:space:]]+.*pam_permit\.so' \
        "$GDM_PAM"; then
        echo "WARNING: gdm-password still contains an auth pam_permit rule."
    else
        echo "PASS: no auth pam_permit.so bypass remains in gdm-password."
    fi

else
    echo "WARNING: $GDM_PAM does not exist."
fi


# ----------------------------------------------------------------------
# 8. Check global PAM security dependencies
# ----------------------------------------------------------------------

section "8. CHECK GLOBAL PAM SECURITY"

echo "common-auth:"
grep -Ev '^[[:space:]]*(#|$)' /etc/pam.d/common-auth 2>/dev/null || true

echo
echo "common-account:"
grep -Ev '^[[:space:]]*(#|$)' /etc/pam.d/common-account 2>/dev/null || true

echo
echo "common-session:"
grep -Ev '^[[:space:]]*(#|$)' /etc/pam.d/common-session 2>/dev/null || true

echo
echo "pam_limits usage:"
grep -RIn \
    '^[[:space:]]*session.*pam_limits\.so' \
    /etc/pam.d 2>/dev/null || true

echo
echo "Account lockout modules:"
grep -RIn \
    'pam_faillock\.so' \
    /etc/pam.d 2>/dev/null || true


# ----------------------------------------------------------------------
# 9. Verify GDM configuration
# ----------------------------------------------------------------------

section "9. VERIFY GDM SETTINGS"

echo "/etc/gdm3/custom.conf:"
grep -Ev '^[[:space:]]*(#|;|$)' "$GDM_CUSTOM" || true

echo
echo "Expected:"
echo "  [daemon]"
echo "  AutomaticLoginEnable=false"
echo "  TimedLoginEnable=false"
echo
echo "  [security]"
echo "  DisallowTCP=true"
echo "  AllowRemoteAutoLogin=false"
echo "  AllowRemoteRoot=false"
echo
echo "  [xdmcp]"
echo "  Enable=false"


# ----------------------------------------------------------------------
# 10. Verify user list
# ----------------------------------------------------------------------

section "10. VERIFY GREETER USER LIST"

if awk '
    /^\[org\/gnome\/login-screen\]/ {
        in_section=1
        next
    }

    /^\[/ {
        in_section=0
    }

    in_section &&
    /^[[:space:]]*disable-user-list=true[[:space:]]*$/ {
        found=1
    }

    END {
        exit !found
    }
' "$GDM_GREETER"; then

    echo "PASS: GDM greeter user list is disabled."

else

    echo "WARNING: disable-user-list=true was not verified."
fi


# ----------------------------------------------------------------------
# 11. Check autologin configuration
# ----------------------------------------------------------------------

section "11. CHECK AUTOLOGIN"

if grep -Eq \
    '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*(true|True|TRUE|1|yes|YES)' \
    "$GDM_CUSTOM"; then

    echo "FAIL: AutomaticLoginEnable is enabled."

else

    echo "PASS: automatic login is disabled."
fi

if grep -Eq \
    '^[[:space:]]*TimedLoginEnable[[:space:]]*=[[:space:]]*(true|True|TRUE|1|yes|YES)' \
    "$GDM_CUSTOM"; then

    echo "FAIL: TimedLoginEnable is enabled."

else

    echo "PASS: timed login is disabled."
fi


# ----------------------------------------------------------------------
# 12. Check remote GDM/XDMCP exposure
# ----------------------------------------------------------------------

section "12. CHECK REMOTE GDM"

if grep -Eq \
    '^[[:space:]]*Enable[[:space:]]*=[[:space:]]*(true|True|TRUE|1|yes|YES)' \
    <(
        awk '
            /^\[xdmcp\]/ {
                show=1
                next
            }

            /^\[/ {
                show=0
            }

            show {
                print
            }
        ' "$GDM_CUSTOM"
    ); then

    echo "FAIL: XDMCP appears enabled."

else

    echo "PASS: XDMCP remote graphical login is disabled."
fi

echo
echo "Listening display-manager-related TCP ports:"
ss -lntp 2>/dev/null |
    grep -Ei 'gdm|Xorg|Xwayland|:177[[:space:]]|:600[0-9][[:space:]]' ||
    echo "No obvious GDM/XDMCP/X11 TCP listeners found."


# ----------------------------------------------------------------------
# 13. Final file permissions
# ----------------------------------------------------------------------

section "13. FILE PERMISSIONS"

stat -c '%A %a %U:%G %n' \
    "$GDM_CUSTOM" \
    "$GDM_GREETER" \
    /etc/pam.d/gdm-password \
    2>/dev/null || true


# ----------------------------------------------------------------------
# 14. GNOME Screensaver Hardening
# ----------------------------------------------------------------------

section "14. GNOME SCREENSAVER HARDENING"

echo "Hardening GNOME screensaver settings..."

if command -v gsettings >/dev/null 2>&1; then
    echo "[*] Setting screensaver lock-enabled..."
    if gsettings set org.gnome.desktop.screensaver lock-enabled true 2>/dev/null; then
        echo "[+] Screensaver lock enabled"
    else
        echo "[!] WARNING: Could not set screensaver lock-enabled (may require user session)"
    fi

    echo "[*] Setting idle-delay to 15 minutes (900 seconds)..."
    if gsettings set org.gnome.desktop.session idle-delay 900 2>/dev/null; then
        echo "[+] Idle-delay set to 900 seconds"
    else
        echo "[!] WARNING: Could not set idle-delay (may require user session)"
    fi

    echo ""
    echo "Verification (if in GNOME session):"
    gsettings get org.gnome.desktop.screensaver lock-enabled 2>/dev/null || echo "  (screensaver lock: not available in non-GNOME environment)"
    gsettings get org.gnome.desktop.session idle-delay 2>/dev/null || echo "  (idle-delay: not available in non-GNOME environment)"
else
    echo "[!] gsettings not available (GNOME desktop not installed)"
    echo "[!] Screensaver settings will be skipped"
fi

echo ""

# ----------------------------------------------------------------------
# 15. Finish
# ----------------------------------------------------------------------

section "15. DONE"

echo "Backup:"
echo "  $BACKUP_DIR"

echo
echo "Important verification commands:"
echo
echo "  grep -Ev '^[[:space:]]*(#|;|$)' /etc/gdm3/custom.conf"
echo
echo "  grep -A10 '\\[org/gnome/login-screen\\]' /etc/gdm3/greeter.dconf-defaults"
echo
echo "  grep -Ev '^[[:space:]]*(#|$)' /etc/pam.d/gdm-password"
echo
echo "  ss -lntp | grep -Ei 'gdm|Xorg|Xwayland|:177|:600[0-9]'"
echo
echo "The script intentionally did NOT restart GDM."
echo "Reboot at a safe time to ensure all greeter settings are loaded."
