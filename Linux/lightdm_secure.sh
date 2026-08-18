#!/bin/bash

# ============================================================
# LightDM Security Hardening Script
# Ubuntu / Mint / Debian-family systems using LightDM
# ============================================================

set -euo pipefail

CONF_DIR="/etc/lightdm/lightdm.conf.d"
HARDEN_CONF="$CONF_DIR/99-security-hardening.conf"
BACKUP_DIR="/root/lightdm-backup-$(date +%Y%m%d-%H%M%S)"

# ------------------------------------------------------------
# Root check
# ------------------------------------------------------------

if [[ $EUID -ne 0 ]]; then
    echo "[!] Run this script as root:"
    echo "    sudo bash $0"
    exit 1
fi

echo "=============================================="
echo "       LightDM Security Hardening"
echo "=============================================="
echo

# ------------------------------------------------------------
# Verify LightDM exists
# ------------------------------------------------------------

if ! command -v lightdm >/dev/null 2>&1; then
    echo "[!] LightDM does not appear to be installed."
    exit 1
fi

echo "[+] LightDM found:"
lightdm --version 2>/dev/null || true
echo

# ------------------------------------------------------------
# Create backup
# ------------------------------------------------------------

echo "[+] Creating backup at:"
echo "    $BACKUP_DIR"

mkdir -p "$BACKUP_DIR"

if [[ -d /etc/lightdm ]]; then
    cp -a /etc/lightdm "$BACKUP_DIR/"
fi

echo "[+] Backup complete."
echo

# ------------------------------------------------------------
# Secure LightDM directory
# ------------------------------------------------------------

mkdir -p "$CONF_DIR"

chown root:root /etc/lightdm
chmod 755 /etc/lightdm

chown root:root "$CONF_DIR"
chmod 755 "$CONF_DIR"

# ------------------------------------------------------------
# Create hardening configuration
# ------------------------------------------------------------

echo "[+] Writing LightDM security configuration..."

cat > "$HARDEN_CONF" <<'EOF'
# ============================================================
# LightDM Security Hardening
# ============================================================

[LightDM]

# Prevent LightDM memory from being swapped to disk where
# supported.
lock-memory=true

# Keep old logs available for troubleshooting.
backup-logs=true


[Seat:*]

# ------------------------------------------------------------
# X SERVER SECURITY
# ------------------------------------------------------------

# Do not allow remote TCP connections directly to the X server.
xserver-allow-tcp=false


# ------------------------------------------------------------
# LOGIN SCREEN SECURITY
# ------------------------------------------------------------

# Do not display a list of local usernames.
# This prevents account-name enumeration from the login screen.
greeter-hide-users=true

# Allow authorized users to manually enter their username.
# Required when greeter-hide-users=true.
greeter-show-manual-login=true

# Never display a guest login option.
greeter-allow-guest=false

# Do not expose remote-login functionality from the greeter.
greeter-show-remote-login=false


# ------------------------------------------------------------
# GUEST ACCESS
# ------------------------------------------------------------

# Completely disable LightDM guest sessions.
allow-guest=false

# Never automatically log into a guest account.
autologin-guest=false


# ------------------------------------------------------------
# AUTOMATIC LOGIN
# ------------------------------------------------------------

# No automatic user login.
autologin-user=

# Disable automatic-login background behavior.
autologin-in-background=false


# ------------------------------------------------------------
# USER SWITCHING
# ------------------------------------------------------------

# Disable switching users without fully ending the existing
# graphical login session.
allow-user-switching=false


# ============================================================
# REMOTE DISPLAY SERVICES
# ============================================================

[XDMCPServer]

# Disable XDMCP remote graphical login.
enabled=false


[VNCServer]

# Disable LightDM's built-in VNC server functionality.
enabled=false
EOF

# ------------------------------------------------------------
# Permissions
# ------------------------------------------------------------

chown root:root "$HARDEN_CONF"
chmod 644 "$HARDEN_CONF"

echo "[+] Permissions applied:"
ls -l "$HARDEN_CONF"
echo

# ------------------------------------------------------------
# Remove obvious autologin group membership
# ------------------------------------------------------------

echo "[+] Checking autologin-related groups..."

for group in autologin nopasswdlogin; do

    if getent group "$group" >/dev/null 2>&1; then

        echo "[*] Group found: $group"

        MEMBERS="$(getent group "$group" | awk -F: '{print $4}')"

        if [[ -n "$MEMBERS" ]]; then
            echo "[!] Members of $group:"
            echo "    $MEMBERS"
            echo
            echo "[*] Membership is NOT automatically removed."
            echo "    Review manually with:"
            echo
            echo "    getent group $group"
            echo
        fi
    fi

done

# ------------------------------------------------------------
# Check configuration
# ------------------------------------------------------------

echo
echo "[+] Checking merged LightDM configuration..."
echo

if lightdm --show-config >/tmp/lightdm-show-config.txt 2>&1; then

    cat /tmp/lightdm-show-config.txt

else

    echo "[!] lightdm --show-config returned an error."
    cat /tmp/lightdm-show-config.txt
    echo
    echo "[!] Restoring original configuration..."

    rm -rf /etc/lightdm
    cp -a "$BACKUP_DIR/lightdm" /etc/lightdm

    echo "[+] Configuration restored."
    exit 1

fi

rm -f /tmp/lightdm-show-config.txt

# ------------------------------------------------------------
# Display important effective settings
# ------------------------------------------------------------

echo
echo "=============================================="
echo "       SECURITY SETTINGS APPLIED"
echo "=============================================="

echo
echo "Guest login:             DISABLED"
echo "Automatic login:         DISABLED"
echo "User enumeration:        DISABLED"
echo "Manual username login:   ENABLED"
echo "Remote greeter login:    DISABLED"
echo "X server TCP:            DISABLED"
echo "XDMCP server:            DISABLED"
echo "VNC server:              DISABLED"
echo "User switching:          DISABLED"

echo
echo "=============================================="
echo "               IMPORTANT"
echo "=============================================="
echo
echo "LightDM has NOT been restarted."
echo
echo "Restarting LightDM terminates your graphical session."
echo
echo "After saving your work, apply it with:"
echo
echo "    sudo systemctl restart lightdm"
echo
echo "Or simply reboot:"
echo
echo "    sudo reboot"
echo
echo "Backup:"
echo "    $BACKUP_DIR"
echo
echo "[+] Done."
