#!/usr/bin/env bash

set -euo pipefail

CONF="/etc/samba/smb.conf"
BACKUP="/etc/samba/smb.conf.bak.$(date +%Y%m%d-%H%M%S)"
TLS_DIR="/etc/samba/tls"
SAMBA_SHARE_DIR="/srv/samba"

# ==========================================================
# BASIC CHECKS
# ==========================================================

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo:"
    echo "sudo bash $0"
    exit 1
fi

if [[ ! -f "$CONF" ]]; then
    echo "ERROR: $CONF not found."
    exit 1
fi

if ! command -v testparm >/dev/null 2>&1; then
    echo "ERROR: testparm not found."
    echo "Make sure Samba is installed."
    exit 1
fi

# ==========================================================
# BACKUP
# ==========================================================

echo "[*] Backing up smb.conf..."

cp -a "$CONF" "$BACKUP"

echo "[+] Backup saved:"
echo "    $BACKUP"

restore_backup() {
    echo
    echo "[!] Samba configuration failed validation."
    echo "[*] Restoring backup..."

    cp -a "$BACKUP" "$CONF"

    echo "[+] Backup restored."

    systemctl restart smbd 2>/dev/null || true
    systemctl restart nmbd 2>/dev/null || true
    systemctl restart samba 2>/dev/null || true

    exit 1
}

# ==========================================================
# VERIFY [global]
# ==========================================================

if ! grep -qiE '^[[:space:]]*\[global\][[:space:]]*$' "$CONF"; then
    echo "ERROR: [global] section not found."
    exit 1
fi

# ==========================================================
# HELPER FUNCTION
#
# If setting already exists:
#     change the value in place
#
# If setting doesn't exist:
#     add it under [global]
#
# This preserves the existing smb.conf layout as much
# as possible.
# ==========================================================

set_global_setting() {

    local setting="$1"
    local value="$2"

    if grep -qiE "^[[:space:]]*${setting}[[:space:]]*=" "$CONF"; then

        sed -i -E \
        "s|^([[:space:]]*)${setting}[[:space:]]*=.*|\1${setting} = ${value}|I" \
        "$CONF"

    else

        sed -i "/^[[:space:]]*\[global\][[:space:]]*$/a\\
   ${setting} = ${value}" "$CONF"

    fi
}

# ==========================================================
# SMB PROTOCOL HARDENING
# ==========================================================

echo
echo "[*] Securing SMB protocols..."

set_global_setting "client min protocol" "SMB3"
set_global_setting "server min protocol" "SMB3"

echo "[+] SMB1 / NT1 disabled."
echo "[+] SMB3 minimum enforced."

# ==========================================================
# PAM SECURITY
# ==========================================================

echo
echo "[*] Securing PAM integration..."

set_global_setting "obey pam restrictions" "yes"
set_global_setting "pam password change" "yes"

echo "[+] PAM restrictions enabled."

# ==========================================================
# ANONYMOUS / GUEST SECURITY
# ==========================================================

echo
echo "[*] Disabling anonymous authentication..."

set_global_setting "restrict anonymous" "2"
set_global_setting "map to guest" "Never"
set_global_setting "null passwords" "no"

echo "[+] Anonymous access restricted."
echo "[+] Blank passwords disabled."
echo "[+] Failed users will not map to guest."

# ==========================================================
# USERSHARES
# ==========================================================

echo
echo "[*] Disabling user-created Samba shares..."

set_global_setting "usershare max shares" "0"
set_global_setting "usershare allow guests" "no"

echo "[+] Usershares disabled."

# ==========================================================
# SMB SIGNING
# ==========================================================

echo
echo "[*] Enabling SMB signing..."

set_global_setting "server signing" "mandatory"
set_global_setting "client signing" "mandatory"

echo "[+] SMB signing required."

# ==========================================================
# SMB3 ENCRYPTION
#
# desired:
#   Uses encryption where supported without breaking
#   clients that do not require it.
#
# If competition instructions specifically require
# encryption for every connection, change:
#
# desired
#
# to:
#
# required
# ==========================================================

echo
echo "[*] Requiring SMB3 encryption..."

set_global_setting "smb encrypt" "required"

echo "[+] SMB encryption required."

# ==========================================================
# DISABLE GUEST ACCESS IN EXISTING SHARES
#
# Does NOT:
#   - rename shares
#   - remove shares
#   - change paths
#   - change valid users
#   - change read-only settings
# ==========================================================

echo
echo "[*] Checking existing shares for guest access..."

# First, identify shares with guest access enabled
SHARES_WITH_GUEST="$(
    awk '
    /^\s*\[[^\]]+\]/ {
        share=$0
        next
    }
    /^\s*(guest\s+ok|public|only\s+guest)\s*=\s*(yes|true|1)\s*$/i {
        if (share != "") print share
        share=""
    }
    ' "$CONF" 2>/dev/null | sort -u || true
)"

if [[ -n "$SHARES_WITH_GUEST" ]]; then
    echo "[!] Found shares with guest access enabled:"
    echo "$SHARES_WITH_GUEST"
    echo
    echo "=========================================================="
    echo "                   SHARE REMOVAL WARNING"
    echo "=========================================================="
    echo
    echo "[!] The following shares have guest access and will be"
    echo "[!] COMPLETELY REMOVED from the configuration:"
    echo
    echo "$SHARES_WITH_GUEST"
    echo
    echo "[!] This action CANNOT be easily undone without"
    echo "[!] restoring from the backup:"
    echo "    $BACKUP"
    echo
    echo "=========================================================="
    echo
    read -p "Do you want to REMOVE these shares? (yes/no): " REMOVE_SHARES_CONFIRM

    if [[ "$REMOVE_SHARES_CONFIRM" == "yes" ]]; then
        echo
        echo "[*] Removing unauthorized guest/public shares..."

        # Create a temporary file to rebuild config without guest shares
        TEMP_CONF="$(mktemp)"
        cp "$CONF" "$TEMP_CONF"

        # Remove share sections with guest access
        # This sed command removes the entire share block if it contains guest_ok=yes
        sed -i -E '
            /^\s*\[/ {
                :loop
                N
                /^\s*\[.*\]\s*$/!b loop
                # Now we have a complete share block
                /guest\s+ok\s*=\s*(yes|true|1)/Ii d
                /public\s*=\s*(yes|true|1)/Ii d
                /only\s+guest\s*=\s*(yes|true|1)/Ii d
            }
        ' "$TEMP_CONF"

        # Backup just in case
        cp "$TEMP_CONF" "${CONF}.removed-shares.$(date +%Y%m%d-%H%M%S)"

        # Apply the changes
        cp "$TEMP_CONF" "$CONF"
        rm -f "$TEMP_CONF"

        echo "[+] Guest/public shares have been removed from config."
        echo "[+] Backup of config with removed shares:"
        echo "    ${CONF}.removed-shares.$(date +%Y%m%d-%H%M%S)"

    elif [[ "$REMOVE_SHARES_CONFIRM" == "no" ]]; then
        echo
        echo "[*] Share removal skipped - only disabling guest access instead..."
        echo

        # Disable guest access without removing shares
        sed -i -E \
        's/^([[:space:]]*guest[[:space:]]+ok[[:space:]]*=[[:space:]]*)(yes|true|1)[[:space:]]*$/\1no/I' \
        "$CONF"

        sed -i -E \
        's/^([[:space:]]*public[[:space:]]*=[[:space:]]*)(yes|true|1)[[:space:]]*$/\1no/I' \
        "$CONF"

        sed -i -E \
        's/^([[:space:]]*only[[:space:]]+guest[[:space:]]*=[[:space:]]*)(yes|true|1)[[:space:]]*$/\1no/I' \
        "$CONF"

        echo "[+] Guest/public share access disabled (shares kept in config)."

    else
        echo
        echo "[!] Invalid input. Aborting share changes."
        exit 1
    fi

else
    echo "[+] No shares with guest access found - nothing to remove."
fi

# ==========================================================
# SECURE /srv/samba
#
# IMPORTANT:
#
# Preserves:
#   owner
#   group
#   owner permissions
#   group permissions
#
# Changes:
#   removes permissions for "other"
#   adds setgid to directories
#
# Does NOT chown anything.
# ==========================================================

echo
echo "[*] Securing $SAMBA_SHARE_DIR..."

if [[ -d "$SAMBA_SHARE_DIR" ]]; then

    # ------------------------------------------------------
    # Top-level directory
    # ------------------------------------------------------

    chmod o-rwx "$SAMBA_SHARE_DIR"
    chmod g+s "$SAMBA_SHARE_DIR"

    # ------------------------------------------------------
    # Directories
    #
    # Remove all permissions from other users.
    # Set setgid so newly created content inherits group.
    # ------------------------------------------------------

    find "$SAMBA_SHARE_DIR" \
        -xdev \
        -type d \
        -exec chmod o-rwx,g+s {} +

    # ------------------------------------------------------
    # Regular files
    #
    # Remove all permissions from other users.
    #
    # Existing owner/group permissions are preserved.
    # ------------------------------------------------------

    find "$SAMBA_SHARE_DIR" \
        -xdev \
        -type f \
        -exec chmod o-rwx {} +

    echo "[+] Removed access for unauthorized 'other' users."

    # ------------------------------------------------------
    # Double check world-writable permissions
    # ------------------------------------------------------

    echo
    echo "[*] Checking for world-writable content..."

    WORLD_WRITABLE="$(
        find "$SAMBA_SHARE_DIR" \
        -xdev \
        -perm -0002 \
        -print \
        2>/dev/null || true
    )"

    if [[ -n "$WORLD_WRITABLE" ]]; then

        echo "[!] World-writable content detected:"
        echo "$WORLD_WRITABLE"

        echo
        echo "[*] Removing world-write permissions..."

        find "$SAMBA_SHARE_DIR" \
            -xdev \
            -perm -0002 \
            -exec chmod o-w {} +

        echo "[+] World-write permissions removed."

    else

        echo "[+] No world-writable files/directories found."

    fi

    # ------------------------------------------------------
    # Symlink detection
    # ------------------------------------------------------

    echo
    echo "[*] Checking for symbolic links..."

    SYMLINKS="$(
        find "$SAMBA_SHARE_DIR" \
        -xdev \
        -type l \
        -print \
        2>/dev/null || true
    )"

    if [[ -n "$SYMLINKS" ]]; then

        echo "[!] Symbolic links found:"
        echo "$SYMLINKS"
        echo
        echo "[!] Review these manually."

    else

        echo "[+] No symbolic links found."

    fi

    # ------------------------------------------------------
    # Special file detection
    # ------------------------------------------------------

    echo
    echo "[*] Checking for unusual special files..."

    SPECIAL_FILES="$(
        find "$SAMBA_SHARE_DIR" \
        -xdev \
        ! -type f \
        ! -type d \
        ! -type l \
        -print \
        2>/dev/null || true
    )"

    if [[ -n "$SPECIAL_FILES" ]]; then

        echo "[!] Special files detected:"
        echo "$SPECIAL_FILES"

    else

        echo "[+] No unusual special files found."

    fi

else

    echo "[!] $SAMBA_SHARE_DIR does not exist."
    echo "[!] Skipping /srv/samba hardening."

fi

# ==========================================================
# TLS FILE PERMISSIONS
#
# Screenshot requirements:
#
# server.key = 600
# server.crt = 644
# ==========================================================

echo
echo "[*] Checking Samba TLS files..."

if [[ -d "$TLS_DIR" ]]; then

    chown root:root "$TLS_DIR"
    chmod 755 "$TLS_DIR"

    if [[ -f "$TLS_DIR/server.key" ]]; then

        chown root:root "$TLS_DIR/server.key"
        chmod 600 "$TLS_DIR/server.key"

        echo "[+] server.key -> root:root 600"

    else

        echo "[!] server.key not found."

    fi

    if [[ -f "$TLS_DIR/server.crt" ]]; then

        chown root:root "$TLS_DIR/server.crt"
        chmod 644 "$TLS_DIR/server.crt"

        echo "[+] server.crt -> root:root 644"

    else

        echo "[!] server.crt not found."

    fi

    if [[ -f "$TLS_DIR/ca.pem" ]]; then

        chown root:root "$TLS_DIR/ca.pem"
        chmod 644 "$TLS_DIR/ca.pem"

        echo "[+] ca.pem -> root:root 644"

    fi

else

    echo "[!] $TLS_DIR does not exist."
    echo "[!] Skipping TLS file permission hardening."

fi

# ==========================================================
# TLS SAMBA SETTINGS
#
# Some Samba versions don't support these directives.
#
# We first create a TEMPORARY smb.conf and test it.
#
# Only if testparm accepts it do we modify the real config.
# ==========================================================

if [[ -f "$TLS_DIR/server.key" &&
      -f "$TLS_DIR/server.crt" ]]; then

    echo
    echo "[*] Checking whether Samba supports TLS directives..."

    TEST_CONF="$(mktemp)"

    cp "$CONF" "$TEST_CONF"

    add_test_setting() {

        local setting="$1"
        local value="$2"

        if grep -qiE "^[[:space:]]*${setting}[[:space:]]*=" "$TEST_CONF"; then

            sed -i -E \
            "s|^([[:space:]]*)${setting}[[:space:]]*=.*|\1${setting} = ${value}|I" \
            "$TEST_CONF"

        else

            sed -i "/^[[:space:]]*\[global\][[:space:]]*$/a\\
   ${setting} = ${value}" "$TEST_CONF"

        fi
    }

    add_test_setting \
        "tls verify peer" \
        "as_strict_as_possible"

    add_test_setting \
        "tls enabled" \
        "yes"

    add_test_setting \
        "tls keyfile" \
        "/etc/samba/tls/server.key"

    add_test_setting \
        "tls certfile" \
        "/etc/samba/tls/server.crt"

    if testparm -s "$TEST_CONF" >/dev/null 2>&1; then

        echo "[+] TLS directives supported."

        set_global_setting \
            "tls verify peer" \
            "as_strict_as_possible"

        set_global_setting \
            "tls enabled" \
            "yes"

        set_global_setting \
            "tls keyfile" \
            "/etc/samba/tls/server.key"

        set_global_setting \
            "tls certfile" \
            "/etc/samba/tls/server.crt"

        echo "[+] Samba TLS settings enabled."

    else

        echo "[!] This Samba version does not accept"
        echo "    the TLS directives."
        echo
        echo "[!] They were NOT added."
        echo "[!] This prevents smb.conf from breaking."

    fi

    rm -f "$TEST_CONF"

fi

# ==========================================================
# SECURE smb.conf ITSELF
# ==========================================================

echo
echo "[*] Securing smb.conf permissions..."

chown root:root "$CONF"
chmod 644 "$CONF"

echo "[+] $CONF -> root:root 644"

# ==========================================================
# CHECK FOR ACTIVE NT1 / SMB1 SETTINGS
# ==========================================================

echo
echo "[*] Checking for active NT1 / SMB1 settings..."

ACTIVE_NT1="$(
    grep -niE \
    '^[[:space:]]*(client|server|min|max)[[:space:]]+.*protocol[[:space:]]*=.*NT1' \
    "$CONF" \
    || true
)"

if [[ -n "$ACTIVE_NT1" ]]; then

    echo "[!] Possible active NT1 configuration:"
    echo "$ACTIVE_NT1"

else

    echo "[+] No active NT1 configuration detected."

fi

# ==========================================================
# CONFIGURE UFW FOR SAMBA
#
# Safely opens the standard Samba service ports through UFW.
# Uses the packaged "Samba" application profile when available.
#
# IMPORTANT:
#   - Does NOT reset UFW.
#   - Does NOT remove existing firewall rules.
#   - Does NOT change default policies.
#   - Does NOT open Samba if UFW is not installed.
#
# Standard Samba profile typically covers:
#   137/udp
#   138/udp
#   139/tcp
#   445/tcp
# ==========================================================

echo
echo "[*] Configuring UFW for Samba..."

if command -v ufw >/dev/null 2>&1; then

    # Back up current UFW status for reference
    UFW_BACKUP="/root/ufw-samba-status.$(date +%Y%m%d-%H%M%S).txt"
    ufw status verbose > "$UFW_BACKUP" 2>&1 || true

    echo "[+] Saved current UFW status:"
    echo "    $UFW_BACKUP"

    # Prefer the built-in application profile because it follows
    # the distro's Samba port definition.
    #
    # Check both "Samba" and "samba" in case the local profile name
    # differs by capitalization.
    if ufw app info Samba >/dev/null 2>&1; then

        if ufw allow Samba >/dev/null 2>&1; then
            echo "[+] UFW 'Samba' application profile allowed."
        else
            echo "[!] Could not add UFW 'Samba' application profile."
        fi

    elif ufw app info samba >/dev/null 2>&1; then

        if ufw allow samba >/dev/null 2>&1; then
            echo "[+] UFW 'samba' application profile allowed."
        else
            echo "[!] Could not add UFW 'samba' application profile."
        fi

    else

        echo "[!] Neither 'Samba' nor 'samba' UFW profile was found."
        echo "[*] Adding standard Samba ports manually..."

        ufw allow 137/udp >/dev/null 2>&1 || true
        ufw allow 138/udp >/dev/null 2>&1 || true
        ufw allow 139/tcp >/dev/null 2>&1 || true
        ufw allow 445/tcp >/dev/null 2>&1 || true

        echo "[+] Standard Samba ports added to UFW."

    fi

    # Reload only when UFW is already active.
    # If inactive, the rules remain configured and will apply
    # when UFW is enabled later.
    if ufw status 2>/dev/null | grep -qi '^Status: active'; then

        if ufw reload >/dev/null 2>&1; then
            echo "[+] UFW reloaded."
        else
            echo "[!] UFW reload failed."
        fi

    else

        echo "[!] UFW is currently inactive."
        echo "[!] Samba rules were configured but UFW was not enabled."

    fi

    echo
    echo "[*] Samba-related UFW rules:"
    ufw status numbered 2>/dev/null | \
        grep -Ei 'Samba|137|138|139|445' || \
        echo "[!] No Samba rules displayed."

else

    echo "[!] UFW is not installed."
    echo "[!] Skipping Samba firewall configuration."

fi

# ==========================================================
# VALIDATE smb.conf
# ==========================================================

echo
echo "=========================================================="
echo "                 TESTING SAMBA CONFIG"
echo "=========================================================="
echo

if ! testparm -s "$CONF"; then
    restore_backup
fi

echo
echo "[+] testparm accepted smb.conf."

# ==========================================================
# RESTART SAMBA
# ==========================================================

echo
echo "[*] Restarting Samba services..."

RESTARTED=0

if systemctl list-unit-files 2>/dev/null |
    grep -q '^smbd\.service'; then

    systemctl restart smbd
    RESTARTED=1

    echo "[+] smbd restarted."

fi

if systemctl list-unit-files 2>/dev/null |
    grep -q '^nmbd\.service'; then

    systemctl restart nmbd

    echo "[+] nmbd restarted."

fi

if systemctl list-unit-files 2>/dev/null |
    grep -q '^samba\.service'; then

    systemctl restart samba
    RESTARTED=1

    echo "[+] samba restarted."

fi

if [[ "$RESTARTED" -eq 0 ]]; then

    echo "[!] Samba service name could not be"
    echo "    automatically determined."

fi

# ==========================================================
# FINAL CONFIGURATION SUMMARY
# ==========================================================

echo
echo "=========================================================="
echo "                 SAMBA SECURITY SUMMARY"
echo "=========================================================="

echo
echo "---- Security Settings -----------------------------------"
echo

grep -Ei \
'^[[:space:]]*(client min protocol|server min protocol|obey pam restrictions|pam password change|restrict anonymous|map to guest|null passwords|usershare max shares|usershare allow guests|server signing|client signing|smb encrypt|tls)' \
"$CONF" || true

echo
echo "---- Samba Shares ----------------------------------------"
echo

grep -E \
'^[[:space:]]*\[[^]]+\]|^[[:space:]]*(path|guest ok|read only|valid users|browseable|printable|create mask|directory mask|write list)[[:space:]]*=' \
"$CONF" || true

echo
echo "---- /srv/samba Permissions ------------------------------"
echo

if [[ -d "$SAMBA_SHARE_DIR" ]]; then

    find "$SAMBA_SHARE_DIR" \
        -xdev \
        -maxdepth 3 \
        -printf '%M %u:%g %p\n' \
        2>/dev/null

else

    echo "$SAMBA_SHARE_DIR not present."

fi

echo
echo "---- TLS Permissions -------------------------------------"
echo

if [[ -d "$TLS_DIR" ]]; then

    ls -ld "$TLS_DIR"
    ls -l "$TLS_DIR" 2>/dev/null || true

else

    echo "$TLS_DIR not present."

fi

echo
echo "---- UFW Samba Rules -------------------------------------"
echo

if command -v ufw >/dev/null 2>&1; then
    ufw status numbered 2>/dev/null | \
        grep -Ei 'Samba|137|138|139|445' || \
        echo "No Samba-specific UFW rules displayed."
else
    echo "UFW not installed."
fi

echo
echo "---- Samba Service Status --------------------------------"
echo

if systemctl is-active smbd >/dev/null 2>&1; then
    echo "[+] smbd: active"
else
    echo "[!] smbd: not active / not installed"
fi

if systemctl is-active nmbd >/dev/null 2>&1; then
    echo "[+] nmbd: active"
else
    echo "[!] nmbd: not active / not installed"
fi

if systemctl is-active samba >/dev/null 2>&1; then
    echo "[+] samba: active"
fi

echo
echo "=========================================================="
echo "[+] Samba hardening complete."
echo
echo "[+] Original configuration backup:"
echo "    $BACKUP"
echo "=========================================================="
