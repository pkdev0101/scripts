#!/usr/bin/env bash

set -euo pipefail

MYSQL_DIR="/etc/mysql"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/mysql-security-backup-$STAMP"

echo "=========================================================="
echo "          MYSQL / MARIADB SECURITY HARDENING"
echo "=========================================================="

# ==========================================================
# BASIC CHECKS
# ==========================================================

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root:"
    echo "sudo bash $0"
    exit 1
fi

if [[ ! -d "$MYSQL_DIR" ]]; then
    echo "ERROR: /etc/mysql does not exist."
    echo "MySQL/MariaDB does not appear to be installed."
    exit 1
fi

# ==========================================================
# DETECT DATABASE SERVER
# ==========================================================

DB_TYPE=""
DB_SERVICE=""
DB_DAEMON=""
CONF_DIR=""
HARDEN_CONF=""

if command -v mariadbd >/dev/null 2>&1; then
    DB_TYPE="mariadb"
    DB_SERVICE="mariadb"
    DB_DAEMON="$(command -v mariadbd)"
    CONF_DIR="/etc/mysql/mariadb.conf.d"
    HARDEN_CONF="$CONF_DIR/99-security-hardening.cnf"
elif command -v mysqld >/dev/null 2>&1; then
    if mysqld --version 2>/dev/null | grep -qi 'MariaDB'; then
        DB_TYPE="mariadb"
        DB_SERVICE="mariadb"
        DB_DAEMON="$(command -v mysqld)"
        CONF_DIR="/etc/mysql/mariadb.conf.d"
        HARDEN_CONF="$CONF_DIR/99-security-hardening.cnf"
    else
        DB_TYPE="mysql"
        DB_SERVICE="mysql"
        DB_DAEMON="$(command -v mysqld)"
        CONF_DIR="/etc/mysql/mysql.conf.d"
        HARDEN_CONF="$CONF_DIR/99-security-hardening.cnf"
    fi
else
    echo "ERROR: Neither mysqld nor mariadbd was found."
    exit 1
fi

echo "[+] Detected database server: $DB_TYPE"
echo "[+] Daemon: $DB_DAEMON"
echo "[+] Hardening file: $HARDEN_CONF"

# ==========================================================
# BACKUP BEFORE CHANGES
# ==========================================================

echo
echo "[*] Backing up MySQL/MariaDB configuration..."

mkdir -p "$BACKUP_DIR"
cp -a "$MYSQL_DIR" "$BACKUP_DIR/mysql"

echo "[+] Configuration backup:"
echo "    $BACKUP_DIR/mysql"

# Capture current runtime/service information
systemctl status "$DB_SERVICE" --no-pager > "$BACKUP_DIR/service-status-before.txt" 2>&1 || true

# ==========================================================
# RESTORE FUNCTION
# ==========================================================

restore_backup() {
    echo
    echo "[!] Database configuration failed validation/restart."
    echo "[*] Restoring original /etc/mysql..."

    rm -rf "$MYSQL_DIR"
    cp -a "$BACKUP_DIR/mysql" "$MYSQL_DIR"

    systemctl restart "$DB_SERVICE" 2>/dev/null || true

    echo "[+] Original configuration restored."
    echo "[+] Backup: $BACKUP_DIR/mysql"
    exit 1
}

# ==========================================================
# CREATE HARDENING DROP-IN
#
# We use a late-loaded file instead of rewriting my.cnf.
# This preserves existing application-specific configuration.
# ==========================================================

mkdir -p "$CONF_DIR"

if [[ "$DB_TYPE" == "mysql" ]]; then

    cat > "$HARDEN_CONF" <<'EOF'
# Managed by mysql_mariadb_harden.sh
[mysqld]

# Bind only to localhost unless the README explicitly requires remote DB access.
bind-address = 127.0.0.1

# Require encrypted client transport.
require_secure_transport = ON

# Disable LOAD DATA LOCAL / local file reads from clients.
local_infile = 0

# Do not follow symbolic links.
skip-symbolic-links

# Prevent passwords and query data from being written to raw/general logs.
log_raw = OFF

# Restrict file import/export operations.
secure_file_priv = /var/lib/mysql-files
EOF

else

    cat > "$HARDEN_CONF" <<'EOF'
# Managed by mysql_mariadb_harden.sh
[mysqld]

# Bind only to localhost unless the README explicitly requires remote DB access.
bind-address = 127.0.0.1

# Require encrypted client transport.
require_secure_transport = ON

# Disable LOAD DATA LOCAL / local file reads from clients.
local_infile = 0

# Do not follow symbolic links.
symbolic-links = 0

# Restrict creation of users through GRANT.
safe-user-create = 1

# Restrict file import/export operations.
secure_file_priv = /var/lib/mysql-files
EOF

fi

chown root:root "$HARDEN_CONF"
chmod 644 "$HARDEN_CONF"

echo
echo "[+] Wrote hardened configuration:"
cat "$HARDEN_CONF"

# ==========================================================
# SECURE CONFIG FILE PERMISSIONS
# ==========================================================

echo
echo "[*] Securing /etc/mysql permissions..."

find /etc/mysql -xdev -type d -exec chmod o-w {} + 2>/dev/null || true
find /etc/mysql -xdev -type f -exec chmod o-w {} + 2>/dev/null || true

if [[ -f /etc/mysql/my.cnf ]]; then
    chown root:root /etc/mysql/my.cnf 2>/dev/null || true
    chmod 644 /etc/mysql/my.cnf 2>/dev/null || true
fi

echo "[+] MySQL configuration is not world-writable."

# ==========================================================
# CHECK EXTENDED ACLs
# ==========================================================

echo
echo "[*] Checking /etc/mysql for extended ACLs..."

if command -v getfacl >/dev/null 2>&1; then

    getfacl -R -p /etc/mysql > "$BACKUP_DIR/mysql-acls-before.txt" 2>/dev/null || true

    EXT_ACLS="$(
        getfacl -R -p /etc/mysql 2>/dev/null |
        grep -E '^(user|group):[^:]+' || true
    )"

    if [[ -n "$EXT_ACLS" ]]; then
        echo "[!] Extended ACL entries found:"
        echo "$EXT_ACLS"

        if command -v setfacl >/dev/null 2>&1; then
            echo "[*] Removing extended ACLs from /etc/mysql..."
            while IFS= read -r target; do
                [[ -e "$target" ]] || continue
                setfacl -b "$target" 2>/dev/null || true
            done < <(find /etc/mysql -xdev \( -type f -o -type d \) -print)

            echo "[+] Extended ACLs removed from /etc/mysql."
        else
            echo "[!] setfacl is unavailable. Install package 'acl' to remove them."
        fi
    else
        echo "[+] No extended named-user/group ACLs found."
    fi

else
    echo "[i] getfacl not installed; ACL audit skipped."
fi

# ==========================================================
# PREPARE secure_file_priv DIRECTORY
# ==========================================================

if [[ ! -d /var/lib/mysql-files ]]; then
    mkdir -p /var/lib/mysql-files
fi

chown mysql:mysql /var/lib/mysql-files 2>/dev/null || true
chmod 750 /var/lib/mysql-files 2>/dev/null || true

# ==========================================================
# SQL ACCESS HELPER
#
# On Ubuntu/Mint, root commonly authenticates through the
# local Unix socket. Do not store a password in this script.
# ==========================================================

MYSQL_CLI=""

if command -v mariadb >/dev/null 2>&1; then
    MYSQL_CLI="$(command -v mariadb)"
elif command -v mysql >/dev/null 2>&1; then
    MYSQL_CLI="$(command -v mysql)"
fi

SQL_ACCESS=0

if [[ -n "$MYSQL_CLI" ]]; then
    if "$MYSQL_CLI" --protocol=socket -uroot -NBe 'SELECT 1;' >/dev/null 2>&1; then
        SQL_ACCESS=1
        echo "[+] Local root socket SQL access available."
    else
        echo "[!] Could not access SQL as root through the local socket."
        echo "[!] Runtime SQL checks will be reported/skipped."
    fi
fi

# ==========================================================
# PASSWORD POLICY
#
# MySQL:
#   Use validate_password component/plugin when already
#   available, and set minimum length to 14.
#
# MariaDB:
#   Use simple_password_check when available and set minimum
#   length to 14.
#
# We do not blindly install a plugin by SONAME because plugin
# filenames differ by distro/version.
# ==========================================================

echo
echo "[*] Checking password policy..."

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    if [[ "$DB_TYPE" == "mysql" ]]; then

        # MySQL 8 component/plugin variable names vary by release.
        if "$MYSQL_CLI" --protocol=socket -uroot -NBe \
            "SHOW VARIABLES LIKE 'validate_password.length';" 2>/dev/null |
            grep -q validate_password.length; then

            "$MYSQL_CLI" --protocol=socket -uroot -e \
                "SET PERSIST validate_password.length = 14;" 2>/dev/null || true

            echo "[+] MySQL validate_password.length set to 14."

        elif "$MYSQL_CLI" --protocol=socket -uroot -NBe \
            "SHOW VARIABLES LIKE 'validate_password_length';" 2>/dev/null |
            grep -q validate_password_length; then

            "$MYSQL_CLI" --protocol=socket -uroot -e \
                "SET GLOBAL validate_password_length = 14;" 2>/dev/null || true

            echo "[+] MySQL validate_password_length set to 14."

        else

            echo "[!] MySQL validate_password component/plugin is not active."
            echo "[!] Minimum password length could not be enforced automatically."

        fi

    else

        if "$MYSQL_CLI" --protocol=socket -uroot -NBe \
            "SHOW VARIABLES LIKE 'simple_password_check_minimal_length';" 2>/dev/null |
            grep -q simple_password_check_minimal_length; then

            "$MYSQL_CLI" --protocol=socket -uroot -e \
                "SET GLOBAL simple_password_check_minimal_length = 14;" 2>/dev/null || true

            echo "[+] MariaDB simple_password_check minimum length set to 14."

        else

            echo "[!] MariaDB simple_password_check plugin is not active."
            echo "[!] Minimum password length could not be enforced automatically."

        fi

    fi

fi

# ==========================================================
# AUTHENTICATION / SECURE HASHING REVIEW
#
# The screenshot's "secure-auth=1" is obsolete/removed on
# modern MySQL versions. Adding an unsupported directive can
# stop MySQL from starting, so modern auth is verified instead.
# ==========================================================

echo
echo "[*] Reviewing authentication plugins..."

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    if [[ "$DB_TYPE" == "mysql" ]]; then
        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT user,host,plugin FROM mysql.user ORDER BY user,host;" \
            2>/dev/null || true

        echo "[i] Prefer modern plugins such as caching_sha2_password."
        echo "[i] 'secure-auth' is not forced because it is removed in modern MySQL."

    else
        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT User,Host,plugin FROM mysql.user ORDER BY User,Host;" \
            2>/dev/null || true

        echo "[i] MariaDB authentication plugin assignments shown above."
        echo "[i] 'secure-auth' is version-dependent and is not forced blindly."
    fi

fi

# ==========================================================
# SUSPICIOUS UDF REVIEW
#
# UDFs can load shared libraries into the database server.
# List them clearly. Do NOT blindly DROP every UDF because
# legitimate applications may use them.
# ==========================================================

echo
echo "=========================================================="
echo "                 MYSQL/MARIADB UDF REVIEW"
echo "=========================================================="

UDF_REPORT="$BACKUP_DIR/udf-report.txt"
: > "$UDF_REPORT"

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    if "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SHOW TABLES FROM mysql LIKE 'func';" 2>/dev/null |
        grep -q func; then

        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT name,ret,dl,type FROM mysql.func;" \
            2>/dev/null | tee "$UDF_REPORT" || true

        UDF_COUNT="$(
            "$MYSQL_CLI" --protocol=socket -uroot -NBe \
                "SELECT COUNT(*) FROM mysql.func;" 2>/dev/null || echo 0
        )"

        if [[ "${UDF_COUNT:-0}" =~ ^[0-9]+$ ]] && (( UDF_COUNT > 0 )); then
            echo
            echo "[!] $UDF_COUNT UDF(s) registered."
            echo "[!] Compare these with the README/application requirements."
            echo "[!] To remove a confirmed malicious UDF:"
            echo "    DROP FUNCTION function_name;"
        else
            echo "[+] No registered UDFs found in mysql.func."
        fi

    else
        echo "[+] mysql.func table is not present on this version."
    fi

fi

# Show plugin directory contents for manual review.
if [[ "$SQL_ACCESS" -eq 1 ]]; then
    PLUGIN_DIR="$(
        "$MYSQL_CLI" --protocol=socket -uroot -NBe \
            "SELECT @@plugin_dir;" 2>/dev/null || true
    )"

    if [[ -n "$PLUGIN_DIR" && -d "$PLUGIN_DIR" ]]; then
        echo
        echo "[*] Plugin directory: $PLUGIN_DIR"
        find "$PLUGIN_DIR" -maxdepth 1 -type f -printf '%M %u:%g %p\n' \
            2>/dev/null | tee "$BACKUP_DIR/plugin-directory.txt" || true
    fi
fi

# ==========================================================
# ACCOUNT SECURITY REVIEW
# ==========================================================

echo
echo "=========================================================="
echo "                 DATABASE ACCOUNT REVIEW"
echo "=========================================================="

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    echo "[*] Accounts and allowed hosts:"

    if [[ "$DB_TYPE" == "mysql" ]]; then
        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT user,host,plugin FROM mysql.user ORDER BY user,host;" \
            2>/dev/null || true
    else
        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT User,Host,plugin FROM mysql.user ORDER BY User,Host;" \
            2>/dev/null || true
    fi

    echo
    echo "[*] Anonymous accounts:"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host FROM mysql.user WHERE User='';" \
        2>/dev/null || true

    echo
    echo "[*] Root accounts reachable from non-local hosts:"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host FROM mysql.user
         WHERE User='root'
           AND Host NOT IN ('localhost','127.0.0.1','::1');" \
        2>/dev/null || true

    echo
    echo "[!] Review unexpected users/hosts against the README."
    echo "[!] The script does not automatically delete database accounts."

fi

# ==========================================================
# VALIDATE CONFIGURATION
# ==========================================================

echo
echo "=========================================================="
echo "               VALIDATING DATABASE CONFIG"
echo "=========================================================="

VALIDATED=0

if [[ "$DB_TYPE" == "mysql" ]]; then

    if "$DB_DAEMON" --help --verbose >/dev/null 2>"$BACKUP_DIR/config-validation.txt"; then
        VALIDATED=1
    fi

else

    if "$DB_DAEMON" --help --verbose >/dev/null 2>"$BACKUP_DIR/config-validation.txt"; then
        VALIDATED=1
    fi

fi

if [[ "$VALIDATED" -ne 1 ]]; then
    echo "[!] Database daemon rejected configuration."
    cat "$BACKUP_DIR/config-validation.txt" 2>/dev/null || true
    restore_backup
fi

echo "[+] Configuration parse check passed."

# ==========================================================
# RESTART AND VERIFY SERVICE
# ==========================================================

echo
echo "[*] Restarting $DB_SERVICE..."

if ! systemctl restart "$DB_SERVICE"; then
    restore_backup
fi

if ! systemctl is-active --quiet "$DB_SERVICE"; then
    restore_backup
fi

echo "[+] $DB_SERVICE is active."

# ==========================================================
# RUNTIME VERIFICATION
# ==========================================================

echo
echo "=========================================================="
echo "                  SECURITY SUMMARY"
echo "=========================================================="

echo
echo "---- Hardened config -------------------------------------"
cat "$HARDEN_CONF"

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    echo
    echo "---- Runtime variables -----------------------------------"

    "$MYSQL_CLI" --protocol=socket -uroot -e "
SHOW VARIABLES WHERE Variable_name IN (
 'bind_address',
 'require_secure_transport',
 'local_infile',
 'skip_symbolic_links',
 'symbolic_links',
 'log_raw',
 'secure_file_priv'
);" 2>/dev/null || true

    echo
    echo "---- Password policy variables ---------------------------"

    "$MYSQL_CLI" --protocol=socket -uroot -e "
SHOW VARIABLES
WHERE Variable_name LIKE 'validate_password%'
   OR Variable_name LIKE 'simple_password_check%';
" 2>/dev/null || true

fi

echo
echo "---- File permissions ------------------------------------"

stat -c '%A %a %U:%G %n' \
    /etc/mysql/my.cnf \
    "$HARDEN_CONF" \
    2>/dev/null || true

echo
echo "---- Listening sockets -----------------------------------"

ss -lntp 2>/dev/null | grep -E '(:3306|:33060)[[:space:]]' || true

echo
echo "---- Firewall note ---------------------------------------"
echo "Database bind-address is set to 127.0.0.1."
echo "No inbound UFW database rule was added."
echo "If the README explicitly requires remote DB access, review bind-address"
echo "and firewall rules before changing either."

echo
echo "=========================================================="
echo "[+] MySQL/MariaDB hardening completed."
echo "[+] Detected server: $DB_TYPE"
echo "[+] Backup directory: $BACKUP_DIR"
echo
echo "Manual review still required for:"
echo "  - authorized database users/hosts"
echo "  - suspicious UDFs/plugins"
echo "  - whether remote database access is required by the README"
echo "  - password-policy plugin/component availability"
echo "=========================================================="
