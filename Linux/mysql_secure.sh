#!/usr/bin/env bash
set -euo pipefail

# ==========================================================
# MySQL / MariaDB hardening script
#
# Goals:
#   - Detect MySQL vs MariaDB automatically.
#   - Preserve the existing config file structure/comments.
#   - Change existing settings in-place when possible.
#   - Add missing settings only inside an existing [mysqld] section.
#   - Never replace the entire my.cnf with a generated template.
#   - Back up /etc/mysql before changes.
#   - Validate before restart and restore on failure.
#
# IMPORTANT:
#   Some directives are version-specific or conflict with common setups.
#   This script intentionally DOES NOT blindly force:
#
#     secure-auth=1
#       Removed/unsupported by modern MySQL releases.
#
#     port=8083
#       A custom port is scenario-specific and can break applications.
#
#     skip-networking=1
#       Disables TCP entirely and conflicts with normal TCP clients.
#       bind-address=127.0.0.1 already restricts TCP to localhost.
#
#     safe-user-create=1
#       MariaDB-specific/legacy behavior; added only if the server
#       reports that the variable is supported.
#
#     innodb_buffer_pool_size=256M
#     innodb_log_file_size=64M
#     table_open_cache=256
#       Performance tuning is workload-specific, not universal security.
#
#     log=/var/log/mysql-logfile
#       Deprecated/unsupported on many versions.
#
# The script reports unsupported or scenario-specific items instead.
# ==========================================================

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
    echo "ERROR: Run as root:"
    echo "sudo bash $0"
    exit 1
fi

if [[ ! -d "$MYSQL_DIR" ]]; then
    echo "ERROR: /etc/mysql does not exist."
    exit 1
fi

# ==========================================================
# DETECT SERVER
# ==========================================================

DB_TYPE=""
DB_SERVICE=""
DB_DAEMON=""
MYSQL_CLI=""

if command -v mariadbd >/dev/null 2>&1; then
    DB_TYPE="mariadb"
    DB_DAEMON="$(command -v mariadbd)"
    DB_SERVICE="mariadb"
elif command -v mysqld >/dev/null 2>&1; then
    DB_DAEMON="$(command -v mysqld)"
    if "$DB_DAEMON" --version 2>/dev/null | grep -qi mariadb; then
        DB_TYPE="mariadb"
        DB_SERVICE="mariadb"
    else
        DB_TYPE="mysql"
        DB_SERVICE="mysql"
    fi
else
    echo "ERROR: mysqld/mariadbd not found."
    exit 1
fi

if command -v mariadb >/dev/null 2>&1; then
    MYSQL_CLI="$(command -v mariadb)"
elif command -v mysql >/dev/null 2>&1; then
    MYSQL_CLI="$(command -v mysql)"
fi

echo "[+] Detected: $DB_TYPE"
echo "[+] Daemon: $DB_DAEMON"

# ==========================================================
# BACKUP
# ==========================================================

mkdir -p "$BACKUP_DIR"
cp -a "$MYSQL_DIR" "$BACKUP_DIR/mysql"

echo "[+] Backup created:"
echo "    $BACKUP_DIR/mysql"

restore_backup() {
    echo
    echo "[!] Validation/restart failed. Restoring original /etc/mysql..."
    rm -rf "$MYSQL_DIR"
    cp -a "$BACKUP_DIR/mysql" "$MYSQL_DIR"
    systemctl restart "$DB_SERVICE" 2>/dev/null || true
    echo "[+] Restored from $BACKUP_DIR/mysql"
    exit 1
}

# ==========================================================
# FIND THE ACTIVE SERVER CONFIG FILE
#
# Prefer distro-standard server files. If those do not exist,
# find the first config containing an active [mysqld] section.
#
# This lets us preserve the existing file instead of replacing it.
# ==========================================================

CANDIDATES=()

if [[ "$DB_TYPE" == "mysql" ]]; then
    CANDIDATES+=(
        "/etc/mysql/mysql.conf.d/mysqld.cnf"
        "/etc/mysql/mysql.conf.d/mysqld.conf"
        "/etc/mysql/my.cnf"
    )
else
    CANDIDATES+=(
        "/etc/mysql/mariadb.conf.d/50-server.cnf"
        "/etc/mysql/mariadb.conf.d/50-mysqld_safe.cnf"
        "/etc/mysql/my.cnf"
    )
fi

SERVER_CONF=""

for f in "${CANDIDATES[@]}"; do
    if [[ -f "$f" ]] && grep -qE '^[[:space:]]*\[mysqld\][[:space:]]*$' "$f"; then
        SERVER_CONF="$f"
        break
    fi
done

if [[ -z "$SERVER_CONF" ]]; then
    SERVER_CONF="$(
        grep -RIlE '^[[:space:]]*\[mysqld\][[:space:]]*$' \
            /etc/mysql 2>/dev/null | head -n 1 || true
    )"
fi

if [[ -z "$SERVER_CONF" || ! -f "$SERVER_CONF" ]]; then
    echo "ERROR: Could not find an existing [mysqld] configuration file."
    echo "No changes were made."
    exit 1
fi

echo "[+] Editing existing server config:"
echo "    $SERVER_CONF"

cp -a "$SERVER_CONF" "$BACKUP_DIR/$(basename "$SERVER_CONF").before"

# ==========================================================
# HELPERS THAT PRESERVE FILE FORMAT
#
# set_mysqld_setting:
#   - Changes an existing active setting inside [mysqld].
#   - If absent, inserts one line immediately after [mysqld].
#   - Does not rename sections or rewrite unrelated comments.
#
# disable_mysqld_setting:
#   - Sets a boolean/number setting to the requested value.
#
# add_flag_setting:
#   - Handles valueless options such as skip-symbolic-links.
# ==========================================================

set_mysqld_setting() {
    local key="$1"
    local value="$2"

    python3 - "$SERVER_CONF" "$key" "$value" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
key = sys.argv[2]
value = sys.argv[3]

lines = path.read_text().splitlines(True)

section_start = None
section_end = len(lines)

for i, line in enumerate(lines):
    if re.match(r'^\s*\[mysqld\]\s*$', line, re.I):
        section_start = i
        for j in range(i + 1, len(lines)):
            if re.match(r'^\s*\[[^]]+\]\s*$', lines[j]):
                section_end = j
                break
        break

if section_start is None:
    raise SystemExit("No [mysqld] section")

pattern = re.compile(r'^(\s*)' + re.escape(key) + r'\s*=', re.I)
found = False

for i in range(section_start + 1, section_end):
    m = pattern.match(lines[i])
    if m and not lines[i].lstrip().startswith(('#',';')):
        indent = m.group(1)
        newline = '\n' if lines[i].endswith('\n') else ''
        lines[i] = f"{indent}{key} = {value}{newline}"
        found = True
        break

if not found:
    indent = "    "
    lines.insert(section_start + 1, f"{indent}{key} = {value}\n")

path.write_text(''.join(lines))
PY
}

add_flag_setting() {
    local key="$1"

    python3 - "$SERVER_CONF" "$key" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
key = sys.argv[2]

lines = path.read_text().splitlines(True)

section_start = None
section_end = len(lines)

for i, line in enumerate(lines):
    if re.match(r'^\s*\[mysqld\]\s*$', line, re.I):
        section_start = i
        for j in range(i + 1, len(lines)):
            if re.match(r'^\s*\[[^]]+\]\s*$', lines[j]):
                section_end = j
                break
        break

if section_start is None:
    raise SystemExit("No [mysqld] section")

active = re.compile(r'^\s*' + re.escape(key) + r'\s*(?:=.*)?$', re.I)

for i in range(section_start + 1, section_end):
    if active.match(lines[i].strip()) and not lines[i].lstrip().startswith(('#',';')):
        return_code = 0
        break
else:
    lines.insert(section_start + 1, f"    {key}\n")

path.write_text(''.join(lines))
PY
}

remove_skip_grant_tables() {
    python3 - "$SERVER_CONF" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text().splitlines(True)

# Pattern to match skip-grant-tables (with or without =)
pattern = re.compile(r'^[#;]*\s*skip-grant-tables\s*(?:=.*)?$', re.I)

removed = False
new_lines = []

for line in lines:
    if pattern.match(line.strip()):
        removed = True
        continue  # Skip this line
    new_lines.append(line)

if removed:
    path.write_text(''.join(new_lines))

sys.exit(0 if removed else 1)
PY
}

# ==========================================================
# REMOVE skip-grant-tables DIRECTIVE (CRITICAL)
# ==========================================================

echo
echo "[*] Checking for and removing skip-grant-tables directive..."

if remove_skip_grant_tables; then
    echo "[+] skip-grant-tables directive removed from configuration"
else
    echo "[+] skip-grant-tables directive not found (good)"
fi

# ==========================================================
# GENERAL SECURITY SETTINGS
# ==========================================================

echo
echo "[*] Applying general database security settings..."

set_mysqld_setting "user" "mysql"
set_mysqld_setting "bind-address" "127.0.0.1"
set_mysqld_setting "require_secure_transport" "ON"
set_mysqld_setting "local-infile" "0"
set_mysqld_setting "secure-file-priv" "/var/lib/mysql-files"

# Raw logging can expose sensitive query data.
if [[ "$DB_TYPE" == "mysql" ]]; then
    set_mysqld_setting "log-raw" "OFF"

    # MySQL 8 X Protocol listener should also stay on localhost.
    set_mysqld_setting "mysqlx-bind-address" "127.0.0.1"

    # Restrict modern MySQL to current TLS protocols.
    set_mysqld_setting "tls_version" "TLSv1.2,TLSv1.3"
fi

# Symlink syntax differs by server/version.
if [[ "$DB_TYPE" == "mysql" ]]; then
    add_flag_setting "skip-symbolic-links"
else
    set_mysqld_setting "symbolic-links" "0"
fi

# ==========================================================
# SAFE GENERIC CONNECTION / LOGGING SETTINGS
# ==========================================================

set_mysqld_setting "max_connections" "100"

# Error + slow-query logging are generally safe.
set_mysqld_setting "log_error" "/var/log/mysql/error.log"
set_mysqld_setting "slow_query_log" "1"
set_mysqld_setting "slow_query_log_file" "/var/log/mysql/slow-queries.log"
set_mysqld_setting "long_query_time" "2"

# Password lifetime is supported by MySQL, not uniformly by MariaDB.
if [[ "$DB_TYPE" == "mysql" ]]; then
    set_mysqld_setting "default_password_lifetime" "30"
fi

# ==========================================================
# VERSION-SPECIFIC SETTINGS
#
# Only add these if the running server actually reports support.
# ==========================================================

SQL_ACCESS=0

if [[ -n "$MYSQL_CLI" ]] &&
   "$MYSQL_CLI" --protocol=socket -uroot -NBe 'SELECT 1;' >/dev/null 2>&1; then
    SQL_ACCESS=1
fi

supports_variable() {
    local var="$1"

    if [[ "$SQL_ACCESS" -ne 1 ]]; then
        return 1
    fi

    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SHOW VARIABLES LIKE '$var';" 2>/dev/null |
        grep -qi "^$var"
}

if [[ "$DB_TYPE" == "mariadb" ]]; then
    if supports_variable "safe_user_create"; then
        set_mysqld_setting "safe-user-create" "1"
        echo "[+] safe-user-create = 1"
    else
        echo "[i] safe-user-create is not supported/reported by this MariaDB version."
    fi
fi

# ==========================================================
# SETTINGS WE INTENTIONALLY DO NOT FORCE
# ==========================================================

echo
echo "---- Scenario/version-specific settings NOT forced -------"
echo "[i] secure-auth=1 is not forced: removed/unsupported on modern MySQL."
echo "[i] skip-networking=1 is not forced: it disables TCP entirely."
echo "[i] port=8083 is not forced: custom DB ports are scenario-specific."
echo "[i] table_open_cache / innodb_buffer_pool_size / innodb_log_file_size"
echo "    are performance tuning values, not universal security settings."
echo "[i] legacy 'log=' is not forced because it is deprecated/unsupported."
echo "[i] bind-address=127.0.0.1 already restricts TCP access to localhost."

# ==========================================================
# SECURE FILES / DIRECTORIES
# ==========================================================

mkdir -p /var/lib/mysql-files
chown mysql:mysql /var/lib/mysql-files 2>/dev/null || true
chmod 750 /var/lib/mysql-files

find /etc/mysql -xdev -type d -exec chmod o-w {} + 2>/dev/null || true
find /etc/mysql -xdev -type f -exec chmod o-w {} + 2>/dev/null || true

chown root:root "$SERVER_CONF"
chmod 644 "$SERVER_CONF"

# Secure the database data directory without recursively changing
# individual database-file modes.
if [[ -d /var/lib/mysql ]]; then
    chown mysql:mysql /var/lib/mysql 2>/dev/null || true
    chmod 750 /var/lib/mysql 2>/dev/null || true
fi

# Debian/Ubuntu maintenance credentials may be stored here on
# older installations. Keep this file private if it exists.
if [[ -f /etc/mysql/debian.cnf ]]; then
    chown root:root /etc/mysql/debian.cnf 2>/dev/null || true
    chmod 600 /etc/mysql/debian.cnf 2>/dev/null || true
fi

# Secure MySQL/MariaDB log directory and existing log files.
if [[ -d /var/log/mysql ]]; then
    chown mysql:adm /var/log/mysql 2>/dev/null || chown mysql:mysql /var/log/mysql 2>/dev/null || true
    chmod 750 /var/log/mysql 2>/dev/null || true
    find /var/log/mysql -xdev -type f -exec chmod 640 {} + 2>/dev/null || true
fi

# ==========================================================
# ACL REVIEW + CLEANUP
# ==========================================================

echo
echo "[*] Checking /etc/mysql ACLs..."

if command -v getfacl >/dev/null 2>&1; then
    getfacl -R -p /etc/mysql > "$BACKUP_DIR/mysql-acls-before.txt" 2>/dev/null || true

    ACLS="$(
        getfacl -R -p /etc/mysql 2>/dev/null |
        grep -E '^(user|group):[^:]+' || true
    )"

    if [[ -n "$ACLS" ]]; then
        echo "[!] Extended ACLs found:"
        echo "$ACLS"

        if command -v setfacl >/dev/null 2>&1; then
            while IFS= read -r target; do
                [[ -e "$target" ]] || continue
                setfacl -b "$target" 2>/dev/null || true
            done < <(find /etc/mysql -xdev \( -type f -o -type d \) -print)

            echo "[+] Extended ACLs removed from /etc/mysql."
        fi
    else
        echo "[+] No extended named-user/group ACLs found."
    fi
fi

# ==========================================================
# APPARMOR + PACKAGE UPDATE CHECKS
# ==========================================================

echo
echo "[*] Checking MySQL/MariaDB AppArmor confinement..."

APPARMOR_PROFILE=""
for p in /etc/apparmor.d/usr.sbin.mysqld /etc/apparmor.d/usr.sbin.mariadbd; do
    if [[ -e "$p" ]]; then
        APPARMOR_PROFILE="$p"
        break
    fi
done

if [[ -n "$APPARMOR_PROFILE" ]] && command -v aa-enforce >/dev/null 2>&1; then
    aa-enforce "$APPARMOR_PROFILE" >/dev/null 2>&1 || true
    echo "[+] AppArmor profile set to enforce when supported:"
    echo "    $APPARMOR_PROFILE"
elif [[ -n "$APPARMOR_PROFILE" ]]; then
    echo "[i] AppArmor profile exists but aa-enforce is unavailable."
else
    echo "[i] No MySQL/MariaDB AppArmor profile found."
fi

echo
echo "[*] Checking whether database packages are held from updates..."

if command -v apt-mark >/dev/null 2>&1; then
    HELD_DB_PACKAGES="$(
        apt-mark showhold 2>/dev/null |
        grep -Ei '^(mysql|mariadb|percona)' || true
    )"

    if [[ -n "$HELD_DB_PACKAGES" ]]; then
        echo "[!] Database packages currently held:"
        echo "$HELD_DB_PACKAGES"
        echo "[!] Review before unholding; holds may be intentional."
    else
        echo "[+] No MySQL/MariaDB packages are held."
    fi
fi

# ==========================================================
# GENERAL ACCOUNT / UDF REVIEW
#
# We list these rather than blindly deleting legitimate accounts/functions.
# ==========================================================

if [[ "$SQL_ACCESS" -eq 1 ]]; then

    echo
    echo "=========================================================="
    echo "                  DATABASE USER REVIEW"
    echo "=========================================================="

    "$MYSQL_CLI" --protocol=socket -uroot -e \
        "SELECT User,Host,plugin FROM mysql.user ORDER BY User,Host;" \
        2>/dev/null || true

    echo
    echo "[*] Anonymous users:"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host FROM mysql.user WHERE User='';" \
        2>/dev/null || true

    echo
    echo "[*] Root accounts on non-local hosts:"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host FROM mysql.user
         WHERE User='root'
           AND Host NOT IN ('localhost','127.0.0.1','::1');" \
        2>/dev/null || true

    echo
    echo "[*] Accounts allowing connections from any host (%):"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host FROM mysql.user WHERE Host='%';" \
        2>/dev/null || true

    echo
    echo "[*] Accounts with empty authentication strings (review carefully):"
    "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SELECT User,Host,plugin
         FROM mysql.user
         WHERE (authentication_string='' OR authentication_string IS NULL);" \
        2>/dev/null || true

    echo
    echo "=========================================================="
    echo "                     UDF REVIEW"
    echo "=========================================================="

    if "$MYSQL_CLI" --protocol=socket -uroot -NBe \
        "SHOW TABLES FROM mysql LIKE 'func';" 2>/dev/null |
        grep -q func; then

        "$MYSQL_CLI" --protocol=socket -uroot -e \
            "SELECT name,ret,dl,type FROM mysql.func;" \
            2>/dev/null || true

        echo
        echo "[!] Review unexpected UDF libraries against the README."
        echo "[!] Remove only confirmed unauthorized functions."

    fi

fi

# ==========================================================
# REMOVE DEFAULT INSECURE DATABASE ARTIFACTS
#
# These are the standard mysql_secure_installation cleanup items
# that are broadly safe:
#   - anonymous DB users
#   - default test database and test_% grants
#
# Root accounts and application users are NOT deleted automatically.
# ==========================================================

if [[ "$SQL_ACCESS" -eq 1 ]]; then
    echo
    echo "[*] Removing anonymous database users and default test database..."

    "$MYSQL_CLI" --protocol=socket -uroot <<'SQL' >/dev/null 2>&1 || true
DELETE FROM mysql.user WHERE User='';
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db LIKE 'test\_%';
FLUSH PRIVILEGES;
SQL

    echo "[+] Anonymous users/test database cleanup attempted."
fi

# ==========================================================
# VALIDATE CONFIG
#
# --verbose --help causes the daemon to parse option files.
# If parsing fails, restore the backup before restart.
# ==========================================================

echo
echo "=========================================================="
echo "                VALIDATING CONFIGURATION"
echo "=========================================================="

VALIDATE_LOG="$BACKUP_DIR/validation.txt"

if ! "$DB_DAEMON" --verbose --help >/dev/null 2>"$VALIDATE_LOG"; then
    echo "[!] Config validation failed:"
    cat "$VALIDATE_LOG" || true
    restore_backup
fi

echo "[+] Configuration parse check passed."

# ==========================================================
# RESTART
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
# FINAL SUMMARY
# ==========================================================

echo
echo "=========================================================="
echo "                     FINAL SUMMARY"
echo "=========================================================="

echo
echo "---- Edited file -----------------------------------------"
echo "$SERVER_CONF"

echo
echo "---- Relevant settings -----------------------------------"

awk '
BEGIN { in_mysqld=0 }
/^[[:space:]]*\[mysqld\][[:space:]]*$/ { in_mysqld=1; print; next }
/^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
    if (in_mysqld) exit
}
in_mysqld &&
/^[[:space:]]*(user|bind-address|mysqlx-bind-address|require_secure_transport|tls_version|local-infile|skip-symbolic-links|symbolic-links|log-raw|safe-user-create|secure-file-priv|max_connections|default_password_lifetime|log_error|slow_query_log|slow_query_log_file|long_query_time)[[:space:]]*(=|$)/ {
    print
}
' "$SERVER_CONF"

echo
echo "---- Listening database sockets --------------------------"
ss -lntp 2>/dev/null | grep -E '(:3306|:33060)[[:space:]]' || \
    echo "No standard MySQL/MariaDB TCP listener displayed."

echo
echo "---- Config permissions ----------------------------------"
stat -c '%A %a %U:%G %n' "$SERVER_CONF" 2>/dev/null || true

echo
echo "=========================================================="
echo "[+] Hardening complete."
echo "[+] Database: $DB_TYPE"
echo "[+] Backup: $BACKUP_DIR/mysql"
echo
echo "The existing configuration format/comments were preserved."
echo "Only existing security values were changed or missing lines"
echo "were inserted into the existing [mysqld] section."
echo "=========================================================="
