#!/bin/bash
#
# mysql_hardening.sh - Install and harden MySQL server.
#
# Installs mysql-server if missing, backs up and replaces
# /etc/mysql/mysql.conf.d/mysqld.cnf with a hardened configuration,
# locks down its permissions, validates the config before restarting
# the service (restoring the backup automatically on failure), then
# removes anonymous accounts, the test database, and restricts root
# to local-only connections.
#
# By default MySQL only listens on 127.0.0.1 (loopback). To allow
# remote connections (see your project's README for whether this is
# actually required), re-run as:
#   sudo MYSQL_BIND_ADDRESS=0.0.0.0 bash mysql_hardening.sh
# Doing so also requires a firewall rule restricting port 3306 to
# trusted sources - this script adds one via ufw if ufw is present.

set -u

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED=$(tput setaf 1; tput bold)
    YELLOW=$(tput setaf 3; tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    YELLOW=""
    RESET=""
fi

if [[ $EUID -ne 0 ]]; then
    printf '%s\n' "${RED}ERROR: this script must be run as root - re-run with: sudo bash $0${RESET}" >&2
    exit 1
fi

MYSQL_BIND_ADDRESS="${MYSQL_BIND_ADDRESS:-127.0.0.1}"
CNF_PATH="/etc/mysql/mysql.conf.d/mysqld.cnf"
BACKUP="/var/backups/mysql-hardening-$(date +%Y%m%d-%H%M%S)"

echo "======================"
echo "Installing MySQL server"
apt-get update
apt-get install -y mysql-server mysql-client

echo "======================"
echo "Backing up current configuration to $BACKUP"
mkdir -p "$BACKUP"
if [ -f "$CNF_PATH" ]; then
    cp -a "$CNF_PATH" "$BACKUP/mysqld.cnf.bak"
fi

if [ "$MYSQL_BIND_ADDRESS" != "127.0.0.1" ]; then
    printf '%s\n' "${YELLOW}WARNING: binding MySQL to $MYSQL_BIND_ADDRESS - reachable beyond localhost.${RESET}"
    echo "A firewall rule restricting port 3306 to trusted sources is required; see below."
fi

echo "======================"
echo "Writing hardened configuration to $CNF_PATH"
mkdir -p /var/log/mysql
chown mysql:mysql /var/log/mysql

tee "$CNF_PATH" >/dev/null <<EOF
[mysqld]

##############
# BASIC SETTINGS
##############
user            = mysql
bind-address    = $MYSQL_BIND_ADDRESS
mysqlx-bind-address = $MYSQL_BIND_ADDRESS
datadir         = /var/lib/mysql
symbolic-links  = 0

##############
# FINE TUNING (secure and safe values for small to medium workloads)
##############
key_buffer_size         = 16M
max_allowed_packet      = 16M
thread_stack            = 256K
thread_cache_size       = 8
myisam-recover-options  = BACKUP
max_connections         = 100
table_open_cache        = 2000

##############
# SECURITY OPTIONS
##############
default_password_lifetime=30

# Disable remote root login (ensure root user only connects locally)
skip-name-resolve
skip-symbolic-links

# Disable local file loading (helps prevent SQL injection abuse)
local-infile = 0

# Enable secure password handling
#secure-auth = 1

# Require strong password policy (use in conjunction with validate_password plugin)
plugin-load-add = validate_password.so
validate_password.policy = STRONG
validate_password.length = 12

# Hide server version from clients
#show_compatibility_56 = OFF

# Explicitly disable old insecure TLS/SSL
tls_version = TLSv1.2,TLSv1.3

# Ensure SSL is used for connections (if applicable)
require_secure_transport = ON

# Disable performance schema if not needed
performance_schema = OFF

##############
# LOGGING
##############

# General error log
log_error = /var/log/mysql/error.log

# Slow query log
slow_query_log = 1
slow_query_log_file = /var/log/mysql/mysql-slow.log
long_query_time = 2
log-queries-not-using-indexes = 1

# General log (for debugging only — do not use in production)
# general_log_file = /var/log/mysql/query.log
# general_log = 1

##############
# BINARY LOGGING (Enable only if replication or point-in-time recovery is needed)
##############
# server-id = 1
# log_bin = /var/log/mysql/mysql-bin.log
# binlog_expire_logs_seconds = 2592000
max_binlog_size = 100M

##############
# INNODB SETTINGS (More secure and resilient)
##############
default_storage_engine = InnoDB
innodb_file_per_table = 1
innodb_flush_log_at_trx_commit = 2
innodb_buffer_pool_size = 128M
innodb_log_file_size = 64M
EOF

chown root:mysql "$CNF_PATH"
chmod 640 "$CNF_PATH"

restore_backup() {
    echo "Restoring previous configuration..."
    if [ -f "$BACKUP/mysqld.cnf.bak" ]; then
        cp -a "$BACKUP/mysqld.cnf.bak" "$CNF_PATH"
    else
        rm -f "$CNF_PATH"
    fi
}

echo "======================"
echo "Validating configuration"
if command -v mysqld >/dev/null 2>&1; then
    if ! mysqld --validate-config --user=mysql 2>&1 | tee "$BACKUP/mysqld-validate.log"; then
        printf '%s\n' "${RED}ERROR: MySQL configuration validation failed - see $BACKUP/mysqld-validate.log${RESET}" >&2
        restore_backup
        exit 1
    fi
    echo "Configuration syntax is valid."
else
    echo "mysqld binary not found on PATH - skipping pre-restart validation."
fi

echo "======================"
echo "Restarting MySQL"
if ! systemctl restart mysql 2>/dev/null && ! service mysql restart; then
    printf '%s\n' "${RED}ERROR: MySQL failed to restart with the new configuration.${RESET}" >&2
    restore_backup
    systemctl restart mysql 2>/dev/null || service mysql restart
    exit 1
fi

if ! systemctl is-active --quiet mysql 2>/dev/null; then
    printf '%s\n' "${RED}ERROR: MySQL is not active after restart.${RESET}" >&2
    restore_backup
    systemctl restart mysql 2>/dev/null || service mysql restart
    exit 1
fi

echo "MySQL restarted successfully."

echo "======================"
echo "Removing anonymous users, test database, and restricting root to local connections"
mysql <<'SQL' || echo "WARNING: could not run cleanup SQL - connect manually and review mysql.user/mysql.db."
DELETE FROM mysql.user WHERE User='';
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db LIKE 'test\_%';
FLUSH PRIVILEGES;
SQL

echo "======================"
echo "Securing the MySQL data directory"
if [ -d /var/lib/mysql ]; then
    chown -R mysql:mysql /var/lib/mysql
    chmod 750 /var/lib/mysql
fi

echo "======================"
echo "Securing /etc/mysql configuration tree"
if [ -d /etc/mysql ]; then
    chown -R root:root /etc/mysql
    find /etc/mysql -type d -exec chmod 755 {} +
    find /etc/mysql -type f -name '*.cnf' -exec chmod 644 {} +
fi
# mysqld.cnf holds nothing secret but stays 640/root:mysql as set above.
chown root:mysql "$CNF_PATH"
chmod 640 "$CNF_PATH"
# debian.cnf holds the debian-sys-maint account's PLAINTEXT password, used by
# package maintenance scripts (e.g. logrotate, apt post-install hooks) - it
# must not be group/world readable. This is a very commonly missed file.
if [ -f /etc/mysql/debian.cnf ]; then
    chown root:root /etc/mysql/debian.cnf
    chmod 600 /etc/mysql/debian.cnf
fi

echo "======================"
echo "Securing MySQL log files"
mkdir -p /var/log/mysql
chown -R mysql:adm /var/log/mysql
chmod 750 /var/log/mysql
find /var/log/mysql -type f -exec chmod 640 {} + 2>/dev/null

echo "======================"
echo "Ensuring MySQL packages are not held back from security updates"
if command -v apt-mark >/dev/null 2>&1; then
    apt-mark unhold mysql-server mysql-client mysql-common >/dev/null 2>&1 || true
    echo "Ensured mysql-server/mysql-client/mysql-common are not held from updates."
fi

echo "======================"
echo "Checking AppArmor confinement for mysqld"
if command -v aa-status >/dev/null 2>&1 && [ -e /etc/apparmor.d/usr.sbin.mysqld ]; then
    if command -v aa-enforce >/dev/null 2>&1; then
        aa-enforce /etc/apparmor.d/usr.sbin.mysqld >/dev/null 2>&1 || true
    fi
    if aa-status 2>/dev/null | grep -q 'usr.sbin.mysqld'; then
        aa-status 2>/dev/null | grep -A1 'usr.sbin.mysqld'
    else
        echo "mysqld AppArmor profile not currently loaded - it will apply after the next restart."
    fi
else
    echo "AppArmor or the mysqld profile is not present on this system - skipping."
fi

if [ "$MYSQL_BIND_ADDRESS" != "127.0.0.1" ] && command -v ufw >/dev/null 2>&1; then
    echo "======================"
    echo "Configuring firewall for remote MySQL access"
    ufw limit 3306/tcp >/dev/null
    echo "ufw: MySQL port 3306 allowed and rate-limited. Verify this is actually intended - restrict to specific source IPs with 'ufw allow from <ip> to any port 3306' if possible."
fi

echo "======================"
echo "Configuring fail2ban for MySQL authentication failures"
if ! command -v fail2ban-client >/dev/null 2>&1; then
    apt-get install -y fail2ban >/dev/null 2>&1 || true
fi
if command -v fail2ban-client >/dev/null 2>&1; then
    mkdir -p /etc/fail2ban/jail.d
    tee /etc/fail2ban/jail.d/mysqld-hardening.local >/dev/null <<'EOF'
[mysqld-auth]
enabled  = true
port     = 3306
logpath  = /var/log/mysql/error.log
backend  = auto
maxretry = 4
findtime = 600
bantime  = 3600
EOF
    chown root:root /etc/fail2ban/jail.d/mysqld-hardening.local
    chmod 600 /etc/fail2ban/jail.d/mysqld-hardening.local
    systemctl enable --now fail2ban >/dev/null 2>&1 || systemctl restart fail2ban 2>/dev/null || true
    echo "fail2ban: mysqld-auth jail enabled (maxretry=4, findtime=10m, bantime=1h)."
    echo "Note: this jail only helps once MySQL is reachable beyond localhost -"
    echo "with the default 127.0.0.1 bind address, remote brute-forcing isn't possible anyway."
else
    echo "fail2ban could not be installed automatically - install it manually for brute-force protection."
fi

echo "======================"
echo "Auditing MySQL accounts (informational - review any hits below)"
mysql -N -e "
    SELECT CONCAT('  ${YELLOW}Empty-password account: ', User, '@', Host, '${RESET}')
    FROM mysql.user
    WHERE (authentication_string = '' OR authentication_string IS NULL)
      AND plugin NOT IN ('auth_socket','unix_socket','caching_sha2_password_no_login');
" 2>/dev/null | sed '/^\s*$/d'
mysql -N -e "
    SELECT CONCAT('  ${YELLOW}Account allows connections from any host (%): ', User, '@', Host, '${RESET}')
    FROM mysql.user
    WHERE Host = '%';
" 2>/dev/null | sed '/^\s*$/d'

echo "======================"
echo "MySQL hardening complete."
echo "Bind address: $MYSQL_BIND_ADDRESS"
echo "Config: $CNF_PATH"
echo "Backup: $BACKUP"
echo "IMPORTANT: this script does not set a root password. If root currently"
echo "authenticates via the OS-level auth_socket/unix_socket plugin, that is"
echo "already stronger than a fixed password (no remote brute force possible)."
echo "Only switch it to password auth if something you use actually requires it."
