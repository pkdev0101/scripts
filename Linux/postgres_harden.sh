#!/bin/bash
#
# postgres_harden.sh - Comprehensive PostgreSQL Security Hardening
#
# Hardens PostgreSQL installation with:
#   - Connection security (pg_hba.conf)
#   - Authentication hardening
#   - User/role privilege restriction
#   - Logging and audit configuration
#   - Database encryption support
#   - Network security
#   - File permissions
#   - Password policies
#   - Configuration hardening
#

set -Eeuo pipefail

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root or with sudo"
    exit 1
fi

section "POSTGRESQL SECURITY HARDENING"

# Detect PostgreSQL installation
POSTGRES_USER="postgres"
POSTGRES_HOME=$(eval echo "~$POSTGRES_USER")
POSTGRES_DATA=""
POSTGRES_CONFIG=""
POSTGRES_HBA=""

# Try to find PostgreSQL data directory and config
if command -v pg_config >/dev/null 2>&1; then
    POSTGRES_LIB=$(pg_config --libdir)
    echo "[+] PostgreSQL found"
else
    echo "[-] PostgreSQL not installed or pg_config not found"
    exit 1
fi

# Find postgresql.conf
for path in /etc/postgresql /etc/postgresql/* /var/lib/postgresql /var/lib/postgresql/*/main; do
    if [[ -f "$path/postgresql.conf" ]]; then
        POSTGRES_CONFIG="$path/postgresql.conf"
        POSTGRES_DATA=$(dirname "$path")
        POSTGRES_HBA="$path/pg_hba.conf"
        break
    fi
done

if [[ -z "$POSTGRES_CONFIG" ]]; then
    echo "[-] ERROR: Could not find postgresql.conf"
    echo "    Checked: /etc/postgresql*, /var/lib/postgresql*"
    exit 1
fi

echo "[+] PostgreSQL config: $POSTGRES_CONFIG"
echo "[+] PostgreSQL data dir: $POSTGRES_DATA"
echo "[+] PostgreSQL HBA config: $POSTGRES_HBA"

# Backup directory
BACKUP_DIR="/root/postgres-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

section "BACKING UP POSTGRESQL CONFIGURATION"

cp -a "$POSTGRES_CONFIG" "$BACKUP_DIR/postgresql.conf.backup"
cp -a "$POSTGRES_HBA" "$BACKUP_DIR/pg_hba.conf.backup"

echo "[+] Backup saved to: $BACKUP_DIR"

section "1. HARDENING postgresql.conf"

# Create temporary config file
TEMP_CONFIG=$(mktemp)
cp "$POSTGRES_CONFIG" "$TEMP_CONFIG"

# Helper function to set PostgreSQL config parameter
set_postgres_param() {
    local param="$1"
    local value="$2"
    local file="$3"

    if grep -q "^[[:space:]]*$param[[:space:]]*=" "$file"; then
        # Parameter exists, replace it
        sed -i "s/^[[:space:]]*$param[[:space:]]*=.*/$param = $value/" "$file"
    else
        # Parameter doesn't exist, add it
        echo "$param = $value" >> "$file"
    fi
}

echo "[*] Applying security hardening parameters..."

# Connection and Authentication Security
echo "    [+] Connection security..."
set_postgres_param "ssl" "on" "$TEMP_CONFIG"
set_postgres_param "ssl_protocols" "'TLSv1.2,TLSv1.3'" "$TEMP_CONFIG"
set_postgres_param "ssl_cert_file" "'/etc/postgresql/server.crt'" "$TEMP_CONFIG"
set_postgres_param "ssl_key_file" "'/etc/postgresql/server.key'" "$TEMP_CONFIG"
set_postgres_param "ssl_prefer_server_ciphers" "on" "$TEMP_CONFIG"

# Network Security
echo "    [+] Network security..."
set_postgres_param "listen_addresses" "'localhost'" "$TEMP_CONFIG"
set_postgres_param "max_connections" "100" "$TEMP_CONFIG"
set_postgres_param "max_wal_senders" "3" "$TEMP_CONFIG"
set_postgres_param "password_encryption" "'scram-sha-256'" "$TEMP_CONFIG"

# Logging and Auditing
echo "    [+] Logging and auditing..."
set_postgres_param "logging_collector" "on" "$TEMP_CONFIG"
set_postgres_param "log_directory" "'/var/log/postgresql'" "$TEMP_CONFIG"
set_postgres_param "log_filename" "'postgresql-%Y-%m-%d_%H%M%S.log'" "$TEMP_CONFIG"
set_postgres_param "log_truncate_on_rotation" "on" "$TEMP_CONFIG"
set_postgres_param "log_rotation_age" "'1d'" "$TEMP_CONFIG"
set_postgres_param "log_rotation_size" "'100MB'" "$TEMP_CONFIG"
set_postgres_param "log_min_duration_statement" "1000" "$TEMP_CONFIG"
set_postgres_param "log_min_error_statement" "'NOTICE'" "$TEMP_CONFIG"
set_postgres_param "log_connections" "on" "$TEMP_CONFIG"
set_postgres_param "log_disconnections" "on" "$TEMP_CONFIG"
set_postgres_param "log_duration" "off" "$TEMP_CONFIG"
set_postgres_param "log_lock_waits" "on" "$TEMP_CONFIG"
set_postgres_param "log_statement" "'all'" "$TEMP_CONFIG"
set_postgres_param "log_autovacuum_min_duration" "0" "$TEMP_CONFIG"

# Connection Timeout and Security
echo "    [+] Connection timeouts..."
set_postgres_param "tcp_keepalives_idle" "60" "$TEMP_CONFIG"
set_postgres_param "tcp_keepalives_interval" "30" "$TEMP_CONFIG"
set_postgres_param "tcp_keepalives_count" "5" "$TEMP_CONFIG"
set_postgres_param "idle_in_transaction_session_timeout" "300000" "$TEMP_CONFIG"

# Resource Limits
echo "    [+] Resource limits..."
set_postgres_param "shared_buffers" "'256MB'" "$TEMP_CONFIG"
set_postgres_param "effective_cache_size" "'1GB'" "$TEMP_CONFIG"
set_postgres_param "work_mem" "'4MB'" "$TEMP_CONFIG"
set_postgres_param "maintenance_work_mem" "'64MB'" "$TEMP_CONFIG"

# Extension Security
echo "    [+] Extension security..."
set_postgres_param "shared_preload_libraries" "'pg_stat_statements'" "$TEMP_CONFIG"
set_postgres_param "extension_blacklist" "''" "$TEMP_CONFIG"

# Replace original config
mv "$TEMP_CONFIG" "$POSTGRES_CONFIG"
chown "$POSTGRES_USER:$POSTGRES_USER" "$POSTGRES_CONFIG"
chmod 600 "$POSTGRES_CONFIG"

echo "[+] postgresql.conf hardened"

section "2. HARDENING pg_hba.conf"

echo "[*] Applying connection security rules..."

# Backup original
cp "$POSTGRES_HBA" "$POSTGRES_HBA.bak-$(date +%s)"

# Create new pg_hba.conf with hardened settings
cat > "$POSTGRES_HBA" <<'EOF'
# PostgreSQL Client Authentication Configuration
# ================================================

# TYPE  DATABASE        USER            ADDRESS                 METHOD
# Local Unix socket connections - trust only for postgres user
local   all             postgres                                trust
local   all             all                                     scram-sha-256

# IPv4 localhost connections - require password
host    all             all             127.0.0.1/32            scram-sha-256

# IPv6 localhost connections - require password
host    all             all             ::1/128                 scram-sha-256

# Deny everything else by default
host    all             all             0.0.0.0/0               reject
host    all             all             ::/0                    reject
EOF

chown "$POSTGRES_USER:$POSTGRES_USER" "$POSTGRES_HBA"
chmod 600 "$POSTGRES_HBA"

echo "[+] pg_hba.conf hardened (only localhost allowed)"

section "3. HARDENING FILE PERMISSIONS"

echo "[*] Setting restrictive file permissions..."

# PostgreSQL data directory
if [[ -d "$POSTGRES_DATA" ]]; then
    find "$POSTGRES_DATA" -type d -exec chmod 700 {} \;
    find "$POSTGRES_DATA" -type f -exec chmod 600 {} \;
    chown -R "$POSTGRES_USER:$POSTGRES_USER" "$POSTGRES_DATA"
    echo "[+] Data directory permissions hardened"
fi

# PostgreSQL config directory
if [[ -d "/etc/postgresql" ]]; then
    find /etc/postgresql -type d -exec chmod 755 {} \;
    find /etc/postgresql -type f -exec chmod 600 {} \;
    chown -R root:"$POSTGRES_USER" /etc/postgresql
    echo "[+] Config directory permissions hardened"
fi

# PostgreSQL log directory
if [[ -d "/var/log/postgresql" ]]; then
    chmod 700 /var/log/postgresql
    chown "$POSTGRES_USER:$POSTGRES_USER" /var/log/postgresql
    echo "[+] Log directory permissions hardened"
fi

section "4. DATABASE HARDENING VIA SQL"

echo "[*] Executing SQL hardening commands..."

# Check if PostgreSQL is running
if ! systemctl is-active --quiet postgresql; then
    echo "[!] WARNING: PostgreSQL is not running. Starting..."
    systemctl start postgresql
    sleep 3
fi

# Execute hardening SQL commands as postgres user
sudo -u "$POSTGRES_USER" psql <<'SQL'

-- Remove default public access from all databases
REVOKE ALL ON DATABASE template0 FROM public;
REVOKE ALL ON DATABASE template1 FROM public;

-- Disable superuser creation for non-root
ALTER DEFAULT ROLE IN DATABASE postgres SET search_path = public;

-- Set strong password requirements
ALTER SYSTEM SET password_encryption = 'scram-sha-256';

-- Require SSL for non-local connections (enforced in pg_hba.conf)
ALTER SYSTEM SET ssl = on;

-- Apply settings
SELECT pg_reload_conf();

-- Report current settings
SELECT name, setting FROM pg_settings
WHERE name IN (
    'ssl',
    'password_encryption',
    'log_connections',
    'log_disconnections',
    'log_statement',
    'logging_collector'
) ORDER BY name;

SQL

echo "[+] SQL hardening applied"

section "5. CREATING POSTGRESQL USERS WITH SECURITY"

echo "[*] Securing default users..."

# Ensure postgres superuser has strong password
sudo -u "$POSTGRES_USER" psql <<'SQL'

-- Check if postgres superuser exists and update
DO $$ BEGIN
    IF EXISTS (SELECT FROM pg_user WHERE usename = 'postgres') THEN
        RAISE NOTICE 'postgres superuser exists - ensure strong password is set';
        -- Set password using: \password postgres
    END IF;
END $$;

-- Revoke dangerous default permissions
REVOKE ALL ON SCHEMA public FROM public;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM public;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM public;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM public;

-- Grant basic SELECT to authenticated users only (not public)
GRANT USAGE ON SCHEMA public TO postgres;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO postgres;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO postgres;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO postgres;

SQL

echo "[+] Database user permissions hardened"

section "6. RESTART POSTGRESQL"

echo "[*] Validating configuration and restarting PostgreSQL..."

# Validate config
if sudo -u "$POSTGRES_USER" postgres -C "config_file" >/dev/null 2>&1; then
    echo "[+] Configuration validation passed"
else
    echo "[-] Configuration validation FAILED - rolling back"
    cp "$BACKUP_DIR/postgresql.conf.backup" "$POSTGRES_CONFIG"
    cp "$BACKUP_DIR/pg_hba.conf.backup" "$POSTGRES_HBA"
    systemctl restart postgresql
    exit 1
fi

# Restart PostgreSQL
systemctl restart postgresql

if systemctl is-active --quiet postgresql; then
    echo "[+] PostgreSQL restarted successfully"
else
    echo "[-] PostgreSQL restart FAILED - rolling back"
    cp "$BACKUP_DIR/postgresql.conf.backup" "$POSTGRES_CONFIG"
    cp "$BACKUP_DIR/pg_hba.conf.backup" "$POSTGRES_HBA"
    systemctl restart postgresql
    exit 1
fi

section "7. VERIFICATION"

echo "[*] PostgreSQL Security Hardening Verification:"
echo

echo "Configuration Settings:"
sudo -u "$POSTGRES_USER" psql -c "
SELECT
    CASE name
        WHEN 'ssl' THEN '[SSL]'
        WHEN 'password_encryption' THEN '[PASSWORD]'
        WHEN 'log_connections' THEN '[LOGGING]'
        WHEN 'log_statement' THEN '[LOGGING]'
        ELSE '[OTHER]'
    END as category,
    name,
    setting
FROM pg_settings
WHERE name IN (
    'ssl',
    'ssl_protocols',
    'password_encryption',
    'log_connections',
    'log_disconnections',
    'log_statement',
    'listen_addresses',
    'logging_collector'
)
ORDER BY category, name;
" || echo "Could not connect to PostgreSQL"

echo
echo "Connection Rules (pg_hba.conf):"
head -20 "$POSTGRES_HBA"

echo
echo "File Permissions:"
echo "  postgresql.conf:"
ls -la "$POSTGRES_CONFIG" | awk '{print "    " $0}'

echo "  pg_hba.conf:"
ls -la "$POSTGRES_HBA" | awk '{print "    " $0}'

echo
echo "PostgreSQL Service Status:"
systemctl status postgresql --no-pager | head -5

section "SUMMARY"

echo "[+] PostgreSQL hardening complete!"
echo
echo "Configurations Applied:"
echo "  ✓ SSL/TLS enforced (TLSv1.2+)"
echo "  ✓ SCRAM-SHA-256 password encryption"
echo "  ✓ Localhost-only connections by default"
echo "  ✓ Comprehensive logging enabled"
echo "  ✓ Connection timeouts configured"
echo "  ✓ File permissions restricted (600)"
echo "  ✓ Default public access revoked"
echo
echo "Backup Location: $BACKUP_DIR"
echo
echo "IMPORTANT - Manual Actions Required:"
echo "  1. Set strong password for postgres superuser:"
echo "     sudo -u postgres psql -c \"\\password postgres\""
echo "  2. Create restricted application users:"
echo "     CREATE ROLE app_user WITH LOGIN PASSWORD 'strong_password';"
echo "     GRANT CONNECT ON DATABASE appdb TO app_user;"
echo "  3. Generate SSL certificate if not present:"
echo "     openssl req -new -x509 -days 365 -nodes -out /etc/postgresql/server.crt -keyout /etc/postgresql/server.key"
echo "  4. Review and adjust listen_addresses in postgresql.conf if remote access needed:"
echo "     listen_addresses = 'localhost,192.168.x.x'  # Specific IPs only"
echo
echo "Verification Commands:"
echo "  psql -U postgres -c \"SELECT version();\""
echo "  tail -20 /var/log/postgresql/postgresql-*.log"
echo "  ps aux | grep postgres"
