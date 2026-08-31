#!/usr/bin/env bash
#
# postgres_harden_debian.sh
#
# PostgreSQL hardening for Debian-family PostgreSQL packages.
# Designed for:
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#   - Linux Mint 21 "Vanessa"
#
# Supports packaged PostgreSQL clusters (for example 14/main, 16/main)
# without hard-coding a PostgreSQL major version.
#
# Defaults:
#   - localhost-only TCP listening
#   - SCRAM-SHA-256 password authentication
#   - peer authentication for the local postgres OS account
#   - TLS 1.2 minimum when SSL is already configured and enabled
#   - security-focused logging
#   - safe backups and rollback on restart failure
#
# Usage:
#   sudo ./postgres_harden_debian.sh
#   sudo ./postgres_harden_debian.sh --cluster 16/main
#
# IMPORTANT:
#   Review this script before using it on a production database.
#

set -Eeuo pipefail
umask 077

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

info() { echo "[+] $*"; }
warn() { echo "[!] $*"; }
fail() { echo "[-] ERROR: $*" >&2; exit 1; }

if [[ $EUID -ne 0 ]]; then
    fail "This script must be run as root or with sudo"
fi

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------

REQUESTED_CLUSTER=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --cluster)
            [[ $# -ge 2 ]] || fail "--cluster requires VERSION/NAME (example: 16/main)"
            REQUESTED_CLUSTER="$2"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage:
  sudo ./postgres_harden_debian.sh
  sudo ./postgres_harden_debian.sh --cluster VERSION/NAME

Examples:
  sudo ./postgres_harden_debian.sh
  sudo ./postgres_harden_debian.sh --cluster 14/main
  sudo ./postgres_harden_debian.sh --cluster 16/main
EOF
            exit 0
            ;;
        *)
            fail "Unknown argument: $1"
            ;;
    esac
done

section "POSTGRESQL SECURITY HARDENING"

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------

[[ -r /etc/os-release ]] || fail "Cannot identify operating system (/etc/os-release missing)"
# shellcheck disable=SC1091
. /etc/os-release

OS_ID="${ID:-unknown}"
OS_NAME="${PRETTY_NAME:-$OS_ID}"
OS_LIKE="${ID_LIKE:-}"

case "$OS_ID" in
    ubuntu|linuxmint|debian)
        ;;
    *)
        if [[ "$OS_LIKE" != *debian* && "$OS_LIKE" != *ubuntu* ]]; then
            fail "Unsupported OS: $OS_NAME. This script targets Debian/Ubuntu-family systems."
        fi
        ;;
esac

info "Operating system: $OS_NAME"

# ---------------------------------------------------------------------------
# PostgreSQL tooling / cluster detection
# ---------------------------------------------------------------------------

command -v psql >/dev/null 2>&1 || fail "psql not found. Install PostgreSQL first."
command -v pg_lsclusters >/dev/null 2>&1 || \
    fail "pg_lsclusters not found. Install the postgresql-common package."

POSTGRES_USER="postgres"
id "$POSTGRES_USER" >/dev/null 2>&1 || fail "postgres operating-system account not found"

mapfile -t CLUSTERS < <(pg_lsclusters -h 2>/dev/null | awk 'NF >= 6 {print $1 "/" $2}')

(( ${#CLUSTERS[@]} > 0 )) || fail "No PostgreSQL clusters were found"

if [[ -n "$REQUESTED_CLUSTER" ]]; then
    FOUND=0
    for c in "${CLUSTERS[@]}"; do
        if [[ "$c" == "$REQUESTED_CLUSTER" ]]; then
            FOUND=1
            break
        fi
    done
    (( FOUND == 1 )) || fail "Requested cluster '$REQUESTED_CLUSTER' was not found"
    TARGET_CLUSTER="$REQUESTED_CLUSTER"
else
    # Prefer the first online cluster. If none are online, use the first cluster.
    TARGET_CLUSTER=""
    while read -r ver name port status owner data log; do
        if [[ "$status" == "online" ]]; then
            TARGET_CLUSTER="$ver/$name"
            break
        fi
    done < <(pg_lsclusters -h 2>/dev/null)

    [[ -n "$TARGET_CLUSTER" ]] || TARGET_CLUSTER="${CLUSTERS[0]}"

    if (( ${#CLUSTERS[@]} > 1 )); then
        warn "Multiple PostgreSQL clusters detected: ${CLUSTERS[*]}"
        warn "Automatically selected: $TARGET_CLUSTER"
        warn "Use --cluster VERSION/NAME to choose a different cluster."
    fi
fi

PG_VERSION="${TARGET_CLUSTER%%/*}"
PG_CLUSTER="${TARGET_CLUSTER#*/}"

[[ "$PG_VERSION" =~ ^[0-9]+([.][0-9]+)?$ ]] || fail "Invalid detected PostgreSQL version: $PG_VERSION"
[[ -n "$PG_CLUSTER" ]] || fail "Invalid detected PostgreSQL cluster name"

PG_BIN="/usr/lib/postgresql/$PG_VERSION/bin"
[[ -x "$PG_BIN/postgres" ]] || fail "postgres server binary not found at $PG_BIN/postgres"

# Debian/Ubuntu package layout.
PG_CONFIG="/etc/postgresql/$PG_VERSION/$PG_CLUSTER/postgresql.conf"
PG_HBA="/etc/postgresql/$PG_VERSION/$PG_CLUSTER/pg_hba.conf"

# Read data directory from pg_lsclusters, not from the config directory.
PG_DATA="$(pg_lsclusters -h "$PG_VERSION" "$PG_CLUSTER" 2>/dev/null | awk 'NR==1 {print $6}')"

[[ -f "$PG_CONFIG" ]] || fail "Could not find PostgreSQL config: $PG_CONFIG"
[[ -f "$PG_HBA" ]] || fail "Could not find PostgreSQL HBA config: $PG_HBA"
[[ -n "$PG_DATA" && -d "$PG_DATA" ]] || fail "Could not determine PostgreSQL data directory"

info "PostgreSQL cluster: $PG_VERSION/$PG_CLUSTER"
info "PostgreSQL config:  $PG_CONFIG"
info "PostgreSQL HBA:     $PG_HBA"
info "PostgreSQL data:    $PG_DATA"

PG_MAJOR="${PG_VERSION%%.*}"

# ---------------------------------------------------------------------------
# Backup
# ---------------------------------------------------------------------------

BACKUP_DIR="/root/postgres-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

section "BACKING UP POSTGRESQL CONFIGURATION"

cp -a "$PG_CONFIG" "$BACKUP_DIR/postgresql.conf.backup"
cp -a "$PG_HBA" "$BACKUP_DIR/pg_hba.conf.backup"

# postgresql.auto.conf may contain ALTER SYSTEM settings.
if [[ -f "$PG_DATA/postgresql.auto.conf" ]]; then
    cp -a "$PG_DATA/postgresql.auto.conf" "$BACKUP_DIR/postgresql.auto.conf.backup"
fi

info "Backup saved to: $BACKUP_DIR"

rollback() {
    warn "Rolling back PostgreSQL configuration"
    cp -a "$BACKUP_DIR/postgresql.conf.backup" "$PG_CONFIG"
    cp -a "$BACKUP_DIR/pg_hba.conf.backup" "$PG_HBA"

    if [[ -f "$BACKUP_DIR/postgresql.auto.conf.backup" ]]; then
        cp -a "$BACKUP_DIR/postgresql.auto.conf.backup" "$PG_DATA/postgresql.auto.conf"
    fi

    if command -v pg_ctlcluster >/dev/null 2>&1; then
        pg_ctlcluster "$PG_VERSION" "$PG_CLUSTER" restart >/dev/null 2>&1 || true
    else
        systemctl restart postgresql >/dev/null 2>&1 || true
    fi
}

trap 'echo "[-] Script failed near line $LINENO" >&2' ERR

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Update a PostgreSQL parameter in a copied config file.
# This handles active and commented-out package defaults.
set_postgres_param() {
    local param="$1"
    local value="$2"
    local file="$3"

    if grep -Eq "^[[:space:]]*#?[[:space:]]*${param}[[:space:]]*=" "$file"; then
        sed -Ei \
            "s|^[[:space:]]*#?[[:space:]]*${param}[[:space:]]*=.*|${param} = ${value}|" \
            "$file"
    else
        printf '\n%s = %s\n' "$param" "$value" >> "$file"
    fi
}

cluster_is_online() {
    pg_lsclusters -h "$PG_VERSION" "$PG_CLUSTER" 2>/dev/null | awk 'NR==1 {exit ($4=="online" ? 0 : 1)}'
}

# ---------------------------------------------------------------------------
# postgresql.conf hardening
# ---------------------------------------------------------------------------

section "1. HARDENING postgresql.conf"

TEMP_CONFIG="$(mktemp)"
cp "$PG_CONFIG" "$TEMP_CONFIG"

info "Applying compatibility-safe security parameters"

# Network exposure: local machine only.
set_postgres_param "listen_addresses" "'localhost'" "$TEMP_CONFIG"

# Authentication.
set_postgres_param "password_encryption" "'scram-sha-256'" "$TEMP_CONFIG"

# Connection/session safety.
set_postgres_param "idle_in_transaction_session_timeout" "'5min'" "$TEMP_CONFIG"
set_postgres_param "statement_timeout" "0" "$TEMP_CONFIG"
set_postgres_param "lock_timeout" "'30s'" "$TEMP_CONFIG"

# TCP keepalive settings supported by PostgreSQL 14 and 16.
set_postgres_param "tcp_keepalives_idle" "60" "$TEMP_CONFIG"
set_postgres_param "tcp_keepalives_interval" "30" "$TEMP_CONFIG"
set_postgres_param "tcp_keepalives_count" "5" "$TEMP_CONFIG"

# Security/event logging.
set_postgres_param "logging_collector" "on" "$TEMP_CONFIG"
set_postgres_param "log_connections" "on" "$TEMP_CONFIG"
set_postgres_param "log_disconnections" "on" "$TEMP_CONFIG"
set_postgres_param "log_lock_waits" "on" "$TEMP_CONFIG"
set_postgres_param "log_min_error_statement" "'ERROR'" "$TEMP_CONFIG"
set_postgres_param "log_statement" "'ddl'" "$TEMP_CONFIG"
set_postgres_param "log_min_duration_statement" "1000" "$TEMP_CONFIG"
set_postgres_param "log_line_prefix" "'%m [%p] %q%u@%d '" "$TEMP_CONFIG"

# Debian/Ubuntu commonly already set log_directory/log_filename appropriately.
# Preserve package paths instead of forcing /var/log/postgresql into upstream
# configuration.

# TLS handling:
# Do not invent certificate paths. If SSL is enabled in the existing cluster,
# enforce TLS 1.2+ using a parameter supported by PostgreSQL 14 and 16.
SSL_ENABLED="unknown"
if cluster_is_online; then
    SSL_ENABLED="$(sudo -u "$POSTGRES_USER" \
        "$PG_BIN/psql" -X -d postgres -Atqc "SHOW ssl;" 2>/dev/null || echo unknown)"
else
    # Fall back to reading the current config.
    SSL_ENABLED="$(sed -nE \
        "s/^[[:space:]]*ssl[[:space:]]*=[[:space:]]*(on|off).*/\1/p" \
        "$PG_CONFIG" | tail -1)"
    [[ -n "$SSL_ENABLED" ]] || SSL_ENABLED="unknown"
fi

if [[ "$SSL_ENABLED" == "on" ]]; then
    set_postgres_param "ssl" "on" "$TEMP_CONFIG"
    set_postgres_param "ssl_min_protocol_version" "'TLSv1.2'" "$TEMP_CONFIG"
    info "SSL is enabled; minimum protocol set to TLSv1.2"
else
    warn "SSL is not currently confirmed as enabled."
    warn "Certificate/key paths will NOT be fabricated; SSL settings are left unchanged."
fi

# Intentionally do NOT force:
#   ssl_protocols               (not a PostgreSQL parameter)
#   extension_blacklist         (not a core PostgreSQL parameter)
#   shared_preload_libraries    (can prevent startup if a library is missing)
#   shared_buffers/work_mem/etc (performance tuning, not generic hardening)

# Install modified config while keeping Debian-style ownership.
ORIG_OWNER="$(stat -c '%U' "$PG_CONFIG")"
ORIG_GROUP="$(stat -c '%G' "$PG_CONFIG")"
ORIG_MODE="$(stat -c '%a' "$PG_CONFIG")"

install -o "$ORIG_OWNER" -g "$ORIG_GROUP" -m "$ORIG_MODE" \
    "$TEMP_CONFIG" "$PG_CONFIG"
rm -f "$TEMP_CONFIG"

info "postgresql.conf hardened"

# ---------------------------------------------------------------------------
# pg_hba.conf hardening
# ---------------------------------------------------------------------------

section "2. HARDENING pg_hba.conf"

info "Applying localhost-only authentication rules"

HBA_OWNER="$(stat -c '%U' "$PG_HBA")"
HBA_GROUP="$(stat -c '%G' "$PG_HBA")"
HBA_MODE="$(stat -c '%a' "$PG_HBA")"

TEMP_HBA="$(mktemp)"

cat > "$TEMP_HBA" <<'EOF'
# PostgreSQL Client Authentication Configuration
# Managed by postgres_harden_debian.sh
#
# TYPE  DATABASE        USER            ADDRESS                 METHOD

# Local PostgreSQL administrator:
# authenticate the postgres OS account using peer credentials.
local   all             postgres                                peer

# Other local Unix-socket users must authenticate with SCRAM.
local   all             all                                     scram-sha-256

# TCP localhost connections require SCRAM.
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             ::1/128                 scram-sha-256

# Explicitly reject non-local TCP clients.
host    all             all             0.0.0.0/0               reject
host    all             all             ::/0                    reject
EOF

install -o "$HBA_OWNER" -g "$HBA_GROUP" -m "$HBA_MODE" \
    "$TEMP_HBA" "$PG_HBA"
rm -f "$TEMP_HBA"

info "pg_hba.conf hardened"
info "Remote TCP connections are rejected by default"

# ---------------------------------------------------------------------------
# File permissions
# ---------------------------------------------------------------------------

section "3. CHECKING FILE PERMISSIONS"

# Do not recursively chmod every file in PGDATA. PostgreSQL manages several
# files/directories with specific permissions and symlinks/tablespaces may
# point outside PGDATA.

PGDATA_MODE="$(stat -c '%a' "$PG_DATA")"
PGDATA_OWNER="$(stat -c '%U' "$PG_DATA")"

if [[ "$PGDATA_OWNER" != "$POSTGRES_USER" ]]; then
    fail "Data directory owner is '$PGDATA_OWNER', expected '$POSTGRES_USER'"
fi

case "$PGDATA_MODE" in
    700|750)
        info "Data directory permissions are acceptable: $PGDATA_MODE"
        ;;
    *)
        warn "Data directory mode is $PGDATA_MODE; setting top-level directory to 700"
        chmod 700 "$PG_DATA"
        ;;
esac

# PostgreSQL configuration files on Debian/Ubuntu are normally root-owned and
# readable by the postgres group. Preserve package ownership/modes above rather
# than recursively changing /etc/postgresql.
info "Package-managed configuration ownership preserved"

# ---------------------------------------------------------------------------
# SQL hardening
# ---------------------------------------------------------------------------

section "4. DATABASE HARDENING VIA SQL"

if ! cluster_is_online; then
    warn "Cluster is not running; attempting to start $PG_VERSION/$PG_CLUSTER"
    if command -v pg_ctlcluster >/dev/null 2>&1; then
        pg_ctlcluster "$PG_VERSION" "$PG_CLUSTER" start
    else
        systemctl start postgresql
    fi
fi

cluster_is_online || fail "PostgreSQL cluster could not be started"

info "Applying SQL-level hardening"

sudo -u "$POSTGRES_USER" "$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
-- New/changed passwords will use SCRAM-SHA-256.
ALTER SYSTEM SET password_encryption = 'scram-sha-256';

-- Prevent PUBLIC from creating arbitrary objects in the public schema of the
-- postgres maintenance database. Keep USAGE intact to minimize compatibility
-- problems for existing applications.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

SELECT pg_reload_conf();
SQL

info "SQL hardening applied"

# ---------------------------------------------------------------------------
# Validate configuration
# ---------------------------------------------------------------------------

section "5. VALIDATING CONFIGURATION"

# PostgreSQL's server binary parses the chosen configuration here without
# starting a second server.
if ! sudo -u "$POSTGRES_USER" \
    "$PG_BIN/postgres" \
    -D "$PG_DATA" \
    -C data_directory \
    -c "config_file=$PG_CONFIG" >/dev/null 2>&1; then

    echo "[-] PostgreSQL configuration validation failed" >&2
    rollback
    exit 1
fi

info "postgresql.conf validation passed"

# PostgreSQL 10+ provides pg_hba_file_rules, which exposes parse errors.
HBA_ERRORS="$(
    sudo -u "$POSTGRES_USER" "$PG_BIN/psql" -X -d postgres -Atqc \
    "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;" \
    2>/dev/null || echo "unknown"
)"

if [[ "$HBA_ERRORS" =~ ^[0-9]+$ ]] && (( HBA_ERRORS > 0 )); then
    echo "[-] pg_hba.conf contains $HBA_ERRORS parsing error(s)" >&2
    sudo -u "$POSTGRES_USER" "$PG_BIN/psql" -X -d postgres -c \
        "SELECT line_number, error FROM pg_hba_file_rules WHERE error IS NOT NULL;" || true
    rollback
    exit 1
fi

info "pg_hba.conf validation passed"

# ---------------------------------------------------------------------------
# Restart selected cluster
# ---------------------------------------------------------------------------

section "6. RESTARTING POSTGRESQL"

if command -v pg_ctlcluster >/dev/null 2>&1; then
    if ! pg_ctlcluster "$PG_VERSION" "$PG_CLUSTER" restart; then
        echo "[-] PostgreSQL restart failed" >&2
        rollback
        exit 1
    fi
else
    if ! systemctl restart postgresql; then
        echo "[-] PostgreSQL restart failed" >&2
        rollback
        exit 1
    fi
fi

if ! cluster_is_online; then
    echo "[-] PostgreSQL did not return online after restart" >&2
    rollback
    exit 1
fi

info "PostgreSQL $PG_VERSION/$PG_CLUSTER restarted successfully"

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

section "7. VERIFICATION"

echo "Cluster:"
pg_lsclusters "$PG_VERSION" "$PG_CLUSTER"
echo

echo "Configuration:"
sudo -u "$POSTGRES_USER" "$PG_BIN/psql" -X -d postgres -P pager=off -c "
SELECT name, setting
FROM pg_settings
WHERE name IN (
    'listen_addresses',
    'ssl',
    'ssl_min_protocol_version',
    'password_encryption',
    'log_connections',
    'log_disconnections',
    'log_statement',
    'log_min_duration_statement',
    'idle_in_transaction_session_timeout',
    'lock_timeout'
)
ORDER BY name;
"

echo
echo "Authentication rules:"
grep -Ev '^[[:space:]]*(#|$)' "$PG_HBA"

echo
echo "Config files:"
ls -l "$PG_CONFIG" "$PG_HBA"

echo
echo "Listening sockets:"
ss -ltnp 2>/dev/null | grep -E '(:5432|postgres)' || \
    warn "No PostgreSQL TCP listener shown (Unix socket access may still be active)"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

section "SUMMARY"

info "PostgreSQL hardening complete"
echo
echo "Target cluster: $PG_VERSION/$PG_CLUSTER"
echo "Backup:         $BACKUP_DIR"
echo
echo "Applied:"
echo "  ✓ PostgreSQL cluster detected using Debian/Ubuntu tooling"
echo "  ✓ Localhost-only TCP listening"
echo "  ✓ SCRAM-SHA-256 password encryption/authentication"
echo "  ✓ peer authentication retained for local postgres administrator"
echo "  ✓ Non-local TCP connections explicitly rejected"
echo "  ✓ Security-focused connection/DDL/slow-query logging"
echo "  ✓ TLS 1.2 minimum when SSL was already enabled"
echo "  ✓ Package-managed config ownership preserved"
echo "  ✓ Configuration validated before final restart"
echo
echo "Not forced:"
echo "  • SSL certificate paths (must match your real certificate setup)"
echo "  • Performance settings such as shared_buffers/work_mem"
echo "  • shared_preload_libraries/extensions"
echo "  • Recursive chmod/chown of PostgreSQL's entire data tree"
echo
echo "Useful checks:"
echo "  sudo -u postgres $PG_BIN/psql -c 'SHOW config_file;'"
echo "  sudo -u postgres $PG_BIN/psql -c 'SHOW hba_file;'"
echo "  sudo -u postgres $PG_BIN/psql -c 'SHOW data_directory;'"
echo "  pg_lsclusters"
echo
echo "If an application connects using a database role, make sure that role has a"
echo "SCRAM password before relying on the new pg_hba.conf rules:"
echo "  sudo -u postgres $PG_BIN/psql"
echo "  \\password your_role"