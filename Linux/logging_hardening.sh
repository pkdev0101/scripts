#!/usr/bin/env bash
#
# logging_harden_debian_ubuntu_mint.sh
#
# Logging and audit hardening for:
#   - Debian 12 (Bookworm)
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#   - Linux Mint 21.x
#   - Linux Mint 22.x
#
# Focus:
#   - auditd installation and persistent audit rules
#   - auditd log retention / disk-full behavior
#   - rsyslog security logging
#   - persistent systemd journal
#   - safe log permissions
#   - logrotate for the custom security log
#   - configuration validation and helper commands
#
# Usage:
#   sudo ./logging_harden_debian_ubuntu_mint.sh
#

set -Eeuo pipefail
umask 077

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

info()    { echo "[*] $*"; }
success() { echo "[+] $*"; }
warn()    { echo "[!] $*"; }
error()   { echo "[-] $*" >&2; }

die() {
    error "$*"
    exit 1
}

[[ $EUID -eq 0 ]] || die "Run this script as root or with sudo."

# ------------------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------------------

AUDIT_RULES_FILE="/etc/audit/rules.d/99-security-hardening.rules"
AUDITD_CONF="/etc/audit/auditd.conf"
RSYSLOG_CONF="/etc/rsyslog.d/50-security-hardening.conf"
JOURNAL_CONF="/etc/systemd/journald.conf.d/99-security-hardening.conf"
LOGROTATE_CONF="/etc/logrotate.d/security-hardening"
SECURITY_LOG="/var/log/security.log"

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/logging-hardening-backup-${STAMP}"

mkdir -p "$BACKUP_DIR"

backup_file() {
    local file="$1"
    local safe

    [[ -e "$file" || -L "$file" ]] || return 0

    safe="${file#/}"
    safe="${safe//\//__}"
    cp -a -- "$file" "$BACKUP_DIR/$safe"
}

set_config_value() {
    # Update a simple key=value configuration file while preserving comments
    # and avoiding duplicate active entries.
    local file="$1"
    local key="$2"
    local value="$3"
    local tmp

    tmp="$(mktemp)"

    awk -v key="$key" -v value="$value" '
        BEGIN { done = 0 }

        {
            line = $0

            # Match active or commented "key = value" entries.
            if (line ~ "^[[:space:]#]*" key "[[:space:]]*=") {
                if (!done) {
                    print key " = " value
                    done = 1
                }
                next
            }

            print line
        }

        END {
            if (!done)
                print key " = " value
        }
    ' "$file" > "$tmp"

    install -m 0640 -o root -g root "$tmp" "$file"
    rm -f "$tmp"
}

section "LOGGING & AUDIT HARDENING"

# ==============================================================================
# 1. OS DETECTION
# ==============================================================================

section "1. DETECTING OPERATING SYSTEM"

[[ -r /etc/os-release ]] || die "/etc/os-release is missing."

# shellcheck disable=SC1091
. /etc/os-release

success "Detected OS: ${PRETTY_NAME:-unknown}"

SUPPORTED=0

case "${ID:-}" in
    debian)
        [[ "${VERSION_ID:-}" == "12" ]] && SUPPORTED=1
        ;;
    ubuntu)
        case "${VERSION_ID:-}" in
            22.04|24.04)
                SUPPORTED=1
                ;;
        esac
        ;;
    linuxmint)
        case "${VERSION_ID:-}" in
            21|21.*|22|22.*)
                SUPPORTED=1
                ;;
        esac
        ;;
esac

if [[ "$SUPPORTED" -ne 1 ]]; then
    die "Supported targets are Debian 12, Ubuntu 22.04/24.04 and Linux Mint 21.x/22.x."
fi

ARCH="$(uname -m)"
success "Architecture: $ARCH"

# ==============================================================================
# 2. INSTALL REQUIRED PACKAGES
# ==============================================================================

section "2. INSTALLING LOGGING COMPONENTS"

export DEBIAN_FRONTEND=noninteractive

apt-get update -qq

PACKAGES=(auditd rsyslog logrotate)

# audispd-plugins is available on both Ubuntu 22.04 and 24.04. It is optional
# for this local hardening profile, but useful if remote audit forwarding is
# added later.
if apt-cache show audispd-plugins >/dev/null 2>&1; then
    PACKAGES+=(audispd-plugins)
fi

apt-get install -y --no-install-recommends "${PACKAGES[@]}"

success "Required packages installed"

# Debian normally runs rsyslog as root; Ubuntu commonly uses syslog.
LOG_OWNER=root
if [[ "$ID" != debian ]] && getent passwd syslog >/dev/null; then
    LOG_OWNER=syslog
fi
getent group adm >/dev/null || die "Required adm group missing."


# ==============================================================================
# 3. BACKUP CURRENT CONFIGURATION
# ==============================================================================

section "3. BACKING UP CURRENT CONFIGURATION"

backup_file "$AUDIT_RULES_FILE"
backup_file "$AUDITD_CONF"
backup_file "$RSYSLOG_CONF"
backup_file "$JOURNAL_CONF"
backup_file "$LOGROTATE_CONF"

success "Configuration backup directory: $BACKUP_DIR"

# ==============================================================================
# 4. HARDEN AUDITD CONFIGURATION
# ==============================================================================

section "4. HARDENING AUDITD"

[[ -f "$AUDITD_CONF" ]] || die "$AUDITD_CONF not found after installing auditd."

# Keep auditd responsible for rotating audit.log. This avoids racing auditd
# with a separate logrotate rule.
set_config_value "$AUDITD_CONF" "log_file" "/var/log/audit/audit.log"
set_config_value "$AUDITD_CONF" "log_format" "RAW"
set_config_value "$AUDITD_CONF" "write_logs" "yes"
set_config_value "$AUDITD_CONF" "flush" "INCREMENTAL_ASYNC"
set_config_value "$AUDITD_CONF" "freq" "50"
set_config_value "$AUDITD_CONF" "max_log_file" "25"
set_config_value "$AUDITD_CONF" "num_logs" "20"
set_config_value "$AUDITD_CONF" "max_log_file_action" "ROTATE"
set_config_value "$AUDITD_CONF" "space_left" "25%"
set_config_value "$AUDITD_CONF" "space_left_action" "SYSLOG"
set_config_value "$AUDITD_CONF" "admin_space_left" "10%"
set_config_value "$AUDITD_CONF" "admin_space_left_action" "SUSPEND"
set_config_value "$AUDITD_CONF" "disk_full_action" "SUSPEND"
set_config_value "$AUDITD_CONF" "disk_error_action" "SYSLOG"
set_config_value "$AUDITD_CONF" "name_format" "HOSTNAME"

mkdir -p /var/log/audit
chown root:root /var/log/audit
chmod 0700 /var/log/audit

if [[ -f /var/log/audit/audit.log ]]; then
    chown root:root /var/log/audit/audit.log
    chmod 0600 /var/log/audit/audit.log
fi

success "auditd retention and disk-safety settings configured"

# ==============================================================================
# 5. CREATE AUDIT RULES
# ==============================================================================

section "5. CONFIGURING AUDIT RULES"

TMP_RULES="$(mktemp)"
trap 'rm -f "$TMP_RULES"' EXIT

cat > "$TMP_RULES" <<'RULES'
# Security hardening rules for Debian / Ubuntu / Linux Mint.
# Managed by logging_harden_debian_ubuntu_mint.sh

# Kernel audit backlog.
-b 8192

# Report audit subsystem failures to the kernel log.
-f 1

# Identity and authentication database changes.
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity

# Sudo configuration.
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Audit configuration and tooling.
-w /etc/audit/ -p wa -k audit_config
-w /usr/sbin/auditctl -p x -k audit_tools
-w /usr/sbin/auditd -p x -k audit_tools
-w /usr/sbin/augenrules -p x -k audit_tools

# SSH server configuration.
-w /etc/ssh/sshd_config -p wa -k sshd_config

# Network identity/configuration commonly present on Ubuntu/Mint.
-w /etc/hosts -p wa -k network_config
-w /etc/hostname -p wa -k network_config
-w /etc/netplan/ -p wa -k network_config

# Login/session databases used on Ubuntu/Mint.
-w /var/log/lastlog -p wa -k logins
-w /var/log/wtmp -p wa -k logins
-w /var/log/btmp -p wa -k logins

# Time changes.
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change

# Hostname/domain changes.
-a always,exit -F arch=b64 -S sethostname,setdomainname -k network_config

# File deletion/rename by normal login users.
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Permission and ownership changes by normal login users.
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=4294967295 -k perm_mod

# Commands executed as effective UID 0 by an authenticated user.
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privileged_exec
RULES

# Add rules only for paths that actually exist on the machine. Audit watch rules
# can fail to load when a watched path does not exist.
append_watch_if_exists() {
    local path="$1"
    local perms="$2"
    local key="$3"

    if [[ -e "$path" ]]; then
        printf -- '-w %s -p %s -k %s\n' "$path" "$perms" "$key" >> "$TMP_RULES"
    fi
}

# Remove static watch rules for paths absent on this installation.
FILTERED_RULES="$(mktemp)"
while IFS= read -r line; do
    if [[ "$line" == '-w '* ]]; then
        read -r flag path rest <<< "$line"
        if [[ ! -e "$path" ]]; then
            info "Skipping missing audit path: $path"
            continue
        fi
    fi
    printf '%s\n' "$line" >> "$FILTERED_RULES"
done < "$TMP_RULES"
cat "$FILTERED_RULES" > "$TMP_RULES"
rm -f "$FILTERED_RULES"

append_watch_if_exists /etc/network/interfaces wa network_config
append_watch_if_exists /etc/network/interfaces.d wa network_config
append_watch_if_exists /etc/ssh/sshd_config.d wa sshd_config
append_watch_if_exists /etc/NetworkManager wa network_config
append_watch_if_exists /etc/systemd/network wa network_config
append_watch_if_exists /etc/apparmor.d wa mandatory_access_control
append_watch_if_exists /etc/pam.d wa pam_config
append_watch_if_exists /etc/security wa pam_config

# 32-bit syscall rules are useful on x86_64 systems that can execute 32-bit
# binaries. Do not blindly add them on architectures where they may be invalid.
if [[ "$ARCH" == "x86_64" ]]; then
    cat >> "$TMP_RULES" <<'RULES32'

# 32-bit compatibility syscall auditing on x86_64.
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=b32 -S sethostname,setdomainname -k network_config
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b32 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k privileged_exec
RULES32
fi

# Deliberately do not add "-e 2". Making the audit rules immutable is useful in
# some compliance environments, but it also prevents this script (or an admin)
# from changing rules again until reboot.

install -m 0640 -o root -g root "$TMP_RULES" "$AUDIT_RULES_FILE"

success "Audit rules written to: $AUDIT_RULES_FILE"

# ==============================================================================
# 6. ENABLE / LOAD AUDITD
# ==============================================================================

section "6. ENABLING AND LOADING AUDITD"

systemctl enable auditd >/dev/null

# auditd has special service-control behavior on Debian/Ubuntu. Starting through
# systemd is supported; rule loading is handled with augenrules.
systemctl start auditd
# Ask auditd to reread auditd.conf without stopping the service.
auditctl --signal reload

AUDIT_ENABLED_STATE="$(
    auditctl -s 2>/dev/null |
    awk '$1 == "enabled" { print $2; exit }'
)"

if [[ "$AUDIT_ENABLED_STATE" == "2" ]]; then
    warn "The kernel audit configuration is already immutable (enabled=2)."
    warn "New persistent rules were saved but cannot be loaded until the next reboot."
else
    if augenrules --check >/dev/null 2>&1; then
        success "Compiled audit rules are up to date"
    else
        warn "augenrules --check reported that compiled rules need updating; loading them now."
    fi

    if augenrules --load; then
        success "Audit rules loaded"
    else
        error "Failed to load audit rules."
        error "Review: $AUDIT_RULES_FILE"
        exit 1
    fi
fi

systemctl is-active --quiet auditd || die "auditd is not running."

success "auditd is active"

# ==============================================================================
# 7. HARDEN RSYSLOG
# ==============================================================================

section "7. HARDENING RSYSLOG"

cat > "$RSYSLOG_CONF" <<'RSYSLOG'
# Security logging for Debian / Ubuntu / Linux Mint.
# Managed by logging_harden_debian_ubuntu_mint.sh

# Create a dedicated security event stream.
auth,authpriv.*                         /var/log/security.log
kern.warning;daemon.warning            /var/log/security.log
*.crit                                 /var/log/security.log
RSYSLOG

chmod 0644 "$RSYSLOG_CONF"
chown root:root "$RSYSLOG_CONF"

# Ubuntu/Mint use auth.log, kern.log and syslog; they do not normally use the
# RHEL-family /var/log/secure path from the original script.
touch "$SECURITY_LOG"
chown "$LOG_OWNER:adm" "$SECURITY_LOG"
chmod 0640 "$SECURITY_LOG"

# Validate rsyslog before restart.
if rsyslogd -N1 >/dev/null 2>&1; then
    success "rsyslog configuration validation passed"
else
    rsyslogd -N1 || true
    die "rsyslog configuration validation failed."
fi

systemctl enable rsyslog >/dev/null
systemctl restart rsyslog
systemctl is-active --quiet rsyslog || die "rsyslog failed to start."

success "rsyslog security logging enabled"

# ==============================================================================
# 8. HARDEN SYSTEMD JOURNAL
# ==============================================================================

section "8. HARDENING SYSTEMD JOURNAL"

mkdir -p /etc/systemd/journald.conf.d
mkdir -p /var/log/journal

# Keep the systemd-journal directory permissions compatible with systemd.
# Do not chmod /var/log/journal to 0600; directories need execute permission.
chown root:systemd-journal /var/log/journal 2>/dev/null || chown root:root /var/log/journal
chmod 2755 /var/log/journal

cat > "$JOURNAL_CONF" <<'JOURNAL'
[Journal]
Storage=persistent
Compress=yes
Seal=yes
SystemMaxUse=1G
SystemKeepFree=500M
SystemMaxFileSize=128M
MaxRetentionSec=30day
SyncIntervalSec=1min
RateLimitIntervalSec=30s
RateLimitBurst=5000
ForwardToSyslog=yes
JOURNAL

chmod 0644 "$JOURNAL_CONF"
chown root:root "$JOURNAL_CONF"

# systemd-analyze cat-config also confirms that the drop-in can be parsed into
# the effective journal configuration.
if systemd-analyze cat-config systemd/journald.conf >/dev/null 2>&1; then
    success "journald configuration readable"
else
    warn "Could not validate journald configuration with systemd-analyze."
fi

systemctl restart systemd-journald
systemctl is-active --quiet systemd-journald || die "systemd-journald failed to restart."

success "Persistent journal hardening enabled"

# ==============================================================================
# 9. LOG FILE PERMISSIONS
# ==============================================================================

section "9. HARDENING LOG FILE PERMISSIONS"

# Preserve Ubuntu/Mint's normal adm-group read access where applicable.
for file in \
    /var/log/auth.log \
    /var/log/syslog \
    /var/log/kern.log \
    /var/log/security.log
do
    if [[ -f "$file" ]]; then
        chown "$LOG_OWNER:adm" "$file"
        chmod 0640 "$file"
        success "Restricted: $file"
    fi
done

if [[ -d /var/log/audit ]]; then
    chown root:root /var/log/audit
    chmod 0700 /var/log/audit
    find /var/log/audit -maxdepth 1 -type f -exec chown root:root {} + 2>/dev/null || true
    find /var/log/audit -maxdepth 1 -type f -exec chmod 0600 {} + 2>/dev/null || true
fi

# Protect common rotated log files without recursively changing unrelated logs.
for pattern in \
    /var/log/auth.log.* \
    /var/log/syslog.* \
    /var/log/kern.log.* \
    /var/log/security.log.*
do
    for file in $pattern; do
        [[ -f "$file" ]] || continue
        chmod 0640 "$file" 2>/dev/null || true
    done
done

success "Log permissions hardened"

# ==============================================================================
# 10. LOGROTATE FOR CUSTOM SECURITY LOG
# ==============================================================================

section "10. CONFIGURING LOG ROTATION"

cat > "$LOGROTATE_CONF" <<LOGROTATE
/var/log/security.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    su root adm
    create 0640 ${LOG_OWNER} adm
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate >/dev/null 2>&1 || systemctl kill -s HUP rsyslog >/dev/null 2>&1 || true
    endscript
}
LOGROTATE

chmod 0644 "$LOGROTATE_CONF"
chown root:root "$LOGROTATE_CONF"

if logrotate -d "$LOGROTATE_CONF" >/dev/null 2>&1; then
    success "logrotate configuration validation passed"
else
    logrotate -d "$LOGROTATE_CONF" || true
    die "logrotate configuration validation failed."
fi

# audit.log is intentionally NOT placed in logrotate. auditd rotates its own log
# using max_log_file, num_logs, and max_log_file_action.

# ==============================================================================
# 11. MONITORING HELPERS
# ==============================================================================

section "11. CREATING LOGGING/AUDIT HELPERS"

cat > /usr/local/bin/audit-auth <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== Recent authentication messages ==="
if [[ -r /var/log/auth.log ]]; then
    tail -100 /var/log/auth.log
else
    journalctl -n 100 --no-pager -t sudo -t sshd 2>/dev/null || true
fi
HELPER

cat > /usr/local/bin/audit-priv <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== Recent privileged command audit events ==="
ausearch -k privileged_exec -ts recent 2>/dev/null | tail -100 || true

echo
echo "=== Recent sudo journal events ==="
journalctl -n 50 --no-pager -t sudo 2>/dev/null || true
HELPER

cat > /usr/local/bin/audit-files <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== Identity file changes ==="
ausearch -k identity -ts recent 2>/dev/null | tail -80 || true

echo
echo "=== Sudo configuration changes ==="
ausearch -k sudoers -ts recent 2>/dev/null | tail -80 || true

echo
echo "=== Permission changes ==="
ausearch -k perm_mod -ts recent 2>/dev/null | tail -80 || true
HELPER

cat > /usr/local/bin/audit-network <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== Network configuration changes ==="
ausearch -k network_config -ts recent 2>/dev/null | tail -100 || true
HELPER

cat > /usr/local/bin/logging-security-status <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=== auditd ==="
systemctl is-active auditd || true
auditctl -s 2>/dev/null || true

echo
echo "=== rsyslog ==="
systemctl is-active rsyslog || true

echo
echo "=== journald ==="
systemctl is-active systemd-journald || true
journalctl --disk-usage 2>/dev/null || true

echo
echo "=== configured audit rules ==="
auditctl -l 2>/dev/null | head -100 || true
HELPER

chmod 0755 \
    /usr/local/bin/audit-auth \
    /usr/local/bin/audit-priv \
    /usr/local/bin/audit-files \
    /usr/local/bin/audit-network \
    /usr/local/bin/logging-security-status

success "Monitoring helpers installed"

# ==============================================================================
# 12. FINAL VERIFICATION
# ==============================================================================

section "12. VERIFYING HARDENING"

FAILED=0

if systemctl is-active --quiet auditd; then
    success "auditd: active"
else
    error "auditd: inactive"
    FAILED=1
fi

if systemctl is-active --quiet rsyslog; then
    success "rsyslog: active"
else
    error "rsyslog: inactive"
    FAILED=1
fi

if systemctl is-active --quiet systemd-journald; then
    success "systemd-journald: active"
else
    error "systemd-journald: inactive"
    FAILED=1
fi

if auditctl -l 2>/dev/null | grep -E 'identity|sudoers|privileged_exec|network_config' >/dev/null; then
    success "Expected audit rules are active"
else
    if [[ "$AUDIT_ENABLED_STATE" == "2" ]]; then
        warn "Expected new rules are not active because audit was already immutable."
        warn "They should load on the next reboot."
    else
        error "Expected audit rules were not found in the active ruleset."
        FAILED=1
    fi
fi

TEST_EVENT="logging hardening validation event $STAMP $$"
logger -p auth.notice -t logging-hardening-test "$TEST_EVENT"

sleep 1

if grep -Fq "$TEST_EVENT" "$SECURITY_LOG" 2>/dev/null; then
    success "rsyslog security.log test passed"
else
    warn "Test event was not immediately visible in $SECURITY_LOG."
    warn "Check 'journalctl -t logging-hardening-test' and rsyslog status."
fi

if journalctl --disk-usage >/dev/null 2>&1; then
    success "systemd journal is accessible"
else
    error "Could not query systemd journal."
    FAILED=1
fi

section "LOGGING & AUDIT HARDENING SUMMARY"

echo "Target OS:"
echo "  ${PRETTY_NAME:-unknown}"
echo
echo "Configuration:"
echo "  Audit rules:       $AUDIT_RULES_FILE"
echo "  auditd config:     $AUDITD_CONF"
echo "  rsyslog config:    $RSYSLOG_CONF"
echo "  journald config:   $JOURNAL_CONF"
echo "  logrotate config:  $LOGROTATE_CONF"
echo "  backup directory:  $BACKUP_DIR"
echo
echo "Useful commands:"
echo "  sudo logging-security-status"
echo "  sudo audit-auth"
echo "  sudo audit-priv"
echo "  sudo audit-files"
echo "  sudo audit-network"
echo "  sudo ausearch -k privileged_exec -ts recent"
echo "  sudo journalctl -p warning..alert"
echo
echo "Notes:"
echo "  - auditd manages rotation of /var/log/audit/audit.log."
echo "  - /var/log/security.log is retained for 30 rotations."
echo "  - journald is persistent and capped at 1 GiB / 30 days."
echo "  - audit rules are intentionally not made immutable (-e 2),"
echo "    so this script remains safely rerunnable."

if [[ "$FAILED" -ne 0 ]]; then
    echo
    warn "Hardening completed with validation failures. Review the output above."
    exit 1
fi

echo
success "Logging and audit hardening completed successfully."
