#!/bin/bash
#
# logging_audit.sh - Centralized Logging & Audit Configuration
#
# Configures comprehensive audit logging with:
#   - auditd framework with critical syscalls monitoring
#   - rsyslog hardening for security events
#   - journalctl (systemd journal) configuration
#   - Log file permissions and rotation
#   - Log retention policies
#   - Optional remote syslog forwarding
#   - Audit rule verification
#   - Log analysis helpers
#

set -Eeuo pipefail

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

log_info() {
    echo "[*] $*"
}

log_success() {
    echo "[+] $*"
}

log_error() {
    echo "[-] $*"
}

log_warn() {
    echo "[!] $*"
}

if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root or with sudo"
    exit 1
fi

section "LOGGING & AUDIT CONFIGURATION"

# ==============================================================================
# 1. INSTALL AUDITD
# ==============================================================================

section "1. INSTALLING AUDITD"

log_info "Installing audit daemon..."

if command -v apt-get &>/dev/null; then
    apt-get update -qq
    apt-get install -y auditd audispd-plugins
elif command -v yum &>/dev/null; then
    yum install -y audit audit-libs
else
    log_error "Unsupported package manager"
    exit 1
fi

log_success "auditd installed"

# ==============================================================================
# 2. CONFIGURE AUDITD
# ==============================================================================

section "2. CONFIGURING AUDITD RULES"

# Create rules file
AUDIT_RULES="/etc/audit/rules.d/audit.rules"

log_info "Configuring audit rules..."

cat > "$AUDIT_RULES" <<'EOF'
# Remove any existing rules
-D

# Buffer Size
-b 8192

# Failure Mode (1=silent, 2=printk)
-f 1

# Root directory
-a always,exit -F dir=/root/ -F perm=wa -F auid>=1000 -F auid!=-1 -k root_access

# File access on sensitive files
-w /etc/audit/ -p wa -k audit_config
-w /etc/libaudit.conf -p wa -k audit_config
-w /etc/audisp/ -p wa -k audit_config
-w /sbin/auditctl -p x -k audit_tools
-w /sbin/auditd -p x -k audit_tools

# Password file changes
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes
-w /etc/group -p wa -k group_changes
-w /etc/sudoers -p wa -k sudoers_changes
-w /etc/sudoers.d/ -p wa -k sudoers_changes

# SSH configuration
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config

# System call monitoring
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time_change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time_change
-a always,exit -F arch=b64 -S clock_settime -k time_change
-a always,exit -F arch=b32 -S clock_settime -k time_change

# User/group modifications
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network_modifications
-a always,exit -F arch=b32 -S sethostname -S setdomainname -k network_modifications

# Network configuration
-w /etc/issue -p wa -k system_locale
-w /etc/issue.net -p wa -k system_locale
-w /etc/hosts -p wa -k network_modifications
-w /etc/hostname -p wa -k network_modifications
-w /etc/network -p wa -k network_modifications
-w /etc/sysconfig/network -p wa -k network_modifications

# File deletion monitoring
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=-1 -k delete
-a always,exit -F arch=b32 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=-1 -k delete

# System calls - execve (privilege escalation)
-a always,exit -F arch=b64 -S execve -F uid=0 -F etype=execve -k exec_root
-a always,exit -F arch=b32 -S execve -F uid=0 -F etype=execve -k exec_root

# Sudoers execution
-a always,exit -F path=/etc/sudoers -F perm=wa -F auid>=1000 -F auid!=-1 -k sudoers_execution

# Permission changes
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b32 -S chmod -S fchmod -S fchmodat -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b64 -S chown -S fchown -S fchownat -S lchown -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b32 -S chown -S fchown -S fchownat -S lchown -F auid>=1000 -F auid!=-1 -k perm_mod

# Account modifications
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time_change
-a always,exit -F arch=b64 -S sethostname -k network_modifications

# Login attempts (pam)
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/log/tallylog -p wa -k logins

# Session operations
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k logins
-w /var/log/btmp -p wa -k logins

# Permissions audit
-a always,exit -F arch=b64 -S cap_capable -k capabilities
-a always,exit -F arch=b32 -S cap_capable -k capabilities

# Make configuration immutable
-e 2
EOF

log_success "Audit rules configured: $AUDIT_RULES"

# Load the rules
log_info "Loading audit rules..."
auditctl -R "$AUDIT_RULES"

if auditctl -l | grep -q "No rules"; then
    log_error "Failed to load audit rules"
    exit 1
fi

log_success "Audit rules loaded"

# ==============================================================================
# 3. ENABLE AND CONFIGURE AUDITD SERVICE
# ==============================================================================

section "3. ENABLING AUDITD SERVICE"

log_info "Enabling auditd service..."
systemctl enable auditd
systemctl start auditd

if systemctl is-active --quiet auditd; then
    log_success "auditd service running"
else
    log_error "auditd service failed to start"
    systemctl status auditd || true
fi

# ==============================================================================
# 4. CONFIGURE RSYSLOG FOR SECURITY EVENTS
# ==============================================================================

section "4. CONFIGURING RSYSLOG"

log_info "Hardening rsyslog configuration..."

# Create rsyslog security config
cat > /etc/rsyslog.d/50-security.conf <<'EOF'
# Security-focused logging configuration

# Set default permissions for log files
$FileCreateMode 0600
$DirCreateMode 0700
$Umask 0022

# Ensure logs are owned by root
$FileOwner root
$FileGroup root

# Authentication and authorization
auth,authpriv.* /var/log/auth.log
authpriv.* /var/log/secure

# Kernel messages
kern.* /var/log/kernel.log

# Critical system messages
*.crit /var/log/critical.log

# All system messages (except auth)
*.info;auth,authpriv.none /var/log/syslog

# Forward to local file with protocol
action(type="omfile" file="/var/log/security.log"
       dirCreateMode="0700" fileCreateMode="0600"
       owner="root" group="root")

# Emergency messages
*.emerg :omusrmsg:*

# Stop processing if emergency
& stop
EOF

log_success "rsyslog security configuration applied"

# ==============================================================================
# 5. HARDEN LOG FILE PERMISSIONS
# ==============================================================================

section "5. HARDENING LOG FILE PERMISSIONS"

log_info "Setting restrictive permissions on log files..."

# Set permissions on existing logs
chmod 0600 /var/log/auth.log 2>/dev/null || true
chmod 0600 /var/log/secure 2>/dev/null || true
chmod 0700 /var/log/audit 2>/dev/null || true
chmod 0600 /var/log/audit/* 2>/dev/null || true
chmod 0600 /var/log/syslog 2>/dev/null || true
chmod 0600 /var/log/kernel.log 2>/dev/null || true
chmod 0600 /var/log/security.log 2>/dev/null || true
chmod 0600 /var/log/journal 2>/dev/null || true

# Create log directory with proper permissions
mkdir -p /var/log/audit
chmod 0700 /var/log/audit
chown -R root:root /var/log/audit

log_success "Log file permissions hardened"

# ==============================================================================
# 6. CONFIGURE LOG ROTATION
# ==============================================================================

section "6. CONFIGURING LOG ROTATION"

log_info "Setting up log rotation policies..."

cat > /etc/logrotate.d/security-logs <<'EOF'
# Security log rotation policy

/var/log/auth.log
/var/log/secure
/var/log/kernel.log
/var/log/security.log
{
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
    sharedscripts
    postrotate
        systemctl reload rsyslog >/dev/null 2>&1 || true
    endscript
}

/var/log/audit/audit.log
{
    daily
    rotate 90
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
    postrotate
        /sbin/service auditd restart >/dev/null 2>&1 || true
    endscript
}
EOF

log_success "Log rotation configured (daily, 30-90 day retention)"

# ==============================================================================
# 7. CONFIGURE JOURNALCTL (SYSTEMD JOURNAL)
# ==============================================================================

section "7. CONFIGURING SYSTEMD JOURNAL"

log_info "Hardening journalctl configuration..."

mkdir -p /etc/systemd/journal.conf.d

cat > /etc/systemd/journal.conf.d/99-security.conf <<'EOF'
# Security-focused journal configuration

# Store journal persistently
[Journal]
Storage=persistent

# Compress logs
Compress=yes

# Seal journal for integrity
Seal=yes

# Set max file size
SystemMaxFileSize=500M

# Set max total size
SystemMaxUse=2G

# Retention period
MaxRetentionSec=30d

# Sync interval
SyncIntervalSec=1min

# Forward to syslog
ForwardToSyslog=yes

# Rate limiting
RateLimitInterval=30s
RateLimitBurst=1000
EOF

log_info "Reloading systemd-journald..."
systemctl restart systemd-journald

log_success "Journalctl hardened"

# ==============================================================================
# 8. VERIFY AUDIT LOGGING
# ==============================================================================

section "8. VERIFYING AUDIT LOGGING"

log_info "Verifying audit configuration..."

echo ""
log_info "Active audit rules:"
auditctl -l | head -20
echo "..."

log_info ""
log_info "Audit daemon status:"
systemctl status auditd --no-pager || true

log_info ""
log_info "Recent audit events:"
ausearch -m EXECVE --just-one 2>/dev/null | head -10 || log_warn "No EXECVE events yet"

log_success "Audit logging verification complete"

# ==============================================================================
# 9. GENERATE AUDIT MONITORING SCRIPTS
# ==============================================================================

section "9. CREATING AUDIT MONITORING HELPERS"

log_info "Creating audit analysis scripts..."

# Script to show recent authentication events
cat > /usr/local/bin/audit-auth <<'SCRIPT'
#!/bin/bash
# Show recent authentication events
echo "=== Recent Authentication Events (last 100) ==="
ausearch -k logins -ts recent | tail -100
echo ""
echo "=== Failed Logins (last 50) ==="
grep "Failed password" /var/log/auth.log | tail -50
SCRIPT
chmod +x /usr/local/bin/audit-auth

# Script to show recent privilege escalation
cat > /usr/local/bin/audit-priv <<'SCRIPT'
#!/bin/bash
# Show recent privilege escalation attempts
echo "=== Sudo Usage (last 50) ==="
grep "sudo:" /var/log/auth.log | tail -50
echo ""
echo "=== Root Command Execution (last 50) ==="
ausearch -k exec_root -ts recent | tail -50
SCRIPT
chmod +x /usr/local/bin/audit-priv

# Script to show file modifications
cat > /usr/local/bin/audit-files <<'SCRIPT'
#!/bin/bash
# Show recent file modifications in sensitive areas
echo "=== Sensitive File Modifications (last 50) ==="
ausearch -k passwd_changes -k shadow_changes -k sudoers_changes -ts recent | tail -50
SCRIPT
chmod +x /usr/local/bin/audit-files

# Script to show network changes
cat > /usr/local/bin/audit-network <<'SCRIPT'
#!/bin/bash
# Show recent network configuration changes
echo "=== Network Configuration Changes (last 50) ==="
ausearch -k network_modifications -ts recent | tail -50
SCRIPT
chmod +x /usr/local/bin/audit-network

log_success "Audit monitoring helpers created:"
log_info "  - /usr/local/bin/audit-auth (authentication events)"
log_info "  - /usr/local/bin/audit-priv (privilege escalation)"
log_info "  - /usr/local/bin/audit-files (sensitive file changes)"
log_info "  - /usr/local/bin/audit-network (network changes)"

# ==============================================================================
# 10. SUMMARY
# ==============================================================================

section "LOGGING & AUDIT CONFIGURATION COMPLETE"

log_success "Audit configuration complete!"
echo ""
log_info "Configuration Summary:"
log_info "  Audit Rules: $AUDIT_RULES"
log_info "  Rsyslog Config: /etc/rsyslog.d/50-security.conf"
log_info "  Log Rotation: /etc/logrotate.d/security-logs"
log_info "  Journal Config: /etc/systemd/journal.conf.d/99-security.conf"
log_info ""
log_info "Log File Locations:"
log_info "  Authentication: /var/log/auth.log"
log_info "  Kernel messages: /var/log/kernel.log"
log_info "  Security events: /var/log/security.log"
log_info "  Audit logs: /var/log/audit/"
log_info "  Journal: /var/log/journal/"
log_info ""
log_info "Monitoring Commands:"
log_info "  audit-auth       - Show authentication events"
log_info "  audit-priv       - Show privilege escalation"
log_info "  audit-files      - Show file modifications"
log_info "  audit-network    - Show network changes"
log_info ""
log_info "Manual verification:"
log_info "  1. View audit logs: ausearch -m ALL -ts recent"
log_info "  2. Check audit status: systemctl status auditd"
log_info "  3. View active rules: auditctl -l"
log_info "  4. Monitor in real-time: tail -f /var/log/audit/audit.log"
log_info ""
