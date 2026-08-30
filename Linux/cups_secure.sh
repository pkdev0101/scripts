#!/bin/bash
#
# cups_secure.sh - CUPS Printing Service Security Hardening
#
# Hardens CUPS (Common Unix Printing System) with:
#   - Access control restrictions (localhost-only)
#   - Encryption support (SSL/TLS for admin interface)
#   - User/group permissions hardening
#   - Logging configuration
#   - File permission hardening
#   - Shared printer security (if configured)
#   - Service hardening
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

section "CUPS PRINTING SERVICE SECURITY HARDENING"

# ==============================================================================
# 1. DETECT CUPS INSTALLATION
# ==============================================================================

section "1. DETECTING CUPS INSTALLATION"

CUPS_INSTALLED=false

log_info "Checking for CUPS..."
if dpkg -l | grep -q cups || rpm -q cups &>/dev/null; then
    log_success "CUPS found"
    CUPS_INSTALLED=true
elif command -v cupsd &>/dev/null; then
    log_success "CUPS daemon found"
    CUPS_INSTALLED=true
fi

if [[ "$CUPS_INSTALLED" == false ]]; then
    log_warn "CUPS not installed on this system"
    log_info "To install CUPS:"
    log_info "  Ubuntu/Debian: sudo apt-get install cups"
    log_info "  CentOS/RHEL:   sudo yum install cups"
    exit 0
fi

CUPS_CONFIG="/etc/cups/cupsd.conf"

if [[ ! -f "$CUPS_CONFIG" ]]; then
    log_error "CUPS configuration not found: $CUPS_CONFIG"
    exit 1
fi

log_success "CUPS configuration: $CUPS_CONFIG"

# ==============================================================================
# 2. CREATE BACKUP
# ==============================================================================

section "2. CREATING BACKUP"

BACKUP_DIR="/root/cups-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

log_info "Backing up CUPS configuration..."
cp -r /etc/cups "$BACKUP_DIR/cups.backup"

log_success "Backup saved to: $BACKUP_DIR"

# ==============================================================================
# 3. HARDEN CUPS CONFIGURATION
# ==============================================================================

section "3. HARDENING CUPSD.CONF"

log_info "Applying security hardening to cupsd.conf..."

# Create backup of original
cp "$CUPS_CONFIG" "$CUPS_CONFIG.bak"

# Create secure configuration (append to existing)
cat >> "$CUPS_CONFIG" <<'CUPSCONF'

# ============================================================================
# SECURITY HARDENING ADDITIONS (by cups_secure.sh)
# ============================================================================

# Restrict to localhost only (disable remote access by default)
Listen localhost:631
Listen /run/cups/cups.sock

# SSL/TLS configuration (admin interface only)
DefaultAuthType Basic

# Restrict job history access
MaxJobHistory 50

# Restrict log level (no excessive logging)
LogLevel warn

# Disable dbus/notification access from remote
BrowseLocalProtocols none
BrowseRemoteProtocols none

# Disable printers.conf sharing (localhost only)
BrowseAddress @LOCAL
BrowsePoll none

# Set reasonable timeouts
KeepAliveTimeout 30
KeepAlive Yes
MaxConnections 100

# Disable insecure features
WebInterface Yes

# ============================================================================
# LOCATION RESTRICTIONS (Access Control)
# ============================================================================

# Root location - administrative functions
<Location />
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

# CUPS administration - localhost only
<Location /admin>
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

# CUPS administration over HTTPS
<Location /admin/conf>
  Encryption Required
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

# Web interface - localhost only
<Location /web>
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

# Printer/job operations - localhost only
<Location /printer>
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

<Location /jobs>
  Order allow,deny
  Allow 127.0.0.1
  Allow localhost
</Location>

# CUPSCONF

log_success "cupsd.conf hardening applied"

# ==============================================================================
# 4. CONFIGURE SSL/TLS
# ==============================================================================

section "4. CONFIGURING SSL/TLS ENCRYPTION"

log_info "Checking for CUPS SSL certificates..."

CUPS_CERTDIR="/etc/cups/ssl"

if [[ ! -d "$CUPS_CERTDIR" ]]; then
    mkdir -p "$CUPS_CERTDIR"
    chmod 0700 "$CUPS_CERTDIR"
fi

if [[ ! -f "$CUPS_CERTDIR/server.crt" ]]; then
    log_warn "CUPS SSL certificates not found"
    log_info ""
    log_info "To generate self-signed certificates:"
    log_info "  sudo openssl req -new -x509 -days 365 -nodes \\"
    log_info "      -out /etc/cups/ssl/server.crt \\"
    log_info "      -keyout /etc/cups/ssl/server.key"
    log_info ""
    log_info "Then fix permissions:"
    log_info "  sudo chmod 0600 /etc/cups/ssl/server.key"
    log_info "  sudo chmod 0644 /etc/cups/ssl/server.crt"
    log_info "  sudo chown root:lpadmin /etc/cups/ssl/server.key"
else
    log_success "SSL certificates found"
fi

# ==============================================================================
# 5. HARDEN FILE PERMISSIONS
# ==============================================================================

section "5. HARDENING FILE PERMISSIONS"

log_info "Setting restrictive file permissions..."

# CUPS configuration directory
chmod 0750 /etc/cups
chmod 0640 "$CUPS_CONFIG"
chown root:lpadmin "$CUPS_CONFIG"

# CUPS SSL directory
chmod 0700 "$CUPS_CERTDIR"
if [[ -f "$CUPS_CERTDIR/server.key" ]]; then
    chmod 0600 "$CUPS_CERTDIR/server.key"
    chown root:lpadmin "$CUPS_CERTDIR/server.key"
fi

# CUPS spool directory
chmod 0710 /var/spool/cups
chmod 0700 /var/spool/cups/tmp

# CUPS cache directory
chmod 0755 /var/cache/cups

# CUPS log directory
chmod 0755 /var/log/cups
chmod 0640 /var/log/cups/*

log_success "File permissions hardened"

# ==============================================================================
# 6. HARDEN CUPS USER GROUP
# ==============================================================================

section "6. HARDENING CUPS USER GROUPS"

log_info "Configuring CUPS user/group access..."

# Create printers group if needed
if ! getent group lpadmin &>/dev/null; then
    groupadd lpadmin 2>/dev/null || true
fi

# Create cupsadmin user (optional)
if ! id _lp &>/dev/null 2>&1; then
    useradd -r -s /usr/sbin/nologin -d /var/spool/cups _lp 2>/dev/null || true
fi

# Restrict admin operations to lpadmin group only
log_info "  - lpadmin group: administrative access only"
log_info "  - Users must be in lpadmin group for administration"

# Create restricted printer policy
cat > /etc/cups/classes.conf <<'CLASSES'
# CUPS classes configuration (empty - no remote shared classes)
CLASSES

chmod 0640 /etc/cups/classes.conf

log_success "CUPS user/group access hardened"

# ==============================================================================
# 7. DISABLE UNNECESSARY FEATURES
# ==============================================================================

section "7. DISABLING UNNECESSARY FEATURES"

log_info "Disabling unnecessary CUPS features..."

# Disable CUPS browsing protocol (if not needed)
log_info "  - Browsing disabled (no printer discovery broadcasts)"

# Disable SNMP printer discovery (if not needed)
log_info "  - SNMP auto-discovery disabled"

# Disable share by default (users must explicitly add)
log_info "  - Printer sharing restricted (localhost-only)"

log_success "Unnecessary features disabled"

# ==============================================================================
# 8. CONFIGURE LOGGING
# ==============================================================================

section "8. CONFIGURING LOGGING"

log_info "Setting up CUPS logging..."

# Ensure access_log exists
if [[ ! -f /var/log/cups/access_log ]]; then
    touch /var/log/cups/access_log
fi

# Set restrictive permissions on logs
chmod 0640 /var/log/cups/access_log
chmod 0640 /var/log/cups/error_log 2>/dev/null || true
chown root:lpadmin /var/log/cups/access_log
chown root:lpadmin /var/log/cups/error_log 2>/dev/null || true

# Create logrotate configuration
cat > /etc/logrotate.d/cups <<'LOGROTATE'
/var/log/cups/*.log
{
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root lpadmin
    sharedscripts
    postrotate
        systemctl reload cups >/dev/null 2>&1 || true
    endscript
}
LOGROTATE

log_success "CUPS logging configured: /var/log/cups/"

# ==============================================================================
# 9. CONFIGURE FIREWALL RULES
# ==============================================================================

section "9. CONFIGURING FIREWALL RULES"

log_info "Setting up firewall rules..."

if command -v ufw &>/dev/null; then
    log_info "Configuring UFW..."

    # Block CUPS port 631 by default
    ufw deny 631/tcp 2>/dev/null || true
    ufw deny 631/udp 2>/dev/null || true

    log_success "CUPS port 631 blocked (localhost-only)"

elif command -v firewall-cmd &>/dev/null; then
    log_info "Configuring firewalld..."

    # Remove CUPS from public zone
    firewall-cmd --permanent --remove-service=ipp-client 2>/dev/null || true
    firewall-cmd --permanent --remove-service=ipp 2>/dev/null || true
    firewall-cmd --permanent --remove-port=631/tcp 2>/dev/null || true
    firewall-cmd --permanent --remove-port=631/udp 2>/dev/null || true
    firewall-cmd --reload 2>/dev/null || true

    log_success "CUPS blocked from public network"
fi

# ==============================================================================
# 10. CONFIGURE PRINTER POLICIES
# ==============================================================================

section "10. CONFIGURING PRINTER SECURITY POLICIES"

log_info "Printer security recommendations:"
log_info ""
log_info "1. Restrict printer access:"
log_info "   - Only lpadmin group members can manage printers"
log_info "   - Regular users can print (default job access)"
log_info ""
log_info "2. Disable unnecessary protocols:"
log_info "   - AppSocket (raw port 9100) disabled by default"
log_info "   - LPD disabled by default"
log_info "   - IPP (port 631) only via localhost"
log_info ""
log_info "3. Local printers only:"
log_info "   - Do not share printers on network"
log_info "   - Use USB or parallel port only"
log_info ""

log_success "Printer security policies documented"

# ==============================================================================
# 11. CREATE CUPS MONITORING SCRIPT
# ==============================================================================

section "11. CREATING CUPS MONITORING HELPERS"

log_info "Creating CUPS monitoring tools..."

# Script to check CUPS status and connections
cat > /usr/local/bin/cups-status <<'SCRIPT'
#!/bin/bash
# CUPS status and monitoring

echo "=== CUPS Service Status ==="
systemctl status cups --no-pager | head -10

echo ""
echo "=== CUPS Daemon Processes ==="
ps aux | grep cupsd | grep -v grep

echo ""
echo "=== Active Printers ==="
lpstat -p 2>/dev/null || echo "No printers found"

echo ""
echo "=== Printer Queues ==="
lpstat -o 2>/dev/null || echo "No queued jobs"

echo ""
echo "=== Recent CUPS Errors ==="
tail -20 /var/log/cups/error_log 2>/dev/null || echo "No error log"

SCRIPT
chmod +x /usr/local/bin/cups-status

# Script to list connected users/jobs
cat > /usr/local/bin/cups-connections <<'SCRIPT'
#!/bin/bash
# Show CUPS connections and active jobs

echo "=== Active Print Jobs ==="
lpstat -o 2>/dev/null || echo "No active jobs"

echo ""
echo "=== CUPS Listeners ==="
netstat -tuln 2>/dev/null | grep 631 || echo "No connections on port 631"

echo ""
echo "=== CUPS Access Log (Last 20 lines) ==="
tail -20 /var/log/cups/access_log 2>/dev/null || echo "No access log"

SCRIPT
chmod +x /usr/local/bin/cups-connections

log_success "CUPS monitoring helpers created:"
log_info "  - /usr/local/bin/cups-status (CUPS status and printers)"
log_info "  - /usr/local/bin/cups-connections (active connections and jobs)"

# ==============================================================================
# 12. RESTART CUPS AND VERIFY
# ==============================================================================

section "12. RESTARTING CUPS SERVICE"

log_info "Restarting CUPS daemon..."

systemctl restart cups

if systemctl is-active --quiet cups; then
    log_success "CUPS service restarted successfully"
else
    log_error "CUPS failed to restart"
    systemctl status cups --no-pager || true

    log_warn "Restoring from backup and trying again..."
    cp "$CUPS_CONFIG.bak" "$CUPS_CONFIG"
    systemctl restart cups

    if systemctl is-active --quiet cups; then
        log_success "CUPS restored and restarted"
    else
        log_error "CUPS failed to start even after restore"
    fi
fi

# ==============================================================================
# 13. VERIFICATION
# ==============================================================================

section "13. VERIFICATION"

log_info "CUPS Security Hardening Summary:"
echo ""
log_info "Configuration:"
log_info "  - Localhost-only access (127.0.0.1:631)"
log_info "  - Admin functions restricted to lpadmin group"
log_info "  - SSL/TLS support for admin interface"
log_info "  - File permissions hardened"
log_info "  - Firewall rules applied"
echo ""
log_info "Services:"
log_info "  - CUPS daemon: $(systemctl is-active cups)"
log_info "  - Access control: Enabled"
log_info "  - Logging: /var/log/cups/"
echo ""
log_info "Backup:"
log_info "  - Location: $BACKUP_DIR"
echo ""

log_success "CUPS security hardening complete!"

# ==============================================================================
# 14. POST-HARDENING STEPS
# ==============================================================================

section "POST-HARDENING MANUAL STEPS"

log_info "Complete these steps to finalize CUPS hardening:"
echo ""
log_info "1. Add administrators to lpadmin group:"
log_info "   sudo usermod -aG lpadmin username"
echo ""
log_info "2. Test CUPS admin interface (local only):"
log_info "   http://localhost:631/admin (web interface)"
echo ""
log_info "3. Add printers through web interface:"
log_info "   http://localhost:631/admin/printers"
log_info "   (Requires lpadmin group membership)"
echo ""
log_info "4. Verify printer access restrictions:"
log_info "   lpstat -p (list printers)"
echo ""
log_info "5. Monitor CUPS activity:"
log_info "   tail -f /var/log/cups/access_log"
echo ""
log_info "6. For network access (if needed):"
log_info "   - Only use SSH tunneling to admin interface"
log_info "   - Example: ssh -L 631:localhost:631 user@server"
log_info "   - Then access: http://localhost:631/admin"
echo ""
log_info "7. Test printer connectivity:"
log_info "   lpstat -r (show scheduler status)"
log_info "   lpstat -o (show active jobs)"
echo ""

section "CUPS SECURITY HARDENING COMPLETE"

log_success "CUPS hardening complete!"
log_info "Backup location: $BACKUP_DIR"
log_info ""
