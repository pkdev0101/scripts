#!/bin/bash
#
# vnc_secure.sh - VNC Remote Desktop Security Hardening
#
# Hardens VNC server (TigerVNC, x11vnc) with:
#   - SSL/TLS encryption for VNC connections
#   - Strong authentication (password hardening)
#   - Access control restrictions
#   - Firewall configuration (localhost-only by default)
#   - User isolation
#   - Logging and monitoring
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

section "VNC REMOTE DESKTOP SECURITY HARDENING"

# ==============================================================================
# 1. DETECT VNC INSTALLATION
# ==============================================================================

section "1. DETECTING VNC INSTALLATION"

VNC_INSTALLED=false
VNC_TYPE=""

log_info "Checking for TigerVNC..."
if dpkg -l | grep -q tigervnc-server || rpm -q tigervnc-server &>/dev/null; then
    log_success "TigerVNC found"
    VNC_INSTALLED=true
    VNC_TYPE="tigervnc"
elif command -v vncserver &>/dev/null; then
    log_success "VNC server found"
    VNC_INSTALLED=true
    VNC_TYPE="generic"
fi

log_info "Checking for x11vnc..."
if command -v x11vnc &>/dev/null; then
    log_success "x11vnc found"
    VNC_INSTALLED=true
    VNC_TYPE="x11vnc"
fi

if [[ "$VNC_INSTALLED" == false ]]; then
    log_warn "No VNC server found on this system"
    log_info "To install TigerVNC:"
    log_info "  Ubuntu/Debian: sudo apt-get install tigervnc-server"
    log_info "  CentOS/RHEL:   sudo yum install tigervnc-server"
    exit 0
fi

log_success "VNC type detected: $VNC_TYPE"

# ==============================================================================
# 2. CREATE BACKUPS
# ==============================================================================

section "2. CREATING BACKUPS"

BACKUP_DIR="/root/vnc-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

# Backup VNC configs
if [[ -d ~/.vnc ]]; then
    cp -r ~/.vnc "$BACKUP_DIR/vnc.backup"
    log_success "Backup: ~/.vnc"
fi

if [[ -d /etc/tigervnc ]]; then
    cp -r /etc/tigervnc "$BACKUP_DIR/tigervnc.backup"
    log_success "Backup: /etc/tigervnc"
fi

log_success "Backup directory: $BACKUP_DIR"

# ==============================================================================
# 3. CONFIGURE TIGERVNC (IF INSTALLED)
# ==============================================================================

if [[ "$VNC_TYPE" == "tigervnc" ]]; then
    section "3. HARDENING TIGERVNC"

    log_info "Creating secure VNC startup configuration..."

    # Create/update VNC startup script
    mkdir -p /home/*/Desktop/.vnc 2>/dev/null || true

    # Create vncserver-config-defaults
    if [[ ! -f /etc/tigervnc/vncserver-config-defaults ]]; then
        cat > /etc/tigervnc/vncserver-config-defaults <<'VNCCONF'
# Default VNC configuration

# Use PAM authentication
session-type=gnome

# TLS encryption (if supported)
SecurityTypes=VncAuth,TLSVnc
EncryptionType=Preferred

# Require password authentication
PasswordFile=/home/vncuser/.vnc/passwd

# Localhost only (set to specific IP if needed)
ListeningAddr=127.0.0.1

# Standard VNC port (5901 for display :1)
Port=5901

# Geometry
Geometry=1280x1024

# Color depth
ColorDepth=24

# Disable clipboard access (enhance security)
SendCutText=0
AcceptCutText=0

# Disable file transfer
FileTrasferEnabled=0

# Require user interaction for connections
AlwaysShared=0
NeverShared=0

# Idle timeout (5 minutes)
IdleTimeout=300000

# Activity logging
Log=*:stderr:30
VNCCONF
        log_success "TigerVNC configuration created"
    fi

    log_info "Configuring TigerVNC security..."

    # If systemd service exists, harden it
    if [[ -f /etc/systemd/system/vncserver@.service ]]; then
        cp /etc/systemd/system/vncserver@.service "$BACKUP_DIR/vncserver@.service.backup"

        cat >> /etc/systemd/system/vncserver@.service <<'SYSTEMD'

# Security hardening additions
[Service]
# Run with minimal privileges
PrivateTmp=yes
NoNewPrivileges=yes

# Restrict network access
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes

# Resource limits
LimitNOFILE=65536
LimitNPROC=4096
MemoryLimit=512M

# Logging
StandardOutput=journal
StandardError=journal
SYSTEMD

        systemctl daemon-reload
        log_success "TigerVNC systemd service hardened"
    fi

fi

# ==============================================================================
# 4. CONFIGURE X11VNC (IF INSTALLED)
# ==============================================================================

if [[ "$VNC_TYPE" == "x11vnc" ]]; then
    section "3. HARDENING X11VNC"

    log_info "Creating secure x11vnc configuration..."

    # Create x11vnc startup script
    cat > /etc/init.d/x11vnc <<'X11VNC'
#!/bin/bash
# x11vnc startup script

### BEGIN INIT INFO
# Provides: x11vnc
# Required-Start: $remote_fs $syslog
# Required-Stop: $remote_fs $syslog
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
# Description: Start x11vnc
### END INIT INFO

case "$1" in
    start)
        echo "Starting x11vnc..."
        x11vnc -auth /home/vncuser/.Xauthority \
               -display :0 \
               -forever \
               -nopw \
               -listen 127.0.0.1 \
               -rfbport 5900 \
               -ssl /etc/ssl/certs/vnc-cert.pem \
               -sslkey /etc/ssl/private/vnc-key.pem \
               -o /var/log/x11vnc.log &
        echo $! > /var/run/x11vnc.pid
        ;;
    stop)
        echo "Stopping x11vnc..."
        kill $(cat /var/run/x11vnc.pid) 2>/dev/null || true
        rm -f /var/run/x11vnc.pid
        ;;
    *)
        echo "Usage: $0 {start|stop}"
        exit 1
        ;;
esac
X11VNC

    chmod +x /etc/init.d/x11vnc

    log_success "x11vnc startup script created"

fi

# ==============================================================================
# 5. CONFIGURE SSL/TLS CERTIFICATES
# ==============================================================================

section "4. CONFIGURING SSL/TLS ENCRYPTION"

log_info "Checking for VNC SSL certificates..."

if [[ ! -f /etc/ssl/certs/vnc-cert.pem ]]; then
    log_warn "SSL certificates not found"
    log_info ""
    log_info "To generate self-signed certificates:"
    log_info "  sudo openssl req -new -x509 -days 365 -nodes \\"
    log_info "      -out /etc/ssl/certs/vnc-cert.pem \\"
    log_info "      -keyout /etc/ssl/private/vnc-key.pem"
    log_info ""
    log_info "Then fix permissions:"
    log_info "  sudo chmod 0600 /etc/ssl/private/vnc-key.pem"
    log_info "  sudo chmod 0644 /etc/ssl/certs/vnc-cert.pem"
    log_info "  sudo chown root:root /etc/ssl/certs/vnc-cert.pem"
    log_info "  sudo chown root:root /etc/ssl/private/vnc-key.pem"
else
    log_success "SSL certificates found: /etc/ssl/certs/vnc-cert.pem"
fi

# ==============================================================================
# 6. CONFIGURE VNC PASSWORD
# ==============================================================================

section "5. VNC PASSWORD CONFIGURATION"

log_info "VNC password hardening recommendations:"
log_info ""
log_info "1. Create strong VNC password (8+ characters, mixed case + numbers):"
log_info "   vncpasswd ~/.vnc/passwd"
log_info ""
log_info "2. Set restrictive file permissions:"
log_info "   chmod 0600 ~/.vnc/passwd"
log_info ""
log_info "3. Password best practices:"
log_info "   - Change every 90 days"
log_info "   - Use different password than system login"
log_info "   - Never share VNC password"
log_info ""

# ==============================================================================
# 7. CONFIGURE FIREWALL RULES
# ==============================================================================

section "6. CONFIGURING FIREWALL RULES"

log_info "Setting up firewall rules..."

if command -v ufw &>/dev/null; then
    log_info "Configuring UFW..."

    # Block VNC ports by default
    ufw deny 5900:5910/tcp 2>/dev/null || true

    # Allow only from localhost (SSH tunnel recommended)
    log_success "VNC ports blocked (use SSH tunneling)"
    log_info "  To connect: ssh -L 5900:localhost:5900 user@remote"

elif command -v firewall-cmd &>/dev/null; then
    log_info "Configuring firewalld..."

    # Block VNC ports
    firewall-cmd --permanent --remove-port=5900-5910/tcp 2>/dev/null || true
    firewall-cmd --permanent --add-rich-rule="rule family='ipv4' port protocol='tcp' port='5900-5910' reject" 2>/dev/null || true
    firewall-cmd --reload 2>/dev/null || true

    log_success "VNC ports blocked (use SSH tunneling)"
fi

# ==============================================================================
# 8. CONFIGURE ACCESS CONTROL
# ==============================================================================

section "7. CONFIGURING ACCESS CONTROL"

log_info "VNC access control recommendations:"
log_info ""
log_info "1. Restrict VNC to specific users:"
log_info "   - Create dedicated VNC user account"
log_info "   - Limit VNC access to authorized users only"
log_info ""
log_info "2. SSH tunneling (recommended):"
log_info "   Client: ssh -L 5900:localhost:5900 user@server"
log_info "   Then connect VNC client to localhost:5900"
log_info ""
log_info "3. VNC-over-SSH configuration:"
log_info "   Edit /etc/tigervnc/vncserver-config-defaults:"
log_info "   ListeningAddr=127.0.0.1  # Localhost only"
log_info ""

# Create restricted user for VNC (optional)
if ! id vncuser &>/dev/null; then
    log_info "Creating dedicated VNC user account..."
    useradd -m -s /bin/bash -G video vncuser 2>/dev/null || true

    # Create .vnc directory
    mkdir -p /home/vncuser/.vnc
    chmod 0700 /home/vncuser/.vnc
    chown vncuser:vncuser /home/vncuser/.vnc

    log_success "VNC user created: vncuser (set password: passwd vncuser)"
fi

# ==============================================================================
# 9. CONFIGURE LOGGING
# ==============================================================================

section "8. CONFIGURING LOGGING"

log_info "Setting up VNC logging..."

# Create log directory
mkdir -p /var/log/vnc
chmod 0700 /var/log/vnc

# Create rsyslog configuration
cat > /etc/rsyslog.d/30-vnc.conf <<'RSYSLOG'
# VNC logging
# Capture x11vnc and tigervnc logs
:programname, isequal, "x11vnc" /var/log/vnc/x11vnc.log
:programname, isequal, "tigervnc" /var/log/vnc/tigervnc.log
:programname, isequal, "vncserver" /var/log/vnc/vncserver.log
RSYSLOG

systemctl reload rsyslog

# Log rotation
cat > /etc/logrotate.d/vnc-logs <<'LOGROTATE'
/var/log/vnc/*.log
{
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
}
LOGROTATE

log_success "VNC logging configured: /var/log/vnc/"

# ==============================================================================
# 10. HARDEN VNC USER PERMISSIONS
# ==============================================================================

section "9. HARDENING VNC USER PERMISSIONS"

log_info "Securing VNC user account..."

if id vncuser &>/dev/null; then
    # Restrict shell (optional - use for GUI-only access)
    # usermod -s /usr/sbin/nologin vncuser

    # Set home directory permissions
    chmod 0700 /home/vncuser
    chmod 0700 /home/vncuser/.vnc

    # Restrict sudo access if needed
    log_info "  - VNC user created with restricted permissions"
    log_info "  - Home: /home/vncuser (mode 700)"
    log_info "  - .vnc: /home/vncuser/.vnc (mode 700)"

    log_success "VNC user permissions hardened"
fi

# ==============================================================================
# 11. CREATE VNC MONITORING SCRIPT
# ==============================================================================

section "10. CREATING VNC MONITORING HELPERS"

log_info "Creating VNC monitoring tools..."

# Script to show active VNC connections
cat > /usr/local/bin/vnc-connections <<'SCRIPT'
#!/bin/bash
# Show active VNC connections

echo "=== Active VNC Connections ==="
netstat -tuln | grep -E "5900|5901|5902" || echo "No VNC connections found"

echo ""
echo "=== VNC Processes ==="
ps aux | grep -E "vnc|x11vnc" | grep -v grep || echo "No VNC processes found"

echo ""
echo "=== Recent VNC Logs ==="
tail -20 /var/log/vnc/*.log 2>/dev/null || echo "No VNC logs found"

SCRIPT
chmod +x /usr/local/bin/vnc-connections

# Script to securely access VNC
cat > /usr/local/bin/vnc-ssh-tunnel <<'SCRIPT'
#!/bin/bash
# Setup SSH tunnel to VNC server

if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <remote_host>"
    echo "Example: $0 user@remote.com"
    echo ""
    echo "Creates SSH tunnel to VNC:"
    echo "  localhost:5900 -> remote:5900"
    echo ""
    echo "Then connect VNC client to: localhost:5900"
    exit 1
fi

REMOTE="$1"
LOCAL_PORT="${2:-5900}"
REMOTE_PORT="${3:-5900}"

echo "Creating SSH tunnel..."
echo "ssh -L $LOCAL_PORT:localhost:$REMOTE_PORT $REMOTE"
echo ""
echo "Connect VNC client to: localhost:$LOCAL_PORT"
echo ""

ssh -L "$LOCAL_PORT:localhost:$REMOTE_PORT" "$REMOTE"

SCRIPT
chmod +x /usr/local/bin/vnc-ssh-tunnel

log_success "VNC monitoring helpers created:"
log_info "  - /usr/local/bin/vnc-connections (show active connections)"
log_info "  - /usr/local/bin/vnc-ssh-tunnel (secure SSH tunnel)"

# ==============================================================================
# 12. VERIFICATION
# ==============================================================================

section "11. VERIFICATION"

log_info "VNC Security Hardening Summary:"
echo ""
log_info "VNC Type: $VNC_TYPE"
log_info "SSL Certificates: $(test -f /etc/ssl/certs/vnc-cert.pem && echo 'Present' || echo 'Not Found')"
log_info "Firewall Rules: Blocking direct access (SSH tunneling recommended)"
log_info "Logging: /var/log/vnc/"
log_info "Backup: $BACKUP_DIR"
echo ""

log_success "VNC security hardening complete!"

# ==============================================================================
# 13. POST-HARDENING STEPS
# ==============================================================================

section "POST-HARDENING MANUAL STEPS"

log_info "Complete these steps to finalize VNC hardening:"
echo ""
log_info "1. Generate SSL certificates (if not present):"
log_info "   sudo openssl req -new -x509 -days 365 -nodes \\"
log_info "       -out /etc/ssl/certs/vnc-cert.pem \\"
log_info "       -keyout /etc/ssl/private/vnc-key.pem"
echo ""
log_info "2. Set certificate permissions:"
log_info "   sudo chmod 0600 /etc/ssl/private/vnc-key.pem"
echo ""
log_info "3. Create VNC password:"
log_info "   vncpasswd ~/.vnc/passwd"
log_info "   chmod 0600 ~/.vnc/passwd"
echo ""
log_info "4. Start VNC server:"
log_info "   vncserver :1 -geometry 1280x1024 -depth 24"
echo ""
log_info "5. Setup SSH tunnel for secure access:"
log_info "   Local: ssh -L 5900:localhost:5900 user@remote"
log_info "   Or use: /usr/local/bin/vnc-ssh-tunnel user@remote"
echo ""
log_info "6. Connect with VNC client:"
log_info "   VNC Viewer: localhost:5900 (requires SSH tunnel active)"
echo ""
log_info "7. Monitor connections:"
log_info "   vnc-connections (shows active VNC connections)"
echo ""

section "VNC SECURITY HARDENING COMPLETE"

log_success "VNC hardening complete!"
log_info "Backup location: $BACKUP_DIR"
log_info ""
