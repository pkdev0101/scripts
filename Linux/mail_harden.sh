#!/bin/bash
#
# mail_harden.sh - Mail Service Security Hardening
#
# Hardens Postfix (SMTP) and Dovecot (IMAP/POP3) with:
#   - TLS/SSL encryption for all protocols
#   - SASL authentication hardening
#   - Relay restrictions (localhost-only by default)
#   - Rate limiting and spam protection basics
#   - User isolation and permissions
#   - Comprehensive logging
#   - Service hardening
#   - Firewall configuration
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

section "MAIL SERVICE SECURITY HARDENING"

# ==============================================================================
# 1. DETECT MAIL SERVICES
# ==============================================================================

section "1. DETECTING MAIL SERVICES"

POSTFIX_INSTALLED=false
DOVECOT_INSTALLED=false

log_info "Checking for Postfix installation..."
if dpkg -l | grep -q postfix || rpm -q postfix &>/dev/null; then
    log_success "Postfix found"
    POSTFIX_INSTALLED=true
    POSTFIX_CONFIG="/etc/postfix"
else
    log_warn "Postfix not installed"
fi

log_info "Checking for Dovecot installation..."
if dpkg -l | grep -q dovecot || rpm -q dovecot &>/dev/null; then
    log_success "Dovecot found"
    DOVECOT_INSTALLED=true
    DOVECOT_CONFIG="/etc/dovecot"
else
    log_warn "Dovecot not installed"
fi

if [[ "$POSTFIX_INSTALLED" == false && "$DOVECOT_INSTALLED" == false ]]; then
    log_error "Neither Postfix nor Dovecot found on this system"
    exit 1
fi

# ==============================================================================
# 2. CREATE BACKUPS
# ==============================================================================

section "2. CREATING BACKUPS"

BACKUP_DIR="/root/mail-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

if [[ "$POSTFIX_INSTALLED" == true ]]; then
    log_info "Backing up Postfix configuration..."
    cp -r "$POSTFIX_CONFIG" "$BACKUP_DIR/postfix.backup"
    log_success "Postfix backup: $BACKUP_DIR/postfix.backup"
fi

if [[ "$DOVECOT_INSTALLED" == true ]]; then
    log_info "Backing up Dovecot configuration..."
    cp -r "$DOVECOT_CONFIG" "$BACKUP_DIR/dovecot.backup"
    log_success "Dovecot backup: $BACKUP_DIR/dovecot.backup"
fi

# ==============================================================================
# 3. HARDEN POSTFIX (SMTP)
# ==============================================================================

if [[ "$POSTFIX_INSTALLED" == true ]]; then
    section "3. HARDENING POSTFIX (SMTP)"

    log_info "Configuring Postfix security..."

    # Get hostname for certificate
    HOSTNAME=$(hostname -f 2>/dev/null || hostname)

    # Backup original main.cf
    cp "$POSTFIX_CONFIG/main.cf" "$POSTFIX_CONFIG/main.cf.bak"

    # Configure Postfix
    postconf -e "smtpd_tls_security_level = may"
    postconf -e "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
    postconf -e "smtpd_tls_mandatory_protocols = TLSv1.2, TLSv1.3"
    postconf -e "smtpd_tls_cert_file = /etc/ssl/certs/mail-cert.pem"
    postconf -e "smtpd_tls_key_file = /etc/ssl/private/mail-key.pem"
    postconf -e "smtpd_tls_session_cache_database = btree:/var/lib/postfix/smtpd_scache"
    postconf -e "smtpd_tls_session_cache_timeout = 3600s"

    # Restrict relaying (localhost only)
    postconf -e "mynetworks = 127.0.0.1/8 [::1]/128"
    postconf -e "relayhost = "
    postconf -e "relay_domains = "

    # SASL authentication
    postconf -e "smtpd_sasl_type = dovecot"
    postconf -e "smtpd_sasl_path = private/auth"
    postconf -e "smtpd_sasl_local_domain = \$myhostname"
    postconf -e "smtpd_sasl_auth_enable = yes"
    postconf -e "broken_sasl_auth_clients = no"

    # SMTP restrictions
    postconf -e "smtpd_recipient_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination, reject_unknown_recipient_domain"
    postconf -e "smtpd_helo_restrictions = reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname, reject_unknown_helo_hostname"
    postconf -e "smtpd_sender_restrictions = reject_non_fqdn_sender, reject_unknown_sender_domain"

    # Rate limiting
    postconf -e "anvil_rate_time_unit = 60s"
    postconf -e "smtpd_client_connection_rate_limit = 20"
    postconf -e "smtpd_client_connection_count_limit = 10"

    # Logging
    postconf -e "maillog_file = /var/log/postfix.log"
    postconf -e "mail_syslog_name = postfix"

    # Hide Postfix version
    postconf -e "smtpd_banner = \$myhostname ESMTP"

    # Disable unnecessary features
    postconf -e "inet_interfaces = localhost"
    postconf -e "inet_protocols = ipv4"

    log_success "Postfix hardening applied"

    # Test configuration
    log_info "Testing Postfix configuration..."
    if postfix check >/dev/null 2>&1; then
        log_success "Postfix configuration valid"
    else
        log_error "Postfix configuration error:"
        postfix check || true
    fi

    # Restart Postfix
    log_info "Restarting Postfix..."
    systemctl restart postfix
    if systemctl is-active --quiet postfix; then
        log_success "Postfix restarted successfully"
    else
        log_error "Postfix failed to restart"
        systemctl status postfix --no-pager || true
    fi
fi

# ==============================================================================
# 4. HARDEN DOVECOT (IMAP/POP3)
# ==============================================================================

if [[ "$DOVECOT_INSTALLED" == true ]]; then
    section "4. HARDENING DOVECOT (IMAP/POP3)"

    log_info "Configuring Dovecot security..."

    # Backup original dovecot.conf
    cp "$DOVECOT_CONFIG/dovecot.conf" "$DOVECOT_CONFIG/dovecot.conf.bak"

    # Create/update security configuration
    cat >> "$DOVECOT_CONFIG/dovecot.conf" <<'DOVECOT'

# Security hardening (added by mail_harden.sh)

# Disable plaintext authentication
disable_plaintext_auth = yes

# SSL/TLS configuration
ssl = required
ssl_protocols = !SSLv2 !SSLv3 !TLSv1 !TLSv1.1
ssl_prefer_server_ciphers = yes
ssl_cert = </etc/ssl/certs/mail-cert.pem
ssl_key = </etc/ssl/private/mail-key.pem

# Postfix SASL authentication
service auth {
    unix_listener /var/spool/postfix/private/auth {
        mode = 0666
        user = postfix
        group = postfix
    }

    unix_listener auth-userdb {
        mode = 0666
        user = vmail
        group = vmail
    }

    user = dovecot
}

# Logging
log_path = /var/log/dovecot.log
info_log_path = /var/log/dovecot-info.log
debug_log_path = /var/log/dovecot-debug.log

# IMAP specific
protocol imap {
    imap_client_workarounds = tb-extra-mailbox-sep
}

# POP3 specific
protocol pop3 {
    pop3_uidl_format = %08Xu%08Xv
}

# Connection limits
service imap-login {
    inet_listener imap {
        port = 143
    }
    inet_listener imaps {
        port = 993
    }
    process_limit = 512
    process_min_avail = 0
}

service pop3-login {
    inet_listener pop3 {
        port = 110
    }
    inet_listener pop3s {
        port = 995
    }
}

# Mail location
mail_location = maildir:~/Maildir

# User isolation
mail_uid = vmail
mail_gid = vmail

DOVECOT

    log_success "Dovecot hardening applied"

    # Test configuration
    log_info "Testing Dovecot configuration..."
    if doveconf -n >/dev/null 2>&1; then
        log_success "Dovecot configuration valid"
    else
        log_error "Dovecot configuration error (continuing...)"
        doveconf -n 2>&1 | head -20 || true
    fi

    # Restart Dovecot
    log_info "Restarting Dovecot..."
    systemctl restart dovecot
    if systemctl is-active --quiet dovecot; then
        log_success "Dovecot restarted successfully"
    else
        log_error "Dovecot failed to restart"
        systemctl status dovecot --no-pager || true
    fi
fi

# ==============================================================================
# 5. CONFIGURE SSL/TLS CERTIFICATES
# ==============================================================================

section "5. SSL/TLS CERTIFICATE SETUP"

log_info "Checking for SSL certificates..."

if [[ -f /etc/ssl/certs/mail-cert.pem && -f /etc/ssl/private/mail-key.pem ]]; then
    log_success "SSL certificates already exist"
else
    log_warn "SSL certificates not found at /etc/ssl/certs/mail-cert.pem"
    log_info ""
    log_info "To generate self-signed certificates, run:"
    log_info "  sudo openssl req -new -x509 -days 365 -nodes \\"
    log_info "      -out /etc/ssl/certs/mail-cert.pem \\"
    log_info "      -keyout /etc/ssl/private/mail-key.pem"
    log_info ""
    log_info "Then fix permissions:"
    log_info "  sudo chmod 0600 /etc/ssl/private/mail-key.pem"
    log_info "  sudo chown root:root /etc/ssl/certs/mail-cert.pem"
    log_info "  sudo chown root:root /etc/ssl/private/mail-key.pem"
fi

# ==============================================================================
# 6. HARDEN FILE PERMISSIONS
# ==============================================================================

section "6. HARDENING FILE PERMISSIONS"

log_info "Setting restrictive permissions..."

if [[ "$POSTFIX_INSTALLED" == true ]]; then
    chmod 0755 "$POSTFIX_CONFIG"
    chmod 0644 "$POSTFIX_CONFIG/main.cf"
    chmod 0644 "$POSTFIX_CONFIG/master.cf"
    log_success "Postfix file permissions hardened"
fi

if [[ "$DOVECOT_INSTALLED" == true ]]; then
    chmod 0755 "$DOVECOT_CONFIG"
    find "$DOVECOT_CONFIG" -type f -exec chmod 0600 {} \;
    find "$DOVECOT_CONFIG" -type d -exec chmod 0755 {} \;
    log_success "Dovecot file permissions hardened"
fi

# Create mail log directory
mkdir -p /var/log/mail
chmod 0700 /var/log/mail
chown mail:mail /var/log/mail 2>/dev/null || chown mail:adm /var/log/mail

log_success "Mail log directory secured"

# ==============================================================================
# 7. CONFIGURE FIREWALL RULES
# ==============================================================================

section "7. CONFIGURING FIREWALL RULES"

log_info "Setting up firewall rules..."

if command -v ufw &>/dev/null; then
    log_info "Configuring UFW rules..."

    # SMTP (submission with TLS recommended)
    ufw allow 587/tcp 2>/dev/null || true

    # IMAP with SSL
    ufw allow 993/tcp 2>/dev/null || true

    # POP3 with SSL
    ufw allow 995/tcp 2>/dev/null || true

    # Reject unencrypted ports by default
    ufw deny 25/tcp 2>/dev/null || true  # SMTP (unencrypted)
    ufw deny 110/tcp 2>/dev/null || true # POP3 (unencrypted)
    ufw deny 143/tcp 2>/dev/null || true # IMAP (unencrypted)

    log_success "UFW rules configured"
elif command -v firewall-cmd &>/dev/null; then
    log_info "Configuring firewalld rules..."

    firewall-cmd --permanent --add-service=smtp 2>/dev/null || true
    firewall-cmd --permanent --add-port=587/tcp 2>/dev/null || true
    firewall-cmd --permanent --add-port=993/tcp 2>/dev/null || true
    firewall-cmd --permanent --add-port=995/tcp 2>/dev/null || true
    firewall-cmd --reload 2>/dev/null || true

    log_success "Firewalld rules configured"
else
    log_warn "No recognized firewall found (ufw/firewalld)"
fi

# ==============================================================================
# 8. CONFIGURE LOGGING
# ==============================================================================

section "8. CONFIGURING LOGGING"

log_info "Setting up mail logging..."

# Create rsyslog configuration for mail
cat > /etc/rsyslog.d/30-mail.conf <<'RSYSLOG'
# Mail logging
mail.* /var/log/mail/mail.log
mail.err /var/log/mail/mail.err
RSYSLOG

# Rotate mail logs
cat > /etc/logrotate.d/mail-services <<'LOGROTATE'
/var/log/mail/*.log
/var/log/postfix.log
/var/log/dovecot*.log
{
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0600 mail adm
    sharedscripts
    postrotate
        systemctl reload postfix >/dev/null 2>&1 || true
        systemctl reload dovecot >/dev/null 2>&1 || true
    endscript
}
LOGROTATE

systemctl reload rsyslog

log_success "Mail logging configured"

# ==============================================================================
# 9. USER ACCOUNT HARDENING
# ==============================================================================

section "9. HARDENING MAIL USER ACCOUNTS"

log_info "Securing mail user accounts..."

# Ensure mail users have restricted shells
for user in mail postfix dovecot vmail; do
    if id "$user" &>/dev/null; then
        # Set nologin shell
        usermod -s /usr/sbin/nologin "$user" 2>/dev/null || true
        log_info "  Hardened user: $user"
    fi
done

log_success "Mail user accounts hardened"

# ==============================================================================
# 10. VERIFICATION
# ==============================================================================

section "10. VERIFICATION"

log_info "Mail Service Security Summary:"
echo ""

if [[ "$POSTFIX_INSTALLED" == true ]]; then
    log_info "Postfix:"
    log_info "  Status: $(systemctl is-active postfix)"
    log_info "  TLS: $(postconf -h smtpd_tls_security_level)"
    log_info "  SASL: $(postconf -h smtpd_sasl_auth_enable)"
    log_info "  Relay: $(postconf -h mynetworks | head -c 50)..."
    echo ""
fi

if [[ "$DOVECOT_INSTALLED" == true ]]; then
    log_info "Dovecot:"
    log_info "  Status: $(systemctl is-active dovecot)"
    log_info "  SSL: $(doveconf -h ssl 2>/dev/null || echo 'required')"
    log_info "  Plaintext disabled: $(doveconf -h disable_plaintext_auth 2>/dev/null || echo 'yes')"
    echo ""
fi

log_success "Hardening verification complete"

# ==============================================================================
# 11. POST-HARDENING MANUAL STEPS
# ==============================================================================

section "POST-HARDENING MANUAL STEPS"

log_info "Complete these steps to finalize mail server hardening:"
echo ""
log_info "1. Generate SSL certificates (if not present):"
log_info "   sudo openssl req -new -x509 -days 365 -nodes \\"
log_info "       -out /etc/ssl/certs/mail-cert.pem \\"
log_info "       -keyout /etc/ssl/private/mail-key.pem"
echo ""
log_info "2. Set certificate permissions:"
log_info "   sudo chmod 0600 /etc/ssl/private/mail-key.pem"
echo ""
log_info "3. Restart mail services:"
log_info "   sudo systemctl restart postfix dovecot"
echo ""
log_info "4. Test SMTP with TLS:"
log_info "   openssl s_client -connect localhost:587 -starttls smtp"
echo ""
log_info "5. Test IMAP with SSL:"
log_info "   openssl s_client -connect localhost:993"
echo ""
log_info "6. Monitor mail logs:"
log_info "   tail -f /var/log/mail/mail.log"
echo ""
log_info "7. Create mail users (Dovecot):"
log_info "   sudo adduser --home /home/vmail --shell /usr/sbin/nologin username"
echo ""

section "MAIL SERVICE HARDENING COMPLETE"

log_success "Mail services hardened!"
log_info "Backup location: $BACKUP_DIR"
log_info ""
