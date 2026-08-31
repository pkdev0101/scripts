#!/usr/bin/env bash
#
# mail_harden_ubuntu_mint.sh
#
# Postfix + Dovecot hardening for:
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#   - Linux Mint 21.x
#
# Designed for the Debian/Ubuntu Postfix + Dovecot package layout.
#
# Defaults:
#   - Preserve existing application/mailbox architecture where possible.
#   - Harden TLS to TLS 1.2+.
#   - Harden SMTP relay and SASL settings.
#   - Use Dovecot conf.d drop-in instead of appending to dovecot.conf.
#   - Keep existing mail_location / UID / GID settings untouched.
#   - Do NOT alter UFW unless CONFIGURE_UFW=1.
#   - Do NOT change system-account shells.
#   - Back up configs and roll back on validation/restart failure.
#
# Optional:
#   LOCAL_ONLY=1       Bind Postfix to loopback only (default: preserve current setting)
#   CONFIGURE_UFW=1    Add mail-service UFW rules (default: audit only)
#
# Example:
#   sudo ./mail_harden_ubuntu_mint.sh
#
# Local lab:
#   sudo env LOCAL_ONLY=1 ./mail_harden_ubuntu_mint.sh
#

set -Eeuo pipefail
umask 077

LOCAL_ONLY="${LOCAL_ONLY:-0}"
CONFIGURE_UFW="${CONFIGURE_UFW:-0}"

POSTFIX_DIR="/etc/postfix"
DOVECOT_DIR="/etc/dovecot"
DOVECOT_HARDEN_CONF="/etc/dovecot/conf.d/99-mail-hardening.conf"

CERT_FILE="/etc/ssl/certs/mail-cert.pem"
KEY_FILE="/etc/ssl/private/mail-key.pem"

RSYSLOG_MAIL_CONF="/etc/rsyslog.d/30-mail-hardening.conf"
LOGROTATE_MAIL_CONF="/etc/logrotate.d/mail-hardening"

BACKUP_DIR="/root/mail-hardening-backup-$(date +%Y%m%d-%H%M%S)"

POSTFIX_INSTALLED=0
DOVECOT_INSTALLED=0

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

require_root() {
    [[ $EUID -eq 0 ]] || die "Run this script with sudo/root."
}

detect_os() {
    [[ -r /etc/os-release ]] || die "/etc/os-release not found."

    # shellcheck disable=SC1091
    . /etc/os-release

    case "${ID:-}" in
        ubuntu)
            case "${VERSION_ID:-}" in
                22.04|24.04) ;;
                *)
                    die "Supported Ubuntu versions: 22.04 and 24.04."
                    ;;
            esac
            ;;
        linuxmint)
            case "${VERSION_ID:-}" in
                21|21.*) ;;
                *)
                    die "Supported Linux Mint version: 21.x."
                    ;;
            esac
            ;;
        *)
            die "Supported systems: Ubuntu 22.04/24.04 and Linux Mint 21.x."
            ;;
    esac

    success "Detected OS: ${PRETTY_NAME:-unknown}"
}

pkg_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null |
        grep -q '^install ok installed$'
}

detect_services() {
    section "1. DETECTING MAIL SERVICES"

    if pkg_installed postfix && command -v postconf >/dev/null 2>&1; then
        POSTFIX_INSTALLED=1
        success "Postfix found: $(postconf mail_version 2>/dev/null | awk '{print $3}')"
    else
        warn "Postfix is not installed."
    fi

    if pkg_installed dovecot-core && command -v doveconf >/dev/null 2>&1; then
        DOVECOT_INSTALLED=1
        DOVECOT_VERSION="$(dovecot --version 2>/dev/null || true)"
        success "Dovecot found: ${DOVECOT_VERSION:-unknown version}"
    else
        warn "Dovecot is not installed."
    fi

    if [[ "$POSTFIX_INSTALLED" -eq 0 && "$DOVECOT_INSTALLED" -eq 0 ]]; then
        die "Neither Postfix nor Dovecot is installed."
    fi
}

backup_configs() {
    section "2. CREATING BACKUPS"

    mkdir -p "$BACKUP_DIR"

    if [[ "$POSTFIX_INSTALLED" -eq 1 && -d "$POSTFIX_DIR" ]]; then
        cp -a "$POSTFIX_DIR" "$BACKUP_DIR/postfix"
        success "Postfix backup: $BACKUP_DIR/postfix"
    fi

    if [[ "$DOVECOT_INSTALLED" -eq 1 && -d "$DOVECOT_DIR" ]]; then
        cp -a "$DOVECOT_DIR" "$BACKUP_DIR/dovecot"
        success "Dovecot backup: $BACKUP_DIR/dovecot"
    fi

    for f in "$RSYSLOG_MAIL_CONF" "$LOGROTATE_MAIL_CONF"; do
        if [[ -e "$f" ]]; then
            mkdir -p "$BACKUP_DIR/extra"
            cp -a "$f" "$BACKUP_DIR/extra/$(basename "$f")"
        fi
    done
}

restore_configs() {
    warn "Restoring mail configuration from backup..."

    if [[ -d "$BACKUP_DIR/postfix" ]]; then
        rm -rf "$POSTFIX_DIR"
        cp -a "$BACKUP_DIR/postfix" "$POSTFIX_DIR"
    fi

    if [[ -d "$BACKUP_DIR/dovecot" ]]; then
        rm -rf "$DOVECOT_DIR"
        cp -a "$BACKUP_DIR/dovecot" "$DOVECOT_DIR"
    fi

    if [[ -d "$BACKUP_DIR/extra" ]]; then
        [[ -f "$BACKUP_DIR/extra/$(basename "$RSYSLOG_MAIL_CONF")" ]] &&
            cp -a "$BACKUP_DIR/extra/$(basename "$RSYSLOG_MAIL_CONF")" "$RSYSLOG_MAIL_CONF"
        [[ -f "$BACKUP_DIR/extra/$(basename "$LOGROTATE_MAIL_CONF")" ]] &&
            cp -a "$BACKUP_DIR/extra/$(basename "$LOGROTATE_MAIL_CONF")" "$LOGROTATE_MAIL_CONF"
    fi

    systemctl restart dovecot 2>/dev/null || true
    systemctl restart postfix 2>/dev/null || true
}

failure_rollback() {
    error "$*"
    restore_configs
    die "Hardening failed. Original mail configuration was restored."
}

ensure_certificate() {
    section "3. TLS CERTIFICATE SETUP"

    if [[ -s "$CERT_FILE" && -s "$KEY_FILE" ]]; then
        success "Existing mail TLS certificate found."
    else
        command -v openssl >/dev/null 2>&1 ||
            die "openssl is required to generate a lab certificate."

        HOST_FQDN="$(hostname -f 2>/dev/null || hostname)"
        [[ -n "$HOST_FQDN" ]] || HOST_FQDN="localhost"

        info "Generating self-signed TLS certificate: $HOST_FQDN"

        openssl req \
            -x509 \
            -newkey rsa:2048 \
            -sha256 \
            -nodes \
            -days 365 \
            -subj "/CN=$HOST_FQDN" \
            -keyout "$KEY_FILE" \
            -out "$CERT_FILE" \
            >/dev/null 2>&1

        success "Self-signed certificate generated."
    fi

    chown root:root "$CERT_FILE" "$KEY_FILE"
    chmod 0644 "$CERT_FILE"
    chmod 0600 "$KEY_FILE"

    stat -Lc '    %A %a %U:%G %n' "$CERT_FILE" "$KEY_FILE" 2>/dev/null || true
}

postconf_set() {
    local key="$1"
    local value="$2"
    postconf -e "${key} = ${value}"
}

harden_postfix() {
    [[ "$POSTFIX_INSTALLED" -eq 1 ]] || return 0

    section "4. HARDENING POSTFIX (SMTP)"

    # TLS: Ubuntu 22.04 / Mint 21 and Ubuntu 24.04 ship Postfix versions
    # supporting the >=TLSv1.2 syntax.
    postconf_set "smtpd_tls_security_level" "may"
    postconf_set "smtpd_tls_protocols" ">=TLSv1.2"
    postconf_set "smtpd_tls_mandatory_protocols" ">=TLSv1.2"
    postconf_set "smtpd_tls_cert_file" "$CERT_FILE"
    postconf_set "smtpd_tls_key_file" "$KEY_FILE"
    postconf_set "smtpd_tls_auth_only" "yes"
    postconf_set "smtpd_tls_received_header" "yes"

    # Outbound SMTP TLS remains opportunistic so normal Internet delivery is
    # not broken by a remote server with unusual TLS requirements.
    postconf_set "smtp_tls_security_level" "may"

    # Dovecot SASL integration, only when Dovecot is installed.
    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        postconf_set "smtpd_sasl_type" "dovecot"
        postconf_set "smtpd_sasl_path" "private/auth"
        postconf_set "smtpd_sasl_auth_enable" "yes"
        postconf_set "smtpd_sasl_security_options" "noanonymous"
        postconf_set "broken_sasl_auth_clients" "no"
    else
        warn "Dovecot absent; existing Postfix SASL backend was not replaced."
    fi

    # Open-relay protection.
    postconf_set "smtpd_relay_restrictions" \
        "permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination"

    # Preserve application-sensitive sender/HELO restrictions instead of
    # forcing DNS-based rejects that may break local/lab clients.
    postconf_set "disable_vrfy_command" "yes"
    postconf_set "smtpd_banner" '$myhostname ESMTP'

    # Conservative connection limits.
    postconf_set "anvil_rate_time_unit" "60s"
    postconf_set "smtpd_client_connection_rate_limit" "60"
    postconf_set "smtpd_client_connection_count_limit" "30"

    if [[ "$LOCAL_ONLY" == "1" ]]; then
        postconf_set "inet_interfaces" "loopback-only"
        postconf_set "mynetworks" "127.0.0.0/8, [::1]/128"
        success "Postfix restricted to loopback because LOCAL_ONLY=1."
    else
        info "Existing Postfix inet_interfaces/mynetworks preserved."
    fi

    success "Postfix hardening applied."
}

harden_dovecot() {
    [[ "$DOVECOT_INSTALLED" -eq 1 ]] || return 0

    section "5. HARDENING DOVECOT (IMAP/POP3)"

    mkdir -p "$DOVECOT_DIR/conf.d"

    cat > "$DOVECOT_HARDEN_CONF" <<EOF
# Managed by mail_harden_ubuntu_mint.sh
#
# Ubuntu 22.04 / Ubuntu 24.04 / Linux Mint 21 compatible Dovecot hardening.

# Require encrypted transport for plaintext password mechanisms.
disable_plaintext_auth = yes
auth_mechanisms = plain login

# TLS
ssl = required
ssl_min_protocol = TLSv1.2
ssl_cert = <$CERT_FILE
ssl_key = <$KEY_FILE

# Postfix SMTP AUTH socket.
# 0660 allows Postfix access without making the socket world writable.
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
EOF

    chown root:root "$DOVECOT_HARDEN_CONF"
    chmod 0644 "$DOVECOT_HARDEN_CONF"

    # Deliberately preserve:
    #   mail_location
    #   mail_uid / mail_gid
    #   passdb / userdb
    #   listener addresses and ports
    # so existing mailbox architecture continues to work.
    success "Dovecot hardening drop-in created: $DOVECOT_HARDEN_CONF"
}

harden_permissions() {
    section "6. HARDENING CONFIGURATION PERMISSIONS"

    if [[ "$POSTFIX_INSTALLED" -eq 1 ]]; then
        # Preserve package-required ownership/modes; only remove world-write.
        find "$POSTFIX_DIR" -xdev -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
        find "$POSTFIX_DIR" -xdev -type d -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
        success "Removed world-write permissions from Postfix configuration."
    fi

    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        find "$DOVECOT_DIR" -xdev -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
        find "$DOVECOT_DIR" -xdev -type d -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
        chmod 0644 "$DOVECOT_HARDEN_CONF"
        success "Removed world-write permissions from Dovecot configuration."
    fi

    chmod 0600 "$KEY_FILE"
}

configure_logging() {
    section "7. CONFIGURING MAIL LOGGING"

    if ! command -v rsyslogd >/dev/null 2>&1; then
        warn "rsyslog is not installed; leaving mail logging to journald."
        return 0
    fi

    install -d -o syslog -g adm -m 0750 /var/log/mail

    touch /var/log/mail/mail.log /var/log/mail/mail.err
    chown syslog:adm /var/log/mail/mail.log /var/log/mail/mail.err
    chmod 0640 /var/log/mail/mail.log /var/log/mail/mail.err

    cat > "$RSYSLOG_MAIL_CONF" <<'EOF'
# Managed by mail_harden_ubuntu_mint.sh
mail.*                  /var/log/mail/mail.log
mail.err                /var/log/mail/mail.err
EOF

    chmod 0644 "$RSYSLOG_MAIL_CONF"
    chown root:root "$RSYSLOG_MAIL_CONF"

    if ! rsyslogd -N1 >/dev/null 2>&1; then
        failure_rollback "rsyslog configuration validation failed."
    fi

    cat > "$LOGROTATE_MAIL_CONF" <<'EOF'
/var/log/mail/mail.log /var/log/mail/mail.err {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    su syslog adm
    create 0640 syslog adm
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate >/dev/null 2>&1 || \
            systemctl kill -s HUP rsyslog >/dev/null 2>&1 || true
    endscript
}
EOF

    chmod 0644 "$LOGROTATE_MAIL_CONF"
    chown root:root "$LOGROTATE_MAIL_CONF"

    if command -v logrotate >/dev/null 2>&1; then
        if ! logrotate -d "$LOGROTATE_MAIL_CONF" >/dev/null 2>&1; then
            failure_rollback "logrotate configuration validation failed."
        fi
    fi

    systemctl reload rsyslog 2>/dev/null || systemctl restart rsyslog 2>/dev/null || true

    success "Mail logging configured."
}

configure_firewall() {
    section "8. FIREWALL REVIEW"

    if ! command -v ufw >/dev/null 2>&1; then
        info "UFW is not installed."
        return 0
    fi

    ufw status numbered 2>/dev/null || true

    if [[ "$CONFIGURE_UFW" != "1" ]]; then
        info "UFW left unchanged. Set CONFIGURE_UFW=1 to add mail rules."
        return 0
    fi

    warn "CONFIGURE_UFW=1 requested."

    # Do not deny SMTP/IMAP/POP ports globally: STARTTLS commonly uses 25/110/143.
    # Only add standard service ports.
    ufw allow 25/tcp
    ufw allow 587/tcp
    ufw allow 993/tcp
    ufw allow 995/tcp

    success "UFW mail rules added."
}

validate_configs() {
    section "9. VALIDATING MAIL CONFIGURATION"

    if [[ "$POSTFIX_INSTALLED" -eq 1 ]]; then
        if ! postfix check; then
            failure_rollback "Postfix configuration validation failed."
        fi
        success "Postfix configuration valid."
    fi

    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        if ! doveconf -n >/dev/null; then
            doveconf -n 2>&1 | head -40 || true
            failure_rollback "Dovecot configuration validation failed."
        fi
        success "Dovecot configuration valid."
    fi
}

restart_services() {
    section "10. RESTARTING MAIL SERVICES"

    # Dovecot first so the Postfix SASL socket exists when Postfix starts.
    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        if ! systemctl restart dovecot; then
            journalctl -u dovecot -n 40 --no-pager 2>/dev/null || true
            failure_rollback "Dovecot failed to restart."
        fi

        systemctl is-active --quiet dovecot ||
            failure_rollback "Dovecot is not active after restart."

        success "Dovecot is active."
    fi

    if [[ "$POSTFIX_INSTALLED" -eq 1 ]]; then
        if ! systemctl restart postfix; then
            journalctl -u postfix -n 40 --no-pager 2>/dev/null || true
            failure_rollback "Postfix failed to restart."
        fi

        systemctl is-active --quiet postfix ||
            failure_rollback "Postfix is not active after restart."

        success "Postfix is active."
    fi
}

verify() {
    section "11. VERIFICATION"

    if [[ "$POSTFIX_INSTALLED" -eq 1 ]]; then
        echo
        info "Postfix effective security settings:"
        postconf \
            smtpd_tls_security_level \
            smtpd_tls_protocols \
            smtpd_tls_mandatory_protocols \
            smtpd_tls_auth_only \
            smtpd_sasl_auth_enable \
            smtpd_relay_restrictions \
            disable_vrfy_command \
            inet_interfaces \
            mynetworks 2>/dev/null || true
    fi

    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        echo
        info "Dovecot effective security settings:"
        for setting in \
            ssl \
            ssl_min_protocol \
            disable_plaintext_auth \
            auth_mechanisms
        do
            printf "    %-28s = " "$setting"
            doveconf -h "$setting" 2>/dev/null || echo "unavailable"
        done
    fi

    echo
    info "Mail listeners:"
    ss -ltnp 2>/dev/null |
        grep -E ':(25|110|143|465|587|993|995)[[:space:]]' || true

    echo
    info "TLS key:"
    stat -Lc '    %A %a %U:%G %n' "$KEY_FILE" 2>/dev/null || true

    if [[ "$DOVECOT_INSTALLED" -eq 1 ]]; then
        if [[ -S /var/spool/postfix/private/auth ]]; then
            success "Dovecot/Postfix SASL socket exists."
            stat -Lc '    %A %a %U:%G %n' /var/spool/postfix/private/auth 2>/dev/null || true
        else
            warn "Postfix SASL socket not found at /var/spool/postfix/private/auth."
        fi
    fi
}

create_helper() {
    section "12. CREATING SECURITY CHECK HELPER"

    cat > /usr/local/bin/mail-security-check <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "============================================================"
echo "MAIL SECURITY CHECK"
echo "============================================================"

if command -v postconf >/dev/null 2>&1; then
    echo
    echo "---- Postfix ------------------------------------------------"
    postfix check 2>&1 || true
    postconf \
        smtpd_tls_security_level \
        smtpd_tls_protocols \
        smtpd_tls_mandatory_protocols \
        smtpd_tls_auth_only \
        smtpd_sasl_auth_enable \
        smtpd_relay_restrictions \
        disable_vrfy_command \
        inet_interfaces \
        mynetworks 2>/dev/null || true
fi

if command -v doveconf >/dev/null 2>&1; then
    echo
    echo "---- Dovecot ------------------------------------------------"
    doveconf -n 2>&1 || true
fi

echo
echo "---- Service status -----------------------------------------"
systemctl is-active postfix 2>/dev/null || true
systemctl is-active dovecot 2>/dev/null || true

echo
echo "---- Mail listeners -----------------------------------------"
ss -ltnp 2>/dev/null |
    grep -E ':(25|110|143|465|587|993|995)[[:space:]]' || true

echo
echo "---- SASL socket --------------------------------------------"
stat -Lc '%A %a %U:%G %n' /var/spool/postfix/private/auth 2>/dev/null || true

echo
echo "---- TLS private key ----------------------------------------"
stat -Lc '%A %a %U:%G %n' /etc/ssl/private/mail-key.pem 2>/dev/null || true
EOF

    chmod 0755 /usr/local/bin/mail-security-check
    chown root:root /usr/local/bin/mail-security-check

    success "Created: /usr/local/bin/mail-security-check"
}

require_root
section "MAIL SERVICE SECURITY HARDENING"
detect_os
detect_services
backup_configs
ensure_certificate
harden_postfix
harden_dovecot
harden_permissions
configure_logging
configure_firewall
validate_configs
restart_services
verify
create_helper

section "MAIL SERVICE HARDENING COMPLETE"

success "Postfix/Dovecot hardening completed."
info "Supported targets:"
echo "    Ubuntu 22.04 LTS"
echo "    Ubuntu 24.04 LTS"
echo "    Linux Mint 21.x"
echo
info "Backup:"
echo "    $BACKUP_DIR"
echo
info "Useful checks:"
echo "    sudo postfix check"
echo "    sudo postconf -n"
echo "    sudo doveconf -n"
echo "    sudo mail-security-check"
echo "    sudo journalctl -u postfix -u dovecot -n 100 --no-pager"
echo
info "Optional local-only mode:"
echo "    sudo env LOCAL_ONLY=1 ./mail_harden_ubuntu_mint.sh"
echo "============================================================"