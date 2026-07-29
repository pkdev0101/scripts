#!/usr/bin/env bash
###############################################################################
# Secure and configure vsftpd
#
# Includes the requested scoring settings:
#   xferlog_enable=YES
#   chmod_enable=NO
#   ssl_enable=YES
#   ssl_tlsv1=YES
#   max_login_fails=3
#   write_enable=NO
#   /etc/ssl/private/vsftpd.key mode 600
#
# Run:
#   chmod +x secure-vsftpd-updated.sh
#   sudo ./secure-vsftpd-updated.sh
###############################################################################

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo:"
    echo "  sudo ./secure-vsftpd-updated.sh"
    exit 1
fi

CONFIG="/etc/vsftpd.conf"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/vsftpd.conf.backup.${TIMESTAMP}"
CERT_FILE="/etc/ssl/certs/vsftpd.crt"
KEY_FILE="/etc/ssl/private/vsftpd.key"
PASV_MIN_PORT="64000"
PASV_MAX_PORT="65535"

set_option() {
    local key="$1"
    local value="$2"
    local temporary

    temporary="$(mktemp)"

    # Remove every existing active or commented copy of this option.
    awk -v key="$key" '
        $0 !~ "^[[:space:]]*#?[[:space:]]*" key "[[:space:]]*="
    ' "$CONFIG" > "$temporary"

    printf '%s=%s\n' "$key" "$value" >> "$temporary"

    install -m 644 -o root -g root "$temporary" "$CONFIG"
    rm -f "$temporary"
}

echo "================================"
echo "Installing VSFTPD requirements"
echo "================================"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y vsftpd openssl ufw

echo
echo "================================"
echo "Checking for .netrc files"
echo "================================"

find /root /home -xdev -type f -name '.netrc' \
    -printf '%m %u:%g %p\n' 2>/dev/null || true

echo
echo "Review any .netrc files above because they may contain stored credentials."

echo
echo "================================"
echo "Backing up /etc/vsftpd.conf"
echo "================================"

if [[ -f "$CONFIG" ]]; then
    cp -a -- "$CONFIG" "$BACKUP"
    echo "Backup created: $BACKUP"
else
    install -m 644 -o root -g root /dev/null "$CONFIG"
    echo "Created new configuration: $CONFIG"
fi

echo
echo "================================"
echo "Creating TLS certificate if missing"
echo "================================"

install -d -m 700 -o root -g root /etc/ssl/private
install -d -m 755 -o root -g root /etc/ssl/certs

if [[ ! -s "$KEY_FILE" || ! -s "$CERT_FILE" ]]; then
    HOSTNAME_VALUE="$(hostname -f 2>/dev/null || hostname)"

    openssl req \
        -x509 \
        -nodes \
        -newkey rsa:3072 \
        -sha256 \
        -days 825 \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -subj "/C=US/ST=California/L=San Diego/O=Local Server/OU=FTP/CN=${HOSTNAME_VALUE}"
fi

chown root:root "$KEY_FILE" "$CERT_FILE"
chmod 600 "$KEY_FILE"
chmod 644 "$CERT_FILE"

echo
echo "================================"
echo "Writing hardened VSFTPD settings"
echo "================================"

# Listener settings
set_option listen YES
set_option listen_ipv6 NO
set_option listen_port 21

# Local-user access
set_option anonymous_enable NO
set_option local_enable YES
set_option write_enable NO
set_option local_umask 027

# Restrict local users to their home directories
set_option chroot_local_user YES
set_option allow_writeable_chroot NO

# Required connection and protocol logging
set_option xferlog_enable YES
set_option xferlog_std_format NO
set_option log_ftp_protocol YES
set_option dual_log_enable YES
set_option vsftpd_log_file /var/log/vsftpd.log
set_option xferlog_file /var/log/xferlog

# Required: prevent FTP clients from changing file permissions
set_option chmod_enable NO

# Disable risky or unnecessary FTP behavior
set_option force_dot_files NO
set_option ascii_download_enable NO
set_option ascii_upload_enable NO
set_option ls_recurse_enable NO
set_option hide_ids YES
set_option delete_failed_uploads YES

# Required SSL/TLS settings
set_option ssl_enable YES
set_option ssl_tlsv1 YES
set_option ssl_sslv2 NO
set_option ssl_sslv3 NO
set_option allow_anon_ssl NO
set_option force_local_logins_ssl YES
set_option force_local_data_ssl YES
set_option require_ssl_reuse NO
set_option ssl_ciphers HIGH
set_option rsa_cert_file "$CERT_FILE"
set_option rsa_private_key_file "$KEY_FILE"

# Required: disconnect after three failed login attempts
set_option max_login_fails 3

# Session and connection limits
set_option idle_session_timeout 300
set_option data_connection_timeout 120
set_option accept_timeout 60
set_option connect_timeout 60
set_option max_clients 25
set_option max_per_ip 5

# Passive FTP ports
set_option pasv_enable YES
set_option pasv_min_port "$PASV_MIN_PORT"
set_option pasv_max_port "$PASV_MAX_PORT"

# Service account and PAM configuration
set_option pam_service_name vsftpd
set_option secure_chroot_dir /var/run/vsftpd/empty
set_option nopriv_user nobody
set_option ftpd_banner "Authorized access only."

# Remove insecure directives that should never remain.
sed -i -E \
    '/^[[:space:]]*chown_username[[:space:]]*=/d;
     /^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*YES/d;
     /^[[:space:]]*ascii_download_enable[[:space:]]*=[[:space:]]*YES/d;
     /^[[:space:]]*ascii_upload_enable[[:space:]]*=[[:space:]]*YES/d;
     /^[[:space:]]*chmod_enable[[:space:]]*=[[:space:]]*YES/d;
     /^[[:space:]]*ssl_enable[[:space:]]*=[[:space:]]*NO/d' \
    "$CONFIG"

# Reassert scoring-critical values after cleanup.
set_option anonymous_enable NO
set_option write_enable NO
set_option xferlog_enable YES
set_option chmod_enable NO
set_option ssl_enable YES
set_option ssl_tlsv1 YES
set_option max_login_fails 3

chown root:root "$CONFIG"
chmod 644 "$CONFIG"

echo
echo "================================"
echo "Preparing runtime and log paths"
echo "================================"

install -d -m 755 -o root -g root /var/run/vsftpd/empty

touch /var/log/vsftpd.log /var/log/xferlog
chown root:adm /var/log/vsftpd.log /var/log/xferlog 2>/dev/null || \
    chown root:root /var/log/vsftpd.log /var/log/xferlog
chmod 640 /var/log/vsftpd.log /var/log/xferlog

echo
echo "================================"
echo "Updating /etc/hosts.allow"
echo "================================"

touch /etc/hosts.allow
grep -Fxq 'vsftpd: ALL' /etc/hosts.allow ||
    echo 'vsftpd: ALL' >> /etc/hosts.allow

chown root:root /etc/hosts.allow
chmod 644 /etc/hosts.allow

echo
echo "================================"
echo "Configuring firewall"
echo "================================"

ufw allow 21/tcp
ufw allow "${PASV_MIN_PORT}:${PASV_MAX_PORT}/tcp"
ufw --force enable

# Add equivalent runtime iptables rules only when missing.
iptables -C INPUT -p tcp --dport 21 -j ACCEPT 2>/dev/null ||
    iptables -I INPUT -p tcp --dport 21 -j ACCEPT

iptables -C INPUT -p tcp \
    --dport "${PASV_MIN_PORT}:${PASV_MAX_PORT}" \
    -j ACCEPT 2>/dev/null ||
iptables -I INPUT -p tcp \
    --dport "${PASV_MIN_PORT}:${PASV_MAX_PORT}" \
    -j ACCEPT

echo
echo "================================"
echo "Checking required configuration"
echo "================================"

REQUIRED_SETTINGS=(
    "anonymous_enable=NO"
    "chroot_local_user=YES"
    "xferlog_enable=YES"
    "xferlog_std_format=NO"
    "log_ftp_protocol=YES"
    "force_dot_files=NO"
    "write_enable=NO"
    "chmod_enable=NO"
    "ssl_enable=YES"
    "ssl_tlsv1=YES"
    "max_login_fails=3"
)

validation_failed=0

for setting in "${REQUIRED_SETTINGS[@]}"; do
    if grep -Fxq "$setting" "$CONFIG"; then
        echo "PASS: $setting"
    else
        echo "FAIL: $setting"
        validation_failed=1
    fi
done

if grep -nE \
    '^[[:space:]]*(anonymous_enable=YES|write_enable=YES|chmod_enable=YES|ssl_enable=NO|ascii_download_enable=YES|ascii_upload_enable=YES)' \
    "$CONFIG"; then
    echo "FAIL: One or more insecure settings remain."
    validation_failed=1
fi

if [[ ! -r "$CERT_FILE" ]]; then
    echo "FAIL: TLS certificate is missing or unreadable: $CERT_FILE"
    validation_failed=1
else
    echo "PASS: TLS certificate exists."
fi

if [[ ! -r "$KEY_FILE" ]]; then
    echo "FAIL: TLS private key is missing or unreadable: $KEY_FILE"
    validation_failed=1
else
    key_owner="$(stat -c '%U:%G' "$KEY_FILE")"
    key_mode="$(stat -c '%a' "$KEY_FILE")"

    if [[ "$key_owner" == "root:root" && "$key_mode" == "600" ]]; then
        echo "PASS: TLS private key is root:root mode 600."
    else
        echo "FAIL: TLS private key is $key_owner mode $key_mode; expected root:root 600."
        validation_failed=1
    fi
fi

if (( validation_failed != 0 )); then
    echo
    echo "Configuration validation failed."
    echo "Restoring backup if available."

    if [[ -f "$BACKUP" ]]; then
        cp -a -- "$BACKUP" "$CONFIG"
    fi

    exit 1
fi

echo
echo "================================"
echo "Restarting VSFTPD"
echo "================================"

systemctl enable vsftpd

if systemctl restart vsftpd; then
    echo "VSFTPD restarted successfully."
else
    echo "VSFTPD failed to restart."

    journalctl -u vsftpd --no-pager -n 50 || true

    if [[ -f "$BACKUP" ]]; then
        echo "Restoring previous configuration."
        cp -a -- "$BACKUP" "$CONFIG"
        systemctl restart vsftpd || true
    fi

    exit 1
fi

echo
echo "================================"
echo "Final status"
echo "================================"

systemctl --no-pager --full status vsftpd || true

echo
echo "FTP listener:"
ss -lntp | grep -E '(:21[[:space:]]|:21$)' || true

echo
echo "Firewall:"
ufw status verbose

echo
echo "VSFTPD configuration permissions:"
stat -c '%A %a %U:%G %n' "$CONFIG"

echo
echo "Required VSFTPD values:"
grep -E \
    '^(anonymous_enable|chroot_local_user|xferlog_enable|xferlog_std_format|log_ftp_protocol|force_dot_files|write_enable|chmod_enable|ssl_enable|ssl_tlsv1|max_login_fails)=' \
    "$CONFIG"

echo
echo "Completed."
echo "Configuration: $CONFIG"
echo "Backup:        $BACKUP"
echo "Certificate:   $CERT_FILE"
echo "Private key:   $KEY_FILE"
echo "Passive ports: $PASV_MIN_PORT-$PASV_MAX_PORT"
