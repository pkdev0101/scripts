#!/usr/bin/env bash
###############################################################################
# Harden vsftpd
#
# Run:
#   chmod +x secure-vsftpd.sh
#   sudo ./secure-vsftpd.sh
###############################################################################

set -Eeuo pipefail
IFS=$'\n\t'

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo:"
    echo "  sudo ./secure-vsftpd.sh"
    exit 1
fi

CONFIG="/etc/vsftpd.conf"
BACKUP="/root/vsftpd.conf.backup.$(date +%Y%m%d-%H%M%S)"
PASV_MIN_PORT="64000"
PASV_MAX_PORT="65535"
CERT_FILE="/etc/ssl/private/vsftpd.pem"

set_option() {
    local key="$1"
    local value="$2"

    if grep -qE "^[[:space:]]*#?[[:space:]]*${key}=" "$CONFIG"; then
        sed -i -E \
            "s|^[[:space:]]*#?[[:space:]]*${key}=.*|${key}=${value}|" \
            "$CONFIG"
    else
        printf '%s=%s\n' "$key" "$value" >> "$CONFIG"
    fi
}

echo "================================"
echo "Installing required packages"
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
echo "Review any .netrc files above."
echo "They may contain stored FTP credentials."

echo
echo "================================"
echo "Backing up VSFTPD configuration"
echo "================================"

if [[ -f "$CONFIG" ]]; then
    cp -a "$CONFIG" "$BACKUP"
    echo "Backup created: $BACKUP"
else
    install -m 600 -o root -g root /dev/null "$CONFIG"
fi

echo
echo "================================"
echo "Creating TLS certificate if needed"
echo "================================"

install -d -m 700 -o root -g root /etc/ssl/private

if [[ ! -s "$CERT_FILE" ]]; then
    openssl req \
        -x509 \
        -nodes \
        -newkey rsa:3072 \
        -sha256 \
        -days 825 \
        -keyout "$CERT_FILE" \
        -out "$CERT_FILE" \
        -subj "/C=US/ST=California/L=San Diego/O=Local Server/OU=FTP/CN=$(hostname -f 2>/dev/null || hostname)"
fi

chown root:root "$CERT_FILE"
chmod 600 "$CERT_FILE"

echo
echo "================================"
echo "Hardening VSFTPD configuration"
echo "================================"

set_option listen YES
set_option listen_ipv6 NO

set_option anonymous_enable NO
set_option local_enable YES
set_option write_enable YES
set_option local_umask 027

set_option chroot_local_user YES
set_option allow_writeable_chroot NO

set_option xferlog_enable YES
set_option xferlog_std_format NO
set_option log_ftp_protocol YES
set_option dual_log_enable YES
set_option vsftpd_log_file /var/log/vsftpd.log

set_option force_dot_files NO
set_option ascii_download_enable NO
set_option ascii_upload_enable NO
set_option ls_recurse_enable NO
set_option hide_ids YES

set_option ssl_enable YES
set_option allow_anon_ssl NO
set_option force_local_logins_ssl YES
set_option force_local_data_ssl YES
set_option ssl_sslv2 NO
set_option ssl_sslv3 NO
set_option ssl_tlsv1 NO
set_option ssl_tlsv1_1 NO
set_option ssl_tlsv1_2 YES
set_option ssl_tlsv1_3 YES
set_option require_ssl_reuse NO
set_option ssl_ciphers HIGH
set_option rsa_cert_file "$CERT_FILE"
set_option rsa_private_key_file "$CERT_FILE"

set_option pasv_enable YES
set_option pasv_min_port "$PASV_MIN_PORT"
set_option pasv_max_port "$PASV_MAX_PORT"

set_option idle_session_timeout 300
set_option data_connection_timeout 120
set_option max_clients 25
set_option max_per_ip 5

set_option pam_service_name vsftpd
set_option secure_chroot_dir /var/run/vsftpd/empty
set_option nopriv_user nobody
set_option ftpd_banner "Authorized access only."

# Remove insecure or obsolete settings if present.
sed -i -E \
    '/^[[:space:]]*chown_username=/d;
     /^[[:space:]]*ascii_download_enable=YES/d;
     /^[[:space:]]*ascii_upload_enable=YES/d;
     /^[[:space:]]*anonymous_enable=YES/d;
     /^[[:space:]]*ssl_enable=NO/d' \
    "$CONFIG"

# Reassert the required values in case a duplicate bad line was removed.
set_option anonymous_enable NO
set_option ascii_download_enable NO
set_option ascii_upload_enable NO
set_option ssl_enable YES

chown root:root "$CONFIG"
chmod 600 "$CONFIG"

install -d -m 755 -o root -g root /var/run/vsftpd/empty
touch /var/log/vsftpd.log
chown root:adm /var/log/vsftpd.log 2>/dev/null || \
    chown root:root /var/log/vsftpd.log
chmod 640 /var/log/vsftpd.log

echo
echo "================================"
echo "Updating TCP wrappers"
echo "================================"

touch /etc/hosts.allow
grep -Fxq 'vsftpd: ALL' /etc/hosts.allow ||
    echo 'vsftpd: ALL' >> /etc/hosts.allow

chown root:root /etc/hosts.allow
chmod 644 /etc/hosts.allow

echo
echo "================================"
echo "Updating firewall"
echo "================================"

ufw allow 21/tcp
ufw allow "${PASV_MIN_PORT}:${PASV_MAX_PORT}/tcp"
ufw --force enable

# Add iptables rules only when they do not already exist.
iptables -C INPUT -p tcp --dport 21 -j ACCEPT 2>/dev/null ||
    iptables -I INPUT -p tcp --dport 21 -j ACCEPT

iptables -C INPUT -p tcp --dport "${PASV_MIN_PORT}:${PASV_MAX_PORT}" -j ACCEPT \
    2>/dev/null ||
    iptables -I INPUT -p tcp \
        --dport "${PASV_MIN_PORT}:${PASV_MAX_PORT}" \
        -j ACCEPT

echo
echo "================================"
echo "Validating configuration"
echo "================================"

if grep -nE \
    '^(anonymous_enable=YES|ssl_enable=NO|ascii_download_enable=YES|ascii_upload_enable=YES)' \
    "$CONFIG"; then
    echo "ERROR: insecure VSFTPD settings remain."
    exit 1
fi

if [[ ! -r "$CERT_FILE" ]]; then
    echo "ERROR: TLS certificate is missing: $CERT_FILE"
    exit 1
fi

systemctl enable vsftpd
systemctl restart vsftpd

echo
echo "================================"
echo "VSFTPD status"
echo "================================"

systemctl --no-pager --full status vsftpd || true

echo
echo "Listening FTP port:"
ss -lntp | grep ':21 ' || true

echo
echo "Firewall status:"
ufw status verbose

echo
echo "Completed."
echo "Configuration: $CONFIG"
echo "Backup:        $BACKUP"
echo "TLS cert:      $CERT_FILE"
echo "Passive ports: $PASV_MIN_PORT-$PASV_MAX_PORT"
