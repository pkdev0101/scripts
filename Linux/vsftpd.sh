#!/usr/bin/env bash
# Secure and configure vsftpd on Ubuntu/Linux Mint.
#
# Explicitly ensures the first TWO screenshot requirements:
#   1) Local users are enabled:
#        local_enable=YES
#   2) Local users are chrooted:
#        chroot_local_user=YES
#
# The third screenshot requirement about a special upload group is
# intentionally NOT configured here.
#
# Required services kept: vsftpd, auditd, and UFW.
# fail2ban is optional and is skipped if unavailable.

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Run this script with sudo:"
    echo "  sudo ./vsftpd_fixed_local_chroot.sh"
    exit 1
fi

CONFIG="/etc/vsftpd.conf"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/vsftpd.conf.backup.${TIMESTAMP}"
CERT_FILE="/etc/ssl/certs/vsftpd.crt"
KEY_FILE="/etc/ssl/private/vsftpd.key"
FTP_ROOT="/srv/ftp"
FTPUSERS_FILE="/etc/ftpusers"
ALLOWLIST_FILE="/etc/vsftpd.user_list"
AUTHORIZED_FTP_USERS=(karadec oz)
PASV_MIN_PORT="64000"
PASV_MAX_PORT="65535"
UFW_PROFILE="/etc/ufw/applications.d/vsftpd"
AUDIT_RULES_FILE="/etc/audit/rules.d/vsftpd.rules"
FAIL2BAN_JAIL="/etc/fail2ban/jail.d/vsftpd.conf"
HAVE_FAIL2BAN=0

echo "================================"
echo "Installing required packages"
echo "================================"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y vsftpd openssl ufw auditd

echo
echo "Attempting optional fail2ban installation..."
if apt-get install -y fail2ban; then
    HAVE_FAIL2BAN=1
    echo "fail2ban installed."
else
    echo "WARNING: fail2ban is unavailable; continuing without it."
    HAVE_FAIL2BAN=0
fi

echo
echo "================================"
echo "Backing up vsftpd configuration"
echo "================================"

if [[ -f "$CONFIG" ]]; then
    cp -a -- "$CONFIG" "$BACKUP"
    echo "Backup created: $BACKUP"
else
    BACKUP=""
    echo "No previous configuration found."
fi

echo
echo "================================"
echo "Preparing TLS certificate"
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
echo "Preparing FTP root and log paths"
echo "================================"

install -d -m 755 -o root -g root "$FTP_ROOT"
install -d -m 755 -o root -g root /var/run/vsftpd/empty

touch /var/log/vsftpd.log /var/log/xferlog

if getent group adm >/dev/null 2>&1; then
    chown root:adm /var/log/vsftpd.log /var/log/xferlog
else
    chown root:root /var/log/vsftpd.log /var/log/xferlog
fi

chmod 640 /var/log/vsftpd.log /var/log/xferlog

echo
echo "================================"
echo "Writing secure vsftpd configuration"
echo "================================"

cat > "$CONFIG" <<EOF
# Managed by vsftpd_fixed_local_chroot.sh

listen=YES
listen_ipv6=NO
listen_port=21

# Screenshot requirement #1:
# Permit authorized local Unix users to authenticate to FTP.
local_enable=YES

# Anonymous FTP remains disabled.
anonymous_enable=NO

# Write access remains disabled globally because the screenshot's third
# requirement (special upload group) is intentionally not configured.
write_enable=NO
local_umask=027

local_root=${FTP_ROOT}

# Screenshot requirement #2:
# Chroot local users so they cannot browse outside the FTP root.
chroot_local_user=YES

# Keep the chroot itself non-writable for safer vsftpd behavior.
allow_writeable_chroot=NO

dirmessage_enable=YES
use_localtime=YES
connect_from_port_20=YES

xferlog_enable=YES
xferlog_std_format=NO
log_ftp_protocol=YES
dual_log_enable=YES
vsftpd_log_file=/var/log/vsftpd.log
xferlog_file=/var/log/xferlog

chmod_enable=NO
force_dot_files=NO
ascii_download_enable=NO
ascii_upload_enable=NO
ls_recurse_enable=NO
hide_ids=YES
delete_failed_uploads=YES

ssl_enable=YES
ssl_sslv2=NO
ssl_sslv3=NO
ssl_tlsv1=NO
allow_anon_ssl=NO
force_local_logins_ssl=YES
force_local_data_ssl=YES
require_ssl_reuse=NO
ssl_ciphers=HIGH
rsa_cert_file=${CERT_FILE}
rsa_private_key_file=${KEY_FILE}

userlist_enable=YES
userlist_deny=NO
userlist_file=${ALLOWLIST_FILE}

max_login_fails=3
idle_session_timeout=300
data_connection_timeout=120
accept_timeout=60
connect_timeout=60
max_clients=25
max_per_ip=5

pasv_enable=YES
pasv_min_port=${PASV_MIN_PORT}
pasv_max_port=${PASV_MAX_PORT}

pam_service_name=vsftpd
secure_chroot_dir=/var/run/vsftpd/empty
nopriv_user=nobody
ftpd_banner=Authorized access only.
EOF

chown root:root "$CONFIG"
chmod 600 "$CONFIG"

echo
echo "================================"
echo "Configuring denied FTP accounts"
echo "================================"

touch "$FTPUSERS_FILE"

DEFAULT_DENIED_ACCOUNTS=(
    root daemon bin sys sync games man lp mail news uucp proxy
    www-data backup list irc nobody
    systemd-network systemd-resolve systemd-timesync
    messagebus sshd ftp gpsd
)

for acct in "${DEFAULT_DENIED_ACCOUNTS[@]}"; do
    getent passwd "$acct" >/dev/null 2>&1 || continue
    grep -Fxq "$acct" "$FTPUSERS_FILE" || echo "$acct" >> "$FTPUSERS_FILE"
done

chown root:root "$FTPUSERS_FILE"
chmod 644 "$FTPUSERS_FILE"

# Configure a dedicated allow-list without replacing the system deny-list.
# The PAM stack may consult /etc/ftpusers separately, so ensure the two
# specifically authorized FTP accounts are not denied there.
echo "Configuring authorized FTP user allow-list"
if [[ -e "$ALLOWLIST_FILE" ]]; then
    cp -a -- "$ALLOWLIST_FILE" "/root/vsftpd.user_list.backup.${TIMESTAMP}"
fi
cp -a -- "$FTPUSERS_FILE" "/root/ftpusers.backup.${TIMESTAMP}"

for acct in "${AUTHORIZED_FTP_USERS[@]}"; do
    if ! getent passwd "$acct" >/dev/null; then
        echo "ERROR: Authorized FTP account does not exist: $acct" >&2
        exit 1
    fi
done

# Write exactly the approved FTP users to a new temporary file, then install.
allowlist_tmp="$(mktemp)"
printf '%s\n' "${AUTHORIZED_FTP_USERS[@]}" > "$allowlist_tmp"
install -o root -g root -m 600 "$allowlist_tmp" "$ALLOWLIST_FILE"
rm -f "$allowlist_tmp"

# Remove approved FTP users from /etc/ftpusers, leaving all other entries intact.
for acct in "${AUTHORIZED_FTP_USERS[@]}"; do
    sed -i "/^${acct}$/d" "$FTPUSERS_FILE"
done
chown root:root "$FTPUSERS_FILE"
chmod 644 "$FTPUSERS_FILE"


echo
echo "================================"
echo "Configuring UFW"
echo "================================"

install -d -m 755 -o root -g root /etc/ufw/applications.d

cat > "$UFW_PROFILE" <<EOF
[vsftpd]
title=Secure FTP server
description=vsftpd control connection and passive data ports
ports=21,${PASV_MIN_PORT}:${PASV_MAX_PORT}/tcp
EOF

chown root:root "$UFW_PROFILE"
chmod 644 "$UFW_PROFILE"

ufw app update vsftpd >/dev/null 2>&1 || true
ufw allow vsftpd comment 'vsftpd FTP control and passive data'
ufw --force enable

echo
echo "================================"
echo "Configuring optional fail2ban"
echo "================================"

if (( HAVE_FAIL2BAN )); then
    install -d -m 755 -o root -g root /etc/fail2ban/jail.d

    cat > "$FAIL2BAN_JAIL" <<EOF
[vsftpd]
enabled = true
port = 21
filter = vsftpd
logpath = /var/log/vsftpd.log
backend = auto
maxretry = 3
findtime = 10m
bantime = 1h
EOF

    chown root:root "$FAIL2BAN_JAIL"
    chmod 644 "$FAIL2BAN_JAIL"

    systemctl enable fail2ban

    if systemctl restart fail2ban; then
        echo "fail2ban restarted successfully."
    else
        echo "WARNING: fail2ban failed to restart."
        journalctl -u fail2ban --no-pager -n 30 || true
    fi
else
    rm -f "$FAIL2BAN_JAIL"
    echo "fail2ban skipped."
fi

echo
echo "================================"
echo "Configuring auditd watches"
echo "================================"

VSFTPD_BIN="$(command -v vsftpd || echo /usr/sbin/vsftpd)"

{
    echo "# Managed by vsftpd_fixed_local_chroot.sh"

    for entry in \
        "$VSFTPD_BIN|wa|vsftpd_binary" \
        "$CONFIG|wa|vsftpd_config" \
        "$KEY_FILE|wa|vsftpd_tls" \
        "$CERT_FILE|wa|vsftpd_tls" \
        "$FTPUSERS_FILE|wa|vsftpd_denylist" \
        "$ALLOWLIST_FILE|wa|vsftpd_allowlist" \
        "/etc/pam.d/vsftpd|wa|vsftpd_pam" \
        "$UFW_PROFILE|wa|vsftpd_firewall" \
        "/var/log/vsftpd.log|wa|vsftpd_logs" \
        "/var/log/xferlog|wa|vsftpd_logs"
    do
        IFS='|' read -r path perms key <<< "$entry"
        [[ -e "$path" ]] || continue
        printf -- '-w %s -p %s -k %s\n' "$path" "$perms" "$key"
    done

    if (( HAVE_FAIL2BAN )) && [[ -e "$FAIL2BAN_JAIL" ]]; then
        printf -- '-w %s -p wa -k vsftpd_fail2ban\n' "$FAIL2BAN_JAIL"
    fi
} > "$AUDIT_RULES_FILE"

chown root:root "$AUDIT_RULES_FILE"
chmod 640 "$AUDIT_RULES_FILE"

systemctl enable auditd

if command -v augenrules >/dev/null 2>&1; then
    augenrules --load
else
    auditctl -R "$AUDIT_RULES_FILE"
fi

echo
echo "================================"
echo "Restarting and validating vsftpd"
echo "================================"

systemctl enable vsftpd

if ! systemctl restart vsftpd; then
    echo "ERROR: vsftpd failed to restart."
    journalctl -u vsftpd --no-pager -n 50 || true

    if [[ -n "$BACKUP" && -f "$BACKUP" ]]; then
        echo "Restoring previous configuration."
        cp -a -- "$BACKUP" "$CONFIG"
        systemctl restart vsftpd || true
    fi

    exit 1
fi

# Explicitly validate the two screenshot requirements plus the rest
# of the important secure baseline.
REQUIRED_SETTINGS=(
    "listen=YES"
    "listen_ipv6=NO"
    "anonymous_enable=NO"

    # Requirement #1
    "local_enable=YES"

    "write_enable=NO"
    "local_root=${FTP_ROOT}"

    # Requirement #2
    "chroot_local_user=YES"

    "allow_writeable_chroot=NO"
    "xferlog_enable=YES"
    "log_ftp_protocol=YES"
    "dual_log_enable=YES"
    "chmod_enable=NO"
    "ssl_enable=YES"
    "ssl_tlsv1=NO"
    "force_local_logins_ssl=YES"
    "force_local_data_ssl=YES"
    "userlist_enable=YES"
    "userlist_deny=NO"
    "userlist_file=${ALLOWLIST_FILE}"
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

if (( validation_failed )); then
    echo "ERROR: configuration validation failed."
    exit 1
fi

echo
echo "================================"
echo "Screenshot requirement check"
echo "================================"

if grep -Fxq "local_enable=YES" "$CONFIG"; then
    echo "PASS: local FTP users are enabled."
else
    echo "FAIL: local_enable=YES is missing."
    exit 1
fi

if grep -Fxq "chroot_local_user=YES" "$CONFIG"; then
    echo "PASS: local FTP users are chrooted."
else
    echo "FAIL: chroot_local_user=YES is missing."
    exit 1
fi

if [[ "$(cat "$ALLOWLIST_FILE")" != $'karadec\noz' ]]; then
    echo "FAIL: FTP allow-list does not contain exactly karadec and oz."
    exit 1
fi
for acct in "${AUTHORIZED_FTP_USERS[@]}"; do
    if grep -Fxq "$acct" "$FTPUSERS_FILE"; then
        echo "FAIL: Authorized FTP user $acct is still blocked by /etc/ftpusers."
        exit 1
    fi
done
echo "PASS: FTP allow-list contains only karadec and oz."
echo "INFO: special upload-group configuration was intentionally not added."

echo
echo "================================"
echo "Final status"
echo "================================"

systemctl --no-pager --full status vsftpd || true

echo
echo "FTP listener:"
ss -lntp | grep -E '(:21[[:space:]]|:21$)' || true

echo
echo "UFW:"
ufw status verbose

echo
echo "TLS certificate:"
openssl x509 -in "$CERT_FILE" -noout -subject -issuer -dates

echo
echo "Configuration and key permissions:"
stat -c '%A %a %U:%G %n' "$CONFIG" "$CERT_FILE" "$KEY_FILE"

echo
echo "Required screenshot settings:"
grep -E '^(local_enable|chroot_local_user|userlist_enable|userlist_deny|userlist_file)=' "$CONFIG" || true
echo "FTP allow-list:"
cat "$ALLOWLIST_FILE"

echo
echo "Recent vsftpd log entries:"
tail -n 20 /var/log/vsftpd.log 2>/dev/null || true

echo
echo "Audit rules:"
auditctl -l 2>/dev/null | grep -i vsftpd || true

if (( HAVE_FAIL2BAN )); then
    echo
    echo "fail2ban status:"
    fail2ban-client status vsftpd 2>/dev/null || true
fi

echo
echo "Completed successfully."
echo "Configuration: $CONFIG"
echo "Backup:        ${BACKUP:-none}"
echo "FTP root:      $FTP_ROOT"
echo "Certificate:   $CERT_FILE"
echo "Private key:   $KEY_FILE"
