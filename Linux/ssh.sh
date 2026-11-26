#!/usr/bin/env bash
# OpenSSH hardening: preserve existing keys and configuration layout.
set -Eeuo pipefail
umask 077
SSHD_CONFIG=/etc/ssh/sshd_config
SSH_DIR=/etc/ssh
SSH_PORT=22
###############################################################################
# Basic checks
###############################################################################

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script with sudo:"
    echo "sudo bash $0"
    exit 1
fi

if [[ ! -f "$SSHD_CONFIG" ]]; then
    echo "ERROR: $SSHD_CONFIG was not found."
    exit 1
fi

SSHD_BIN="$(command -v sshd || true)"

if [[ -z "$SSHD_BIN" && -x /usr/sbin/sshd ]]; then
    SSHD_BIN="/usr/sbin/sshd"
fi

if [[ -z "$SSHD_BIN" ]]; then
    echo "ERROR: sshd was not found."
    exit 1
fi

backup_directory=$(mktemp -d /var/backups/ssh-hardening-XXXXXXXX)
cp -a "$SSH_DIR" "$backup_directory/"
echo "Backup: $backup_directory/ssh"
ssh_service=ssh
if ! systemctl cat ssh.service >/dev/null 2>&1; then ssh_service=sshd; fi
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
# Import the supplied configuration verbatim.
cat > "$stage/sshd_config" <<'SSHD_CONFIG_EOF'
# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

# This sshd was compiled with PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games

# The strategy used for options in the default sshd_config shipped with
# OpenSSH is to specify options with their default value where
# possible, but leave them commented.  Uncommented options override the
# default value.

Include /etc/ssh/sshd_config.d/*.conf

Port 22
#AddressFamily any
#ListenAddress 0.0.0.0
#ListenAddress ::

#HostKey /etc/ssh/ssh_host_rsa_key
#HostKey /etc/ssh/ssh_host_ecdsa_key
#HostKey /etc/ssh/ssh_host_ed25519_key

# Ciphers and keying
#RekeyLimit default none

KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# Logging
SyslogFacility AUTH
LogLevel VERBOSE

# Authentication:

LoginGraceTime 30s
PermitRootLogin no
StrictModes yes
MaxAuthTries 3
MaxSessions 4

PubkeyAuthentication yes
AuthenticationMethods publickey

# Expect .ssh/authorized_keys2 to be disregarded by default in future.
AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2

#AuthorizedPrincipalsFile none

#AuthorizedKeysCommand none
#AuthorizedKeysCommandUser nobody

# For this to work you will also need host keys in /etc/ssh/ssh_known_hosts
HostbasedAuthentication no
# Change to yes if you don't trust ~/.ssh/known_hosts for
# HostbasedAuthentication
#IgnoreUserKnownHosts no
# Don't read the user's ~/.rhosts and ~/.shosts files
IgnoreRhosts yes

# To disable tunneled clear text passwords, change to no here!
PasswordAuthentication no
PermitEmptyPasswords no

# Change to yes to enable challenge-response passwords (beware issues with
# some PAM modules and threads)
KbdInteractiveAuthentication no

# Kerberos options
KerberosAuthentication no
#KerberosOrLocalPasswd yes
#KerberosTicketCleanup yes
#KerberosGetAFSToken no

# GSSAPI options
GSSAPIAuthentication no
#GSSAPICleanupCredentials yes
#GSSAPIStrictAcceptorCheck yes
#GSSAPIKeyExchange no

# Set this to 'yes' to enable PAM authentication, account processing,
# and session processing. If this is enabled, PAM authentication will
# be allowed through the KbdInteractiveAuthentication and
# PasswordAuthentication.  Depending on your PAM configuration,
# PAM authentication via KbdInteractiveAuthentication may bypass
# the setting of "PermitRootLogin without-password".
# If you just want the PAM account and session checks to run without
# PAM authentication, then enable this but set PasswordAuthentication
# and KbdInteractiveAuthentication to 'no'.
UsePAM yes

AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
#X11DisplayOffset 10
X11UseLocalhost yes
#PermitTTY yes
PrintMotd no
PrintLastLog yes
TCPKeepAlive yes
PermitUserEnvironment no
Compression no
ClientAliveInterval 600
ClientAliveCountMax 1
UseDNS no
#PidFile /run/sshd.pid
MaxStartups 10:30:60
PermitTunnel no
#ChrootDirectory none
#VersionAddendum none

# no default banner path
#Banner none

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

# override default of no subsystems
Subsystem	sftp	/usr/lib/openssh/sftp-server

# Example of overriding settings on a per-user basis
#Match User anoncvs
#	X11Forwarding no
#	AllowTcpForwarding no
#	PermitTTY no
#	ForceCommand cvs server
SSHD_CONFIG_EOF
mkdir -p /run/sshd
"$SSHD_BIN" -t -f "$stage/sshd_config"
effective=$("$SSHD_BIN" -T -f "$stage/sshd_config")
for expected in 'port 22' 'permitrootlogin no' 'passwordauthentication no' 'permitemptypasswords no' 'x11forwarding no' 'maxauthtries 3' 'logingracetime 30' 'kbdinteractiveauthentication no' 'authenticationmethods publickey'; do
    grep -Fxq "$expected" <<< "$effective" || { echo "Conflicting setting: $expected"; exit 1; }
done
if [[ $(grep -c '^port ' <<< "$effective") != 1 ]]; then echo 'Conflicting ports'; exit 1; fi
if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$stage/sshd_config" /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then echo 'WARNING: Review conditional Match settings separately.'; fi
read -rp 'Verified working client-side key access and required services? [y/N] ' reply
[[ $reply =~ ^[Yy]$ ]] || exit 1
install -o root -g root -m 600 "$stage/sshd_config" "$SSHD_CONFIG"
if ! "$SSHD_BIN" -t || { systemctl is-active --quiet "$ssh_service" && ! systemctl reload "$ssh_service"; }; then
    cp -a "$backup_directory/ssh/sshd_config" "$SSHD_CONFIG"
    systemctl reload "$ssh_service" || true
    exit 1
fi
###############################################################################
# Secure SSH server files
###############################################################################

chown root:root "$SSH_DIR"
chmod 755 "$SSH_DIR"

chown root:root "$SSHD_CONFIG"
chmod 600 "$SSHD_CONFIG"

# Secure SSH drop-in configuration files.
if [[ -d "$SSH_DIR/sshd_config.d" ]]; then
    chown root:root "$SSH_DIR/sshd_config.d"
    chmod 755 "$SSH_DIR/sshd_config.d"

    find "$SSH_DIR/sshd_config.d" \
        -maxdepth 1 \
        -type f \
        -name '*.conf' \
        -exec chown root:root {} + \
        -exec chmod 600 {} +
fi

# Secure server host private keys.
find "$SSH_DIR" \
    -maxdepth 1 \
    -type f \
    -name 'ssh_host_*_key' \
    ! -name '*.pub' \
    -exec chown root:root {} + \
    -exec chmod 600 {} +

# Secure server host public keys and certificates.
find "$SSH_DIR" \
    -maxdepth 1 \
    -type f \
    \( -name 'ssh_host_*_key.pub' -o -name 'ssh_host_*-cert.pub' \) \
    -exec chown root:root {} + \
    -exec chmod 644 {} +

# Harden the Diffie-Hellman moduli file (Logjam mitigation): drop any group
# smaller than 3071 bits. Only replace the file if filtering left at least
# one group, so a malformed/empty result never wipes it out.
if [[ -f "$SSH_DIR/moduli" ]]; then
    temporary_moduli="$(mktemp)"

    awk '$1 ~ /^#/ || $5 >= 3071 { print }' "$SSH_DIR/moduli" > "$temporary_moduli"

    if awk '$1 !~ /^#/ && NF >= 7 && $5 >= 3071 {found=1} END {exit !found}' "$temporary_moduli"; then
        install \
            --owner=root \
            --group=root \
            --mode=600 \
            "$temporary_moduli" \
            "$SSH_DIR/moduli"

        echo "Weak (<3071-bit) Diffie-Hellman groups removed from $SSH_DIR/moduli"
    else
        echo "WARNING: Filtering $SSH_DIR/moduli left no groups; leaving file unchanged."
    fi

    rm -f "$temporary_moduli"
fi

###############################################################################
# Secure related system-level files
###############################################################################

# Client-wide SSH configuration (applies to every user's outbound ssh client).
if [[ -f "$SSH_DIR/ssh_config" ]]; then
    chown root:root "$SSH_DIR/ssh_config"
    chmod 644 "$SSH_DIR/ssh_config"
fi

if [[ -d "$SSH_DIR/ssh_config.d" ]]; then
    chown root:root "$SSH_DIR/ssh_config.d"
    chmod 755 "$SSH_DIR/ssh_config.d"

    find "$SSH_DIR/ssh_config.d" \
        -maxdepth 1 \
        -type f \
        -name '*.conf' \
        -exec chown root:root {} + \
        -exec chmod 644 {} +
fi

# PAM stack used by sshd ("UsePAM yes" above relies on this file's integrity).
if [[ -f /etc/pam.d/sshd ]]; then
    chown root:root /etc/pam.d/sshd
    chmod 644 /etc/pam.d/sshd
fi

# systemd unit overrides for the SSH service. If writable by a non-root
# user, these can replace ExecStart and fully compromise the service, so
# their integrity matters as much as sshd_config itself. Ubuntu/Debian
# name the unit "ssh.service"; RHEL-family systems use "sshd.service".
for unit_override_dir in \
    /etc/systemd/system/ssh.service.d \
    /etc/systemd/system/sshd.service.d
do
    if [[ -d "$unit_override_dir" ]]; then
        chown root:root "$unit_override_dir"
        chmod 755 "$unit_override_dir"

        find "$unit_override_dir" \
            -maxdepth 1 \
            -type f \
            -name '*.conf' \
            -exec chown root:root {} + \
            -exec chmod 644 {} +
    fi
done

# Secure and inventory existing user SSH files as their owners; never create keys.
while IFS=: read -r username _ uid gid _ home shell; do
    [[ "$home" == /home/* || "$home" == /root ]] || continue
    [[ -d "$home/.ssh" && ! -L "$home" && ! -L "$home/.ssh" ]] || continue
    echo "SSH inventory: $username"
    runuser -u "$username" -- bash -s -- "$home" <<'USERCODE' || echo "WARNING: Review permissions for $username"
set -eu
home=$1
cd -- "$home"
chmod go-w .
chmod 700 .ssh
find .ssh -xdev -type d -exec chmod 700 {} +
find .ssh -xdev -type f -links 1 -exec chmod 600 {} +
find .ssh -xdev -type f -links 1 -name '*.pub' -exec chmod 644 {} +
find .ssh -xdev -type f -printf '%m %u %p\n'
find .ssh -xdev -type f \( -name '*.pub' -o -name authorized_keys -o -name authorized_keys2 \) -exec ssh-keygen -lf {} \; || true
find .ssh -xdev \( -type l -o -type f -links +1 \) -print
USERCODE
done < <(getent passwd)
echo 'Server host key fingerprints:'
find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*.pub' -exec ssh-keygen -lf {} \;

# Optional package maintenance; never kill package manager processes or remove locks.
if command -v apt-get >/dev/null; then
    apt-mark showhold | grep '^openssh' || true
    apt-cache policy openssh-server openssh-client
    if [[ ${UPDATE_OPENSSH:-0} == 1 ]]; then
        apt-get update && apt-get -o DPkg::Lock::Timeout=0 install --only-upgrade openssh-server openssh-client openssh-sftp-server || echo 'WARNING: Update failed; review APT output.'
    fi
fi
# Firewall: report existing policy, optionally rate-limit SSH on active UFW.
if command -v ufw >/dev/null; then
    ufw status verbose
    if [[ ${CONFIGURE_UFW:-0} == 1 ]] && ufw status | grep -q '^Status: active'; then
        ufw limit 22/tcp
        echo 'Review earlier allow rules that may bypass rate limiting.'
    fi
fi
# Optional Fail2Ban configuration (existing installation only).
if [[ ${CONFIGURE_FAIL2BAN:-0} == 1 ]] && command -v fail2ban-client >/dev/null; then
    jail=/etc/fail2ban/jail.d/sshd-hardening.local
    if [[ -e "$jail" ]]; then cp -a "$jail" "$backup_directory/"; fi
    install -d -m 755 /etc/fail2ban/jail.d
    cat > "$jail" <<'JAIL'
[sshd]
enabled = true
port = 22
backend = systemd
maxretry = 4
findtime = 600
bantime = 3600
JAIL
    chmod 600 "$jail"
    if fail2ban-client -t; then
        systemctl enable --now fail2ban && fail2ban-client reload
    else
        echo 'WARNING: Fail2Ban validation failed; restoring jail.'
        if [[ -f "$backup_directory/sshd-hardening.local" ]]; then cp -a "$backup_directory/sshd-hardening.local" "$jail"; else rm -f "$jail"; fi
    fi
fi
"$SSHD_BIN" -t
"$SSHD_BIN" -T | grep -E '^(port|permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding|maxauthtries|logingracetime|authenticationmethods) '
echo "Backup: $backup_directory"
echo 'Keep the current session open and test a second connection.'
