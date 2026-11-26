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
# Preserve original comments and conditional blocks. Refuse ambiguous includes.
python3 - "$SSHD_CONFIG" "$stage/sshd_config" <<'PYCODE'
import sys,re
from pathlib import Path
src,dst=map(Path,sys.argv[1:])
settings=dict(line.split(None,1) for line in """Port 22
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
SyslogFacility AUTH
LogLevel VERBOSE
LoginGraceTime 30s
PermitRootLogin no
StrictModes yes
MaxAuthTries 3
MaxSessions 4
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2
HostbasedAuthentication no
IgnoreRhosts yes
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
KerberosAuthentication no
GSSAPIAuthentication no
UsePAM yes
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
X11UseLocalhost yes
PrintMotd no
PrintLastLog yes
TCPKeepAlive yes
PermitUserEnvironment no
Compression no
ClientAliveInterval 600
ClientAliveCountMax 1
UseDNS no
MaxStartups 10:30:60
PermitTunnel no""".splitlines())
lookup={k.lower():k for k in settings}; lookup['challengeresponseauthentication']='KbdInteractiveAuthentication'
seen=set(); out=[]; conditional=False; include=[]
for line in src.read_text().splitlines():
    m=re.match(r'^\s*(#?)[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]+(.+)$',line)
    if m and not m[1] and m[2].lower()=='match': conditional=True
    if conditional: out.append(line); continue
    if m and not m[1] and m[2].lower()=='include':
        include.append(line); out.append('# Hardening: moved global include below managed settings: '+line); continue
    k=lookup.get(m[2].lower()) if m else None
    if not k: out.append(line); continue
    desired=k+' '+settings[k]
    if not m[1] and line.strip()!=desired: out.append('# '+line)
    elif m[1]: out.append(line)
    if k not in seen: out.append(desired); seen.add(k)
    elif not m[1] and line.strip()==desired: out.append('# '+line)
missing=[k+' '+v for k,v in settings.items() if k not in seen]
idx=next((i for i,l in enumerate(out) if re.match(r'^\s*Match\s',l,re.I)),len(out))
out[idx:idx]=['','# Additional hardening settings',*missing,*include,'']
dst.write_text('\n'.join(out)+'\n')
PYCODE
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
