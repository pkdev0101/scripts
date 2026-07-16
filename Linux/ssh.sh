#!/usr/bin/env bash

# OpenSSH hardening script
# - Forces SSH to port 22
# - Disables password authentication
# - Secures SSH configuration and key permissions
# - Creates a backup
# - Validates configuration before reloading SSH
#
# IMPORTANT:
# Confirm that at least one authorized SSH key exists before running.
# Keep your current SSH session open until a second connection succeeds.

set -Eeuo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"
SSH_DIR="/etc/ssh"

BEGIN_MARKER="# BEGIN MANAGED SSH HARDENING"
END_MARKER="# END MANAGED SSH HARDENING"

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

###############################################################################
# Make sure key authentication is available
###############################################################################

authorized_key_found="no"

while IFS=: read -r username _ uid _ _ home shell; do
    if (( uid == 0 || uid >= 1000 )); then
        if [[ "$shell" != */nologin &&
              "$shell" != */false &&
              -s "$home/.ssh/authorized_keys" ]]; then

            echo "Found authorized SSH keys for: $username"
            authorized_key_found="yes"
        fi
    fi
done < <(getent passwd)

if [[ "$authorized_key_found" != "yes" ]]; then
    echo
    echo "ERROR: No nonempty authorized_keys file was found."
    echo "PasswordAuthentication no could lock you out."
    echo
    echo "Add an authorized key before running this script."
    exit 1
fi

###############################################################################
# Create backup
###############################################################################

timestamp="$(date +'%Y%m%d-%H%M%S')"
backup_directory="/var/backups/ssh-hardening-$timestamp"

mkdir -p "$backup_directory"
cp -a "$SSH_DIR" "$backup_directory/"

echo "Backup created:"
echo "$backup_directory/ssh"

###############################################################################
# Build hardened sshd_config
###############################################################################

temporary_base="$(mktemp)"
temporary_config="$(mktemp)"
temporary_block="$(mktemp)"

cleanup() {
    rm -f "$temporary_base" "$temporary_config" "$temporary_block"
}

trap cleanup EXIT

# Remove a previous block created by this script.
awk \
    -v begin="$BEGIN_MARKER" \
    -v end="$END_MARKER" '
    $0 == begin {
        skipping = 1
        next
    }

    $0 == end {
        skipping = 0
        next
    }

    !skipping {
        print
    }
' "$SSHD_CONFIG" > "$temporary_base"

# Remove existing global Port directives.
# Port can be listed more than once, which could make SSH listen on
# multiple ports.
sed -Ei \
    '/^[[:space:]]*Port[[:space:]]+[0-9]+[[:space:]]*($|#)/Id' \
    "$temporary_base"

cat > "$temporary_block" <<'EOF'
# BEGIN MANAGED SSH HARDENING

# SSH protocol version 2 is the only version supported by modern OpenSSH.
# The obsolete "Protocol 2" directive is intentionally not used.

###############################################################################
# Network
###############################################################################

Port 22

###############################################################################
# Authentication
###############################################################################

PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
PermitUserEnvironment no
StrictModes yes
UsePAM yes

###############################################################################
# Disable old trust methods
###############################################################################

IgnoreRhosts yes
HostbasedAuthentication no

###############################################################################
# Login limits
###############################################################################

# 60 seconds, not 60 minutes.
LoginGraceTime 60

MaxAuthTries 4
MaxSessions 4
MaxStartups 10:30:60

###############################################################################
# Idle and unresponsive connections
###############################################################################

ClientAliveInterval 600

# A value of 0 disables connection termination.
ClientAliveCountMax 1

###############################################################################
# Forwarding and tunneling
###############################################################################

AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
X11UseLocalhost yes
PermitTunnel no

###############################################################################
# Other security settings
###############################################################################

Compression no
UseDNS no
PrintLastLog yes
LogLevel VERBOSE

# END MANAGED SSH HARDENING

EOF

# Put the managed block at the beginning because OpenSSH normally uses
# the first value it finds for most directives.
cat "$temporary_block" "$temporary_base" > "$temporary_config"

install \
    --owner=root \
    --group=root \
    --mode=600 \
    "$temporary_config" \
    "$SSHD_CONFIG"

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

###############################################################################
# Secure users' SSH directories and keys
###############################################################################

while IFS=: read -r username _ uid _ _ home shell; do
    # Process root and normal users.
    if (( uid != 0 && uid < 1000 )); then
        continue
    fi

    if [[ "$home" != "/root" && "$home" != /home/* ]]; then
        continue
    fi

    if [[ ! -d "$home/.ssh" ]]; then
        continue
    fi

    primary_group="$(id -gn "$username")"
    user_ssh_directory="$home/.ssh"

    # Home directory must not be writable by group or others.
    chmod go-w "$home"

    chown "$username:$primary_group" "$user_ssh_directory"
    chmod 700 "$user_ssh_directory"

    # Sensitive SSH files.
    for filename in \
        authorized_keys \
        authorized_keys2 \
        authorized_principals \
        config \
        known_hosts
    do
        filepath="$user_ssh_directory/$filename"

        if [[ -f "$filepath" ]]; then
            chown "$username:$primary_group" "$filepath"
            chmod 600 "$filepath"
        fi
    done

    # User private keys.
    find "$user_ssh_directory" \
        -maxdepth 1 \
        -type f \
        -name 'id_*' \
        ! -name '*.pub' \
        ! -name '*-cert.pub' \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 600 {} +

    # User public keys and certificates.
    find "$user_ssh_directory" \
        -maxdepth 1 \
        -type f \
        \( -name 'id_*.pub' -o -name '*-cert.pub' \) \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 644 {} +

    echo "Secured SSH files for: $username"
done < <(getent passwd)

###############################################################################
# Validate configuration
###############################################################################

restore_backup() {
    echo "Restoring SSH backup..."

    rm -rf "$SSH_DIR"
    cp -a "$backup_directory/ssh" "$SSH_DIR"
}

echo
echo "Checking SSH configuration..."

if ! "$SSHD_BIN" -t -f "$SSHD_CONFIG"; then
    echo "ERROR: SSH configuration validation failed."
    restore_backup
    exit 1
fi

echo "Configuration syntax is valid."

###############################################################################
# Confirm effective port
###############################################################################

mapfile -t effective_ports < <(
    "$SSHD_BIN" -T -f "$SSHD_CONFIG" |
        awk '$1 == "port" {print $2}' |
        sort -u
)

if [[ ${#effective_ports[@]} -ne 1 ||
      "${effective_ports[0]}" != "22" ]]; then

    echo "ERROR: SSH is not configured exclusively for port 22."
    printf 'Detected ports: %s\n' "${effective_ports[*]:-none}"

    restore_backup
    exit 1
fi

###############################################################################
# Reload SSH
###############################################################################

ssh_service=""

if systemctl list-unit-files --type=service 2>/dev/null |
    grep -q '^ssh\.service'; then

    ssh_service="ssh"

elif systemctl list-unit-files --type=service 2>/dev/null |
    grep -q '^sshd\.service'; then

    ssh_service="sshd"
else
    echo "ERROR: Could not find ssh.service or sshd.service."
    restore_backup
    exit 1
fi

if ! systemctl reload "$ssh_service"; then
    echo "Reload failed. Attempting restart..."
    systemctl restart "$ssh_service"
fi

if ! systemctl is-active --quiet "$ssh_service"; then
    echo "ERROR: SSH service is not active."

    restore_backup
    systemctl restart "$ssh_service"
    exit 1
fi

###############################################################################
# Display final settings
###############################################################################

echo
echo "SSH hardening completed successfully."
echo "SSH service: $ssh_service"
echo "SSH port: 22"
echo "Backup: $backup_directory/ssh"
echo
echo "Effective SSH settings:"
echo "============================================================"

"$SSHD_BIN" -T -f "$SSHD_CONFIG" |
    grep -E \
    '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|permituserenvironment|strictmodes|usepam|ignorerhosts|hostbasedauthentication|logingracetime|maxauthtries|maxsessions|maxstartups|clientaliveinterval|clientalivecountmax|allowagentforwarding|allowtcpforwarding|allowstreamlocalforwarding|gatewayports|x11forwarding|permitunnel|compression|usedns|printlastlog|loglevel) '

echo "============================================================"
echo
echo "Keep your current SSH session open."
echo "Test a second SSH connection using port 22 before logging out."
