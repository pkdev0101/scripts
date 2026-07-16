#!/usr/bin/env bash

# Secure OpenSSH configuration
# Intended for Ubuntu/Debian and similar systemd-based Linux systems.
#
# Default behavior:
#   - Keeps the current SSH port
#   - Keeps password authentication unchanged
#   - Secures SSH configuration, host keys, and user SSH files
#
# To disable passwords AFTER confirming key login works:
#   sudo env DISABLE_PASSWORD_AUTH=yes bash secure-ssh.sh
#
# To deliberately change the port:
#   sudo env SSH_PORT=2345 ALLOW_PORT_CHANGE=yes bash secure-ssh.sh

set -Eeuo pipefail

SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
SSH_DIRECTORY="/etc/ssh"

DISABLE_PASSWORD_AUTH="${DISABLE_PASSWORD_AUTH:-no}"
ALLOW_PORT_CHANGE="${ALLOW_PORT_CHANGE:-no}"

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
    echo "ERROR: $SSHD_CONFIG does not exist."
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
# Determine and validate the SSH port
###############################################################################

CURRENT_PORT="$(
    "$SSHD_BIN" -T -f "$SSHD_CONFIG" 2>/dev/null |
    awk '$1 == "port" { print $2; exit }'
)"

CURRENT_PORT="${CURRENT_PORT:-22}"
SSH_PORT="${SSH_PORT:-$CURRENT_PORT}"

if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] ||
   (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
    echo "ERROR: Invalid SSH port: $SSH_PORT"
    exit 1
fi

if [[ "$SSH_PORT" != "$CURRENT_PORT" &&
      "$ALLOW_PORT_CHANGE" != "yes" ]]; then
    echo "ERROR: Refusing to change SSH from port $CURRENT_PORT to $SSH_PORT."
    echo
    echo "Open the new port in the firewall first, then run:"
    echo "sudo env SSH_PORT=$SSH_PORT ALLOW_PORT_CHANGE=yes bash $0"
    exit 1
fi

###############################################################################
# Confirm that at least one regular user has an authorized key before
# disabling passwords
###############################################################################

has_authorized_key="no"

while IFS=: read -r username _ uid _ _ home shell; do
    if (( uid >= 1000 )) &&
       [[ "$shell" != */nologin ]] &&
       [[ "$shell" != */false ]] &&
       [[ -s "$home/.ssh/authorized_keys" ]]; then

        has_authorized_key="yes"
        echo "Found authorized keys for user: $username"
        break
    fi
done < <(getent passwd)

if [[ "$DISABLE_PASSWORD_AUTH" == "yes" &&
      "$has_authorized_key" != "yes" ]]; then
    echo "ERROR: No non-empty authorized_keys file was found for a regular user."
    echo "Password authentication will not be disabled."
    exit 1
fi

###############################################################################
# Back up the complete SSH configuration
###############################################################################

timestamp="$(date +'%Y%m%d-%H%M%S')"
backup_directory="/var/backups/ssh-hardening-$timestamp"

mkdir -p "$backup_directory"
cp -a "$SSH_DIRECTORY" "$backup_directory/"

echo "SSH backup created at:"
echo "$backup_directory/ssh"

###############################################################################
# Build the managed configuration block
###############################################################################

temporary_base="$(mktemp)"
temporary_config="$(mktemp)"
temporary_block="$(mktemp)"

cleanup() {
    rm -f "$temporary_base" "$temporary_config" "$temporary_block"
}

trap cleanup EXIT

# Remove only a previous block created by this script.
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

cat > "$temporary_block" <<EOF
$BEGIN_MARKER

# This section is managed by secure-ssh.sh.
# It is placed first because OpenSSH normally uses the first value found.

Port $SSH_PORT

PermitRootLogin no
PubkeyAuthentication yes
PermitEmptyPasswords no
StrictModes yes

HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no

AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
X11Forwarding no
PermitTunnel no

LoginGraceTime 60
MaxAuthTries 3
MaxSessions 4
MaxStartups 10:30:60

ClientAliveInterval 300
ClientAliveCountMax 1

UseDNS no
PrintLastLog yes
LogLevel VERBOSE
EOF

if [[ "$DISABLE_PASSWORD_AUTH" == "yes" ]]; then
    cat >> "$temporary_block" <<'EOF'

# Enabled only after an authorized key was detected.
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
EOF
fi

cat >> "$temporary_block" <<EOF

$END_MARKER

EOF

cat "$temporary_block" "$temporary_base" > "$temporary_config"

install \
    --owner=root \
    --group=root \
    --mode=600 \
    "$temporary_config" \
    "$SSHD_CONFIG"

###############################################################################
# Secure server configuration and host keys
###############################################################################

chown root:root "$SSH_DIRECTORY"
chmod 755 "$SSH_DIRECTORY"

chown root:root "$SSHD_CONFIG"
chmod 600 "$SSHD_CONFIG"

if [[ -d "$SSH_DIRECTORY/sshd_config.d" ]]; then
    chown root:root "$SSH_DIRECTORY/sshd_config.d"
    chmod 755 "$SSH_DIRECTORY/sshd_config.d"

    find "$SSH_DIRECTORY/sshd_config.d" \
        -maxdepth 1 \
        -type f \
        -exec chown root:root {} + \
        -exec chmod 600 {} +
fi

# Host private keys: root-readable only.
find "$SSH_DIRECTORY" \
    -maxdepth 1 \
    -type f \
    -name 'ssh_host_*_key' \
    ! -name '*.pub' \
    -exec chown root:root {} + \
    -exec chmod 600 {} +

# Host public keys and public host certificates.
find "$SSH_DIRECTORY" \
    -maxdepth 1 \
    -type f \
    \( -name 'ssh_host_*_key.pub' -o -name 'ssh_host_*-cert.pub' \) \
    -exec chown root:root {} + \
    -exec chmod 644 {} +

###############################################################################
# Secure each local user's SSH directory
###############################################################################

while IFS=: read -r username _ uid _ _ home shell; do
    # Process root and normal users with standard home locations.
    if (( uid != 0 && uid < 1000 )); then
        continue
    fi

    if [[ "$home" != "/root" && "$home" != /home/* ]]; then
        continue
    fi

    ssh_directory="$home/.ssh"

    if [[ ! -d "$ssh_directory" ]]; then
        continue
    fi

    primary_group="$(id -gn "$username")"

    # A writable home directory can cause StrictModes failures.
    chmod go-w "$home"

    chown "$username:$primary_group" "$ssh_directory"
    chmod 700 "$ssh_directory"

    for filename in \
        authorized_keys \
        authorized_keys2 \
        authorized_principals \
        config \
        known_hosts
    do
        filepath="$ssh_directory/$filename"

        if [[ -f "$filepath" ]]; then
            chown "$username:$primary_group" "$filepath"
            chmod 600 "$filepath"
        fi
    done

    # Secure any user private keys stored in ~/.ssh.
    find "$ssh_directory" \
        -maxdepth 1 \
        -type f \
        -name 'id_*' \
        ! -name '*.pub' \
        ! -name '*-cert.pub' \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 600 {} +

    # Public keys and public certificates are not secret.
    find "$ssh_directory" \
        -maxdepth 1 \
        -type f \
        \( -name 'id_*.pub' -o -name '*-cert.pub' \) \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 644 {} +

    echo "Secured SSH files for user: $username"
done < <(getent passwd)

###############################################################################
# Validate configuration before applying it
###############################################################################

echo
echo "Testing SSH configuration..."

if ! "$SSHD_BIN" -t -f "$SSHD_CONFIG"; then
    echo "ERROR: SSH configuration validation failed."
    echo "Restoring the original configuration..."

    rm -rf "$SSH_DIRECTORY"
    cp -a "$backup_directory/ssh" "$SSH_DIRECTORY"

    echo "Original SSH configuration restored."
    exit 1
fi

echo "Configuration test passed."

###############################################################################
# Reload SSH safely
###############################################################################

ssh_service=""

if systemctl list-unit-files --type=service 2>/dev/null |
   grep -q '^ssh\.service'; then
    ssh_service="ssh"
elif systemctl list-unit-files --type=service 2>/dev/null |
     grep -q '^sshd\.service'; then
    ssh_service="sshd"
else
    echo "ERROR: Could not locate the SSH systemd service."
    echo "Configuration was changed but the service was not reloaded."
    exit 1
fi

if ! systemctl reload "$ssh_service"; then
    echo "Reload failed; attempting a restart..."
    systemctl restart "$ssh_service"
fi

if ! systemctl is-active --quiet "$ssh_service"; then
    echo "ERROR: SSH service is not active."
    echo "Restoring the original configuration..."

    rm -rf "$SSH_DIRECTORY"
    cp -a "$backup_directory/ssh" "$SSH_DIRECTORY"

    systemctl restart "$ssh_service"
    exit 1
fi

###############################################################################
# Display effective settings
###############################################################################

echo
echo "SSH hardening completed successfully."
echo "SSH service: $ssh_service"
echo "SSH port: $SSH_PORT"
echo "Backup: $backup_directory/ssh"
echo
echo "Effective important settings:"
echo "----------------------------------------"

"$SSHD_BIN" -T -f "$SSHD_CONFIG" |
    grep -E \
    '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|strictmodes|allowagentforwarding|allowtcpforwarding|x11forwarding|maxauthtries|maxsessions|maxstartups|logingracetime|clientaliveinterval|clientalivecountmax|usedns|loglevel) '

echo "----------------------------------------"
echo
echo "IMPORTANT: Keep the current SSH session open."
echo "Open a second terminal and verify that you can still connect."
