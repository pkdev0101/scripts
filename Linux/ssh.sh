#!/usr/bin/env bash

# OpenSSH hardening script
# - Forces SSH to port 22
# - Disables password authentication
# - Preserves the main user's SSH directory
# - Deletes and regenerates SSH keys for every other normal login user
# - Authorizes the newly generated public keys and fixes permissions
# - Secures SSH configuration and key permissions
# - Secures SSH certificates (prevents world-readable CA files)
# - Enables verbose logging and disables X11 forwarding
# - Creates a backup
# - Validates configuration before reloading SSH
#
# IMPORTANT:
# Keep your current SSH session open until a second connection succeeds.

set -Eeuo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"
SSH_DIR="/etc/ssh"
SSH_PORT="22"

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
# Reset SSH keys for all normal users except the main user
###############################################################################
#
# The main user is the account that invoked this script through sudo.
# You can override it explicitly when needed:
#   sudo MAIN_USER=username bash ./ssh.sh
#
# For every OTHER normal login user:
#   1. Delete the existing ~/.ssh directory and all keys inside it.
#   2. Create a fresh ~/.ssh directory.
#   3. Generate a new Ed25519 key pair.
#   4. Authorize the new public key in authorized_keys.
#   5. Apply secure ownership and permissions.
#
# System accounts, root, nologin/false shells, and homes outside /home are skipped.

MAIN_USER="${MAIN_USER:-${SUDO_USER:-}}"

if [[ -z "$MAIN_USER" || "$MAIN_USER" == "root" ]]; then
    echo "ERROR: Could not safely determine the main non-root user."
    echo "Run with sudo from the main account, or specify it explicitly:"
    echo "sudo MAIN_USER=<main-username> bash $0"
    exit 1
fi

if ! id "$MAIN_USER" >/dev/null 2>&1; then
    echo "ERROR: MAIN_USER '$MAIN_USER' does not exist."
    exit 1
fi

echo
echo "Main user: $MAIN_USER"
echo "Resetting SSH keys for all other normal users..."

generated_key_users=()

# =============================================================================
# Ensure main user has authorized SSH keys (don't delete, but authorize)
# =============================================================================

main_user_home="$(getent passwd "$MAIN_USER" | cut -d: -f6)"
main_user_gid="$(getent passwd "$MAIN_USER" | cut -d: -f4)"
main_user_group="$(getent group "$main_user_gid" | cut -d: -f1)"
main_ssh_dir="$main_user_home/.ssh"
main_auth_keys="$main_ssh_dir/authorized_keys"
main_key_path="$main_ssh_dir/id_ed25519"

echo ""
echo "Processing main user: $MAIN_USER"

if [[ ! -d "$main_ssh_dir" ]]; then
    echo "  Creating SSH directory for main user..."
    mkdir -p "$main_ssh_dir"
    chmod 700 "$main_ssh_dir"
    chown "$MAIN_USER:$main_user_group" "$main_ssh_dir"

fi

# Ensure the main user has a usable key pair even when ~/.ssh already existed.
# If a private key was supplied without its .pub companion, derive the public
# key instead of silently leaving authorized_keys unable to be repaired.
if [[ ! -f "$main_key_path" ]]; then
    echo "  Generating Ed25519 key for main user..."
    runuser -u "$MAIN_USER" -- \
        ssh-keygen -t ed25519 -N '' -f "$main_key_path" -q
elif [[ ! -f "$main_key_path.pub" ]]; then
    echo "  Recreating the missing public key for main user..."
    runuser -u "$MAIN_USER" -- \
        ssh-keygen -y -f "$main_key_path" > "$main_key_path.pub"
    chown "$MAIN_USER:$main_user_group" "$main_key_path.pub"
fi

# Ensure authorized_keys exists and contains the public key
if [[ ! -f "$main_auth_keys" ]]; then
    if [[ -f "$main_key_path.pub" ]]; then
        echo "  Creating authorized_keys from public key..."
        cat "$main_key_path.pub" > "$main_auth_keys"
    else
        echo "  WARNING: No public key found for main user"
    fi
else
    # authorized_keys exists - ensure public key is authorized
    if [[ -f "$main_key_path.pub" ]]; then
        pub_key=$(cat "$main_key_path.pub")
        if ! grep -qF "$pub_key" "$main_auth_keys"; then
            echo "  Adding public key to authorized_keys..."
            echo "$pub_key" >> "$main_auth_keys"
        else
            echo "  Public key already authorized"
        fi
    fi
fi

# Fix permissions on main user's SSH files
if [[ -d "$main_ssh_dir" ]]; then
    chmod 700 "$main_ssh_dir"
    chown "$MAIN_USER:$main_user_group" "$main_ssh_dir"

    if [[ -f "$main_key_path" ]]; then
        chmod 600 "$main_key_path"
        chown "$MAIN_USER:$main_user_group" "$main_key_path"
    fi

    if [[ -f "$main_key_path.pub" ]]; then
        chmod 644 "$main_key_path.pub"
        chown "$MAIN_USER:$main_user_group" "$main_key_path.pub"
    fi

    if [[ -f "$main_auth_keys" ]]; then
        chmod 600 "$main_auth_keys"
        chown "$MAIN_USER:$main_user_group" "$main_auth_keys"
    fi
fi

echo "  ✓ Main user SSH setup complete"
echo ""

while IFS=: read -r username _ uid _ _ home shell; do
    # Only normal non-root users.
    if (( uid < 1000 )); then
        continue
    fi

    # Skip the primary/main user - already handled above.
    if [[ "$username" == "$MAIN_USER" ]]; then
        continue
    fi

    # Skip non-login accounts.
    if [[ "$shell" == */nologin || "$shell" == */false ]]; then
        continue
    fi

    # Limit destructive key reset to normal /home user profiles.
    if [[ "$home" != /home/* || ! -d "$home" ]]; then
        continue
    fi

    primary_group="$(id -gn "$username")"
    user_ssh_directory="$home/.ssh"
    key_path="$user_ssh_directory/id_ed25519"
    authorized_keys_path="$user_ssh_directory/authorized_keys"

    echo "Resetting SSH keys for: $username"

    # Remove all old SSH keys/config/trust material for this user.
    rm -rf -- "$user_ssh_directory"

    # Recreate a clean SSH directory.
    install -d \
        --owner="$username" \
        --group="$primary_group" \
        --mode=700 \
        "$user_ssh_directory"

    # Generate a fresh Ed25519 key pair as the user so ownership is correct.
    runuser -u "$username" -- \
        ssh-keygen -t ed25519 -N '' -f "$key_path" -q

    # Authorize the newly generated public key.
    cat "$key_path.pub" > "$authorized_keys_path"

    # Normalize ownership and permissions.
    chown -R "$username:$primary_group" "$user_ssh_directory"
    chmod 700 "$user_ssh_directory"
    chmod 600 "$key_path"
    chmod 644 "$key_path.pub"
    chmod 600 "$authorized_keys_path"

    generated_key_users+=("$username")
    echo "Generated and authorized a fresh SSH key for: $username"
done < <(getent passwd)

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
# Login banner
###############################################################################

banner_path="$("$SSHD_BIN" -T -f "$SSHD_CONFIG" 2>/dev/null | awk '$1 == "banner" {print $2}')"
disable_banner=false

if [[ -n "$banner_path" && "$banner_path" != "none" ]]; then
    echo
    echo "An SSH login banner is currently configured: $banner_path"
    read -rp "Disable the banner (Banner none) and delete $banner_path? [y/N] " banner_reply || banner_reply="n"

    if [[ "$banner_reply" =~ ^[Yy]$ ]]; then
        disable_banner=true
    fi
fi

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

# Ask whether configured SSH login banners should be removed.
# If selected, remove both the Banner directives and the files they reference.
while true; do
    read -r -p "Remove configured SSH banner directives and their banner files? [y/N]: " remove_ssh_banner

    case "$remove_ssh_banner" in
        [Yy]|[Yy][Ee][Ss])
            mapfile -t ssh_banner_files < <(
                awk '
                    /^[[:space:]]*#/ {
                        next
                    }

                    tolower($1) == "banner" && tolower($2) != "none" {
                        print $2
                    }
                ' "$temporary_base" |
                    sort -u
            )

            sed -Ei                 '/^[[:space:]]*Banner[[:space:]]+[^#[:space:]]+[[:space:]]*($|#)/Id'                 "$temporary_base"

            for ssh_banner_file in "${ssh_banner_files[@]}"; do
                if [[ "$ssh_banner_file" == /* && -f "$ssh_banner_file" ]]; then
                    rm -f -- "$ssh_banner_file"
                    echo "Removed SSH banner file: $ssh_banner_file"
                elif [[ "$ssh_banner_file" == /* ]]; then
                    echo "SSH banner file was already absent: $ssh_banner_file"
                else
                    echo "WARNING: Refusing to remove non-absolute banner path: $ssh_banner_file"
                fi
            done

            echo "Removed configured SSH Banner directives."
            break
            ;;

        [Nn]|[Nn][Oo]|"")
            echo "Leaving configured SSH Banner directives and files unchanged."
            break
            ;;

        *)
            echo "Please answer y or n."
            ;;
    esac
done

# Remove existing global Port directives.
# Port can be listed more than once, which could make SSH listen on
# multiple ports.
sed -Ei \
    '/^[[:space:]]*Port[[:space:]]+[0-9]+[[:space:]]*($|#)/Id' \
    "$temporary_base"

banner_directive=""
if [[ "$disable_banner" == true ]]; then
    banner_directive=$'\nBanner none\n'
fi

cat > "$temporary_block" <<EOF
# BEGIN MANAGED SSH HARDENING

# SSH protocol version 2 is the only version supported by modern OpenSSH.
# The obsolete "Protocol 2" directive is intentionally not used.

###############################################################################
# Network
###############################################################################

Port $SSH_PORT

###############################################################################
# Authentication
###############################################################################

PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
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
# Cryptography
###############################################################################

# Modern, strong algorithms only. If the installed OpenSSH is too old to
# support these, "sshd -t" validation below will fail and the previous
# configuration is restored automatically.
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256

###############################################################################
# Other security settings
###############################################################################

Compression no
UseDNS no
PrintLastLog yes
LogLevel VERBOSE
${banner_directive}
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

# Harden the Diffie-Hellman moduli file (Logjam mitigation): drop any group
# smaller than 3071 bits. Only replace the file if filtering left at least
# one group, so a malformed/empty result never wipes it out.
if [[ -f "$SSH_DIR/moduli" ]]; then
    temporary_moduli="$(mktemp)"

    awk '$1 ~ /^#/ || $5 >= 3071 { print }' "$SSH_DIR/moduli" > "$temporary_moduli"

    if [[ -s "$temporary_moduli" ]]; then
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

# Make sure OpenSSH isn't stuck on an old version because of configuration
# (apt-mark/dpkg holds, yum/dnf versionlock, or APT pinning can all silently
# block security updates), then upgrade it to the latest available version.
echo
echo "Checking for configuration that could hold OpenSSH back from updates..."

get_openssh_version() {
    # sshd intentionally has no -V option; the client prints the OpenSSH
    # version to stderr when invoked with -V.
    if command -v ssh >/dev/null 2>&1; then
        ssh -V 2>&1 | head -n1
    else
        printf '%s\n' "unavailable (ssh client not found)"
    fi
}

ssh_version_before="$(get_openssh_version)"

if command -v apt-get >/dev/null 2>&1; then
    held_packages="$(apt-mark showhold 2>/dev/null | grep -E '^openssh-(server|client|sftp-server)$' || true)"
    if [[ -n "$held_packages" ]]; then
        apt-mark unhold openssh-server openssh-client openssh-sftp-server >/dev/null 2>&1 || true
        echo "Removed apt-mark hold from: $(tr '\n' ' ' <<< "$held_packages")"
    fi

    # dpkg selections can independently pin a package to "hold", separate
    # from apt-mark.
    dpkg_held="$(dpkg --get-selections 2>/dev/null | awk '$2 == "hold" && $1 ~ /^openssh-(server|client|sftp-server)/ {print $1}')"
    if [[ -n "$dpkg_held" ]]; then
        while IFS= read -r pkg; do
            [[ -z "$pkg" ]] && continue
            echo "$pkg install" | dpkg --set-selections
            echo "Removed dpkg hold from: $pkg"
        done <<< "$dpkg_held"
    fi

    # APT pinning (/etc/apt/preferences[.d]) can cap the installable version
    # below what's in the repos without ever showing up as a "hold".
    pin_hits="$(grep -rlE 'Package:\s*(openssh|\*)' /etc/apt/preferences /etc/apt/preferences.d/ 2>/dev/null || true)"
    if [[ -n "$pin_hits" ]]; then
        echo "WARNING: APT pin(s) found that may cap OpenSSH's installable version - review manually:"
        printf '%s\n' "$pin_hits"
    fi

    echo "Updating package index and upgrading OpenSSH to the latest available version..."
    apt-get update >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade \
        openssh-server openssh-client openssh-sftp-server >/dev/null 2>&1 || true

elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    pkg_mgr="$(command -v dnf || command -v yum)"

    # The yum/dnf versionlock plugin can pin openssh below the latest
    # available version, if installed.
    if "$pkg_mgr" versionlock list >/dev/null 2>&1; then
        lock_hits="$("$pkg_mgr" versionlock list 2>/dev/null | grep -i openssh || true)"
        if [[ -n "$lock_hits" ]]; then
            "$pkg_mgr" versionlock delete 'openssh*' >/dev/null 2>&1 || true
            echo "Removed versionlock from openssh packages:"
            printf '%s\n' "$lock_hits"
        fi
    fi

    echo "Updating OpenSSH to the latest available version..."
    "$pkg_mgr" update -y openssh-server openssh-clients >/dev/null 2>&1 || true
else
    echo "WARNING: No supported package manager found (apt-get, dnf, yum) - verify OpenSSH version manually."
fi

ssh_version_after="$(get_openssh_version)"

echo "OpenSSH version before: $ssh_version_before"
echo "OpenSSH version after:  $ssh_version_after"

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

###############################################################################
# Secure users' SSH directories and keys
###############################################################################

while IFS=: read -r username _ uid _ _ home shell; do
    # Process every account with an existing absolute home directory,
    # including service accounts that keep SSH material outside /home.
    if [[ -z "$home" || "$home" != /* || "$home" == "/" ]]; then
        continue
    fi

    if [[ ! -d "$home" ]]; then
        continue
    fi

    primary_group="$(id -gn "$username")"

    # Home directory must not be writable by group or others, regardless of
    # whether the user has an .ssh directory yet.
    chmod go-w "$home"

    # Legacy trust/credential files. HostbasedAuthentication is disabled
    # above so .rhosts/.shosts no longer grant SSH access, but they (and
    # .netrc, which can hold plaintext credentials) are still a risk if
    # readable by other users or used by other tools.
    for legacy_file in .rhosts .shosts .netrc; do
        legacy_path="$home/$legacy_file"

        if [[ -f "$legacy_path" ]]; then
            chown "$username:$primary_group" "$legacy_path"
            chmod 600 "$legacy_path"
            echo "WARNING: $legacy_path exists. Review and remove if not required."
        fi
    done

    if [[ ! -d "$home/.ssh" ]]; then
        continue
    fi

    user_ssh_directory="$home/.ssh"

    chown "$username:$primary_group" "$user_ssh_directory"
    chmod 700 "$user_ssh_directory"

    # Normalize every entry, including nested entries and files with unknown
    # names. Specific public-key handling below re-opens only .pub files.
    find "$user_ssh_directory" -xdev -type d \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 700 {} +
    find "$user_ssh_directory" -xdev -type f \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 600 {} +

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

    # User public keys (world-readable is fine for .pub files).
    find "$user_ssh_directory" \
        -maxdepth 1 \
        -type f \
        -name 'id_*.pub' \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 644 {} +

    # User SSH certificates (must NOT be world-readable to prevent impersonation).
    find "$user_ssh_directory" \
        -maxdepth 1 \
        -type f \
        \( -name '*-cert.pub' -o -name 'ssh_ca' \) \
        -exec chown "$username:$primary_group" {} + \
        -exec chmod 600 {} +

    echo "Secured SSH files for: $username"
done < <(getent passwd)

# Root must not retain inbound SSH authorization. Keep root's outbound client
# keys, certificates, CA data, and known_hosts so scheduled administration,
# backups, and deployment jobs continue to work. PermitRootLogin no still
# prevents these files from being used for inbound root login.
root_ssh_directory="/root/.ssh"
if [[ -d "$root_ssh_directory" ]]; then
    find "$root_ssh_directory" -maxdepth 1 -type f \
        \( -name 'authorized_keys' -o -name 'authorized_keys2' -o \
           -name 'authorized_principals' -o -name 'authorized_principals*' \) \
        -print -delete

    chown root:root "$root_ssh_directory"
    chmod 700 "$root_ssh_directory"
    echo "Removed root SSH inbound authorization files from: $root_ssh_directory"
fi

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

if [[ "$disable_banner" == true && -f "$banner_path" ]]; then
    rm -f "$banner_path"
    echo "Removed SSH banner file: $banner_path"
fi

###############################################################################
# Confirm effective port
###############################################################################

mapfile -t effective_ports < <(
    "$SSHD_BIN" -T -f "$SSHD_CONFIG" |
        awk '$1 == "port" {print $2}' |
        sort -u
)

if [[ ${#effective_ports[@]} -ne 1 ||
      "${effective_ports[0]}" != "$SSH_PORT" ]]; then

    echo "ERROR: SSH is not configured exclusively for port $SSH_PORT."
    printf 'Detected ports: %s\n' "${effective_ports[*]:-none}"

    restore_backup
    exit 1
fi

###############################################################################
# Configure firewall
###############################################################################

echo
echo "Configuring firewall..."

if command -v ufw >/dev/null 2>&1; then
    # Explicit secure defaults: deny all inbound unless allowed below,
    # allow all outbound.
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null

    ufw allow "$SSH_PORT/tcp" >/dev/null
    # Rate-limit new connections to slow down brute-force attempts.
    ufw limit "$SSH_PORT/tcp" >/dev/null

    if ! ufw status | grep -q '^Status: active'; then
        ufw --force enable
    fi

    echo "ufw: default-deny incoming set; SSH (port $SSH_PORT) allowed and rate-limited."

elif command -v firewall-cmd >/dev/null 2>&1; then
    systemctl enable --now firewalld >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-service=ssh >/dev/null
    firewall-cmd --reload >/dev/null

    echo "firewalld: SSH service allowed; default zone denies unlisted inbound traffic."

elif command -v nft >/dev/null 2>&1; then
    nft add rule inet filter input tcp dport "$SSH_PORT" accept 2>/dev/null || true

    echo "nftables: attempted to allow SSH (port $SSH_PORT)."
    echo "Table/chain names and default policy vary by system; verify with: nft list ruleset"

elif command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null || \
        iptables -I INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT

    echo "iptables: SSH (port $SSH_PORT) ACCEPT rule ensured."
    echo "This rule is not persistent; save it with iptables-persistent or an equivalent."
    echo "Default chain policies were left unchanged; verify INPUT denies by default."

else
    echo "WARNING: No supported firewall manager found (ufw, firewalld, nft, iptables)."
    echo "Manually restrict inbound access to port $SSH_PORT to trusted sources."
fi

###############################################################################
# Reload SSH with robust service detection
###############################################################################

ssh_service=""

# Try multiple service name possibilities
for candidate in "ssh" "sshd" "openssh-server"; do
    if systemctl list-unit-files --type=service 2>/dev/null | grep -qE "^${candidate}\.service"; then
        ssh_service="$candidate"
        break
    fi

    # Fallback: check if service file exists
    if [[ -f "/etc/systemd/system/${candidate}.service" ]] || \
       [[ -f "/usr/lib/systemd/system/${candidate}.service" ]] || \
       [[ -f "/lib/systemd/system/${candidate}.service" ]]; then
        ssh_service="$candidate"
        break
    fi
done

# If still not found, try to find any active SSH service
if [[ -z "$ssh_service" ]]; then
    ssh_service=$(systemctl list-units --type=service --all 2>/dev/null | \
        grep -oE 'ssh[d]?\.service' | head -1 | sed 's/\.service//')
fi

if [[ -z "$ssh_service" ]]; then
    echo "ERROR: Could not find ssh.service or sshd.service."
    echo "Please ensure OpenSSH server is installed:"
    echo "  sudo apt-get install openssh-server  (Debian/Ubuntu)"
    echo "  sudo dnf install openssh-server      (RHEL/Fedora)"
    echo "  sudo yum install openssh-server      (CentOS)"
    restore_backup
    exit 1
fi

echo "SSH service detected: $ssh_service"

if ! systemctl reload "$ssh_service" 2>/dev/null; then
    echo "Reload failed. Attempting restart..."
    if ! systemctl restart "$ssh_service"; then
        echo "ERROR: Failed to restart SSH service."
        restore_backup
        exit 1
    fi
fi

if ! systemctl is-active --quiet "$ssh_service"; then
    echo "ERROR: SSH service is not active."
    echo "Attempting to start it..."

    if systemctl start "$ssh_service"; then
        echo "SSH service started successfully."
    else
        echo "ERROR: Could not start SSH service."
        restore_backup
        exit 1
    fi
fi

###############################################################################
# Configure fail2ban (brute-force protection)
###############################################################################

echo
echo "Configuring fail2ban for SSH..."

if ! command -v fail2ban-client >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y fail2ban >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        yum install -y fail2ban >/dev/null 2>&1 || true
    fi
fi

if command -v fail2ban-client >/dev/null 2>&1; then
    mkdir -p /etc/fail2ban/jail.d

    cat > /etc/fail2ban/jail.d/sshd-hardening.local <<EOF
[sshd]
enabled  = true
port     = $SSH_PORT
backend  = systemd
maxretry = 4
findtime = 600
bantime  = 3600
EOF

    chown root:root /etc/fail2ban/jail.d/sshd-hardening.local
    chmod 600 /etc/fail2ban/jail.d/sshd-hardening.local

    systemctl enable --now fail2ban >/dev/null 2>&1 || systemctl restart fail2ban

    echo "fail2ban: sshd jail enabled (maxretry=4, findtime=10m, bantime=1h)."
else
    echo "fail2ban could not be installed automatically (no supported package manager or no network access)."
    echo "Install it manually for brute-force protection."
fi

###############################################################################
# Display final settings
###############################################################################

echo
echo "SSH hardening completed successfully."
echo "SSH service: $ssh_service"
echo "SSH port: $SSH_PORT"
echo "Backup: $backup_directory/ssh"
echo
echo "Effective SSH settings:"
echo "============================================================"

"$SSHD_BIN" -T -f "$SSHD_CONFIG" |
    grep -E \
    '^(port|permitrootlogin|pubkeyauthentication|authenticationmethods|authorizedkeysfile|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|permituserenvironment|strictmodes|usepam|ignorerhosts|hostbasedauthentication|logingracetime|maxauthtries|maxsessions|maxstartups|clientaliveinterval|clientalivecountmax|allowagentforwarding|allowtcpforwarding|allowstreamlocalforwarding|gatewayports|x11forwarding|permitunnel|compression|usedns|printlastlog|loglevel|kexalgorithms|ciphers|macs|hostkeyalgorithms|banner) '

echo "============================================================"

if [[ ${#generated_key_users[@]} -gt 0 ]]; then
    echo
    echo "Fresh passphrase-less SSH keys were regenerated for non-main users: ${generated_key_users[*]}"
    echo "Private keys are at <home>/.ssh/id_ed25519 on this host."
    echo "For real remote access, copy the private key to the actual client"
    echo "machine and remove it from this server."
fi

echo
echo "To test the main user's key from this root shell, run:"
echo "  sudo -u $MAIN_USER ssh -o IdentitiesOnly=yes -i $main_key_path $MAIN_USER@localhost"
echo "A plain 'ssh $MAIN_USER@localhost' from root uses /root/.ssh, not $main_user_home/.ssh."

echo
echo "Keep your current SSH session open."
echo "Test a second SSH connection using port 22 before logging out."
