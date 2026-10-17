#!/usr/bin/env bash

# Linux Users/Admins Hardening Script
#
# Place this script in the SAME folder as:
#   Users.txt
#   Admins.txt
#
# Users.txt  = authorized non-admin users
# Admins.txt = authorized administrators
#
# The detected MAIN_USER password and password-aging values are not changed.
#
# IMPORTANT:
# A temporary password is requested interactively unless DEFAULT_PASSWORD is set.
# The same temporary password is used for other authorized accounts; rotate it later.
# You can pass a value like:
#   sudo DEFAULT_PASSWORD='A_Strong_Temporary_Password!' ./linux-users-admins.sh

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
USERS_FILE="$SCRIPT_DIR/Users.txt"
ADMINS_FILE="$SCRIPT_DIR/Admins.txt"

DEFAULT_PASSWORD="${DEFAULT_PASSWORD:-}"

# Password-aging policy for every authorized account except MAIN_USER.
PASSWORD_MIN_DAYS="${PASSWORD_MIN_DAYS:-7}"
PASSWORD_MAX_DAYS="${PASSWORD_MAX_DAYS:-90}"
PASSWORD_WARN_DAYS="${PASSWORD_WARN_DAYS:-14}"

ADMIN_GROUPS=("sudo" "admin" "wheel")

# UID-0 accounts other than root are treated as root imposters and removed.
# Files owned by UID 0 elsewhere on the filesystem are not recursively removed
# because they are indistinguishable from legitimate root-owned files.
DELETE_ROOT_IMPOSTERS="${DELETE_ROOT_IMPOSTERS:-no}"

# Canonical home configuration for authorized human accounts.
HOME_ROOT="${HOME_ROOT:-/home}"
AUTHORIZED_HOME_MODE="${AUTHORIZED_HOME_MODE:-750}"

# Password hashing policy.
# YESCRYPT is the normal modern Ubuntu/Linux Mint password hashing scheme.
PASSWORD_HASH_METHOD="${PASSWORD_HASH_METHOD:-YESCRYPT}"

# Optional: provide a new main-user password without putting it in the script:
#   sudo MAIN_USER_PASSWORD='New_Strong_Password' ./linux_users_admins_harden_yescrypt_groups.sh
#
# If MAIN_USER has a non-yescrypt password and this is unset, the script will
# offer an interactive password reset instead of silently changing it.
MAIN_USER_PASSWORD="${MAIN_USER_PASSWORD:-}"

# Root is assigned a password, stored with yescrypt, then its login shell is
# changed to /usr/sbin/nologin and the account is locked. Prefer supplying the
# password at runtime rather than storing it in this script:
#   sudo ROOT_PASSWORD='A_Strong_Root_Password!' ./linux-users-admins.sh
# If ROOT_PASSWORD is unset, the script securely prompts for it.
ROOT_PASSWORD="${ROOT_PASSWORD:-}"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/user-management-backup-$TIMESTAMP"

# ------------------------------------------------------------
# Basic helpers
# ------------------------------------------------------------

die() {
    echo "ERROR: $*" >&2
    exit 1
}

ask_yes_no() {
    local prompt="$1"
    local answer=""

    read -r -p "$prompt [y/N]: " answer || return 1
    [[ "$answer" =~ ^[Yy]$ ]]
}

local_user_exists() {
    awk -F: -v user="$1" '$1 == user {found=1} END {exit !found}' /etc/passwd
}

group_exists() {
    getent group "$1" >/dev/null 2>&1
}

valid_username() {
    [[ "$1" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]]
}

read_list() {
    local file="$1"

    sed \
        -e 's/\r$//' \
        -e 's/[[:space:]]*#.*$//' \
        -e 's/^[[:space:]]*//' \
        -e 's/[[:space:]]*$//' \
        -e '/^$/d' \
        "$file"
}

deduplicate_array() {
    local -n input_array="$1"
    local -A seen=()
    local -a output=()
    local item

    for item in "${input_array[@]}"; do
        if [[ -z "${seen[$item]+x}" ]]; then
            output+=("$item")
            seen["$item"]=1
        fi
    done

    input_array=("${output[@]}")
}

get_local_group_members() {
    local group="$1"
    local group_line members

    group_line="$(getent group "$group" 2>/dev/null || true)"
    [[ -n "$group_line" ]] || return 0

    members="$(awk -F: '{print $4}' <<<"$group_line")"
    [[ -n "$members" ]] || return 0

    tr ',' '\n' <<<"$members" | sed '/^$/d'
}

get_primary_group_members() {
    local group="$1"
    local gid

    gid="$(getent group "$group" 2>/dev/null | awk -F: '{print $3}')"
    [[ -n "$gid" ]] || return 0

    awk -F: -v gid="$gid" '$4 == gid {print $1}' /etc/passwd
}

get_user_home() {
    awk -F: -v user="$1" '$1 == user {print $6; exit}' /etc/passwd
}

get_user_shell() {
    awk -F: -v user="$1" '$1 == user {print $7; exit}' /etc/passwd
}

is_logged_in() {
    who | awk '{print $1}' | grep -Fxq -- "$1"
}

is_root_imposter() {
    local name="$1"
    local uid="$2"

    [[ "$name" != "root" && "$uid" == "0" ]]
}

remove_root_imposter() {
    local user="$1"
    local home shell

    home="$(get_user_home "$user")"
    shell="$(get_user_shell "$user")"

    echo
    echo "CRITICAL: UID-0 root imposter found: $user"
    echo "  Account: $user"
    echo "  UID:     0"
    echo "  Home:    ${home:-unknown}"
    echo "  Shell:   ${shell:-unknown}"

    # Save evidence before changing the account database.
    {
        getent passwd "$user" || true
        getent shadow "$user" || true
        id "$user" || true
        lastlog -u "$user" 2>/dev/null || true
        crontab -l -u "$user" 2>/dev/null || true
    } > "$BACKUP_DIR/root-imposter-${user}.txt"

    # Require explicit confirmation before deleting ANY account, including UID 0.
    if ! ask_yes_no "Delete UID-0 account '$user'?"; then
        echo "SKIPPED: $user was NOT deleted."
        return 0
    fi
    if ! ask_yes_no "Confirm permanent deletion of UID-0 account '$user'?"; then
        echo "CANCELLED: $user was NOT deleted."
        return 0
    fi
    # Lock account only after both confirmations.
    passwd -l -- "$user" >/dev/null 2>&1 || true
    usermod -s /usr/sbin/nologin -- "$user" >/dev/null 2>&1 || true
    chage -E 0 -- "$user" >/dev/null 2>&1 || true
    echo "Deleting confirmed UID-0 root imposter: $user"

    # Do NOT use userdel -r for UID-0 imposters because a malicious account
    # can point its home at /root or another sensitive path. Delete the
    # account record first, then remove only a clearly safe dedicated
    # /home/<username> path.
    crontab -r -u "$user" >/dev/null 2>&1 || true
    rm -f -- "/var/spool/cron/crontabs/$user" "/var/mail/$user" "/var/spool/mail/$user" 2>/dev/null || true
    rm -f -- "/var/lib/AccountsService/users/$user" 2>/dev/null || true

    if userdel -- "$user"; then
        echo "Deleted UID-0 imposter account record: $user"
    elif command -v deluser >/dev/null 2>&1 && deluser -- "$user"; then
        echo "Deleted UID-0 imposter account record with deluser: $user"
    else
        echo "WARNING: Failed to delete UID-0 imposter account: $user"
        return 1
    fi

        # Verify the passwd/shadow entries are gone.
        if awk -F: -v u="$user" '$1 == u {found=1} END {exit !found}' /etc/passwd; then
            echo "ERROR: $user still exists in /etc/passwd after deletion."
            return 1
        else
            echo "PASS: $user removed from /etc/passwd"
        fi

        if awk -F: -v u="$user" '$1 == u {found=1} END {exit !found}' /etc/shadow; then
            echo "ERROR: $user still exists in /etc/shadow after deletion."
            return 1
        else
            echo "PASS: $user removed from /etc/shadow"
        fi

        # Remove the home directory only if it is a dedicated safe path.
        # Refuse /root, /, /home itself, symlinks to arbitrary locations,
        # or any path outside /home.
        if [[ -n "$home" && ( -e "$home" || -L "$home" ) ]]; then
            if [[ "$home" == "/home/$user" && "$home" != "/home" && "$home" != "/" && "$home" != "/root" ]]; then
                if [[ -L "$home" ]]; then
                    rm -f -- "$home"
                else
                    rm -rf --one-file-system -- "$home"
                fi
                echo "Removed UID-0 imposter home directory: $home"
            else
                echo "WARNING: Refusing automatic home deletion for UID-0 imposter."
                echo "         Unsafe or non-canonical home path: $home"
            fi
        fi

        # Remove an unused same-name private group if one exists.
        if group_exists "$user"; then
            local gid
            gid="$(getent group "$user" | awk -F: '{print $3}')"

            if ! awk -F: -v gid="$gid" '$4 == gid {found=1} END {exit !found}' /etc/passwd &&
               [[ -z "$(get_local_group_members "$user")" ]]; then
                groupdel -- "$user" >/dev/null 2>&1 || true
            fi
        fi

    pwck -r >/dev/null || echo "WARNING: pwck found an issue after deleting $user."
    grpck -r >/dev/null || echo "WARNING: grpck found an issue after deleting $user."
}

fix_authorized_home() {
    local user="$1"
    local current_home expected_home primary_group resolved_current

    local_user_exists "$user" || return 0

    current_home="$(get_user_home "$user")"
    expected_home="${HOME_ROOT%/}/$user"
    primary_group="$(id -gn "$user")"

    echo
    echo "Normalizing home directory for $user"
    echo "  Current passwd home:  ${current_home:-unset}"
    echo "  Required passwd home: $expected_home"
    echo "  Primary group:        $primary_group"

    # Never move or recursively modify /, /root, or a symlinked source.
    if [[ "$current_home" != "$expected_home" ]]; then
        if [[ -n "$current_home" &&
              "$current_home" != "/" &&
              "$current_home" != "/root" &&
              -d "$current_home" &&
              ! -L "$current_home" &&
              ! -e "$expected_home" ]]; then

            resolved_current="$(realpath -e -- "$current_home" 2>/dev/null || true)"

            if [[ "$resolved_current" == /home/* ]]; then
                if usermod -d "$expected_home" -m -- "$user"; then
                    echo "Moved $current_home to $expected_home and updated /etc/passwd"
                else
                    echo "WARNING: Could not move $current_home automatically."
                    usermod -d "$expected_home" -- "$user"
                fi
            else
                echo "Source home is outside /home; it will not be recursively moved."
                usermod -d "$expected_home" -- "$user"
            fi
        else
            # Set the correct passwd entry without risking /root or another
            # user's existing directory.
            usermod -d "$expected_home" -- "$user"
        fi
    fi

    # Create the canonical home if missing.
    install -d \
        -m "$AUTHORIZED_HOME_MODE" \
        -o "$user" \
        -g "$primary_group" \
        -- "$expected_home"

    if [[ -L "$expected_home" ]]; then
        echo "WARNING: $expected_home is a symlink; refusing recursive ownership changes."
        return 0
    fi

    # The home belongs entirely to its authorized account.
    chown -R -h -- "$user:$primary_group" "$expected_home"
    chmod "$AUTHORIZED_HOME_MODE" -- "$expected_home"

    # Common per-user security-sensitive directory permissions.
    if [[ -d "$expected_home/.ssh" && ! -L "$expected_home/.ssh" ]]; then
        chown -R -h -- "$user:$primary_group" "$expected_home/.ssh"
        chmod 700 -- "$expected_home/.ssh"
        [[ -f "$expected_home/.ssh/authorized_keys" ]] &&
            chmod 600 -- "$expected_home/.ssh/authorized_keys"
    fi

    if [[ -d "$expected_home/.gnupg" && ! -L "$expected_home/.gnupg" ]]; then
        chown -R -h -- "$user:$primary_group" "$expected_home/.gnupg"
        chmod 700 -- "$expected_home/.gnupg"
    fi

    echo "Home fixed: $expected_home owner=$user:$primary_group mode=$AUTHORIZED_HOME_MODE"
}

# ------------------------------------------------------------
# Detect the main desktop/login user
# ------------------------------------------------------------

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    MAIN_USER="$SUDO_USER"
else
    MAIN_USER="$(logname 2>/dev/null || true)"
fi

if [[ -z "${MAIN_USER:-}" || "$MAIN_USER" == "root" ]]; then
    MAIN_USER="$(awk -F: '$3 == 1000 {print $1; exit}' /etc/passwd)"
fi

[[ -n "${MAIN_USER:-}" ]] || die "Could not determine the main user."

# ------------------------------------------------------------
# Preconditions
# ------------------------------------------------------------

if [[ "$EUID" -ne 0 ]]; then
    echo "Run this script with sudo:"
    echo "sudo ./$(basename -- "$0")"
    exit 1
fi

[[ -f "$USERS_FILE" ]] || die "Missing Users.txt in $SCRIPT_DIR"
[[ -f "$ADMINS_FILE" ]] || die "Missing Admins.txt in $SCRIPT_DIR"

for value_name in PASSWORD_MIN_DAYS PASSWORD_MAX_DAYS PASSWORD_WARN_DAYS; do
    value="${!value_name}"

    [[ "$value" =~ ^[0-9]+$ ]] || {
        die "$value_name must be a nonnegative whole number."
    }
done

(( PASSWORD_MIN_DAYS <= PASSWORD_MAX_DAYS )) || {
    die "PASSWORD_MIN_DAYS cannot be greater than PASSWORD_MAX_DAYS."
}

mapfile -t AUTH_USERS < <(read_list "$USERS_FILE")
mapfile -t AUTH_ADMINS < <(read_list "$ADMINS_FILE")

deduplicate_array AUTH_USERS
deduplicate_array AUTH_ADMINS

declare -A AUTH_USER_SET=()
declare -A AUTH_ADMIN_SET=()
declare -A ALL_AUTHORIZED_SET=()
declare -a NORMAL_USERS=()
declare -a ALL_AUTHORIZED=()

for user in "${AUTH_USERS[@]}"; do
    valid_username "$user" || die "Invalid username in Users.txt: $user"
    [[ "$user" != "root" ]] || die "Do not place root in Users.txt."
    AUTH_USER_SET["$user"]=1
    ALL_AUTHORIZED_SET["$user"]=1
done

for admin in "${AUTH_ADMINS[@]}"; do
    valid_username "$admin" || die "Invalid username in Admins.txt: $admin"
    [[ "$admin" != "root" ]] || die "Do not place root in Admins.txt."
    AUTH_ADMIN_SET["$admin"]=1
    ALL_AUTHORIZED_SET["$admin"]=1
done

# An account listed in both files is treated as an administrator, not as a
# normal user. This prevents the script from later removing it from sudo.
for user in "${AUTH_USERS[@]}"; do
    if [[ -z "${AUTH_ADMIN_SET[$user]+x}" ]]; then
        NORMAL_USERS+=("$user")
    fi
done

mapfile -t ALL_AUTHORIZED < <(
    printf '%s\n' "${!ALL_AUTHORIZED_SET[@]}" | sort
)

[[ -n "${ALL_AUTHORIZED_SET[$MAIN_USER]+x}" ]] || {
    die "Detected main user '$MAIN_USER' is not present in Users.txt or Admins.txt."
}

# Read the normal local UID range.
UID_MIN_VALUE="$(
    awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs 2>/dev/null || true
)"
UID_MAX_VALUE="$(
    awk '$1 == "UID_MAX" {print $2; exit}' /etc/login.defs 2>/dev/null || true
)"

UID_MIN_VALUE="${UID_MIN_VALUE:-1000}"
UID_MAX_VALUE="${UID_MAX_VALUE:-60000}"

is_interactive_shell() {
    case "$1" in
        */bash|*/sh|*/dash|*/zsh|*/rbash|*/ksh)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_human_user() {
    local name="$1"
    local uid="$2"
    local home="$3"
    local shell="$4"

    [[ "$name" != "root" && "$name" != "nobody" ]] || return 1
    [[ "$uid" =~ ^[0-9]+$ ]] || return 1

    if (( uid >= UID_MIN_VALUE && uid <= UID_MAX_VALUE )); then
        is_interactive_shell "$shell"
        return
    fi

    if [[ "$home" == /home/* ]] && is_interactive_shell "$shell"; then
        return 0
    fi

    return 1
}

echo "=== Linux Users/Admins Hardening Script ==="
echo "Script folder: $SCRIPT_DIR"
echo "Main user password will NOT be changed: $MAIN_USER"
echo "Main user password-aging values will NOT be changed."
echo "Password policy for every other authorized account:"
echo "  Minimum age: $PASSWORD_MIN_DAYS days"
echo "  Maximum age: $PASSWORD_MAX_DAYS days"
echo "  Warning period: $PASSWORD_WARN_DAYS days"
echo "Local human UID range: $UID_MIN_VALUE-$UID_MAX_VALUE"
echo

echo "Authorized administrators:"
if ((${#AUTH_ADMINS[@]})); then
    printf '  %s\n' "${AUTH_ADMINS[@]}"
else
    echo "  None"
fi

echo
echo "Authorized normal users:"
if ((${#NORMAL_USERS[@]})); then
    printf '  %s\n' "${NORMAL_USERS[@]}"
else
    echo "  None"
fi

echo
echo "A backup will be saved to:"
echo "  $BACKUP_DIR"
echo

# Require a temporary password instead of silently assigning a known public default.
if [[ -z "$DEFAULT_PASSWORD" ]]; then
    read -r -s -p "Temporary password for authorized accounts other than $MAIN_USER: " DEFAULT_PASSWORD
    echo
fi
[[ ${#DEFAULT_PASSWORD} -ge 8 ]] || die "Temporary password must be at least 8 characters."

ask_yes_no "Continue with user-management changes?" || {
    echo "Cancelled."
    exit 0
}

# ------------------------------------------------------------
# Back up local account databases and source lists
# ------------------------------------------------------------

install -d -m 700 -o root -g root "$BACKUP_DIR"

for file in \
    /etc/passwd /etc/passwd- \
    /etc/shadow /etc/shadow- \
    /etc/group /etc/group- \
    /etc/gshadow /etc/gshadow-
do
    if [[ -e "$file" ]]; then
        cp -a -- "$file" "$BACKUP_DIR/"
    fi
done

cp -a -- "$USERS_FILE" "$ADMINS_FILE" "$BACKUP_DIR/"
echo "Backup completed."

# ------------------------------------------------------------
# YESCRYPT configuration helper
# Must be defined before the top-level call below.
# ------------------------------------------------------------

set_login_defs_yescrypt() {
    local file="/etc/login.defs"

    [[ -f "$file" ]] || return 0

    set_login_defs_value() {
        local key="$1"
        local value="$2"

        if grep -qE "^[[:space:]]*${key}([[:space:]]+|$)" "$file"; then
            sed -i -E "s|^[[:space:]]*${key}([[:space:]]+.*)?$|${key} ${value}|" "$file"
        else
            printf '\n%s %s\n' "$key" "$value" >> "$file"
        fi
    }

    # New/reset passwords use yescrypt.
    set_login_defs_value "ENCRYPT_METHOD" "YESCRYPT"

    # Default password-aging policy for newly created accounts.
    set_login_defs_value "PASS_MIN_DAYS" "$PASSWORD_MIN_DAYS"
    set_login_defs_value "PASS_MAX_DAYS" "$PASSWORD_MAX_DAYS"
    set_login_defs_value "PASS_WARN_AGE" "$PASSWORD_WARN_DAYS"

    # Prevent ordinary users from changing their own GECOS information with
    # chfn. An empty CHFN_RESTRICT value means no GECOS fields are user-editable.
    if grep -qE '^[[:space:]]*CHFN_RESTRICT([[:space:]]+|$)' "$file"; then
        sed -i -E 's|^[[:space:]]*CHFN_RESTRICT([[:space:]]+.*)?$|CHFN_RESTRICT|' "$file"
    else
        printf '\nCHFN_RESTRICT\n' >> "$file"
    fi

    chown root:root "$file"
    chmod 644 "$file"

    echo "Configured /etc/login.defs:"
    echo "  ENCRYPT_METHOD YESCRYPT"
    echo "  PASS_MIN_DAYS $PASSWORD_MIN_DAYS"
    echo "  PASS_MAX_DAYS $PASSWORD_MAX_DAYS"
    echo "  PASS_WARN_AGE $PASSWORD_WARN_DAYS"
    echo "  CHFN_RESTRICT <empty> (nonprivileged users cannot change GECOS via chfn)"
}

# ------------------------------------------------------------
# Enforce YESCRYPT for new/reset local passwords
# ------------------------------------------------------------

echo
echo "========================================"
echo "Configuring yescrypt password hashing"
echo "========================================"

set_login_defs_yescrypt

# ------------------------------------------------------------
# Detect and remove UID-0 root imposters
# ------------------------------------------------------------

echo
echo "========================================"
echo "Checking for UID-0 root imposters"
echo "========================================"

mapfile -t ROOT_IMPOSTERS < <(
    awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd
)

if ((${#ROOT_IMPOSTERS[@]} == 0)); then
    echo "No UID-0 root imposters found."
else
    for root_imposter in "${ROOT_IMPOSTERS[@]}"; do
        remove_root_imposter "$root_imposter"
    done
fi

echo
echo "UID-0 accounts after cleanup:"
awk -F: '$3 == 0 {print "  " $1 ":" $3 ":" $6 ":" $7}' /etc/passwd

if awk -F: '$3 == 0 && $1 != "root" {found=1} END {exit !found}' /etc/passwd; then
    echo "WARNING: One or more UID-0 imposters remain."
else
    echo "Verified: root is the only UID-0 account."
fi

# ------------------------------------------------------------
# Password and account helpers
# ------------------------------------------------------------

set_default_password() {
    local user="$1"

    if [[ "$user" == "$MAIN_USER" ]]; then
        echo "Skipping password change for main user: $MAIN_USER"
        return 0
    fi

    if set_password_yescrypt "$user" "$DEFAULT_PASSWORD"; then
        echo "Password reset for $user using yescrypt"
    else
        echo "ERROR: Could not enforce yescrypt for $user"
        return 1
    fi
}

create_user_if_missing() {
    local user="$1"

    if local_user_exists "$user"; then
        return 0
    fi

    echo
    echo "Missing authorized local user: $user"

    if ! ask_yes_no "Create $user?"; then
        echo "Skipped creating $user"
        return 0
    fi

    if group_exists "$user"; then
        useradd -m -g "$user" -s /bin/bash -- "$user"
    else
        useradd -m -U -s /bin/bash -- "$user"
    fi

    set_default_password "$user"
    echo "Created user: $user"
}

harden_authorized_user() {
    local user="$1"
    local password_status

    if ! local_user_exists "$user"; then
        echo "WARNING: Authorized user does not exist locally: $user"
        return 0
    fi

    echo "Hardening authorized account: $user"

    usermod -s /bin/bash -- "$user"

    password_status="$(passwd -S "$user" 2>/dev/null | awk '{print $2}' || true)"

    # Unlock an authorized account only when it already has a password.
    if [[ "$password_status" == "L" || "$password_status" == "LK" ]]; then
        passwd -u "$user" >/dev/null 2>&1 || true
    elif [[ "$password_status" == "NP" ]]; then
        echo "WARNING: $user has no password."
    fi

    if [[ "$user" == "$MAIN_USER" ]]; then
        echo "Skipping password-aging changes for main user: $MAIN_USER"
    else
        chage             -m "$PASSWORD_MIN_DAYS"             -M "$PASSWORD_MAX_DAYS"             -W "$PASSWORD_WARN_DAYS"             -- "$user"

        echo "Password aging set for $user: min=$PASSWORD_MIN_DAYS, max=$PASSWORD_MAX_DAYS, warning=$PASSWORD_WARN_DAYS"
    fi

    # Everyone except MAIN_USER gets the configured temporary password.
    set_default_password "$user"

    # MAIN_USER is not assigned a new password. If it has no password,
    # lock it instead of leaving an empty-password account usable.
    if [[ "$user" == "$MAIN_USER" && "$password_status" == "NP" ]]; then
        passwd -l "$user"
        echo "WARNING: Main user had no password and was locked."
        echo "Set a password manually with: sudo passwd $user"
    fi
}

remove_user_from_group() {
    local user="$1"
    local group="$2"

    if get_local_group_members "$group" | grep -Fxq -- "$user"; then
        if gpasswd -d "$user" "$group" >/dev/null 2>&1; then
            echo "Removed $user from $group"
        else
            echo "WARNING: Could not remove $user from $group"
        fi
    fi
}


ensure_private_primary_group() {
    local user="$1"
    local current_primary private_gid

    local_user_exists "$user" || return 0
    current_primary="$(id -gn "$user" 2>/dev/null || true)"

    # If a non-admin account uses sudo/admin/wheel as its PRIMARY group,
    # gpasswd -d cannot fix it because primary groups are stored as a GID in
    # /etc/passwd. Move it to a same-name private group instead.
    case "$current_primary" in
        sudo|admin|wheel)
            echo "WARNING: $user uses privileged group '$current_primary' as its PRIMARY group."

            if ! group_exists "$user"; then
                groupadd -- "$user"
                echo "Created private group for $user"
            fi

            usermod -g "$user" -- "$user"
            echo "Changed $user primary group from $current_primary to $user"

            # Remove any supplementary privileged memberships that remain.
            for privileged_group in "${ADMIN_GROUPS[@]}"; do
                group_exists "$privileged_group" || continue
                if get_local_group_members "$privileged_group" | grep -Fxq -- "$user"; then
                    gpasswd -d "$user" "$privileged_group" >/dev/null 2>&1 || true
                    echo "Removed $user from supplementary group $privileged_group"
                fi
            done
            ;;
    esac
}

shadow_hash_field() {
    local user="$1"
    awk -F: -v u="$user" '$1 == u {print $2; exit}' /etc/shadow
}

has_usable_password_hash() {
    local field="$1"

    # Empty, !, !!, *, and locked-only markers are not usable password hashes.
    [[ -n "$field" ]] || return 1
    [[ "$field" != "!" && "$field" != "!!" && "$field" != "*" ]] || return 1

    # Strip one or more leading lock markers before inspecting the stored hash.
    field="${field#!}"
    [[ "$field" == \$* ]] || return 1
    return 0
}

is_yescrypt_hash() {
    local field="$1"
    while [[ "$field" == '!'* ]]; do
        field="${field#!}"
    done
    [[ "$field" == '$y$'* ]]
}

set_password_yescrypt() {
    local user="$1"
    local password="$2"

    # Prefer shadow-utils' explicit crypt method when available.
    if chpasswd --help 2>&1 | grep -q -- '--crypt-method'; then
        printf '%s:%s\n' "$user" "$password" | chpasswd -c "$PASSWORD_HASH_METHOD"
    else
        # On Ubuntu/Mint, chpasswd/PAM follows the configured pam_unix/login.defs
        # hashing policy. We verify the resulting /etc/shadow prefix immediately.
        printf '%s:%s\n' "$user" "$password" | chpasswd
    fi

    local field
    field="$(shadow_hash_field "$user")"

    if is_yescrypt_hash "$field"; then
        echo "PASS: $user password is stored using yescrypt."
        return 0
    fi

    echo "ERROR: $user password did not become a yescrypt hash."
    echo "       Current hash prefix: ${field:0:12}"
    return 1
}

harden_root_account() {
    local root_pw="${ROOT_PASSWORD:-}"
    local pw1 pw2 field shell

    echo
    echo "========================================"
    echo "Hardening root account"
    echo "========================================"

    # Set a real root password first so the stored hash is yescrypt.
    if [[ -z "$root_pw" ]]; then
        while true; do
            read -r -s -p "Enter NEW root password: " pw1
            echo
            read -r -s -p "Confirm NEW root password: " pw2
            echo

            if [[ -z "$pw1" ]]; then
                echo "Root password cannot be empty."
            elif [[ "$pw1" != "$pw2" ]]; then
                echo "Passwords did not match. Try again."
            else
                root_pw="$pw1"
                break
            fi
        done
    fi

    set_password_yescrypt root "$root_pw"
    unset root_pw pw1 pw2
    ROOT_PASSWORD=""

    # Disable interactive root logins through the account shell.
    if [[ -x /usr/sbin/nologin ]]; then
        usermod -s /usr/sbin/nologin root
    elif [[ -x /sbin/nologin ]]; then
        usermod -s /sbin/nologin root
    else
        die "nologin was not found; refusing to continue root hardening."
    fi

    # Lock the password after setting it. passwd -l prefixes the stored hash
    # with '!' rather than replacing it, so the underlying yescrypt hash remains.
    passwd -l root >/dev/null

    field="$(shadow_hash_field root)"
    shell="$(get_user_shell root)"

    if is_yescrypt_hash "$field"; then
        echo "PASS: root retains a yescrypt password hash while locked."
    else
        echo "ERROR: root does not have a yescrypt password hash."
        return 1
    fi

    case "$shell" in
        /usr/sbin/nologin|/sbin/nologin)
            echo "PASS: root login shell is $shell"
            ;;
        *)
            echo "ERROR: root login shell is $shell; expected nologin."
            return 1
            ;;
    esac

    case "$field" in
        '!'*)
            echo "PASS: root password account is locked."
            ;;
        *)
            echo "ERROR: root password account is not locked."
            return 1
            ;;
    esac
}

rehash_main_user_if_needed() {
    local field new1 new2

    field="$(shadow_hash_field "$MAIN_USER")"

    if ! has_usable_password_hash "$field"; then
        echo "WARNING: MAIN_USER $MAIN_USER does not currently have a usable password hash."
        echo "         Set one manually if this account is expected to use password login."
        return 0
    fi

    if is_yescrypt_hash "$field"; then
        echo "PASS: MAIN_USER $MAIN_USER already uses yescrypt."
        return 0
    fi

    echo
    echo "WARNING: MAIN_USER $MAIN_USER has a usable password hash that is NOT yescrypt."
    echo "A password hash cannot be converted to yescrypt without setting a password again."

    if [[ -n "$MAIN_USER_PASSWORD" ]]; then
        set_password_yescrypt "$MAIN_USER" "$MAIN_USER_PASSWORD"
        return
    fi

    if ask_yes_no "Set a new password for $MAIN_USER now so it can be re-hashed with yescrypt?"; then
        while true; do
            read -r -s -p "Enter NEW password for $MAIN_USER: " new1
            echo
            read -r -s -p "Confirm NEW password for $MAIN_USER: " new2
            echo

            if [[ -z "$new1" ]]; then
                echo "Password cannot be empty."
            elif [[ "$new1" != "$new2" ]]; then
                echo "Passwords did not match. Try again."
            else
                set_password_yescrypt "$MAIN_USER" "$new1"
                unset new1 new2
                return
            fi
        done
    else
        echo "Skipped MAIN_USER password re-hash."
        echo "The final audit will report the remaining non-yescrypt hash."
    fi
}

audit_shadow_hashes() {
    echo
    echo "========================================"
    echo "Auditing /etc/shadow password hashes"
    echo "========================================"

    local user field bad=0

    while IFS=: read -r user field _; do
        [[ -n "$user" ]] || continue

        if ! has_usable_password_hash "$field"; then
            echo "NO-USABLE-PASSWORD: $user"
            continue
        fi

        if is_yescrypt_hash "$field"; then
            echo "YESCRYPT: $user"
        else
            echo "NON-YESCRYPT: $user  prefix=${field:0:12}"
            bad=1
        fi
    done < /etc/shadow

    if [[ "$bad" -eq 0 ]]; then
        echo "PASS: every usable password hash in /etc/shadow is yescrypt."
    else
        echo "WARNING: one or more usable password hashes are not yescrypt."
        echo "         They must be reset to be re-hashed; hashes cannot be converted in place."
    fi
}

# ------------------------------------------------------------
# Complete unauthorized-user deletion
# ------------------------------------------------------------

remove_user_login_artifacts() {
    local user="$1"
    local uid="$2"
    local home="$3"

    echo "Removing user-specific login/session artifacts for: $user"

    # Scheduled jobs owned by the account.
    crontab -r -u "$user" >/dev/null 2>&1 || true
    rm -f -- "/var/spool/cron/crontabs/$user" 2>/dev/null || true

    if command -v atq >/dev/null 2>&1 && command -v atrm >/dev/null 2>&1; then
        while read -r job owner _; do
            [[ "$owner" == "$user" ]] || continue
            atrm "$job" >/dev/null 2>&1 || true
        done < <(atq 2>/dev/null || true)
    fi

    # Per-user mail and desktop/login-manager account metadata.
    rm -f -- "/var/mail/$user" "/var/spool/mail/$user" 2>/dev/null || true
    rm -f -- "/var/lib/AccountsService/users/$user" 2>/dev/null || true

    # Per-user runtime/session directory (safe only when UID is numeric).
    if [[ "$uid" =~ ^[0-9]+$ ]] && (( uid > 0 )); then
        rm -rf --one-file-system -- "/run/user/$uid" 2>/dev/null || true
    fi

    # Remove SSH/authentication material inside the configured home only when
    # that home is a safe path below /home. userdel -r will remove the whole
    # home later, but this makes the intent explicit if userdel cannot finish.
    if [[ -n "$home" && "$home" == "/home/$user" && ! -L "$home" ]]; then
        rm -rf --one-file-system -- "$home/.ssh" "$home/.gnupg" 2>/dev/null || true
        rm -f -- "$home/.Xauthority" "$home/.ICEauthority" "$home/.sudo_as_admin_successful" 2>/dev/null || true
    fi

    # Reset per-account failure counters when supported. This does NOT erase
    # shared security/audit logs such as auth.log, journal, wtmp, or btmp.
    faillog -r -u "$user" >/dev/null 2>&1 || true
}

remove_user_completely() {
    local user="$1"
    local home primary_group gid uid
    local -a supplementary_groups=()
    local -a lingering_groups=()

    if ! local_user_exists "$user"; then
        echo "User $user no longer exists."
        return 0
    fi

    # Never delete root, the detected main user, or anything explicitly
    # authorized by Users.txt/Admins.txt.
    if [[ "$user" == "root" ]]; then
        echo "ERROR: Refusing to delete root."
        return 1
    fi

    if [[ "$user" == "$MAIN_USER" ]]; then
        echo "ERROR: Refusing to delete detected main user: $MAIN_USER"
        return 1
    fi

    if [[ -n "${ALL_AUTHORIZED_SET[$user]+x}" ]]; then
        echo "ERROR: Refusing to delete authorized user: $user"
        return 1
    fi

    home="$(get_user_home "$user")"
    uid="$(id -u "$user" 2>/dev/null || true)"
    primary_group="$(id -gn "$user" 2>/dev/null || true)"

    echo
    echo "Deleting unauthorized user completely: $user"
    echo "  Home:          ${home:-unknown}"
    echo "  Primary group: ${primary_group:-unknown}"

    # Save evidence before modifying the account databases.
    {
        echo "===== PASSWD ====="
        getent passwd "$user" || true

        echo
        echo "===== SHADOW ====="
        getent shadow "$user" || true

        echo
        echo "===== ID ====="
        id "$user" || true

        echo
        echo "===== GROUP MEMBERSHIPS ====="
        id -nG "$user" || true

        echo
        echo "===== HOME ====="
        if [[ -n "$home" ]]; then
            ls -ld -- "$home" 2>/dev/null || true
        fi

        echo
        echo "===== CRONTAB ====="
        crontab -l -u "$user" 2>/dev/null || true
    } > "$BACKUP_DIR/deleted-user-${user}.txt"

    # Remove user-specific login/session artifacts before deleting the account.
    remove_user_login_artifacts "$user" "$uid" "$home"

    # Collect supplementary memberships before deleting the account.
    mapfile -t supplementary_groups < <(
        id -nG "$user" 2>/dev/null |
        tr ' ' '\n' |
        sed '/^$/d' |
        grep -Fxv -- "$primary_group" || true
    )

    # Remove supplementary memberships explicitly. userdel normally does this,
    # but doing it first makes the operation and logging deterministic.
    for group in "${supplementary_groups[@]}"; do
        group_exists "$group" || continue

        if get_local_group_members "$group" | grep -Fxq -- "$user"; then
            if gpasswd -d "$user" "$group" >/dev/null 2>&1; then
                echo "Removed $user from supplementary group: $group"
            else
                echo "WARNING: Could not remove $user from supplementary group: $group"
            fi
        fi
    done

    # Delete the account record and its configured home/mail spool.
    #
    # userdel updates the local account databases rather than editing
    # /etc/passwd, /etc/shadow, /etc/group, or /etc/gshadow by hand.
    # Only let userdel remove a canonical, non-symlinked home directory.
    # Accounts with unusual homes are deleted without recursive home removal.
    if [[ "$home" == "/home/$user" && ! -L "$home" ]]; then
        if ! userdel -r -- "$user"; then
            echo "ERROR: userdel -r failed for $user (check running processes with ps -u '$user' -f)"
            return 1
        fi
    else
        echo "WARNING: nonstandard/symlink home '$home'; deleting account only."
        if ! userdel -- "$user"; then
            echo "ERROR: userdel failed for $user"
            return 1
        fi
    fi

    echo "Deleted account record for $user"

    # Verify /etc/passwd and /etc/shadow no longer contain the account.
    if awk -F: -v u="$user" '$1 == u {found=1} END {exit !found}' /etc/passwd; then
        echo "ERROR: $user still exists in /etc/passwd"
        return 1
    else
        echo "PASS: $user removed from /etc/passwd"
    fi

    if awk -F: -v u="$user" '$1 == u {found=1} END {exit !found}' /etc/shadow; then
        echo "ERROR: $user still exists in /etc/shadow"
        return 1
    else
        echo "PASS: $user removed from /etc/shadow"
    fi

    # Find any supplementary-membership references that somehow remain.
    mapfile -t lingering_groups < <(
        awk -F: -v u="$user" '
            {
                n=split($4,a,",")
                for (i=1; i<=n; i++) {
                    if (a[i] == u) {
                        print $1
                        break
                    }
                }
            }
        ' /etc/group
    )

    for group in "${lingering_groups[@]}"; do
        if gpasswd -d "$user" "$group" >/dev/null 2>&1; then
            echo "Removed lingering $user membership from group: $group"
        else
            echo "WARNING: Could not remove lingering $user membership from group: $group"
        fi
    done

    # Remove a same-name private group only if it is now unused.
    #
    # Do not delete an arbitrary primary group such as crew/users/sudo merely
    # because the deleted account happened to use it.
    if group_exists "$user"; then
        gid="$(getent group "$user" | awk -F: '{print $3}')"

        if awk -F: -v gid="$gid" '$4 == gid {found=1} END {exit !found}' /etc/passwd; then
            echo "Keeping group '$user': another account still uses GID $gid as its primary group."
        elif [[ -n "$(get_local_group_members "$user")" ]]; then
            echo "Keeping group '$user': it still has supplementary members."
        else
            if groupdel -- "$user"; then
                echo "Deleted unused private group: $user"
            else
                echo "WARNING: Could not delete unused private group: $user"
            fi
        fi
    fi

    # userdel -r should remove the configured home. If it did not, only clean
    # it manually when it resolves to a safe location directly below /home.
    if [[ -n "$home" ]]; then
        if [[ -e "$home" || -L "$home" ]]; then
            echo "WARNING: Home path still exists after userdel: $home"

            if [[ "$home" == /home/* &&
                  "$home" != "/home" &&
                  "$home" != "/root" &&
                  "$home" != "/" ]]; then

                if [[ -L "$home" ]]; then
                    rm -f -- "$home"
                else
                    rm -rf --one-file-system -- "$home"
                fi

                echo "Removed remaining home path: $home"
            else
                echo "WARNING: Refusing recursive cleanup outside safe /home/<user> paths."
            fi
        fi

        if [[ ! -e "$home" && ! -L "$home" ]]; then
            echo "PASS: home directory removed: $home"
        else
            echo "WARNING: home path still exists: $home"
        fi
    fi

    # Final /etc/group membership verification.
    if awk -F: -v u="$user" '
        {
            n=split($4,a,",")
            for (i=1; i<=n; i++) {
                if (a[i] == u)
                    found=1
            }
        }
        END {exit !found}
    ' /etc/group; then
        echo "WARNING: $user is still referenced as a member in /etc/group"
    else
        echo "PASS: no $user membership remains in /etc/group"
    fi

    # Verify no same-name private group remains unless intentionally retained.
    if group_exists "$user"; then
        echo "INFO: group '$user' still exists; it was retained because it is in use or could not be removed."
    else
        echo "PASS: no unused same-name group remains for $user"
    fi

    # Verify there is no same-name group line unless intentionally retained.
    if grep -qE "^${user}:" /etc/group; then
        echo "INFO: /etc/group still contains a '$user' group entry because it is still in use or could not be removed."
    else
        echo "PASS: no same-name '$user' line remains in /etc/group"
    fi

    # Verify common per-user login artifacts are gone.
    for artifact in         "/var/spool/cron/crontabs/$user"         "/var/mail/$user"         "/var/spool/mail/$user"         "/var/lib/AccountsService/users/$user"; do
        if [[ -e "$artifact" || -L "$artifact" ]]; then
            echo "WARNING: user-specific artifact still exists: $artifact"
        else
            echo "PASS: removed user-specific artifact: $artifact"
        fi
    done

    # Validate local account databases after deletion.
    pwck -r >/dev/null || echo "WARNING: pwck found an issue after deleting $user."
    grpck -r >/dev/null || echo "WARNING: grpck found an issue after deleting $user."

    echo "Complete deletion finished for: $user"
}

# ------------------------------------------------------------
# Detect unauthorized human-like accounts hidden in the system UID range
# ------------------------------------------------------------

echo
echo "========================================"
echo "Checking for human-like low-UID accounts"
echo "========================================"

# A low UID by itself is NOT evidence that an account is unauthorized.
# Ubuntu/Mint legitimately use many low-UID service accounts.
#
# Flag a low-UID account only when it behaves like a regular human account:
#   - interactive shell, OR
#   - home directory under /home, OR
#   - membership in sudo/admin/wheel.
#
# Authorized names from Users.txt/Admins.txt are never automatically removed.

mapfile -t LOW_UID_RECORDS < <(
    awk -F: -v min="$UID_MIN_VALUE" '
        $1 != "root" &&
        $1 != "nobody" &&
        $3 > 0 &&
        $3 < min {
            print $0
        }
    ' /etc/passwd
)

for record in "${LOW_UID_RECORDS[@]}"; do
    IFS=: read -r name _ uid gid gecos home shell <<<"$record"

    local_user_exists "$name" || continue

    suspicious=0
    declare -a suspicious_reasons=()

    if [[ "$home" == /home/* ]]; then
        suspicious=1
        suspicious_reasons+=("home directory is under /home")
    fi

    if is_interactive_shell "$shell"; then
        suspicious=1
        suspicious_reasons+=("interactive login shell: $shell")
    fi

    for group in "${ADMIN_GROUPS[@]}"; do
        if group_exists "$group" &&
           id -nG "$name" 2>/dev/null | tr ' ' '\n' | grep -Fxq "$group"; then
            suspicious=1
            suspicious_reasons+=("member of administrative group: $group")
        fi
    done

    # Leave ordinary service accounts alone.
    (( suspicious )) || continue

    echo
    echo "------------------------------------------------------------"
    echo "HUMAN-LIKE ACCOUNT USING SYSTEM UID"
    echo "------------------------------------------------------------"
    echo "Username: $name"
    echo "UID:      $uid"
    echo "GID:      $gid"
    echo "Home:     $home"
    echo "Shell:    $shell"
    echo "Groups:   $(id -nG "$name" 2>/dev/null || echo unknown)"
    printf 'Reason:   %s\n' "${suspicious_reasons[@]}"

    if [[ -n "${ALL_AUTHORIZED_SET[$name]+x}" ]]; then
        echo "AUTHORIZED: $name is listed in Users.txt/Admins.txt."
        echo "WARNING: authorized human account '$name' has unusual low UID $uid."
        echo "It will NOT be deleted automatically."
        continue
    fi

    echo "UNAUTHORIZED: '$name' is not in Users.txt/Admins.txt."
    echo "It looks like a regular user account hidden in the system UID range."

    if ! ask_yes_no "Delete unauthorized low-UID user '$name' completely?"; then
        echo "SKIPPED: $name was NOT deleted or modified."
        continue
    fi

    if ! ask_yes_no "Confirm permanent deletion of '$name'?"; then
        echo "CANCELLED: $name was NOT deleted or modified."
        continue
    fi

    if is_logged_in "$name"; then
        echo "WARNING: $name is currently logged in."
        if ask_yes_no "Terminate '$name' sessions and continue deletion?"; then
            loginctl terminate-user "$name" >/dev/null 2>&1 || true
            pkill -KILL -u "$name" >/dev/null 2>&1 || true
        else
            echo "CANCELLED: $name is logged in and was NOT deleted."
            continue
        fi
    fi

    remove_user_completely "$name"

    if local_user_exists "$name"; then
        echo "ERROR: unauthorized low-UID account '$name' still exists."
    else
        echo "PASS: unauthorized low-UID account '$name' completely removed."
    fi

    unset suspicious_reasons
done

# ------------------------------------------------------------
# Check unauthorized local human users
# ------------------------------------------------------------

echo
echo "========================================"
echo "Checking for unauthorized human users"
echo "========================================"

# Snapshot human-user records before making deletions. This prevents entries
# from being skipped while /etc/passwd is being changed.
mapfile -t HUMAN_USER_RECORDS < <(
    awk -F: -v min="$UID_MIN_VALUE" -v max="$UID_MAX_VALUE" '
        $1 != "root" && $1 != "nobody" &&
        ((($3 >= min) && ($3 <= max)) || ($6 ~ /^\/home\//)) {
            print $0
        }
    ' /etc/passwd
)

for record in "${HUMAN_USER_RECORDS[@]}"; do
    IFS=: read -r name _ uid gid gecos home shell <<<"$record"

    # It may have been removed by an earlier cleanup step.
    local_user_exists "$name" || continue

    if [[ -n "${ALL_AUTHORIZED_SET[$name]+x}" ]]; then
        echo "Authorized user: $name"
        continue
    fi

    echo
    echo "------------------------------------------------------------"
    echo "UNAUTHORIZED LOCAL USER FOUND"
    echo "------------------------------------------------------------"
    echo "Username: $name"
    echo "UID:      $uid"
    echo "GID:      $gid"
    echo "Home:     $home"
    echo "Shell:    $shell"

    # Show memberships to help the operator decide.
    echo "Groups:   $(id -nG "$name" 2>/dev/null || echo unknown)"

    # Never delete an unauthorized account automatically.
    if ! ask_yes_no "Delete unauthorized user '$name' completely?"; then
        echo "SKIPPED: $name was NOT deleted or modified."
        continue
    fi

    echo
    echo "You selected DELETE for: $name"
    echo "This will remove the account, password/login record, safe home directory,"
    echo "mail spool, scheduled jobs, group memberships, and user-specific login data."

    # Require a second confirmation before destructive deletion.
    if ! ask_yes_no "Confirm permanent deletion of '$name'?"; then
        echo "CANCELLED: $name was NOT deleted or modified."
        continue
    fi

    if is_logged_in "$name"; then
        echo "WARNING: $name is currently logged in."

        if ask_yes_no "Terminate '$name' sessions and continue deletion?"; then
            loginctl terminate-user "$name" >/dev/null 2>&1 || true
            pkill -KILL -u "$name" >/dev/null 2>&1 || true
        else
            echo "CANCELLED: $name is logged in and was NOT deleted."
            continue
        fi
    fi

    remove_user_completely "$name"
done

# ------------------------------------------------------------
# Create missing authorized users and administrators
# ------------------------------------------------------------

echo
echo "========================================"
echo "Creating missing authorized accounts"
echo "========================================"

for user in "${NORMAL_USERS[@]}"; do
    create_user_if_missing "$user"
done

for admin in "${AUTH_ADMINS[@]}"; do
    create_user_if_missing "$admin"
done

# ------------------------------------------------------------
# Harden authorized accounts
# ------------------------------------------------------------

echo
echo "========================================"
echo "Hardening authorized normal users"
echo "========================================"

for user in "${NORMAL_USERS[@]}"; do
    harden_authorized_user "$user"
done

echo
echo "========================================"
echo "Hardening authorized administrators"
echo "========================================"

for admin in "${AUTH_ADMINS[@]}"; do
    harden_authorized_user "$admin"
done

# MAIN_USER is intentionally not assigned the shared DEFAULT_PASSWORD.
# If its existing usable hash is not yescrypt, offer a secure interactive
# password reset so it can be re-hashed.
rehash_main_user_if_needed

# ------------------------------------------------------------
# Set root password with yescrypt, disable root shell, and lock root
# ------------------------------------------------------------

harden_root_account

# ------------------------------------------------------------
# Clean administrative groups
# ------------------------------------------------------------

echo
echo "========================================"
echo "Cleaning administrative groups"
echo "========================================"

for group in "${ADMIN_GROUPS[@]}"; do
    group_exists "$group" || continue

    echo
    echo "Checking group: $group"

    mapfile -t supplementary_members < <(get_local_group_members "$group")

    for member in "${supplementary_members[@]}"; do
        [[ -n "$member" ]] || continue

        if [[ -n "${AUTH_ADMIN_SET[$member]+x}" ]]; then
            echo "Authorized administrator in $group: $member"
        else
            echo "Unauthorized administrator/group member: $member in $group"

            if ask_yes_no "Remove $member from $group?"; then
                remove_user_from_group "$member" "$group"
            else
                echo "Skipped removing $member from $group"
            fi
        fi
    done

    # gpasswd -d cannot remove a primary-group relationship.
    # Report those separately so they are not silently missed.
    mapfile -t primary_members < <(get_primary_group_members "$group")

    for member in "${primary_members[@]}"; do
        [[ -n "$member" ]] || continue

        if [[ -z "${AUTH_ADMIN_SET[$member]+x}" ]]; then
            member_uid="$(id -u "$member" 2>/dev/null || echo 0)"
            member_home="$(get_user_home "$member")"
            member_shell="$(get_user_shell "$member")"

            echo "WARNING: $member uses $group as its PRIMARY group."

            if is_human_user "$member" "$member_uid" "$member_home" "$member_shell"; then
                if ask_yes_no "Demote '$member' from privileged PRIMARY group '$group'?"; then
                    ensure_private_primary_group "$member"
                else
                    echo "Skipped primary-group change for $member"
                fi
            else
                echo "         System/service account detected; leaving primary group unchanged."
            fi
        fi
    done
done

# ------------------------------------------------------------
# Add every authorized administrator to sudo
# ------------------------------------------------------------

echo
echo "========================================"
echo "Adding authorized administrators to sudo"
echo "========================================"

if group_exists "sudo"; then
    for admin in "${AUTH_ADMINS[@]}"; do
        if local_user_exists "$admin"; then
            if id -nG "$admin" | tr ' ' '\n' | grep -Fxq sudo; then
                echo "$admin is already in sudo"
            else
                echo "Authorized administrator is not currently in sudo: $admin"
                if ask_yes_no "Promote '$admin' by adding it to sudo?"; then
                    usermod -aG sudo -- "$admin"
                    echo "Added $admin to sudo"
                else
                    echo "Skipped promoting $admin"
                fi
            fi
        fi
    done
else
    echo "WARNING: sudo group does not exist."
fi

# ------------------------------------------------------------
# Remove authorized normal users from administrative groups
# ------------------------------------------------------------

echo
echo "========================================"
echo "Removing normal users from admin groups"
echo "========================================"

for user in "${NORMAL_USERS[@]}"; do
    local_user_exists "$user" || continue

    for group in "${ADMIN_GROUPS[@]}"; do
        group_exists "$group" || continue

        if get_local_group_members "$group" | grep -Fxq -- "$user"; then
            echo "Normal user $user is a supplementary member of $group"

            if ask_yes_no "Remove $user from $group?"; then
                remove_user_from_group "$user" "$group"
            else
                echo "Skipped removing $user from $group"
            fi
        fi

        if get_primary_group_members "$group" | grep -Fxq -- "$user"; then
            echo "WARNING: Normal user $user uses $group as its PRIMARY group."
            if ask_yes_no "Demote '$user' from privileged PRIMARY group '$group'?"; then
                ensure_private_primary_group "$user"
            else
                echo "Skipped primary-group change for $user"
            fi
        fi
    done
done

# ------------------------------------------------------------
# Set every authorized user's canonical home directory
# ------------------------------------------------------------

echo
echo "========================================"
echo "Fixing every authorized home directory"
echo "========================================"

# Ensure the common home root itself is valid.
install -d -m 755 -o root -g root -- "$HOME_ROOT"

for user in "${ALL_AUTHORIZED[@]}"; do
    fix_authorized_home "$user"
done

echo
echo "Authorized home-directory verification:"
for user in "${ALL_AUTHORIZED[@]}"; do
    local_user_exists "$user" || continue

    expected_home="${HOME_ROOT%/}/$user"
    passwd_home="$(get_user_home "$user")"
    primary_group="$(id -gn "$user")"

    if [[ "$passwd_home" != "$expected_home" ]]; then
        echo "FAIL: $user passwd home is $passwd_home; expected $expected_home"
        continue
    fi

    if [[ ! -d "$expected_home" ]]; then
        echo "FAIL: $expected_home does not exist"
        continue
    fi

    owner_group="$(stat -c '%U:%G' "$expected_home")"
    mode="$(stat -c '%a' "$expected_home")"

    if [[ "$owner_group" == "$user:$primary_group" &&
          "$mode" == "$AUTHORIZED_HOME_MODE" ]]; then
        echo "OK: $user -> $expected_home ($owner_group mode $mode)"
    else
        echo "FAIL: $user -> $expected_home ($owner_group mode $mode)"
    fi
done

# ------------------------------------------------------------
# Validate account databases and display final state
# ------------------------------------------------------------

echo
echo "========================================"
echo "Final validation"
echo "========================================"

pwck -r || echo "WARNING: pwck reported issues."
grpck -r || echo "WARNING: grpck reported issues."

echo
echo "UID-0 accounts:"
awk -F: '$3 == 0 {print $1 ":" $3 ":" $6 ":" $7}' /etc/passwd

echo
echo "Root account status:"
passwd -S root 2>/dev/null || true
echo "Root shell: $(get_user_shell root)"
root_field="$(shadow_hash_field root)"
if is_yescrypt_hash "$root_field"; then
    echo "PASS: root stored password hash is yescrypt."
else
    echo "WARNING: root stored password hash is not yescrypt."
fi

echo
echo "Final unauthorized-human-user check:"
UNAUTHORIZED_REMAIN=0
while IFS=: read -r name _ uid gid gecos home shell; do
    [[ "$name" == "root" || "$name" == "nobody" ]] && continue

    if (( uid >= UID_MIN_VALUE && uid <= UID_MAX_VALUE )) || \
       [[ "$home" == /home/* ]]; then

        if [[ -z "${ALL_AUTHORIZED_SET[$name]+x}" ]]; then
            echo "WARNING: unauthorized human user still present: $name uid=$uid home=$home shell=$shell"
            UNAUTHORIZED_REMAIN=1
        fi
    fi
done < /etc/passwd

if [[ "$UNAUTHORIZED_REMAIN" -eq 0 ]]; then
    echo "PASS: no unauthorized human users remain in /etc/passwd."
fi

if awk -F: '$3 == 0 && $1 != "root" {found=1} END {exit !found}' /etc/passwd; then
    echo "WARNING: UID-0 root imposters still exist."
else
    echo "PASS: root is the only UID-0 account."
fi

echo
echo "Deleted-account verification notes:"
echo "  Deleted users are verified at deletion time against:"
echo "    /etc/passwd"
echo "    /etc/shadow"
echo "    /etc/group memberships"
echo "    configured /home path"
echo "    unused same-name private group"

echo
echo "Authorized homes:"
for user in "${ALL_AUTHORIZED[@]}"; do
    local_user_exists "$user" || continue
    home="$(get_user_home "$user")"
    printf '%s:%s:%s:%s\n'         "$user"         "$home"         "$(stat -c '%U:%G' "$home" 2>/dev/null || echo missing)"         "$(stat -c '%a' "$home" 2>/dev/null || echo missing)"
done

echo
echo "Human users:"
awk -F: -v min="$UID_MIN_VALUE" -v max="$UID_MAX_VALUE" '
    $3 >= min && $3 <= max &&
    $1 != "nobody" &&
    $7 !~ /(nologin|false)$/ {
        print $1 ":" $3 ":" $6 ":" $7
    }
' /etc/passwd | sort

echo
echo "Sudo group:"
getent group sudo 2>/dev/null || true

echo
echo "Admin group:"
getent group admin 2>/dev/null || true

echo
echo "Wheel group:"
getent group wheel 2>/dev/null || true

echo
echo "Password status:"
for user in "${ALL_AUTHORIZED[@]}"; do
    passwd -S "$user" 2>/dev/null || true
done

echo
echo "Privileged supplementary-group verification:"
for group in "${ADMIN_GROUPS[@]}"; do
    group_exists "$group" || continue
    echo "$group: $(getent group "$group" | awk -F: '{print $4}')"
done

echo
echo "Normal-user privileged group verification:"
for user in "${NORMAL_USERS[@]}"; do
    local_user_exists "$user" || continue
    groups_now="$(id -nG "$user" 2>/dev/null || true)"
    primary_now="$(id -gn "$user" 2>/dev/null || true)"

    for privileged_group in "${ADMIN_GROUPS[@]}"; do
        if tr ' ' '\n' <<<"$groups_now" | grep -Fxq -- "$privileged_group"; then
            echo "WARNING: normal user $user still has access to privileged group $privileged_group"
        fi
        if [[ "$primary_now" == "$privileged_group" ]]; then
            echo "WARNING: normal user $user still uses privileged primary group $privileged_group"
        fi
    done
done

audit_shadow_hashes

echo
echo "Password-aging status:"
for user in "${ALL_AUTHORIZED[@]}"; do
    local_user_exists "$user" || continue

    echo
    echo "Account: $user"

    if [[ "$user" == "$MAIN_USER" ]]; then
        echo "  Main user: aging policy was intentionally not changed."
    fi

    chage -l -- "$user" 2>/dev/null | grep -E         '^(Minimum number of days between password change|Maximum number of days between password change|Number of days of warning before password expires)'         || true
done

echo
echo "DONE."
echo "Backup: $BACKUP_DIR"
echo "Main user password is preserved unless you explicitly approved a re-hash reset: $MAIN_USER"
