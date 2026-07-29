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
# The default password below is shared by every other authorized account.
# Change it before running, or pass a different value like:
#   sudo DEFAULT_PASSWORD='A_Strong_Temporary_Password!' ./linux-users-admins.sh

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
USERS_FILE="$SCRIPT_DIR/Users.txt"
ADMINS_FILE="$SCRIPT_DIR/Admins.txt"

DEFAULT_PASSWORD="${DEFAULT_PASSWORD:-CyberPatriot1!}"

# Password-aging policy for every authorized account except MAIN_USER.
PASSWORD_MIN_DAYS="${PASSWORD_MIN_DAYS:-7}"
PASSWORD_MAX_DAYS="${PASSWORD_MAX_DAYS:-90}"
PASSWORD_WARN_DAYS="${PASSWORD_WARN_DAYS:-14}"

ADMIN_GROUPS=("sudo" "admin" "wheel")

# Automatically remove every local account other than root that has UID 0.
# Account records are removed, but files owned by UID 0 are NOT recursively
# deleted because they are indistinguishable from legitimate root-owned files.
DELETE_ROOT_IMPOSTERS="${DELETE_ROOT_IMPOSTERS:-yes}"

# Canonical home configuration for authorized human accounts.
HOME_ROOT="${HOME_ROOT:-/home}"
AUTHORIZED_HOME_MODE="${AUTHORIZED_HOME_MODE:-750}"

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

    # Neutralize login first. These commands operate on the account name.
    passwd -l -- "$user" >/dev/null 2>&1 || true
    usermod -s /usr/sbin/nologin -- "$user" >/dev/null 2>&1 || true
    chage -E 0 -- "$user" >/dev/null 2>&1 || true

    if [[ "$DELETE_ROOT_IMPOSTERS" =~ ^([Yy][Ee][Ss]|[Yy]|1|true)$ ]]; then
        # Deliberately do NOT use userdel -r. A UID-0 imposter may point to
        # /root, and all UID-0 files appear root-owned.
        if userdel -- "$user"; then
            echo "Deleted UID-0 imposter account record: $user"
        elif deluser -- "$user"; then
            echo "Deleted UID-0 imposter account record with deluser: $user"
        else
            echo "WARNING: Failed to delete UID-0 imposter account: $user"
        fi
    else
        echo "DELETE_ROOT_IMPOSTERS is disabled; $user was locked but not deleted."
    fi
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

    printf '%s:%s\n' "$user" "$DEFAULT_PASSWORD" | chpasswd
    echo "Password reset for $user"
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

# ------------------------------------------------------------
# Check unauthorized local human users
# ------------------------------------------------------------

echo
echo "========================================"
echo "Checking for unauthorized human users"
echo "========================================"

while IFS=: read -r name _ uid gid gecos home shell; do
    if ! is_human_user "$name" "$uid" "$home" "$shell"; then
        continue
    fi

    if [[ -n "${ALL_AUTHORIZED_SET[$name]+x}" ]]; then
        echo "Authorized user: $name"
        continue
    fi

    echo
    echo "Unauthorized local user found: $name"
    echo "1) Lock account"
    echo "2) Delete account and home directory"
    echo "3) Skip"

    choice=""
    read -r -p "Enter 1, 2, or 3: " choice || choice="3"

    case "$choice" in
        1)
            usermod -L -s /usr/sbin/nologin -- "$name"
            echo "Locked $name"
            ;;
        2)
            if is_logged_in "$name"; then
                echo "WARNING: $name is currently logged in."
                echo "Locking it instead of deleting an active account."
                usermod -L -s /usr/sbin/nologin -- "$name"
            elif userdel -r -- "$name"; then
                echo "Deleted $name and its home directory"
            else
                echo "WARNING: Failed to delete $name"
            fi
            ;;
        *)
            echo "Skipped $name"
            ;;
    esac
done < /etc/passwd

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

# ------------------------------------------------------------
# Lock direct root password login
# ------------------------------------------------------------

echo
echo "========================================"
echo "Locking direct root password login"
echo "========================================"

passwd -l root >/dev/null 2>&1 || true
echo "Root password login is locked"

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
            echo "WARNING: $member uses $group as its PRIMARY group."
            echo "         Review before changing its primary group."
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
                usermod -aG sudo -- "$admin"
                echo "Added $admin to sudo"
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
            echo "         This requires changing the user's primary group manually."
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

if awk -F: '$3 == 0 && $1 != "root" {found=1} END {exit !found}' /etc/passwd; then
    echo "WARNING: UID-0 root imposters still exist."
else
    echo "PASS: root is the only UID-0 account."
fi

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
echo "Main user password was not changed: $MAIN_USER"
