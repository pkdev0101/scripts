#!/bin/bash

# Linux Users/Admins Hardening Script
# Put this script in the SAME folder as:
#   Users.txt
#   Admins.txt
#
# This version does NOT change the password of the MAIN user.
# MAIN user = the account that ran sudo, usually the auto-login user.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
USERS_FILE="$SCRIPT_DIR/Users.txt"
ADMINS_FILE="$SCRIPT_DIR/Admins.txt"

DEFAULT_PASSWORD="CyberPatriot1!"

# Detect main user automatically
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER:-}" != "root" ]]; then
    MAIN_USER="$SUDO_USER"
else
    MAIN_USER="$(logname 2>/dev/null || true)"
fi

# Fallback: first UID 1000 user
if [[ -z "${MAIN_USER:-}" || "$MAIN_USER" == "root" ]]; then
    MAIN_USER="$(awk -F: '$3 == 1000 {print $1; exit}' /etc/passwd)"
fi

ADMIN_GROUPS=("sudo" "admin" "wheel")

echo "=== Linux Users/Admins Hardening Script ==="
echo "Script folder: $SCRIPT_DIR"
echo "Main user password will NOT be changed: $MAIN_USER"
echo

if [[ "$EUID" -ne 0 ]]; then
    echo "Run this script with sudo:"
    echo "sudo ./linux-users-admins.sh"
    exit 1
fi

if [[ ! -f "$USERS_FILE" ]]; then
    echo "Missing Users.txt in $SCRIPT_DIR"
    exit 1
fi

if [[ ! -f "$ADMINS_FILE" ]]; then
    echo "Missing Admins.txt in $SCRIPT_DIR"
    exit 1
fi

read_list() {
    grep -v '^\s*#' "$1" | sed '/^\s*$/d' | tr -d '\r'
}

mapfile -t AUTH_USERS < <(read_list "$USERS_FILE")
mapfile -t AUTH_ADMINS < <(read_list "$ADMINS_FILE")

ALL_AUTHORIZED=("${AUTH_USERS[@]}" "${AUTH_ADMINS[@]}")

contains() {
    local item="$1"
    shift
    for x in "$@"; do
        if [[ "$x" == "$item" ]]; then
            return 0
        fi
    done
    return 1
}

user_exists() {
    getent passwd "$1" >/dev/null 2>&1
}

group_exists() {
    getent group "$1" >/dev/null 2>&1
}

set_default_password() {
    local user="$1"

    if [[ "$user" == "$MAIN_USER" ]]; then
        echo "Skipping password change for main user: $MAIN_USER"
        return
    fi

    echo "$user:$DEFAULT_PASSWORD" | chpasswd
    echo "Password reset for $user"
}

create_user_if_missing() {
    local user="$1"

    if user_exists "$user"; then
        return
    fi

    echo
    echo "Missing authorized user found: $user"
    read -p "Create this user? [y/N]: " ans

    if [[ "$ans" =~ ^[Yy]$ ]]; then
        if useradd --help 2>&1 | grep -q -- "--badname"; then
            useradd --badname -m -s /bin/bash "$user"
        else
            useradd -m -s /bin/bash "$user"
        fi

        set_default_password "$user"
        echo "Created user: $user"
    else
        echo "Skipped creating $user"
    fi
}

harden_authorized_user() {
    local user="$1"

    if ! user_exists "$user"; then
        return
    fi

    echo "Hardening authorized account: $user"

    usermod -s /bin/bash "$user" 2>/dev/null
    passwd -u "$user" 2>/dev/null

    # Password aging policy
    chage -M 90 -m 7 -W 14 "$user" 2>/dev/null

    # Lock empty password if any
    if passwd -S "$user" 2>/dev/null | grep -q " NP "; then
        passwd -l "$user"
    fi

    # Reset password for everyone EXCEPT the detected main user
    set_default_password "$user"
}

is_human_user() {
    local name="$1"
    local uid="$2"
    local home="$3"
    local shell="$4"

    if [[ "$name" == "root" || "$name" == "nobody" ]]; then
        return 1
    fi

    if [[ "$uid" =~ ^[0-9]+$ ]] && (( uid >= 1000 )); then
        return 0
    fi

    if [[ "$home" == /home/* && "$shell" =~ (bash|sh|zsh)$ ]]; then
        return 0
    fi

    return 1
}

echo
echo "Authorized admins:"
printf '%s\n' "${AUTH_ADMINS[@]}"

echo
echo "Authorized normal users:"
printf '%s\n' "${AUTH_USERS[@]}"

echo
echo "========================================"
echo "Checking for unauthorized human users..."
echo "========================================"

while IFS=: read -r name _ uid gid gecos home shell; do
    if is_human_user "$name" "$uid" "$home" "$shell"; then
        if contains "$name" "${ALL_AUTHORIZED[@]}"; then
            echo "Authorized user: $name"
        else
            echo
            echo "Unauthorized user found: $name"
            echo "Choose an action:"
            echo "1) Lock account"
            echo "2) Delete account and home directory"
            echo "3) Skip"
            read -p "Enter 1, 2, or 3: " choice

            case "$choice" in
                1)
                    passwd -l "$name"
                    usermod -s /usr/sbin/nologin "$name"
                    echo "Locked $name"
                    ;;
                2)
                    userdel -r "$name"
                    echo "Deleted $name and home directory"
                    ;;
                *)
                    echo "Skipped $name"
                    ;;
            esac
        fi
    fi
done < /etc/passwd

echo
echo "========================================"
echo "Creating missing authorized users/admins"
echo "========================================"

for user in "${AUTH_USERS[@]}"; do
    create_user_if_missing "$user"
done

for admin in "${AUTH_ADMINS[@]}"; do
    create_user_if_missing "$admin"
done

echo
echo "========================================"
echo "Hardening authorized normal users"
echo "========================================"

for user in "${AUTH_USERS[@]}"; do
    harden_authorized_user "$user"
done

echo
echo "========================================"
echo "Hardening authorized admins"
echo "========================================"

for admin in "${AUTH_ADMINS[@]}"; do
    harden_authorized_user "$admin"
done

echo
echo "========================================"
echo "Locking root login"
echo "========================================"

passwd -l root 2>/dev/null
echo "Root account locked for direct login"

echo
echo "========================================"
echo "Cleaning admin groups"
echo "========================================"

for group in "${ADMIN_GROUPS[@]}"; do
    if group_exists "$group"; then
        echo
        echo "Checking group: $group"

        members="$(getent group "$group" | awk -F: '{print $4}')"

        IFS=',' read -ra member_array <<< "$members"

        for member in "${member_array[@]}"; do
            [[ -z "$member" ]] && continue

            if contains "$member" "${AUTH_ADMINS[@]}"; then
                echo "Authorized admin in $group: $member"
            else
                echo "Unauthorized admin/group member found: $member in $group"
                read -p "Remove $member from $group? [y/N]: " ans

                if [[ "$ans" =~ ^[Yy]$ ]]; then
                    gpasswd -d "$member" "$group" 2>/dev/null
                    echo "Removed $member from $group"
                else
                    echo "Skipped removing $member from $group"
                fi
            fi
        done
    fi
done

echo
echo "========================================"
echo "Adding authorized admins to sudo"
echo "========================================"

if group_exists "sudo"; then
    for admin in "${AUTH_ADMINS[@]}"; do
        if user_exists "$admin"; then
            usermod -aG sudo "$admin"
            echo "Ensured $admin is in sudo"
        fi
    done
fi

echo
echo "========================================"
echo "Removing normal users from admin groups"
echo "========================================"

for user in "${AUTH_USERS[@]}"; do
    for group in "${ADMIN_GROUPS[@]}"; do
        if group_exists "$group"; then
            if id -nG "$user" 2>/dev/null | tr ' ' '\n' | grep -qx "$group"; then
                echo "Normal user $user is in admin group $group"
                read -p "Remove $user from $group? [y/N]: " ans

                if [[ "$ans" =~ ^[Yy]$ ]]; then
                    gpasswd -d "$user" "$group" 2>/dev/null
                    echo "Removed $user from $group"
                else
                    echo "Skipped removing $user from $group"
                fi
            fi
        fi
    done
done

echo
echo "========================================"
echo "Fixing home directory permissions"
echo "========================================"

for user in "${ALL_AUTHORIZED[@]}"; do
    if user_exists "$user" && [[ -d "/home/$user" ]]; then
        chown -R "$user:$user" "/home/$user" 2>/dev/null
        chmod 750 "/home/$user" 2>/dev/null
        echo "Fixed /home/$user"
    fi
done

echo
echo "========================================"
echo "Final checks"
echo "========================================"

echo
echo "Human users:"
awk -F: '
{
    if (($3 >= 1000 && $1 != "nobody") || ($6 ~ /^\/home\// && $7 ~ /(bash|sh|zsh)$/)) {
        print $1 ":" $3 ":" $6 ":" $7
    }
}
' /etc/passwd | sort

echo
echo "Sudo group:"
getent group sudo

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
echo "DONE."
echo "Reminder: main user password was NOT changed: $MAIN_USER"
