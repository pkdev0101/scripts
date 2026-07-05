#!/bin/bash
# linux-users-admins.sh
# Run as root: sudo bash linux-users-admins.sh
# Requires Users.txt and Admins.txt in the same folder

set -u

DEFAULT_PASSWORD="CyberPatriot1!"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
USERS_FILE="$SCRIPT_DIR/Users.txt"
ADMINS_FILE="$SCRIPT_DIR/Admins.txt"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this script as root or with sudo."
    exit 1
fi

if [[ ! -f "$USERS_FILE" ]]; then
    echo "ERROR: Users.txt not found in $SCRIPT_DIR"
    exit 1
fi

if [[ ! -f "$ADMINS_FILE" ]]; then
    echo "ERROR: Admins.txt not found in $SCRIPT_DIR"
    exit 1
fi

mapfile -t AUTH_USERS < <(grep -v '^\s*$' "$USERS_FILE" | sed 's/\r$//' | xargs -n1)
mapfile -t AUTH_ADMINS < <(grep -v '^\s*$' "$ADMINS_FILE" | sed 's/\r$//' | xargs -n1)

is_in_list() {
    local item="$1"
    shift
    for x in "$@"; do
        [[ "$x" == "$item" ]] && return 0
    done
    return 1
}

is_authorized() {
    local user="$1"
    is_in_list "$user" "${AUTH_USERS[@]}" && return 0
    is_in_list "$user" "${AUTH_ADMINS[@]}" && return 0
    return 1
}

echo "Starting Linux users/admins cleanup..."

# Detect admin groups
ADMIN_GROUPS=()

if getent group sudo >/dev/null; then
    ADMIN_GROUPS+=("sudo")
fi

if getent group wheel >/dev/null; then
    ADMIN_GROUPS+=("wheel")
fi

if getent group admin >/dev/null; then
    ADMIN_GROUPS+=("admin")
fi

echo "Detected admin groups: ${ADMIN_GROUPS[*]}"

# =========================
# CREATE MISSING AUTHORIZED USERS
# =========================

echo
echo "Checking for missing authorized users/admins..."

ALL_AUTH_USERS=("${AUTH_USERS[@]}" "${AUTH_ADMINS[@]}")

for user in "${ALL_AUTH_USERS[@]}"; do
    if id "$user" >/dev/null 2>&1; then
        echo "User exists: $user"
    else
        read -p "Authorized user missing: $user. Create this user? [y/n] " confirm
        if [[ "$confirm" == "y" || "$confirm" == "yes" ]]; then
            useradd -m -s /bin/bash "$user"
            echo "$user:$DEFAULT_PASSWORD" | chpasswd
            passwd -u "$user" >/dev/null 2>&1
            chage -M 90 -m 7 -W 14 "$user"
            echo "Created user: $user"
        else
            echo "Skipped creating $user"
        fi
    fi
done

# =========================
# REMOVE OR LOCK UNAUTHORIZED HUMAN USERS
# =========================

echo
echo "Checking for unauthorized human users..."

CURRENT_USERS=$(awk -F: '$3 >= 1000 && $1 != "nobody" {print $1}' /etc/passwd)

for user in $CURRENT_USERS; do
    if is_authorized "$user"; then
        echo "Authorized user: $user"
    else
        echo
        echo "Unauthorized user found: $user"
        echo "Choose an action:"
        echo "1) Lock account"
        echo "2) Delete account and home directory"
        echo "3) Skip"
        read -p "Enter 1, 2, or 3: " action

        if [[ "$action" == "1" ]]; then
            passwd -l "$user"
            usermod -s /usr/sbin/nologin "$user" 2>/dev/null || usermod -s /sbin/nologin "$user"
            echo "Locked unauthorized user: $user"
        elif [[ "$action" == "2" ]]; then
            userdel -r "$user"
            echo "Deleted unauthorized user: $user"
        else
            echo "Skipped $user"
        fi
    fi
done

# =========================
# HARDEN AUTHORIZED USERS
# =========================

echo
echo "Hardening authorized users/admins..."

for user in "${ALL_AUTH_USERS[@]}"; do
    if id "$user" >/dev/null 2>&1; then
        echo "$user:$DEFAULT_PASSWORD" | chpasswd
        passwd -u "$user" >/dev/null 2>&1
        chage -M 90 -m 7 -W 14 "$user"
        usermod -s /bin/bash "$user" 2>/dev/null
        echo "Hardened account: $user"
    fi
done

# =========================
# ADMIN GROUP CLEANUP
# =========================

echo
echo "Cleaning up admin groups..."

for group in "${ADMIN_GROUPS[@]}"; do
    echo
    echo "Checking group: $group"

    MEMBERS=$(getent group "$group" | awk -F: '{print $4}' | tr ',' ' ')

    for member in $MEMBERS; do
        if is_in_list "$member" "${AUTH_ADMINS[@]}"; then
            echo "Authorized admin in $group: $member"
        else
            read -p "Unauthorized admin $member found in $group. Remove? [y/n] " confirm
            if [[ "$confirm" == "y" || "$confirm" == "yes" ]]; then
                gpasswd -d "$member" "$group"
                echo "Removed $member from $group"
            else
                echo "Skipped removing $member from $group"
            fi
        fi
    done
done

# =========================
# ADD AUTHORIZED ADMINS TO ADMIN GROUPS
# =========================

echo
echo "Adding authorized admins to admin groups..."

for admin in "${AUTH_ADMINS[@]}"; do
    if id "$admin" >/dev/null 2>&1; then
        for group in "${ADMIN_GROUPS[@]}"; do
            if id -nG "$admin" | grep -qw "$group"; then
                echo "$admin is already in $group"
            else
                read -p "Add authorized admin $admin to $group? [y/n] " confirm
                if [[ "$confirm" == "y" || "$confirm" == "yes" ]]; then
                    usermod -aG "$group" "$admin"
                    echo "Added $admin to $group"
                else
                    echo "Skipped adding $admin to $group"
                fi
            fi
        done
    fi
done

# =========================
# REMOVE NORMAL USERS FROM ADMIN GROUPS
# =========================

echo
echo "Making sure normal users are not admins..."

for user in "${AUTH_USERS[@]}"; do
    if id "$user" >/dev/null 2>&1; then
        for group in "${ADMIN_GROUPS[@]}"; do
            if id -nG "$user" | grep -qw "$group"; then
                read -p "Normal user $user is in admin group $group. Remove? [y/n] " confirm
                if [[ "$confirm" == "y" || "$confirm" == "yes" ]]; then
                    gpasswd -d "$user" "$group"
                    echo "Removed $user from $group"
                else
                    echo "Skipped removing $user from $group"
                fi
            fi
        done
    fi
done

# =========================
# FINAL CHECKS
# =========================

echo
echo "Final user list:"
awk -F: '$3 >= 1000 && $1 != "nobody" {print $1, $3, $7}' /etc/passwd

echo
echo "Final admin groups:"
for group in "${ADMIN_GROUPS[@]}"; do
    getent group "$group"
done

echo
echo "Linux users/admins cleanup complete."
