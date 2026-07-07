#!/bin/bash

# Ensure the script is run as root
if [ "$(id -u)" -ne "0" ]; then
    echo "This script must be run as root."
    read -p "Press Enter to exit..."
    exit 1
fi

# Define the new password
NEW_PASSWORD="CyberPatriot1!"

# File to log password changes
LOGFILE="/var/log/user_password_changes.log"

# Create or clear the log file
> "$LOGFILE"

# Get the actual invoking user, even if run with sudo
CURRENT_USER=$(logname 2>/dev/null || echo "")

# Loop through each user in /etc/passwd
while IFS=: read -r user _ _ uid _ home shell; do
    # Skip system users (UID < 1000), invalid users, or those without a shell
    if [ "$uid" -lt 1000 ]; then
        continue
    fi

    # Skip root explicitly (UID 0)
    if [ "$uid" -eq 0 ] || [ "$user" == "root" ]; then
        echo "Skipped root user: $user"
        continue
    fi

    # Skip current invoking user
    if [ "$user" == "$CURRENT_USER" ]; then
        echo "Skipped current user: $user"
        continue
    fi

    # Change the user password
    echo "$user:$NEW_PASSWORD" | chpasswd

    # Log the password change
    echo "User: $user, New Password: $NEW_PASSWORD" >> "$LOGFILE"
    echo "Changed password for user: $user"

done < /etc/passwd

echo "✅ Password changes completed. Check $LOGFILE for details."
