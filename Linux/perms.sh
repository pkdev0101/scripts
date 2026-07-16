#!/bin/bash

# Simple Linux permissions hardening script
# Run with:
#   sudo bash simple_secure_permissions.sh

if [[ $EUID -ne 0 ]]; then
    echo "Run this script with sudo."
    exit 1
fi

echo "Creating a backup of important files..."
BACKUP="/var/backups/permissions-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"

for file in \
    /etc/passwd \
    /etc/group \
    /etc/shadow \
    /etc/gshadow \
    /etc/ssh/sshd_config \
    /etc/sudoers \
    /etc/sysctl.conf \
    /etc/default/grub \
    /boot/grub/grub.cfg \
    /etc/samba/smb.conf \
    /etc/vsftpd.conf \
    /etc/crontab \
    /etc/anacrontab \
    /etc/hosts \
    /etc/hostname \
    /etc/issue \
    /etc/issue.net \
    /etc/fstab \
    /etc/login.defs \
    /etc/security/limits.conf \
    /etc/security/access.conf \
    /etc/pam.conf \
    /etc/rsyslog.conf \
    /etc/systemd/journald.conf \
    /etc/systemd/logind.conf \
    /etc/cron.allow \
    /etc/cron.deny \
    /etc/at.allow \
    /etc/at.deny \
    /etc/nsswitch.conf \
    /etc/shells \
    /etc/environment
do
    if [[ -f "$file" ]]; then
        cp -a "$file" "$BACKUP/"
    fi
done

echo "Changing /etc/passwd permissions to 644"
chown root:root /etc/passwd
chmod 644 /etc/passwd
ls -l /etc/passwd

echo "Changing /etc/group permissions to 644"
chown root:root /etc/group
chmod 644 /etc/group
ls -l /etc/group

echo "Changing /etc/shadow permissions to 0000"
if [[ -f /etc/shadow ]]; then
    chown root:shadow /etc/shadow
    chmod 0000 /etc/shadow
    ls -l /etc/shadow
fi

echo "Changing /etc/gshadow permissions to 640"
if [[ -f /etc/gshadow ]]; then
    chown root:shadow /etc/gshadow
    chmod 640 /etc/gshadow
    ls -l /etc/gshadow
fi

echo "Securing backup account files"
if [[ -f /etc/passwd- ]]; then
    chown root:root /etc/passwd-
    chmod 600 /etc/passwd-
fi

if [[ -f /etc/group- ]]; then
    chown root:root /etc/group-
    chmod 600 /etc/group-
fi

if [[ -f /etc/shadow- ]]; then
    chown root:shadow /etc/shadow-
    chmod 640 /etc/shadow-
fi

if [[ -f /etc/gshadow- ]]; then
    chown root:shadow /etc/gshadow-
    chmod 640 /etc/gshadow-
fi

echo "Changing GRUB permissions"
if [[ -f /boot/grub/grub.cfg ]]; then
    chown root:root /boot/grub/grub.cfg
    chmod 600 /boot/grub/grub.cfg
    ls -l /boot/grub/grub.cfg
fi

if [[ -f /etc/default/grub ]]; then
    chown root:root /etc/default/grub
    chmod 644 /etc/default/grub
fi

echo "Changing sysctl permissions"
if [[ -f /etc/sysctl.conf ]]; then
    chown root:root /etc/sysctl.conf
    chmod 644 /etc/sysctl.conf
    ls -l /etc/sysctl.conf
fi

echo "Securing SSH configuration"
if [[ -f /etc/ssh/sshd_config ]]; then
    chown root:root /etc/ssh/sshd_config
    chmod 600 /etc/ssh/sshd_config
    ls -l /etc/ssh/sshd_config
fi

echo "Securing SSH private host keys"
find /etc/ssh -maxdepth 1 -type f \
    -name 'ssh_host_*_key' \
    ! -name '*.pub' \
    -exec chown root:root {} \; \
    -exec chmod 600 {} \;

echo "Securing SSH public host keys"
find /etc/ssh -maxdepth 1 -type f \
    -name 'ssh_host_*_key.pub' \
    -exec chown root:root {} \; \
    -exec chmod 644 {} \;

echo "Securing sudo configuration"
if [[ -f /etc/sudoers ]]; then
    chown root:root /etc/sudoers
    chmod 440 /etc/sudoers
fi

if [[ -d /etc/sudoers.d ]]; then
    chown root:root /etc/sudoers.d
    chmod 755 /etc/sudoers.d

    find /etc/sudoers.d -maxdepth 1 -type f \
        -exec chown root:root {} \; \
        -exec chmod 440 {} \;
fi

echo "Securing PAM configuration"
if [[ -d /etc/pam.d ]]; then
    chown root:root /etc/pam.d
    chmod 755 /etc/pam.d

    find /etc/pam.d -maxdepth 1 -type f \
        -exec chown root:root {} \; \
        -exec chmod 644 {} \;
fi

echo "Securing service configuration files"
if [[ -f /etc/samba/smb.conf ]]; then
    chown root:root /etc/samba/smb.conf
    chmod 644 /etc/samba/smb.conf
fi

if [[ -f /etc/vsftpd.conf ]]; then
    chown root:root /etc/vsftpd.conf
    chmod 600 /etc/vsftpd.conf
fi

if [[ -d /srv/ftp ]]; then
    chown root:root /srv/ftp
    chmod 755 /srv/ftp
fi

if [[ -d /etc/apparmor ]]; then
    chown root:root /etc/apparmor
    chmod 755 /etc/apparmor
fi

if [[ -d /etc/apparmor.d ]]; then
    chown root:root /etc/apparmor.d
    chmod 755 /etc/apparmor.d
fi

echo "Securing the snakeoil private key"
if [[ -f /etc/ssl/private/ssl-cert-snakeoil.key ]]; then
    if getent group ssl-cert >/dev/null 2>&1; then
        chown root:ssl-cert /etc/ssl/private/ssl-cert-snakeoil.key
    else
        chown root:root /etc/ssl/private/ssl-cert-snakeoil.key
    fi

    chmod 640 /etc/ssl/private/ssl-cert-snakeoil.key
fi

echo "Securing audit logs only"
if [[ -d /var/log/audit ]]; then
    chown root:root /var/log/audit
    chmod 750 /var/log/audit

    find /var/log/audit -maxdepth 1 -type f \
        -exec chown root:root {} \; \
        -exec chmod 600 {} \;
fi


echo "Securing gedit"
if [[ -f /usr/bin/gedit ]]; then
    chown root:root /usr/bin/gedit
    chmod 755 /usr/bin/gedit
    ls -l /usr/bin/gedit
fi

echo "Securing cron configuration"
# /etc/cron.d is a directory. It needs execute permission, so use 700
# for the directory and 600 for the files inside it.
if [[ -d /etc/cron.d ]]; then
    chown root:root /etc/cron.d
    chmod 700 /etc/cron.d

    find /etc/cron.d -maxdepth 1 -type f \
        -exec chown root:root {} \; \
        -exec chmod 600 {} \;
fi

if [[ -f /etc/crontab ]]; then
    chown root:root /etc/crontab
    chmod 600 /etc/crontab
fi

if [[ -f /etc/anacrontab ]]; then
    chown root:root /etc/anacrontab
    chmod 600 /etc/anacrontab
fi

for directory in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    if [[ -d "$directory" ]]; then
        chown root:root "$directory"
        chmod 755 "$directory"

        find "$directory" -maxdepth 1 -type f \
            -exec chown root:root {} \; \
            -exec chmod 755 {} \;
    fi
done

echo "Securing important system configuration files"
for file in \
    /etc/hosts \
    /etc/hostname \
    /etc/issue \
    /etc/issue.net \
    /etc/fstab \
    /etc/login.defs \
    /etc/security/limits.conf \
    /etc/pam.conf \
    /etc/rsyslog.conf \
    /etc/systemd/journald.conf \
    /etc/systemd/logind.conf \
    /etc/nsswitch.conf \
    /etc/shells \
    /etc/environment
do
    if [[ -f "$file" ]]; then
        chown root:root "$file"
        chmod 644 "$file"
    fi
done

echo "Securing restricted configuration files"
if [[ -f /etc/security/access.conf ]]; then
    chown root:root /etc/security/access.conf
    chmod 600 /etc/security/access.conf
fi

for file in /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do
    if [[ -f "$file" ]]; then
        chown root:root "$file"
        chmod 600 "$file"
    fi
done

echo "Checking for executable files not owned by root"
find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin \
    -xdev -type f ! -user root \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null

echo "Checking for executable files writable by group or others"
find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin \
    -xdev -type f -perm /022 \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null

echo "Checking for writable library files"
find /lib /lib64 /usr/lib \
    -xdev -type f -perm /022 \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null

echo "Checking for overly permissive log files"
find /var/log -xdev -type f -perm /0137 \
    ! -name 'wtmp' \
    ! -name 'btmp' \
    ! -name 'lastlog' \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null

echo "Checking SSH configuration"
if command -v sshd >/dev/null 2>&1; then
    sshd -t
fi

echo "Checking sudo configuration"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf /etc/sudoers
fi

echo "Done."
echo "Backup saved in: $BACKUP"
echo
echo "IMPORTANT:"
echo "- This script does NOT disable /bin/su or /usr/bin/ldd."
echo "- This script does NOT recursively chmod all of /var/log."
echo "- This script does NOT recursively chmod the /etc/pam.d directory to 644."
