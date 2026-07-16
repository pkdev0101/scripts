#!/bin/bash
echo "Changing /etc/passwd perms to 644"
chmod 644 /etc/passwd
ls -l /etc/passwd
echo "Changing /etc/shadow perms to 0000"
chmod 0000 /etc/shadow
ls -l /etc/shadow
echo "Changing /boot/grub/grub.cfg perms to 600"
chmod 600 /boot/grub/grub.cfg
ls -l /boot/grub/grub.cfg
echo "Changing /etc/group perms to 644"
chmod 644 /etc/group
ls -l /etc/group
echo "Changing /etc/sysctl.conf perms to 644"
chmod 644 /etc/sysctl.conf
ls -l /etc/sysctl.conf
echo "Changing /etc/ssh/sshd_config perms to 644"
chmod 644 /etc/ssh/sshd_config
echo "Changing various other permissions, if file is present"
chmod 644 /etc/samba/smb.conf
chmod 644 /srv/ftp
chmod 644 /etc/vsftpd.conf
chmod 640 /etc/ssl/private/ssl-cert-snakeoil.key
chmod 644 /etc/samba/smb.conf
chmod 644 /etc/vsftpd.conf
chmod 700 /etc/apparmor
chmod 644 /usr/lib/python3.10/turtle.py
chmod 644 /etc/ssh/sshd_config
chmod 755 /usr/bin/chmod
chmod 755 /bin/mawk
chmod 000 /bin/su
chmod 000 /usr/bin/ldd
chmod 644 /etc/sshd_config
chgrp root /etc/vsftpd.conf
chown root:root /etc/vsftpd.conf
chown root:root /etc/default/grub
chown root:root /etc/samba/smb.conf
chmod 640 /etc/ssh/*.pub
echo "Do chmod 640 for public, and 600 for private keys"
ls -l /etc/ssh/*
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "review the sshd_config above"
ls -l /etc/ssh/sshd_config
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Changing /etc/ssh/sshd_config owner:group to root:root"
chown root:root /etc/ssh/sshd_config 2> /dev/null
ls -l /etc/ssh/sshd_config
echo "Changing /etc/passwd owner:group to root:root"
chown root:root /etc/passwd
ls -l /etc/passwd
echo "Changing /etc/group owner:group to root:root"
chown root:root /etc/group
ls -l /etc/group
echo "Changing /etc/shadow owner:group to root:shadow"
chown root:shadow /etc/shadow
ls -l /etc/shadow
echo "Changing /etc/sysctl.conf owner:group to root:root"
chown root:root /etc/sysctl.conf
ls -l /etc/sysctl.conf
echo "Changing /boot/grub/grub.cfg owner:group to root:root"
chown root:root /boot/grub/grub.cfg
ls -l /boot/grub/grub.cfg
read -p "Press Enter to continue" </dev/tty
echo "Suspicious: Files in /bin /sbin /usr/bin /usr/sbin /usr/local/sbin not owned by root"
find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin ! -user root -type d -exec stat -c "%n %U" '{}' \;
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Suspicious: Files in /bin /sbin /usr/bin /usr/sbin /usr/local/sbin with >755 permissions"
find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin -perm /022 -type d -exec stat -c "%n %a" '{}' \;
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Suspicious: Files in /lib /lib64 /usr/lib with >755 permissions"
find /lib /lib64 /usr/lib -perm /022 -type f -exec stat -c "%n %a" '{}' \;
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Suspicious: Files in /bin /sbin /usr/bin /usr/sbin /usr/local/sbin not group owned by root"
find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin ! -group root -type d -exec stat -c "%n %G" '{}' \; 
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Suspicious: Log files in /var/log with >640 permissions"
sudo find /var/log -perm /137 ! -name '*[bw]tmp' ! -name '*lastlog' -type f -exec stat -c "%n %a" {} \;
echo "Setting recursive permissions on /var/log"
chmod -R 640 /var/log
read -p "Press Enter to continue" </dev/tty
echo "============================"
echo "Check: Directory perms must be <= 750 and log file <= 600"
stat -c "%n %a" /var/log/audit /var/log/audit/* 
read -p "Press Enter to continue" </dev/tty
echo "Setting PAM perms..."
chmod -R 644 /etc/pam.d/
chown root:root /etc/pam.d/*
