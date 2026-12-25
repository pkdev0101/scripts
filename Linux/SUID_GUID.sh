#!/bin/bash

# Simple Linux permissions hardening script
# Run with:
#   sudo bash simple_secure_permissions.sh

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED=$(tput setaf 1; tput bold)
    YELLOW=$(tput setaf 3; tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    YELLOW=""
    RESET=""
fi

ERRLOG="/tmp/perms-sh-errors-$(date +%Y%m%d-%H%M%S).log"

# On any error, log it and open an interactive shell in this window
# instead of letting the script exit - which would otherwise close the
# terminal outright when it was launched via a GUI "run in terminal" action.
drop_to_shell() {
    local msg="$1"
    printf '%s | %s\n' "$(date '+%F %T')" "$msg" >> "$ERRLOG"
    printf '%s\n' "${RED}${msg}${RESET}" >&2
    echo "Full error log: $ERRLOG" >&2
    echo "Dropping to an interactive shell so this window stays open - type 'exit' to close it." >&2
    exec bash --norc -i
}

on_error() {
    local exit_code=$? line_no="$1"
    drop_to_shell "ERROR: command failed (exit $exit_code) at ${BASH_SOURCE[0]}:$line_no - last command: $BASH_COMMAND"
}

set -o errtrace
trap 'on_error $LINENO' ERR

if [[ $EUID -ne 0 ]]; then
    drop_to_shell "ERROR: this script must be run as root - re-run with: sudo bash $0"
fi

echo "Creating a backup of important files..."
BACKUP="/var/backups/permissions-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"

CHANGELOG="$BACKUP/permission-changes.log"
: > "$CHANGELOG"

# Apply owner/mode to $1, only touching disk and logging if something
# actually changed. Records before/after state to $CHANGELOG.
secure_path() {
    local path="$1" owner="$2" mode="$3"
    [[ -e "$path" ]] || return 0

    local before after
    before=$(stat -c '%U:%G %a' "$path" 2>/dev/null)
    chown "$owner" "$path"
    chmod "$mode" "$path"
    after=$(stat -c '%U:%G %a' "$path" 2>/dev/null)

    if [[ "$before" != "$after" ]]; then
        echo "  $path: $before -> $after"
        printf '%s | %s | before=%s | after=%s\n' "$(date '+%F %T')" "$path" "$before" "$after" >> "$CHANGELOG"
    fi
}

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
    /etc/apache2/apache2.conf \
    /etc/apache2/conf-available/security.conf \
    /etc/mysql/my.cnf \
    /etc/mysql/mysql.conf.d/mysqld.cnf \
    /etc/mysql/mariadb.conf.d/50-server.cnf \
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
secure_path /etc/passwd root:root 644

echo "Changing /etc/group permissions to 644"
secure_path /etc/group root:root 644

echo "Changing /etc/shadow permissions to 640"
secure_path /etc/shadow root:shadow 640

echo "Changing /etc/gshadow permissions to 640"
secure_path /etc/gshadow root:shadow 640

echo "Securing backup account files"
secure_path /etc/passwd- root:root 600
secure_path /etc/group- root:root 600
secure_path /etc/shadow- root:shadow 640
secure_path /etc/gshadow- root:shadow 640

echo "Changing GRUB permissions"
secure_path /boot/grub/grub.cfg root:root 600
secure_path /etc/default/grub root:root 644

echo "Changing sysctl permissions"
secure_path /etc/sysctl.conf root:root 644

echo "Removing other-write permission from /usr"
chmod o-w /usr

echo "Securing root home directory"
secure_path /root root:root 700

echo "Securing SSH configuration"
secure_path /etc/ssh/sshd_config root:root 600

echo "Securing SSH configuration drop-in directory"
secure_path /etc/ssh/sshd_config.d root:root 600

echo "Securing SSH systemd service unit"
secure_path /usr/lib/systemd/system/ssh.service root:root 644

echo "Securing SSH private host keys"
while IFS= read -r -d '' f; do
    secure_path "$f" root:root 600
done < <(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' ! -name '*.pub' -print0 2>/dev/null)

echo "Securing SSH public host keys"
while IFS= read -r -d '' f; do
    secure_path "$f" root:root 644
done < <(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key.pub' -print0 2>/dev/null)

echo "Securing sudo configuration"
secure_path /etc/sudoers root:root 440

if [[ -d /etc/sudoers.d ]]; then
    secure_path /etc/sudoers.d root:root 755
    while IFS= read -r -d '' f; do
        secure_path "$f" root:root 440
    done < <(find /etc/sudoers.d -maxdepth 1 -type f -print0 2>/dev/null)
fi

echo "Securing pam_pwquality module permissions"
secure_path /usr/lib/x86_64-linux-gnu/security/pam_pwquality.so root:root 644

echo "Securing PAM configuration"
if [[ -d /etc/pam.d ]]; then
    secure_path /etc/pam.d root:root 755
    while IFS= read -r -d '' f; do
        secure_path "$f" root:root 644
    done < <(find /etc/pam.d -maxdepth 1 -type f -print0 2>/dev/null)
fi

echo "Securing service configuration files"

# ---- Samba -------------------------------------------------
if [[ -d /etc/samba ]]; then
    echo "Securing Samba configuration"
    secure_path /etc/samba root:root 755
    secure_path /etc/samba/smb.conf root:root 644

    if [[ -d /etc/samba/tls ]]; then
        secure_path /etc/samba/tls root:root 755
        while IFS= read -r -d '' f; do
            case "$f" in
                *.key) secure_path "$f" root:root 600 ;;
                *.crt|*.pem) secure_path "$f" root:root 644 ;;
                *) chmod go-w "$f" 2>/dev/null || true ;;
            esac
        done < <(find /etc/samba/tls -xdev -maxdepth 1 -type f -print0 2>/dev/null)
    fi

    if [[ -d /var/lib/samba/private ]]; then
        secure_path /var/lib/samba/private root:root 700
        find /var/lib/samba/private -xdev -type f -exec chmod go-rwx {} + 2>/dev/null || true
    fi

    # Do not rewrite ownership/modes of all shares because each share may have
    # different valid users/groups. Only remove world-write from the common root.
    if [[ -d /srv/samba ]]; then
        chmod o-w /srv/samba 2>/dev/null || true
    fi
fi

# ---- Apache ------------------------------------------------
if [[ -d /etc/apache2 ]]; then
    echo "Securing Apache configuration"
    secure_path /etc/apache2 root:root 755
    secure_path /etc/apache2/apache2.conf root:root 644

    while IFS= read -r -d '' f; do
        chown root:root "$f"
        chmod go-w "$f"
    done < <(find /etc/apache2 -xdev -type f \( -name '*.conf' -o -name '*.load' \) -print0 2>/dev/null)

    while IFS= read -r -d '' d; do
        chown root:root "$d"
        chmod go-w "$d"
        chmod u+rwx "$d"
    done < <(find /etc/apache2 -xdev -type d -print0 2>/dev/null)

    if [[ -d /var/www ]]; then
        chmod o-w /var/www 2>/dev/null || true
        find /var/www -xdev \( -type f -o -type d \) -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
    fi
fi

# ---- MySQL / MariaDB --------------------------------------
if [[ -d /etc/mysql ]]; then
    echo "Securing MySQL/MariaDB configuration"
    secure_path /etc/mysql root:root 755

    while IFS= read -r -d '' f; do
        chown root:root "$f"
        chmod 644 "$f"
    done < <(find /etc/mysql -xdev -type f \( -name '*.cnf' -o -name '*.conf' \) -print0 2>/dev/null)

    if [[ -f /etc/mysql/debian.cnf ]]; then
        secure_path /etc/mysql/debian.cnf root:root 600
    fi

    if [[ -d /var/lib/mysql ]]; then
        secure_path /var/lib/mysql mysql:mysql 750
    fi

    if [[ -d /var/lib/mysql-files ]]; then
        secure_path /var/lib/mysql-files mysql:mysql 750
    fi

    if [[ -d /var/log/mysql ]]; then
        if getent group adm >/dev/null 2>&1; then
            secure_path /var/log/mysql mysql:adm 750
        else
            secure_path /var/log/mysql mysql:mysql 750
        fi
        find /var/log/mysql -xdev -type f -exec chmod 640 {} + 2>/dev/null || true
    fi
fi

secure_path /etc/vsftpd.conf root:root 600
secure_path /srv/ftp root:root 755
secure_path /etc/apparmor root:root 755
secure_path /etc/apparmor.d root:root 755

echo "Securing the snakeoil certificate"
secure_path /etc/ssl/certs/ssl-cert-snakeoil.pem root:root 640

echo "Securing the snakeoil private key"
if [[ -f /etc/ssl/private/ssl-cert-snakeoil.key ]]; then
    if getent group ssl-cert >/dev/null 2>&1; then
        snakeoilOwner="root:ssl-cert"
    else
        snakeoilOwner="root:root"
    fi
    secure_path /etc/ssl/private/ssl-cert-snakeoil.key "$snakeoilOwner" 640
fi

echo "Securing audit logs only"
if [[ -d /var/log/audit ]]; then
    secure_path /var/log/audit root:root 750
    while IFS= read -r -d '' f; do
        secure_path "$f" root:root 600
    done < <(find /var/log/audit -maxdepth 1 -type f -print0 2>/dev/null)
fi

echo "Securing cron configuration"
# /etc/cron.d is a directory. It needs execute permission, so use 700
# for the directory and 600 for the files inside it.
if [[ -d /etc/cron.d ]]; then
    secure_path /etc/cron.d root:root 700
    while IFS= read -r -d '' f; do
        secure_path "$f" root:root 600
    done < <(find /etc/cron.d -maxdepth 1 -type f -print0 2>/dev/null)
fi

secure_path /etc/crontab root:root 644
secure_path /etc/anacrontab root:root 600

for directory in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    if [[ -d "$directory" ]]; then
        secure_path "$directory" root:root 755
        while IFS= read -r -d '' f; do
            secure_path "$f" root:root 755
        done < <(find "$directory" -maxdepth 1 -type f -print0 2>/dev/null)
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
    secure_path "$file" root:root 644
done

echo "Securing restricted configuration files"
secure_path /etc/security/access.conf root:root 600

for file in /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny; do
    secure_path "$file" root:root 600
done

# ----------------------------------------------------------------------
# EXTENDED FILE-METADATA HARDENING
# ----------------------------------------------------------------------
# Remove immutable/append-only attributes and extended POSIX ACLs from
# security-sensitive system configuration areas. These can otherwise
# override or interfere with normal chmod/chown-based hardening.
#
# Scope is intentionally limited to configuration/security directories.
# Do NOT blindly clear these metadata flags across the entire filesystem.
# ----------------------------------------------------------------------

echo "Checking/removing immutable and append-only attributes from security-sensitive configuration"

ATTR_PATHS=(
    /etc
    /root
    /boot
    /usr/local/bin
    /usr/local/sbin
)

for target in "${ATTR_PATHS[@]}"; do
    [[ -e "$target" ]] || continue

    # Save current extended-attribute state for review/recovery reference.
    if command -v lsattr >/dev/null 2>&1; then
        attr_backup="$BACKUP/lsattr$(echo "$target" | tr '/' '_').txt"
        lsattr -R "$target" > "$attr_backup" 2>/dev/null || true
    fi

    # Clear immutable (-i) and append-only (-a) only.
    if command -v chattr >/dev/null 2>&1; then
        while IFS= read -r -d '' path; do
            attrs=$(lsattr -d "$path" 2>/dev/null | awk '{print $1}') || true
            [[ -n "${attrs:-}" ]] || continue

            if [[ "$attrs" == *i* || "$attrs" == *a* ]]; then
                before_attrs="$attrs"
                chattr -i -a -- "$path" 2>/dev/null || true
                after_attrs=$(lsattr -d "$path" 2>/dev/null | awk '{print $1}') || true
                printf '%s | ATTR | %s | before=%s | after=%s\n' \
                    "$(date '+%F %T')" "$path" "$before_attrs" "${after_attrs:-unknown}" >> "$CHANGELOG"
                echo "  Cleared immutable/append-only: $path"
            fi
        done < <(find "$target" -xdev -print0 2>/dev/null)
    fi
done

echo "Checking/removing extended POSIX ACLs from security-sensitive configuration"

ACL_PATHS=(
    /etc
    /root
    /boot
    /usr/local/bin
    /usr/local/sbin
)

if command -v getfacl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1; then
    for target in "${ACL_PATHS[@]}"; do
        [[ -e "$target" ]] || continue

        # getfacl -R output can be restored with setfacl --restore.
        acl_backup="$BACKUP/acl$(echo "$target" | tr '/' '_').backup"
        getfacl -R -p "$target" > "$acl_backup" 2>/dev/null || true

        while IFS= read -r -d '' path; do
            # Detect named user/group ACL entries or default ACLs.
            if getfacl -cp "$path" 2>/dev/null | \
                grep -Eq '^(user:[^:]+:|group:[^:]+:|default:)'; then

                echo "  Removing extended ACL: $path"
                printf '%s | ACL | removed extended ACL from %s\n' \
                    "$(date '+%F %T')" "$path" >> "$CHANGELOG"

                # -b removes extended access ACL entries.
                # -k removes default ACL entries on directories.
                setfacl -b -- "$path" 2>/dev/null || true
                if [[ -d "$path" ]]; then
                    setfacl -k -- "$path" 2>/dev/null || true
                fi
            fi
        done < <(find "$target" -xdev -print0 2>/dev/null)
    done
else
    echo "  getfacl/setfacl unavailable; install the 'acl' package to manage POSIX ACLs."
fi

echo "Checking for remaining immutable/append-only attributes"
FOUND_BAD_ATTRS=""
if command -v lsattr >/dev/null 2>&1; then
    for target in "${ATTR_PATHS[@]}"; do
        [[ -e "$target" ]] || continue
        result=$(find "$target" -xdev -print0 2>/dev/null | \
            while IFS= read -r -d '' path; do
                attrs=$(lsattr -d "$path" 2>/dev/null | awk '{print $1}') || true
                if [[ "$attrs" == *i* || "$attrs" == *a* ]]; then
                    printf '%s %s\n' "$attrs" "$path"
                fi
            done) || true
        [[ -n "$result" ]] && FOUND_BAD_ATTRS+="${result}"$'\n'
    done
    FOUND_BAD_ATTRS="${FOUND_BAD_ATTRS%$'\n'}"
    [[ -n "$FOUND_BAD_ATTRS" ]] && printf '%s\n' "$FOUND_BAD_ATTRS"
fi

echo "Checking for remaining extended ACLs"
FOUND_EXTENDED_ACLS=""
if command -v getfacl >/dev/null 2>&1; then
    for target in "${ACL_PATHS[@]}"; do
        [[ -e "$target" ]] || continue
        result=$(find "$target" -xdev -print0 2>/dev/null | \
            while IFS= read -r -d '' path; do
                acl=$(getfacl -cp "$path" 2>/dev/null) || true
                if grep -Eq '^(user:[^:]+:|group:[^:]+:|default:)' <<< "$acl"; then
                    printf '%s\n' "$path"
                fi
            done) || true
        [[ -n "$result" ]] && FOUND_EXTENDED_ACLS+="${result}"$'\n'
    done
    FOUND_EXTENDED_ACLS="${FOUND_EXTENDED_ACLS%$'\n'}"
    [[ -n "$FOUND_EXTENDED_ACLS" ]] && printf '%s\n' "$FOUND_EXTENDED_ACLS"
fi

echo "Checking for executable files not owned by root"
FOUND_NONROOT_EXEC=$(find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin \
    -xdev -type f ! -user root \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
[ -n "$FOUND_NONROOT_EXEC" ] && echo "$FOUND_NONROOT_EXEC"

echo "Checking system directories for files owned by non-system (regular login) users"
echo "(a human-owned file under /etc, /bin, /usr, /lib, /boot, /opt or /root often means"
echo " it was dropped there without going through a package manager - investigate it)"
UID_MIN=$(awk '/^UID_MIN/ {print $2}' /etc/login.defs 2>/dev/null) || true
UID_MIN=${UID_MIN:-1000}
FOUND_NONSYSTEM_OWNER=$(find /etc /bin /sbin /usr /lib /lib64 /boot /opt /root \
    -xdev -type f -uid "+$((UID_MIN - 1))" ! -uid 65534 \
    -printf '%TY-%Tm-%Td %TH:%TM  %-10u  %m  %p\n' 2>/dev/null | sort) || true
[ -n "$FOUND_NONSYSTEM_OWNER" ] && echo "$FOUND_NONSYSTEM_OWNER"

# Ignore reviewed findings only while path, owner, group and mode match exactly.
# Keep changed ownership/permissions and unlisted paths visible for review.
filter_known_findings() {
    local finding
    while IFS= read -r finding; do
        case "$finding" in
            '/usr/sbin/mount.cifs root:root 4755' | \
            '/usr/sbin/mount.ecryptfs_private root:root 4755' | \
            '/usr/sbin/pppd root:dip 4754' | \
            '/usr/bin/mount root:root 4755' | \
            '/usr/bin/fusermount3 root:root 4755' | \
            '/usr/bin/passwd root:root 4755' | \
            '/usr/bin/umount root:root 4755' | \
            '/usr/bin/vmware-user-suid-wrapper root:root 4755' | \
            '/usr/bin/chsh root:root 4755' | \
            '/usr/bin/pkexec root:root 4755' | \
            '/usr/bin/su root:root 4755' | \
            '/usr/bin/newgrp root:root 4755' | \
            '/usr/bin/chfn root:root 4755' | \
            '/usr/bin/gpasswd root:root 4755' | \
            '/usr/bin/sudo root:root 4755' | \
            '/usr/libexec/polkit-agent-helper-1 root:root 4755' | \
            '/usr/lib/xorg/Xorg.wrap root:root 6755' | \
            '/usr/lib/openssh/ssh-keysign root:root 4755' | \
            '/usr/lib/dbus-1.0/dbus-daemon-launch-helper root:messagebus 4754' | \
            '/usr/sbin/pam_extrausers_chkpwd root:shadow 2755' | \
            '/usr/sbin/unix_chkpwd root:shadow 2755' | \
            '/usr/bin/crontab root:crontab 2755' | \
            '/usr/bin/write.ul root:tty 2755' | \
            '/usr/bin/plocate root:plocate 2755' | \
            '/usr/bin/expiry root:shadow 2755' | \
            '/usr/bin/wall root:tty 2755' | \
            '/usr/bin/chage root:shadow 2755' | \
            '/usr/bin/ssh-agent root:_ssh 2755' | \
            '/usr/libexec/camel-lock-helper-1.2 root:mail 2755' | \
            '/usr/lib/thunderbird/libsoftokn3.chk root:root 664' | \
            '/usr/lib/thunderbird/libfreeblpriv3.chk root:root 664' | \
            '/var/log/ubuntu-system-adjustments-stop.log root:root 644' | \
            '/var/log/ubuntu-system-adjustments-start.log root:root 644' | \
            '/var/log/mintsystem.log root:root 644' | \
            '/var/log/faillog root:root 644' | \
            '/var/log/alternatives.log root:root 644' | \
            '/var/log/Xorg.0.log root:root 644' | \
            '/var/log/mintsystem.timestamps root:root 644' | \
            '/var/log/Xorg.0.log.old root:root 644' | \
            '/var/log/dpkg.log root:root 644' | \
            '/var/log/installer/telemetry root:root 644' | \
            '/var/log/installer/initial-status.gz root:root 644' | \
            '/var/log/installer/media-info root:root 644' | \
            '/var/log/gpu-manager.log root:root 644' | \
            '/var/log/fontconfig.log root:root 644' | \
            '/var/log/ubuntu-system-adjustments-adjust-grub-title.log root:root 644' | \
            '/var/log/vmware-network.log root:root 644' | \
            '/var/log/apt/history.log root:root 644' | \
            '/var/log/apt/eipp.log.xz root:root 644' | \
            '/var/log/bootstrap.log root:root 644') ;;
            *) printf '%s\n' "$finding" ;;
        esac
    done
}

echo "Checking for SUID files (privilege escalation risk - review each one)"
FOUND_SUID=$(find / -xdev -type f -perm -4000 -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
FOUND_SUID=$(printf '%s\n' "$FOUND_SUID" | filter_known_findings)
if [ -n "$FOUND_SUID" ]; then
    printf '%s\n' "$FOUND_SUID" | while IFS= read -r line; do printf '%sSUID  %s%s\n' "$RED" "$line" "$RESET"; done
fi

echo "Checking for SGID files (privilege escalation risk - review each one)"
FOUND_SGID=$(find / -xdev -type f -perm -2000 -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
FOUND_SGID=$(printf '%s\n' "$FOUND_SGID" | filter_known_findings)
if [ -n "$FOUND_SGID" ]; then
    printf '%s\n' "$FOUND_SGID" | while IFS= read -r line; do printf '%sSGID  %s%s\n' "$YELLOW" "$line" "$RESET"; done
fi

echo "Checking for executable files writable by group or others"
FOUND_WRITABLE_EXEC=$(find /bin /sbin /usr/bin /usr/sbin /usr/local/sbin \
    -xdev -type f -perm /022 \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
[ -n "$FOUND_WRITABLE_EXEC" ] && echo "$FOUND_WRITABLE_EXEC"

echo "Checking for writable library files"
FOUND_WRITABLE_LIB=$(find /lib /lib64 /usr/lib \
    -xdev -type f -perm /022 \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
FOUND_WRITABLE_LIB=$(printf '%s\n' "$FOUND_WRITABLE_LIB" | filter_known_findings)
[ -n "$FOUND_WRITABLE_LIB" ] && echo "$FOUND_WRITABLE_LIB"

echo "Checking for overly permissive log files"
FOUND_PERMISSIVE_LOG=$(find /var/log -xdev -type f -perm /0137 \
    ! -name 'wtmp' \
    ! -name 'btmp' \
    ! -name 'lastlog' \
    -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
FOUND_PERMISSIVE_LOG=$(printf '%s\n' "$FOUND_PERMISSIVE_LOG" | filter_known_findings)
[ -n "$FOUND_PERMISSIVE_LOG" ] && echo "$FOUND_PERMISSIVE_LOG"

echo "Checking SSH configuration"
if command -v sshd >/dev/null 2>&1; then
    sshd -t || true
fi

echo "Checking sudo configuration"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf /etc/sudoers || true
fi

echo "Checking Samba permissions"
FOUND_SAMBA_PERMS=""
if [[ -d /etc/samba ]]; then
    FOUND_SAMBA_PERMS=$(find /etc/samba -xdev -type f -perm /022 \
        -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
    if command -v testparm >/dev/null 2>&1 && [[ -f /etc/samba/smb.conf ]]; then
        testparm -s 2>/dev/null | grep -iE '^[[:space:]]*path[[:space:]]*=' || true
    fi
fi

echo "Checking Apache permissions"
FOUND_APACHE_PERMS=""
FOUND_WEB_WRITABLE=""
if [[ -d /etc/apache2 ]]; then
    FOUND_APACHE_PERMS=$(find /etc/apache2 -xdev -type f -perm /022 \
        -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
    if [[ -d /var/www ]]; then
        FOUND_WEB_WRITABLE=$(find /var/www -xdev \( -type f -o -type d \) -perm -0002 \
            -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
    fi
    if command -v apache2ctl >/dev/null 2>&1; then
        apache2ctl configtest || true
    fi
fi

echo "Checking MySQL/MariaDB permissions"
FOUND_MYSQL_PERMS=""
if [[ -d /etc/mysql ]]; then
    FOUND_MYSQL_PERMS=$(find /etc/mysql -xdev -type f -perm /022 \
        -exec stat -c "%n %U:%G %a" {} \; 2>/dev/null) || true
fi

echo "Done."
echo "Backup of original files saved in: $BACKUP"
echo "Log of every permission/ownership change (before -> after) saved in: $CHANGELOG"
echo
echo "IMPORTANT:"
echo "- This script does NOT disable /bin/su or /usr/bin/ldd."
echo "- This script does NOT recursively chmod all of /var/log."
echo "- This script does NOT recursively chmod the /etc/pam.d directory to 644."

# ----------------------------------------------------------------------
# Final summary: pull every "highly permissive" finding from the checks
# above into one boxed, color-highlighted report so it can't be missed
# scrolling past in the rest of the script's output.
# ----------------------------------------------------------------------
count_lines() { [ -z "$1" ] && echo 0 || printf '%s\n' "$1" | grep -c .; }

FINDINGS_TOTAL=$(( \
    $(count_lines "$FOUND_SUID") + \
    $(count_lines "$FOUND_SGID") + \
    $(count_lines "$FOUND_NONROOT_EXEC") + \
    $(count_lines "$FOUND_NONSYSTEM_OWNER") + \
    $(count_lines "$FOUND_WRITABLE_EXEC") + \
    $(count_lines "$FOUND_WRITABLE_LIB") + \
    $(count_lines "$FOUND_PERMISSIVE_LOG") \
    + $(count_lines "${FOUND_BAD_ATTRS:-}") \
    + $(count_lines "${FOUND_EXTENDED_ACLS:-}") \
    + $(count_lines "${FOUND_SAMBA_PERMS:-}") \
    + $(count_lines "${FOUND_APACHE_PERMS:-}") \
    + $(count_lines "${FOUND_WEB_WRITABLE:-}") \
    + $(count_lines "${FOUND_MYSQL_PERMS:-}") \
))

print_finding_block() {
    local title="$1" content="$2" color="$3"
    local n
    n=$(count_lines "$content")
    [ "$n" -eq 0 ] && return 0
    printf '%s[ %d ] %s%s\n' "$color" "$n" "$title" "$RESET"
    printf '%s\n' "$content" | sed 's/^/      /'
    echo
}

BAR="=============================================================="
echo
echo "$BAR"
if [ "$FINDINGS_TOTAL" -eq 0 ]; then
    printf '  %sNo highly permissive or unexpected files found.%s\n' "$YELLOW" "$RESET"
else
    printf '  %s/!\\ %d HIGH-RISK FINDING(S) NEED REVIEW /!\\%s\n' "$RED" "$FINDINGS_TOTAL" "$RESET"
fi
echo "$BAR"
print_finding_block "SUID files"                                         "$FOUND_SUID"            "$RED"
print_finding_block "SGID files"                                         "$FOUND_SGID"            "$YELLOW"
print_finding_block "Executables not owned by root"                      "$FOUND_NONROOT_EXEC"    "$RED"
print_finding_block "Files in system dirs owned by non-system users"     "$FOUND_NONSYSTEM_OWNER" "$YELLOW"
print_finding_block "Executables writable by group/other"                "$FOUND_WRITABLE_EXEC"   "$RED"
print_finding_block "Library files writable by group/other"              "$FOUND_WRITABLE_LIB"    "$RED"
print_finding_block "Overly permissive log files"                        "$FOUND_PERMISSIVE_LOG"  "$YELLOW"
print_finding_block "Remaining immutable/append-only attributes"             "${FOUND_BAD_ATTRS:-}"  "$RED"
print_finding_block "Remaining extended ACLs"                                "${FOUND_EXTENDED_ACLS:-}" "$YELLOW"
print_finding_block "Writable Samba configuration files"                "${FOUND_SAMBA_PERMS:-}" "$RED"
print_finding_block "Writable Apache configuration files"               "${FOUND_APACHE_PERMS:-}" "$RED"
print_finding_block "World-writable Apache web content"                 "${FOUND_WEB_WRITABLE:-}" "$RED"
print_finding_block "Writable MySQL/MariaDB configuration files"        "${FOUND_MYSQL_PERMS:-}" "$RED"
echo "$BAR"
