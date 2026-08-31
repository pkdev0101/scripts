#!/bin/bash
#
# user_audit.sh - Read-only user/group account security audit.
#
# Reports on UIDs, GIDs, shells, and root-login surface. Makes no
# changes to any account, file, or group - purely informational.
# For interactive creation/locking/deletion of accounts against an
# authorized users/admins list, see linux-users.sh instead.

set -u

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: this script must be run as root (it needs to read /etc/shadow)." >&2
    echo "Re-run with: sudo bash $0" >&2
    exit 1
fi

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED=$(tput setaf 1; tput bold)
    YELLOW=$(tput setaf 3; tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    YELLOW=""
    RESET=""
fi

UID_MIN=$(awk '/^UID_MIN/ {print $2}' /etc/login.defs 2>/dev/null)
UID_MIN=${UID_MIN:-1000}
UID_MAX=$(awk '/^UID_MAX/ {print $2}' /etc/login.defs 2>/dev/null)
UID_MAX=${UID_MAX:-60000}

count_lines() { [ -z "$1" ] && echo 0 || printf '%s\n' "$1" | grep -c .; }

echo "======================"
echo "User/group account audit"
echo "Local human UID range: $UID_MIN-$UID_MAX"
echo "======================"

echo
echo "======================"
echo "Full account listing: name, uid, gid, shell, home"
printf "%-20s %-8s %-8s %-25s %s\n" "USER" "UID" "GID" "SHELL" "HOME"
printf "%-20s %-8s %-8s %-25s %s\n" "--------------------" "--------" "--------" "-------------------------" "----"
awk -F: '{printf "%-20s %-8s %-8s %-25s %s\n", $1, $3, $4, $7, $6}' /etc/passwd

echo
echo "======================"
echo "Checking for UID 0 accounts other than root"
UID0_FOUND=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
if [ -n "$UID0_FOUND" ]; then
    printf '%s' "$UID0_FOUND" | while IFS= read -r u; do
        echo "${RED}CRITICAL: $u has UID 0 (root-equivalent)${RESET}"
    done
else
    echo "No non-root UID 0 accounts found."
fi

echo
echo "======================"
echo "Checking for duplicate UIDs"
DUP_UIDS=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d)
if [ -n "$DUP_UIDS" ]; then
    while IFS= read -r dup_uid; do
        [ -z "$dup_uid" ] && continue
        names=$(awk -F: -v u="$dup_uid" '$3 == u {print $1}' /etc/passwd | tr '\n' ' ')
        echo "${RED}Duplicate UID $dup_uid shared by: $names${RESET}"
    done <<< "$DUP_UIDS"
else
    echo "No duplicate UIDs found."
fi

echo
echo "======================"
echo "Checking for duplicate entries in /etc/shadow (2 pts)"
SHADOW_DUPES=$(awk -F: '{print $1}' /etc/shadow | sort | uniq -d 2>/dev/null)
if [ -n "$SHADOW_DUPES" ]; then
    echo "${RED}CRITICAL: Duplicate entries detected in /etc/shadow:${RESET}"
    printf '%s' "$SHADOW_DUPES" | while IFS= read -r dup_user; do
        [ -z "$dup_user" ] && continue
        count=$(grep -c "^${dup_user}:" /etc/shadow 2>/dev/null || echo "0")
        echo "${RED}  - $dup_user appears $count times in /etc/shadow${RESET}"
        echo "${RED}    Action: Review and remove duplicate entries:${RESET}"
        echo "${RED}    $ sudo vi /etc/shadow${RESET}"
    done
else
    echo "[+] No duplicate entries in /etc/shadow."
fi

echo
echo "======================"
echo "Duplicate UID remediation guide"
echo "(Only run if you've identified which accounts to keep/remove)"
DUPLICATE_UID_REPORT=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | while read -r dup_uid; do
    [ -z "$dup_uid" ] && continue
    accounts=$(awk -F: -v u="$dup_uid" '$3 == u {print $1}' /etc/passwd)
    count=$(echo "$accounts" | wc -l)
    if [ "$count" -gt 1 ]; then
        echo "UID $dup_uid: $accounts"
    fi
done)

if [ -n "$DUPLICATE_UID_REPORT" ]; then
    echo "${YELLOW}REMEDIATION: For each duplicate UID below, keep the primary account and remove the duplicate:${RESET}"
    printf '%s\n' "$DUPLICATE_UID_REPORT" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "  $line"
        uid=$(echo "$line" | cut -d: -f1)
        account=$(echo "$line" | cut -d: -f2- | awk '{print $NF}')
        echo "${YELLOW}    To remove a duplicate account: sudo userdel -r <username>${RESET}"
        echo "${YELLOW}    To remove from shadow only: sudo sed -i '/<duplicate>/d' /etc/shadow${RESET}"
    done
fi

echo
echo "======================"
echo "Checking for duplicate GIDs"
DUP_GIDS=$(awk -F: '{print $3}' /etc/group | sort | uniq -d)
if [ -n "$DUP_GIDS" ]; then
    while IFS= read -r dup_gid; do
        [ -z "$dup_gid" ] && continue
        names=$(awk -F: -v g="$dup_gid" '$3 == g {print $1}' /etc/group | tr '\n' ' ')
        echo "${YELLOW}Duplicate GID $dup_gid shared by: $names${RESET}"
    done <<< "$DUP_GIDS"
else
    echo "No duplicate GIDs found."
fi

echo
echo "======================"
echo "Checking for duplicate usernames in /etc/passwd"
DUP_NAMES=$(awk -F: '{print $1}' /etc/passwd | sort | uniq -d)
if [ -n "$DUP_NAMES" ]; then
    echo "${RED}Duplicate usernames found: $(printf '%s' "$DUP_NAMES" | tr '\n' ' ')${RESET}"
else
    echo "No duplicate usernames found."
fi

echo
echo "======================"
echo "Checking for accounts with an empty password field (no password required)"
EMPTY_PASS=$(sudo awk -F: '$2 == "" {print $1}' /etc/shadow)
if [ -n "$EMPTY_PASS" ]; then
    printf '%s' "$EMPTY_PASS" | while IFS= read -r u; do
        echo "${RED}CRITICAL: $u has an empty password field - no password needed to log in${RESET}"
    done
else
    echo "No accounts with an empty password field."
fi

echo
echo "======================"
echo "Checking for system/service accounts (UID < $UID_MIN) with an interactive shell"
BAD_SYS_SHELLS=$(awk -F: -v min="$UID_MIN" '
    $3 < min && $1 != "root" && $7 !~ /(nologin|false|sync)$/ {print $1":"$3":"$7}
' /etc/passwd)
if [ -n "$BAD_SYS_SHELLS" ]; then
    printf '%s\n' "$BAD_SYS_SHELLS" | while IFS=: read -r u u_uid u_shell; do
        [ -z "$u" ] && continue
        echo "${YELLOW}$u (uid=$u_uid) is a system account with login shell $u_shell - expected nologin/false${RESET}"
    done
else
    echo "No system accounts with an unexpected interactive shell."
fi

echo
echo "======================"
echo "Checking for login shells not listed in /etc/shells"
BAD_SHELLS=$(awk -F: '
    $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1":"$7}
' /etc/passwd | while IFS=: read -r u shell; do
    [ -z "$shell" ] && continue
    if ! grep -Fxq "$shell" /etc/shells 2>/dev/null; then
        echo "$u:$shell"
    fi
done)
if [ -n "$BAD_SHELLS" ]; then
    printf '%s\n' "$BAD_SHELLS" | while IFS=: read -r u shell; do
        [ -z "$u" ] && continue
        echo "${YELLOW}$u has shell '$shell', which is not listed in /etc/shells${RESET}"
    done
else
    echo "All login shells are listed in /etc/shells."
fi

echo
echo "======================"
echo "Checking /etc/shells for non-login shells listed as valid (misconfiguration)"
echo "(/etc/shells should only list real login shells - an entry like nologin/false"
echo " here can let PAM/FTP/chsh treat a non-login shell as an approved login shell)"
NONLOGIN_IN_SHELLS_FILE=$(awk '
    /^[[:space:]]*#/ {next}
    /^[[:space:]]*$/ {next}
    {print $1}
' /etc/shells 2>/dev/null | grep -E '(nologin|false|sync|shutdown|halt)$')
if [ -n "$NONLOGIN_IN_SHELLS_FILE" ]; then
    printf '%s\n' "$NONLOGIN_IN_SHELLS_FILE" | while IFS= read -r shell; do
        [ -z "$shell" ] && continue
        echo "${YELLOW}$shell is listed in /etc/shells but is a non-login shell${RESET}"
    done
else
    echo "No non-login shells found listed in /etc/shells."
fi

echo
echo "======================"
echo "Checking for dangling or suspicious login shell paths (possible backdoor)"
SUSPICIOUS_SHELLS=$(awk -F: '
    $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1":"$7}
' /etc/passwd | while IFS=: read -r u shell; do
    [ -z "$shell" ] && continue
    if [ ! -x "$shell" ]; then
        echo "$u:$shell:missing-or-not-executable"
    elif [[ "$shell" == /tmp/* || "$shell" == /var/tmp/* || "$shell" == /dev/shm/* || "$shell" == /home/* || "$shell" == /root/* ]]; then
        echo "$u:$shell:non-standard-location"
    fi
done)
if [ -n "$SUSPICIOUS_SHELLS" ]; then
    printf '%s\n' "$SUSPICIOUS_SHELLS" | while IFS=: read -r u shell reason; do
        [ -z "$u" ] && continue
        echo "${RED}CRITICAL: $u has shell '$shell' ($reason) - classic backdoor pattern${RESET}"
    done
else
    echo "No dangling or suspiciously-located login shells found."
fi

echo
echo "======================"
echo "Checking for group passwords set via gpasswd (newgrp backdoor)"
echo "(a set group password lets ANY user who knows it join that group via 'newgrp',"
echo " bypassing normal membership entirely - groups should never have one set)"
GROUP_PASSWORDS=$(sudo awk -F: '$2 != "" && $2 != "!" && $2 != "*" && $2 != "!!" {print $1}' /etc/gshadow 2>/dev/null)
if [ -n "$GROUP_PASSWORDS" ]; then
    printf '%s' "$GROUP_PASSWORDS" | while IFS= read -r g; do
        echo "${RED}CRITICAL: group '$g' has a password set in /etc/gshadow${RESET}"
    done
else
    echo "No groups have a password set."
fi

echo
echo "======================"
echo "Checking for primary GIDs with no matching group (dangling group reference)"
DANGLING_GID=$(awk -F: '{print $1":"$4}' /etc/passwd | while IFS=: read -r u gid; do
    [ -z "$gid" ] && continue
    getent group "$gid" >/dev/null 2>&1 || echo "$u:$gid"
done)
if [ -n "$DANGLING_GID" ]; then
    printf '%s\n' "$DANGLING_GID" | while IFS=: read -r u gid; do
        [ -z "$u" ] && continue
        echo "${RED}$u has primary GID $gid, which does not exist in /etc/group${RESET}"
    done
else
    echo "No dangling primary group references found."
fi

echo
echo "======================"
echo "Checking human user home directories (missing, /, world-writable, or wrong owner)"
HOME_ISSUES=$(awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '
    $3 >= min && $3 <= max && $1 != "nobody" {print $1":"$6}
' /etc/passwd | while IFS=: read -r u home; do
    [ -z "$u" ] && continue
    if [ -z "$home" ] || [ "$home" = "/" ] || [ ! -d "$home" ]; then
        echo "$u:$home:missing-or-invalid"
        continue
    fi
    owner=$(stat -c '%U' "$home" 2>/dev/null)
    if [ "$owner" != "$u" ]; then
        echo "$u:$home:owned-by-$owner"
    fi
    if [ -n "$(find "$home" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then
        echo "$u:$home:world-writable"
    fi
done)
if [ -n "$HOME_ISSUES" ]; then
    printf '%s\n' "$HOME_ISSUES" | while IFS=: read -r u home issue; do
        [ -z "$u" ] && continue
        echo "${YELLOW}$u: $home - $issue${RESET}"
    done
else
    echo "No home directory issues found."
fi

echo
echo "======================"
echo "Home-directory file review"
echo "(This does NOT call a file unauthorized automatically. It marks files that are"
echo " unusual, security-sensitive, executable, hidden persistence locations, or not"
echo " part of the normal /etc/skel top-level baseline so you can review them.)"

HOME_FILE_FINDINGS=$(
    awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '
        $3 >= min && $3 <= max && $1 != "nobody" {print $1":"$6}
    ' /etc/passwd |
    while IFS=: read -r u home; do
        [ -n "$u" ] || continue
        [ -d "$home" ] || continue

        echo "USER:$u:HOME:$home"

        # ----------------------------------------------------------
        # 1. Top-level entries that are not part of /etc/skel.
        #
        # /etc/skel is the distro's baseline for newly-created homes.
        # A difference does NOT mean malicious; it simply gives you a
        # short list of user-added or application-added entries.
        # ----------------------------------------------------------
        find "$home" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null |
        sort |
        while IFS= read -r entry; do
            [ -n "$entry" ] || continue

            case "$entry" in
                .|..) continue ;;
            esac

            if [ ! -e "/etc/skel/$entry" ] && [ ! -L "/etc/skel/$entry" ]; then
                printf 'REVIEW:%s:%s/%s:top-level-entry-not-in-/etc/skel\n' \
                    "$u" "$home" "$entry"
            fi
        done

        # ----------------------------------------------------------
        # 2. Executable regular files in a user's home.
        # Attackers commonly drop scripts/binaries in writable homes.
        # ----------------------------------------------------------
        find "$home" -xdev -type f -perm /111 \
            -not -path "$home/.cache/*" \
            -not -path "$home/.local/share/Trash/*" \
            -printf 'REVIEW:'"$u"':%p:executable-file\n' 2>/dev/null

        # ----------------------------------------------------------
        # 3. Common script/source payload extensions.
        # ----------------------------------------------------------
        find "$home" -xdev -type f \
            \( -iname '*.sh' -o -iname '*.bash' -o -iname '*.zsh' \
               -o -iname '*.py' -o -iname '*.pl' -o -iname '*.rb' \
               -o -iname '*.php' -o -iname '*.js' -o -iname '*.lua' \
               -o -iname '*.so' -o -iname '*.bin' -o -iname '*.run' \) \
            -not -path "$home/.cache/*" \
            -not -path "$home/.local/share/Trash/*" \
            -printf 'REVIEW:'"$u"':%p:script-or-executable-type\n' 2>/dev/null

        # ----------------------------------------------------------
        # 4. Hidden persistence / login-startup files.
        # These are legitimate when expected, but very valuable to review.
        # ----------------------------------------------------------
        for f in \
            "$home/.bashrc" \
            "$home/.profile" \
            "$home/.bash_profile" \
            "$home/.bash_login" \
            "$home/.zshrc" \
            "$home/.xprofile" \
            "$home/.xsession" \
            "$home/.xsessionrc" \
            "$home/.pam_environment" \
            "$home/.config/autostart" \
            "$home/.config/systemd/user" \
            "$home/.local/bin" \
            "$home/.ssh/rc"
        do
            if [ -e "$f" ] || [ -L "$f" ]; then
                printf 'REVIEW:%s:%s:persistence-or-login-startup-location\n' "$u" "$f"
            fi
        done

        # ----------------------------------------------------------
        # 5. Suspicious symlinks leaving the user's home.
        # ----------------------------------------------------------
        find "$home" -xdev -type l -print0 2>/dev/null |
        while IFS= read -r -d '' link; do
            target="$(readlink -f -- "$link" 2>/dev/null || true)"
            [ -n "$target" ] || {
                printf 'REVIEW:%s:%s:broken-symlink\n' "$u" "$link"
                continue
            }

            case "$target" in
                "$home"|"$home"/*) ;;
                *)
                    printf 'REVIEW:%s:%s:symlink-points-outside-home->%s\n' \
                        "$u" "$link" "$target"
                    ;;
            esac
        done

        # ----------------------------------------------------------
        # 6. Files in the home not owned by the home user.
        # Root-owned files may be legitimate, so flag for review.
        # ----------------------------------------------------------
        find "$home" -xdev -type f ! -user "$u" \
            -not -path "$home/.cache/*" \
            -printf 'REVIEW:'"$u"':%p:not-owned-by-user(owner=%u)\n' 2>/dev/null

        # ----------------------------------------------------------
        # 7. World-writable files or directories.
        # ----------------------------------------------------------
        find "$home" -xdev \( -type f -o -type d \) -perm -0002 \
            -printf 'CRITICAL:'"$u"':%p:world-writable\n' 2>/dev/null

        # ----------------------------------------------------------
        # 8. SUID/SGID files inside a user's home.
        # This is highly unusual and deserves immediate review.
        # ----------------------------------------------------------
        find "$home" -xdev -type f \( -perm -4000 -o -perm -2000 \) \
            -printf 'CRITICAL:'"$u"':%p:SUID-or-SGID-file\n' 2>/dev/null

        # ----------------------------------------------------------
        # 9. Recently modified potentially security-relevant files.
        # Seven days is just a triage window, not proof of compromise.
        # ----------------------------------------------------------
        find "$home" -xdev -type f -mtime -7 \
            \( -name '.*' -o -perm /111 \
               -o -iname '*.sh' -o -iname '*.py' -o -iname '*.pl' \
               -o -iname '*.php' -o -iname '*.so' -o -iname '*.bin' \) \
            -not -path "$home/.cache/*" \
            -printf 'REVIEW:'"$u"':%p:recent-security-relevant-file\n' 2>/dev/null

        # ----------------------------------------------------------
        # 10. Package/archive/install artifacts that are worth review.
        # ----------------------------------------------------------
        find "$home" -xdev -type f \
            \( -iname '*.deb' -o -iname '*.rpm' -o -iname '*.AppImage' \
               -o -iname '*.tar' -o -iname '*.tar.gz' -o -iname '*.tgz' \
               -o -iname '*.zip' -o -iname '*.7z' -o -iname '*.rar' \) \
            -not -path "$home/.cache/*" \
            -printf 'REVIEW:'"$u"':%p:package-or-archive\n' 2>/dev/null

    done |
    sort -u
)

if [ -n "$HOME_FILE_FINDINGS" ]; then
    while IFS= read -r line; do
        [ -n "$line" ] || continue

        severity="${line%%:*}"
        rest="${line#*:}"

        if [ "$severity" = "CRITICAL" ]; then
            echo "${RED}CRITICAL HOME FILE: $rest${RESET}"
        else
            echo "${YELLOW}REVIEW HOME FILE: $rest${RESET}"
        fi
    done <<< "$HOME_FILE_FINDINGS"
else
    echo "No unusual home-directory file findings from these checks."
fi

echo
echo "--- Useful manual follow-up commands ---"
echo "Compare a user's top-level home entries with the distro baseline:"
echo "  comm -13 <(find /etc/skel -mindepth 1 -maxdepth 1 -printf '%f\\n' | sort) \\"
echo "           <(find /home/USER -mindepth 1 -maxdepth 1 -printf '%f\\n' | sort)"
echo
echo "Inspect a suspicious file:"
echo "  stat /path/to/file"
echo "  file /path/to/file"
echo "  getfacl /path/to/file"
echo "  dpkg -S /path/to/file 2>/dev/null || echo 'Not owned by a Debian package'"
echo "  sha256sum /path/to/file"
echo
echo "Do not delete an item only because this audit marks it REVIEW."
echo "Compare it with the README, expected applications, package ownership, and file contents."

echo
echo "======================"
echo "Listing SSH authorized_keys per home directory (review each key - a planted key here"
echo "is one of the most common real-world persistence backdoors)"
AUTHKEYS_LIST=$(awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '
    $3 >= min && $3 <= max && $1 != "nobody" {print $1":"$6}
' /etc/passwd | while IFS=: read -r u home; do
    [ -z "$u" ] && continue
    keyfile="$home/.ssh/authorized_keys"
    [ -f "$keyfile" ] || continue
    awk -v u="$u" -v f="$keyfile" '{ if (NF >= 2) print u":"f":"$1" "$2" "(NF >= 3 ? $3 : "(no comment)") }' "$keyfile" 2>/dev/null
done)
if [ -n "$AUTHKEYS_LIST" ]; then
    printf '%s\n' "$AUTHKEYS_LIST" | while IFS=: read -r u keyfile key; do
        [ -z "$u" ] && continue
        echo "$u ($keyfile): $key"
    done
else
    echo "No authorized_keys files found under any human user's home directory."
fi

echo
echo "======================"
echo "Checking for legacy trust files (.rhosts, hosts.equiv, .forward - old-school backdoors)"
TRUST_FILES=$(
    { [ -f /etc/hosts.equiv ] && echo "/etc/hosts.equiv"; } 2>/dev/null
    awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '
        $3 >= min && $3 <= max && $1 != "nobody" {print $6}
    ' /etc/passwd | while IFS= read -r home; do
        [ -z "$home" ] && continue
        for f in "$home/.rhosts" "$home/.shosts" "$home/.forward"; do
            [ -e "$f" ] && echo "$f"
        done
    done
)
if [ -n "$TRUST_FILES" ]; then
    printf '%s\n' "$TRUST_FILES" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        echo "${RED}CRITICAL: legacy trust file present: $f${RESET}"
    done
else
    echo "No legacy trust files found."
fi

echo
echo "======================"
echo "Checking for per-user crontabs (persistence mechanism - review each one)"
CRONTAB_HITS=$(
    if [ -d /var/spool/cron/crontabs ]; then
        find /var/spool/cron/crontabs -maxdepth 1 -type f 2>/dev/null
    elif [ -d /var/spool/cron ]; then
        find /var/spool/cron -maxdepth 1 -type f 2>/dev/null
    fi
)
if [ -n "$CRONTAB_HITS" ]; then
    printf '%s\n' "$CRONTAB_HITS" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        owner=$(basename "$f")
        echo "${YELLOW}$owner has a crontab ($f) - contents:${RESET}"
        sed 's/^/    /' "$f" 2>/dev/null
    done
else
    echo "No per-user crontabs found."
fi

echo
echo "======================"
echo "Root login surface"
echo "--- Root password status ---"
passwd -S root 2>/dev/null
echo "--- SSH PermitRootLogin (config file) ---"
grep -rniE '^\s*PermitRootLogin' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
if command -v sshd >/dev/null 2>&1; then
    echo "--- SSH PermitRootLogin (effective, after all includes/defaults) ---"
    sshd -T 2>/dev/null | grep -i '^permitrootlogin' || true
fi
echo "--- /etc/securetty (consoles root may log into directly; missing file = no restriction on some PAM configs) ---"
if [ -f /etc/securetty ]; then
    cat /etc/securetty
else
    echo "/etc/securetty not present."
fi

echo
echo "======================"
echo "Administrative group membership (sudo, admin, wheel)"
for group in sudo admin wheel; do
    if getent group "$group" >/dev/null 2>&1; then
        echo "--- $group ---"
        getent group "$group"
    fi
done

echo
echo "======================"
echo "Auditing /etc/sudoers and /etc/sudoers.d for backdoor-style rules"
SUDOERS_FILES=(/etc/sudoers)
if [ -d /etc/sudoers.d ]; then
    while IFS= read -r -d '' f; do
        SUDOERS_FILES+=("$f")
    done < <(find /etc/sudoers.d -maxdepth 1 -type f -print0 2>/dev/null)
fi

echo "--- Passwordless sudo (NOPASSWD) rules ---"
echo "(lets that user run commands as root with no password at all - the single"
echo " most common sudo backdoor pattern; review every hit below)"
SUDOERS_NOPASSWD=$(grep -HnE '^[[:space:]]*[^#[:space:]].*NOPASSWD' "${SUDOERS_FILES[@]}" 2>/dev/null)
if [ -n "$SUDOERS_NOPASSWD" ]; then
    printf '%s\n' "$SUDOERS_NOPASSWD" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "No NOPASSWD rules found."
fi

echo
echo "--- sudoers rules preserving dangerous environment variables ---"
echo "(env_keep'ing LD_PRELOAD/LD_LIBRARY_PATH/BASH_ENV/etc., or disabling env_reset,"
echo " lets a low-priv user hijack a root command through the environment)"
SUDOERS_DANGEROUS_ENV=$(grep -HnE \
    '^[[:space:]]*[^#[:space:]]*Defaults.*(!env_reset|env_keep[^#]*(LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|[^_]ENV|PERL5|PYTHONPATH))' \
    "${SUDOERS_FILES[@]}" 2>/dev/null)
if [ -n "$SUDOERS_DANGEROUS_ENV" ]; then
    printf '%s\n' "$SUDOERS_DANGEROUS_ENV" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "No dangerous env_keep/env_reset overrides found."
fi

echo
echo "--- /etc/sudoers.d files with unsafe ownership or permissions ---"
echo "(sudoers.d is included automatically - a non-root-owned or group/other-writable"
echo " file there is an unreviewed, self-service path to root)"
SUDOERS_BAD_OWNER=$(
    if [ -d /etc/sudoers.d ]; then
        find /etc/sudoers.d -maxdepth 1 -type f -print0 2>/dev/null | while IFS= read -r -d '' f; do
            owner=$(stat -c '%U' "$f" 2>/dev/null)
            perm=$(stat -c '%a' "$f" 2>/dev/null)
            info=$(stat -c '%U:%G %a' "$f" 2>/dev/null)
            if [ "$owner" != "root" ] || [ $(( 8#$perm & 8#022 )) -ne 0 ]; then
                echo "$f: $info"
            fi
        done
    fi
)
if [ -n "$SUDOERS_BAD_OWNER" ]; then
    printf '%s\n' "$SUDOERS_BAD_OWNER" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "All /etc/sudoers.d files are root-owned and not group/other-writable."
fi

if command -v visudo >/dev/null 2>&1; then
    echo
    echo "--- visudo syntax check ---"
    visudo -cf /etc/sudoers || true
fi

echo
echo "======================"
echo "Checking membership in root-equivalent groups (root, shadow, disk, docker, lxd)"
echo "(docker/lxd/disk membership is effectively root - it allows mounting the host"
echo " filesystem or raw disk access from an unprivileged-looking account)"
ROOT_EQUIV_HITS=$(for group in root shadow disk docker lxd; do
    getent group "$group" >/dev/null 2>&1 || continue
    members=$(getent group "$group" | awk -F: '{print $4}')
    [ -n "$members" ] || continue
    echo "$members" | tr ',' '\n' | sed '/^$/d' | while IFS= read -r m; do
        echo "$group:$m"
    done
done)
if [ -n "$ROOT_EQUIV_HITS" ]; then
    printf '%s\n' "$ROOT_EQUIV_HITS" | while IFS=: read -r group member; do
        [ -z "$member" ] && continue
        echo "${RED}CRITICAL: $member is a member of root-equivalent group '$group'${RESET}"
    done
else
    echo "No members found in root-equivalent groups."
fi

echo
echo "======================"
echo "Password aging (human users)"
awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '
    $3 >= min && $3 <= max && $1 != "nobody" {print $1}
' /etc/passwd | while IFS= read -r u; do
    echo "--- $u ---"
    chage -l -- "$u" 2>/dev/null | grep -E '^(Password expires|Maximum number of days between password change|Minimum number of days between password change|Number of days of warning before password expires)'
done

echo
echo "======================"
echo "Account database consistency (pwck / grpck)"
pwck -r 2>&1 | sed 's/^/  /'
grpck -r 2>&1 | sed 's/^/  /'

# ----------------------------------------------------------------------
# Final summary
# ----------------------------------------------------------------------
CRIT_TOTAL=$(( \
    $(count_lines "$UID0_FOUND") + $(count_lines "$DUP_UIDS") + $(count_lines "$DUP_NAMES") + \
    $(count_lines "$EMPTY_PASS") + $(count_lines "$DANGLING_GID") + $(count_lines "$SUSPICIOUS_SHELLS") + \
    $(count_lines "$GROUP_PASSWORDS") + $(count_lines "$TRUST_FILES") + $(count_lines "$ROOT_EQUIV_HITS") + \
    $(count_lines "$SUDOERS_NOPASSWD") + $(count_lines "$SUDOERS_DANGEROUS_ENV") + $(count_lines "$SUDOERS_BAD_OWNER") + \
    $(printf '%s\n' "$HOME_FILE_FINDINGS" | grep -c '^CRITICAL:' || true) \
))
WARN_TOTAL=$(( \
    $(count_lines "$DUP_GIDS") + $(count_lines "$BAD_SYS_SHELLS") + $(count_lines "$BAD_SHELLS") + \
    $(count_lines "$NONLOGIN_IN_SHELLS_FILE") + $(count_lines "$HOME_ISSUES") + $(count_lines "$CRONTAB_HITS") + \
    $(printf '%s\n' "$HOME_FILE_FINDINGS" | grep -c '^REVIEW:' || true) \
))

BAR="=============================================================="
echo
echo "$BAR"
if [ "$CRIT_TOTAL" -eq 0 ] && [ "$WARN_TOTAL" -eq 0 ]; then
    printf '  %sNo account issues found.%s\n' "$YELLOW" "$RESET"
else
    printf '  %s/!\\ %d CRITICAL, %d WARNING finding(s) - review above /!\\%s\n' "$RED" "$CRIT_TOTAL" "$WARN_TOTAL" "$RESET"
fi
echo "$BAR"
echo "Review each section above for details. This script made no changes."
