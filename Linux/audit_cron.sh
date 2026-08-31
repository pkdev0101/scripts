#!/usr/bin/env bash
set -u

# Read-only cron audit for Ubuntu / Linux Mint / Debian.
#
# Audits:
#   /etc/crontab
#   /etc/cron.d/*
#
# It does NOT delete or modify anything.
#
# Findings are categorized as:
#   CRITICAL  - high-risk permissions/ownership or suspicious execution paths
#   REVIEW    - package-unowned/custom/modified cron material that should be checked
#   INFO      - normal inventory information
#
# Important:
# "Not owned by a Debian package" does NOT automatically mean malicious.
# Administrators and applications can legitimately create cron jobs.
# Compare findings with the README and expected installed software.

set -o pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "ERROR: run as root so package ownership and all cron files can be read."
    echo "  sudo bash $0"
    exit 1
fi

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED="$(tput setaf 1; tput bold)"
    YELLOW="$(tput setaf 3; tput bold)"
    CYAN="$(tput setaf 6; tput bold)"
    RESET="$(tput sgr0)"
else
    RED=""
    YELLOW=""
    CYAN=""
    RESET=""
fi

CRITICAL_FINDINGS=""
REVIEW_FINDINGS=""

add_critical() {
    CRITICAL_FINDINGS+="${1}"$'\n'
    printf '%sCRITICAL: %s%s\n' "$RED" "$1" "$RESET"
}

add_review() {
    REVIEW_FINDINGS+="${1}"$'\n'
    printf '%sREVIEW: %s%s\n' "$YELLOW" "$1" "$RESET"
}

echo "============================================================"
echo "                  CRON SECURITY AUDIT"
echo "============================================================"
echo "Targets:"
echo "  /etc/crontab"
echo "  /etc/cron.d/*"
echo

# ------------------------------------------------------------
# Helpers
# ------------------------------------------------------------

package_owner() {
    local f="$1"
    dpkg-query -S "$f" 2>/dev/null | head -n1 || true
}

file_info() {
    local f="$1"
    stat -c '%U:%G mode=%a size=%s mtime=%y' "$f" 2>/dev/null || true
}

is_writable_by_group_or_other() {
    local mode
    mode="$(stat -c '%a' "$1" 2>/dev/null || echo 0)"
    (( (8#$mode & 8#022) != 0 ))
}

check_file_security() {
    local f="$1"
    local owner group mode pkg

    [[ -f "$f" ]] || return 0

    owner="$(stat -c '%U' "$f" 2>/dev/null || echo UNKNOWN)"
    group="$(stat -c '%G' "$f" 2>/dev/null || echo UNKNOWN)"
    mode="$(stat -c '%a' "$f" 2>/dev/null || echo 000)"
    pkg="$(package_owner "$f")"

    echo
    echo "------------------------------------------------------------"
    echo "FILE: $f"
    echo "Metadata: $(file_info "$f")"

    if [[ -n "$pkg" ]]; then
        echo "Package owner: $pkg"
    else
        echo "Package owner: none found"
        add_review "$f is not owned by an installed Debian package (custom/admin-created or unauthorized)"
    fi

    if [[ "$owner" != "root" ]]; then
        add_critical "$f is owned by $owner:$group instead of root"
    fi

    if is_writable_by_group_or_other "$f"; then
        add_critical "$f is group/other-writable (mode $mode)"
    fi

    # Cron normally ignores some badly-owned files, but they still deserve review.
    if (( 8#$mode & 8#111 )); then
        add_review "$f itself is executable (mode $mode); cron config files normally do not need execute bits"
    fi

    # If debsums is installed, report package-config modifications.
    if command -v debsums >/dev/null 2>&1 && [[ -n "$pkg" ]]; then
        pkgname="${pkg%%:*}"
        if debsums -e "$pkgname" 2>/dev/null | grep -Fxq "$f"; then
            :
        else
            # debsums -e output semantics vary; use -s as a second check.
            if debsums -s "$pkgname" 2>/dev/null | grep -Fq "$f"; then
                add_review "$f differs from the installed package baseline according to debsums"
            fi
        fi
    fi
}

audit_command_line() {
    local source="$1"
    local lineno="$2"
    local line="$3"

    # Skip comments and blanks.
    [[ "$line" =~ ^[[:space:]]*$ ]] && return
    [[ "$line" =~ ^[[:space:]]*# ]] && return

    # Environment assignments such as SHELL=, PATH=, MAILTO= are normal.
    if [[ "$line" =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*= ]]; then
        # PATH manipulation deserves review if it includes risky writable locations.
        if [[ "$line" =~ ^[[:space:]]*PATH= ]] &&
           grep -Eq '(^|:)(\.|/tmp|/var/tmp|/dev/shm|/home/[^:]*)(:|$)' <<< "${line#*=}"; then
            add_critical "$source:$lineno has a cron PATH containing a risky writable/user location: $line"
        fi
        return
    fi

    # High-risk execution locations.
    if grep -Eq '(^|[[:space:]])(/tmp/|/var/tmp/|/dev/shm/|/home/[^[:space:]]+/|/root/)' <<< "$line"; then
        add_critical "$source:$lineno executes/references a script or command from a user/tmp location: $line"
    fi

    # Network/download/remote shell style commands are worth immediate review.
    if grep -Eqi '(^|[[:space:];|&])(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|ftp)[[:space:]]' <<< "$line"; then
        add_review "$source:$lineno contains a network/download/remote-access command: $line"
    fi

    # Interpreters with inline commands or unusual shell execution.
    if grep -Eqi '(^|[[:space:];|&])(bash|sh|dash|zsh|python3?|perl|ruby|php)[[:space:]]+(-c|-e)[[:space:]]' <<< "$line"; then
        add_review "$source:$lineno launches an interpreter with inline code: $line"
    fi

    # Base64/decode/obfuscation patterns.
    if grep -Eqi '(base64[[:space:]]+(-d|--decode)|xxd[[:space:]]+-r|openssl[[:space:]]+enc|eval[[:space:]])' <<< "$line"; then
        add_review "$source:$lineno contains decoding/eval behavior: $line"
    fi

    # Redirection into system paths can be persistence/config modification.
    if grep -Eq '(^|[[:space:]])(>|>>)[[:space:]]*/(etc|usr|bin|sbin|lib|boot)/' <<< "$line"; then
        add_review "$source:$lineno writes into a system path: $line"
    fi

    # @reboot entries are persistence-sensitive.
    if [[ "$line" =~ ^[[:space:]]*@reboot ]]; then
        add_review "$source:$lineno uses @reboot persistence: $line"
    fi

    # Very frequent jobs deserve review.
    if grep -Eq '^[[:space:]]*\*[[:space:]]+\*[[:space:]]+\*[[:space:]]+\*[[:space:]]+\*' <<< "$line"; then
        add_review "$source:$lineno runs every minute: $line"
    fi
}

audit_file_contents() {
    local f="$1"
    [[ -r "$f" ]] || return 0

    echo
    echo "Active entries in $f:"
    nl -ba "$f" | while IFS=$'\t' read -r num line; do
        if [[ -n "${line//[[:space:]]/}" ]] && [[ ! "$line" =~ ^[[:space:]]*# ]]; then
            printf '  %s: %s\n' "$num" "$line"
        fi
    done

    while IFS= read -r numbered; do
        lineno="${numbered%%:*}"
        line="${numbered#*:}"
        audit_command_line "$f" "$lineno" "$line"
    done < <(awk '{print NR ":" $0}' "$f")
}

# ------------------------------------------------------------
# /etc/crontab
# ------------------------------------------------------------

echo
echo "============================================================"
echo "                     /etc/crontab"
echo "============================================================"

if [[ -f /etc/crontab ]]; then
    check_file_security /etc/crontab
    audit_file_contents /etc/crontab
else
    add_review "/etc/crontab does not exist"
fi

# ------------------------------------------------------------
# /etc/cron.d
# ------------------------------------------------------------

echo
echo "============================================================"
echo "                     /etc/cron.d"
echo "============================================================"

if [[ -d /etc/cron.d ]]; then
    dir_owner="$(stat -c '%U:%G' /etc/cron.d 2>/dev/null || true)"
    dir_mode="$(stat -c '%a' /etc/cron.d 2>/dev/null || true)"

    echo "/etc/cron.d metadata: $dir_owner mode=$dir_mode"

    if [[ "${dir_owner%%:*}" != "root" ]]; then
        add_critical "/etc/cron.d is not owned by root ($dir_owner)"
    fi

    if [[ -n "$dir_mode" ]] && (( 8#$dir_mode & 8#022 )); then
        add_critical "/etc/cron.d is group/other-writable (mode $dir_mode)"
    fi

    mapfile -d '' CRON_D_FILES < <(
        find /etc/cron.d -maxdepth 1 -type f -print0 2>/dev/null
    )

    if (( ${#CRON_D_FILES[@]} == 0 )); then
        echo "No files found in /etc/cron.d."
    else
        for f in "${CRON_D_FILES[@]}"; do
            check_file_security "$f"
            audit_file_contents "$f"
        done
    fi

    echo
    echo "Non-regular entries in /etc/cron.d:"
    FOUND_NONREGULAR=0
    while IFS= read -r -d '' entry; do
        FOUND_NONREGULAR=1
        info="$(stat -c '%F %U:%G %a %n' "$entry" 2>/dev/null || true)"
        add_review "non-regular entry in /etc/cron.d: $info"
    done < <(
        find /etc/cron.d -mindepth 1 -maxdepth 1 ! -type f -print0 2>/dev/null
    )

    if (( FOUND_NONREGULAR == 0 )); then
        echo "  none"
    fi
else
    add_review "/etc/cron.d does not exist"
fi

# ------------------------------------------------------------
# Package ownership inventory
# ------------------------------------------------------------

echo
echo "============================================================"
echo "             PACKAGE-OWNERSHIP / DEFAULT TRIAGE"
echo "============================================================"
echo
echo "Package-owned cron files are generally easier to explain."
echo "Package-unowned files are marked REVIEW, not automatically malicious."
echo

for f in /etc/crontab /etc/cron.d/*; do
    [[ -e "$f" ]] || continue
    [[ -f "$f" ]] || continue

    pkg="$(package_owner "$f")"
    if [[ -n "$pkg" ]]; then
        printf 'PACKAGE-OWNED   %-45s %s\n' "$f" "$pkg"
    else
        printf '%sCUSTOM/REVIEW  %-45s no package owner%s\n' "$YELLOW" "$f" "$RESET"
    fi
done

# ------------------------------------------------------------
# Final summary
# ------------------------------------------------------------

count_nonempty() {
    [[ -n "${1//$'\n'/}" ]] || {
        echo 0
        return
    }
    printf '%s' "$1" | sed '/^[[:space:]]*$/d' | wc -l
}

CRIT_COUNT="$(count_nonempty "$CRITICAL_FINDINGS")"
REVIEW_COUNT="$(count_nonempty "$REVIEW_FINDINGS")"

echo
echo "============================================================"
echo "                       FINAL SUMMARY"
echo "============================================================"
echo "Critical findings: $CRIT_COUNT"
echo "Review findings:   $REVIEW_COUNT"
echo

if (( CRIT_COUNT > 0 )); then
    echo "${RED}CRITICAL findings:${RESET}"
    printf '%s' "$CRITICAL_FINDINGS" | sed '/^$/d; s/^/  - /'
    echo
fi

if (( REVIEW_COUNT > 0 )); then
    echo "${YELLOW}REVIEW findings:${RESET}"
    printf '%s' "$REVIEW_FINDINGS" | sed '/^$/d; s/^/  - /'
    echo
fi

if (( CRIT_COUNT == 0 && REVIEW_COUNT == 0 )); then
    echo "${CYAN}No unusual cron findings from these checks.${RESET}"
fi

echo
echo "Useful follow-up commands:"
echo "  stat /etc/cron.d/FILE"
echo "  cat /etc/cron.d/FILE"
echo "  dpkg -S /etc/cron.d/FILE"
echo "  dpkg-query -W -f='\${Package} \${Version}\\n' PACKAGE"
echo "  debsums -s PACKAGE"
echo
echo "Do not remove a cron job merely because it is package-unowned."
echo "Compare it with the README, installed software, and what the command actually does."
echo
echo "This audit made NO changes."
