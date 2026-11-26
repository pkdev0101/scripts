#!/bin/bash
#
# systemd_audit.sh - Read-only audit of systemd units for backdoor persistence.
#
# Looks for the ways real-world implants abuse systemd to survive reboots and
# hide: local/runtime unit files not backed by any installed package, ExecStart*
# commands with shell/reverse-shell/network patterns, unit or drop-in files
# writable by non-root, ".wants"/".requires" symlinks that escape the standard
# unit directories, transient units dropped straight into /run, and security
# tooling (auditd, rsyslog, apparmor, fail2ban) that has been masked/disabled.
# Makes no changes to any unit, file, or service - purely informational.

set -u

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: this script must be run as root (it needs to read all unit files)." >&2
    echo "Re-run with: sudo bash $0" >&2
    exit 1
fi

command -v systemctl >/dev/null 2>&1 || {
    echo "ERROR: systemctl not found - this script requires systemd." >&2
    exit 1
}

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED=$(tput setaf 1; tput bold)
    YELLOW=$(tput setaf 3; tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    YELLOW=""
    RESET=""
fi

count_lines() { [ -z "$1" ] && echo 0 || printf '%s\n' "$1" | grep -c .; }

# Package-manager lookup (best-effort; skipped gracefully if neither exists).
package_for_file() {
    local f="$1"
    if command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -S -- "$f" 2>/dev/null | head -n1 | cut -d: -f1
    elif command -v rpm >/dev/null 2>&1; then
        rpm -qf -- "$f" 2>/dev/null | head -n1
    fi
}

# Standard locations systemd itself reads unit files from. Anything real
# living outside these (e.g. /tmp, /dev/shm, a user's home) is not a place
# systemd is ever supposed to load a unit from.
STANDARD_UNIT_DIRS_RAW=(/etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /run/systemd/system /run/systemd/transient /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late /usr/local/lib/systemd/system)
declare -A STANDARD_UNIT_DIRS_REAL=()
for d in "${STANDARD_UNIT_DIRS_RAW[@]}"; do
    [ -d "$d" ] || continue
    real=$(readlink -f -- "$d" 2>/dev/null || printf '%s' "$d")
    STANDARD_UNIT_DIRS_REAL["$real"]=1
done

in_standard_dir() {
    local dir
    dir=$(dirname -- "$1")
    dir=$(readlink -f -- "$dir" 2>/dev/null || printf '%s' "$dir")
    [ -n "${STANDARD_UNIT_DIRS_REAL[$dir]+set}" ]
}

# Command patterns commonly seen in reverse shells / droppers / listeners
# planted inside a unit's Exec* lines.
SUSPICIOUS_EXEC_RE='(/dev/(tcp|udp)/|\bnc(at)?[[:space:]][^;]*-e|\bsocat\b[^;]*exec|\b(bash|sh|ash)[[:space:]]*-i\b|mkfifo|(curl|wget)[^|;]*\|[[:space:]]*(bash|sh)|base64[[:space:]]+-d|python[0-9.]*[[:space:]]+-c[[:space:]]*.*(socket|pty\.spawn)|perl[[:space:]]+-e[[:space:]]*.*socket|/tmp/|/dev/shm/|/var/tmp/|chmod[[:space:]]+(\+s|[0-7]*[4-7][0-7]{3}))'

echo "======================"
echo "systemd unit audit"
echo "======================"

echo
echo "======================"
echo "COMPLETE SYSTEM SERVICE AND TIMER INVENTORY"

inventory() {
    echo
    echo "--- $1 ---"
    shift
    if ! "$@"; then
        echo "WARNING: inventory command failed; results may be incomplete."
    fi
}

inventory "All installed service files (all enablement states)" systemctl list-unit-files --type=service --no-pager --full
inventory "All loaded services (all runtime states)" systemctl list-units --type=service --all --no-pager --full
inventory "Running services" systemctl list-units --type=service --state=running --no-pager --full
inventory "Failed services" systemctl list-units --type=service --state=failed --no-pager --full
inventory "All installed timer files" systemctl list-unit-files --type=timer --no-pager --full
inventory "All loaded timers" systemctl list-units --type=timer --all --no-pager --full
inventory "Timer schedules and triggered units" systemctl list-timers --all --no-pager --full
inventory "Global user service and timer files" systemctl --global list-unit-files --type=service,timer --no-pager --full

# Include user unit files on disk, including users without a running manager.
echo
echo "--- Per-user service and timer files (on disk) ---"
while IFS=: read -r account _ uid gid gecos home shell; do
    [[ -d "$home" ]] || continue
    for dir in "$home/.config/systemd/user" "$home/.local/share/systemd/user" "/run/user/$uid/systemd/user"; do
        [[ -d "$dir" ]] || continue
        echo "User: $account | $dir"
        find "$dir" \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.conf' \) -printf '%p -> %l\n' 2>/dev/null
    done
done < /etc/passwd

# ----------------------------------------------------------------------
# 1. Local/runtime unit files with no owning package
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking /etc/systemd/system and /run/systemd/system for unit files with no owning package"
echo "(a local unit is not inherently bad - admins add their own services - but one"
echo " you don't recognize and that no package installed is worth a second look)"
UNPACKAGED_UNITS=$(
    for d in /etc/systemd/system /run/systemd/system; do
        [ -d "$d" ] || continue
        find "$d" -maxdepth 1 -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' -o -name '*.path' \) 2>/dev/null
    done | while IFS= read -r f; do
        [ -z "$f" ] && continue
        pkg=$(package_for_file "$f")
        [ -z "$pkg" ] && echo "$f"
    done
)
if [ -n "$UNPACKAGED_UNITS" ]; then
    printf '%s\n' "$UNPACKAGED_UNITS" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        echo "${YELLOW}$f is not owned by any installed package - review it${RESET}"
    done
else
    echo "No unpackaged unit files found (or no package manager available to check)."
fi

# ----------------------------------------------------------------------
# 2. Suspicious Exec* command lines across every unit and drop-in override
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking Exec* lines in all unit files and drop-in overrides for shell/reverse-shell patterns"
ALL_UNIT_AND_DROPIN_FILES=$(
    for d in "${!STANDARD_UNIT_DIRS_REAL[@]}"; do
        find "$d" -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' -o -name '*.path' -o -name '*.conf' \) 2>/dev/null
    done | sort -u
)
SUSPICIOUS_EXEC=$(
    printf '%s\n' "$ALL_UNIT_AND_DROPIN_FILES" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        grep -HnE '^[[:space:]]*Exec(Start|StartPre|StartPost|Stop|Reload)[[:space:]]*=' "$f" 2>/dev/null
    done | grep -E "$SUSPICIOUS_EXEC_RE"
)
if [ -n "$SUSPICIOUS_EXEC" ]; then
    printf '%s\n' "$SUSPICIOUS_EXEC" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "No suspicious patterns found in Exec* lines."
fi

# ----------------------------------------------------------------------
# 3. Drop-in overrides that redefine ExecStart (silent hijack of a trusted unit)
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking for drop-in overrides (*.d/*.conf) that redefine ExecStart"
echo "(this is 'systemctl edit' territory - it lets someone replace a trusted"
echo " package's command without ever touching the original unit file, so a"
echo " package-integrity check on the unit alone would miss it)"
EXECSTART_OVERRIDES=$(
    for d in "${!STANDARD_UNIT_DIRS_REAL[@]}"; do
        find "$d" -mindepth 2 -type f -path '*.d/*.conf' 2>/dev/null
    done | while IFS= read -r f; do
        [ -z "$f" ] && continue
        grep -HnE '^[[:space:]]*ExecStart[[:space:]]*=' "$f" 2>/dev/null
    done
)
if [ -n "$EXECSTART_OVERRIDES" ]; then
    printf '%s\n' "$EXECSTART_OVERRIDES" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "No drop-in overrides redefine ExecStart."
fi

# ----------------------------------------------------------------------
# 4. Unit/override files writable by non-root (self-service path to root)
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking unit and drop-in files for unsafe ownership or permissions"
echo "(a unit that isn't root-owned, or is group/other-writable, can be edited by"
echo " an unprivileged user and will run as root on the next start/boot/reload)"
WRITABLE_UNITS=$(
    printf '%s\n' "$ALL_UNIT_AND_DROPIN_FILES" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        owner=$(stat -c '%U' "$f" 2>/dev/null)
        perm=$(stat -c '%a' "$f" 2>/dev/null)
        info=$(stat -c '%U:%G %a' "$f" 2>/dev/null)
        [ -z "$perm" ] && continue
        if [ "$owner" != "root" ] || [ $(( 8#$perm & 8#022 )) -ne 0 ]; then
            echo "$f: $info"
        fi
    done
)
if [ -n "$WRITABLE_UNITS" ]; then
    printf '%s\n' "$WRITABLE_UNITS" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "All unit and drop-in files are root-owned and not group/other-writable."
fi

# ----------------------------------------------------------------------
# 5. Enabled-unit symlinks (.wants/.requires) that escape standard directories
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking .wants/.requires symlinks for targets outside standard systemd directories"
echo "(enabling a unit is just a symlink - pointing that symlink at /tmp, /dev/shm,"
echo " or a home directory lets a unit auto-start at boot from a location no"
echo " integrity check ever looks at)"
ESCAPING_SYMLINKS=$(
    for d in /etc/systemd/system /run/systemd/system; do
        [ -d "$d" ] || continue
        find "$d" -mindepth 2 -maxdepth 2 -type l \( -path '*.wants/*' -o -path '*.requires/*' \) 2>/dev/null
    done | while IFS= read -r link; do
        [ -z "$link" ] && continue
        target=$(readlink -f -- "$link" 2>/dev/null)
        [ -z "$target" ] && { echo "$link -> (dangling symlink)"; continue; }
        in_standard_dir "$target" || echo "$link -> $target"
    done
)
if [ -n "$ESCAPING_SYMLINKS" ]; then
    printf '%s\n' "$ESCAPING_SYMLINKS" | while IFS= read -r line; do
        [ -z "$line" ] && continue
        echo "${RED}CRITICAL: $line${RESET}"
    done
else
    echo "No enabled-unit symlinks point outside standard systemd directories."
fi

# ----------------------------------------------------------------------
# 6. Transient units dropped directly into /run/systemd/system
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking for unit files placed directly in /run/systemd/system (memory-only, gone on reboot)"
echo "(a unit that lives only in /run and never touches disk survives daemon-reload/restart"
echo " but disappears on reboot, leaving no trace on a static disk review - review each one)"
RUNTIME_UNITS=$(find /run/systemd/system -maxdepth 1 -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' -o -name '*.path' \) 2>/dev/null)
if [ -n "$RUNTIME_UNITS" ]; then
    printf '%s\n' "$RUNTIME_UNITS" | while IFS= read -r f; do
        [ -z "$f" ] && continue
        echo "${YELLOW}$f exists only in /run - will not survive a reboot, review now${RESET}"
    done
else
    echo "No unit files found directly under /run/systemd/system."
fi

# ----------------------------------------------------------------------
# 7. Security-relevant services that are masked or disabled
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Checking security-relevant services for masked/disabled state"
echo "(disabling logging/auditing/firewalling is a common way to blind defenders"
echo " to whatever else was planted - only flags services that are installed)"
SECURITY_SERVICES=(auditd rsyslog systemd-journald apparmor ufw firewalld fail2ban)
MASKED_SECURITY_SVCS=$(
    for svc in "${SECURITY_SERVICES[@]}"; do
        state=$(systemctl is-enabled "$svc" 2>/dev/null)
        [ -z "$state" ] && continue
        case "$state" in
            masked|disabled) echo "$svc: $state" ;;
        esac
    done
)
if [ -n "$MASKED_SECURITY_SVCS" ]; then
    printf '%s\n' "$MASKED_SECURITY_SVCS" | while IFS=: read -r svc state; do
        [ -z "$svc" ] && continue
        echo "${YELLOW}$svc is $state - confirm this was intentional${RESET}"
    done
else
    echo "No installed security-relevant services are masked or disabled."
fi

# ----------------------------------------------------------------------
# 8. Timers - the systemd equivalent of a cron backdoor
# ----------------------------------------------------------------------
echo
echo "======================"
echo "Listing active timers and the unit each one triggers (review for anything unexpected)"
systemctl list-timers --all --no-legend --no-pager 2>/dev/null

# ----------------------------------------------------------------------
# Final summary
# ----------------------------------------------------------------------
CRIT_TOTAL=$(( \
    $(count_lines "$SUSPICIOUS_EXEC") + $(count_lines "$EXECSTART_OVERRIDES") + \
    $(count_lines "$WRITABLE_UNITS") + $(count_lines "$ESCAPING_SYMLINKS") \
))
WARN_TOTAL=$(( \
    $(count_lines "$UNPACKAGED_UNITS") + $(count_lines "$RUNTIME_UNITS") + \
    $(count_lines "$MASKED_SECURITY_SVCS") \
))

BAR="=============================================================="
echo
echo "$BAR"
if [ "$CRIT_TOTAL" -eq 0 ] && [ "$WARN_TOTAL" -eq 0 ]; then
    printf '  %sNo indicators found by these checks (not proof of a clean system).%s\n' "$YELLOW" "$RESET"
else
    printf '  %s/!\\ %d CRITICAL, %d WARNING finding(s) - review above /!\\%s\n' "$RED" "$CRIT_TOTAL" "$WARN_TOTAL" "$RESET"
fi
echo "$BAR"
echo "Review each section above for details. Findings are indicators, not proof of compromise."
echo "User unit inventory is on-disk only; per-user runtime managers and custom unit paths may not be covered."
echo "This script made no changes."
