#!/usr/bin/env bash
#
# Linux File Capability Audit + Cleanup
#
# Scans all file capabilities, displays them, keeps only exact entries in the
# allowlist below, and removes capabilities from every other finding.
#
# WARNING: There is no universal capability baseline for every Linux Mint
# system. Review/adjust CAPABILITY_ALLOWLIST for the competition image.

set -Eeuo pipefail
IFS=$'\n\t'
umask 077

if [[ $EUID -ne 0 ]]; then
    echo "Run with sudo: sudo ./$(basename "$0")"
    exit 1
fi

command -v getcap >/dev/null 2>&1 || {
    echo "ERROR: getcap is missing. Install/restore the libcap2-bin package."
    exit 1
}
command -v setcap >/dev/null 2>&1 || {
    echo "ERROR: setcap is missing. Install/restore the libcap2-bin package."
    exit 1
}

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/capability-audit-$TIMESTAMP"
install -d -m 700 "$BACKUP_DIR"

# Exact capability entries considered expected by this script.
# Add scenario-required entries here before running if necessary.
CAPABILITY_ALLOWLIST=(
    "/usr/bin/ping cap_net_raw=ep"
    "/usr/bin/mtr-packet cap_net_raw=ep"
    "/usr/lib/x86_64-linux-gnu/utempter/utempter cap_dac_override=ep"
)

declare -A ALLOWED=()
for entry in "${CAPABILITY_ALLOWLIST[@]}"; do
    ALLOWED["$entry"]=1
done

echo "========================================"
echo "Linux File Capability Audit"
echo "========================================"
echo
echo "Allowlisted/default entries:"
printf '  %s\n' "${CAPABILITY_ALLOWLIST[@]}"
echo
echo "Scanning filesystem..."

mapfile -t FINDINGS < <(getcap -r / 2>/dev/null || true)

printf '%s\n' "${FINDINGS[@]}" > "$BACKUP_DIR/capabilities-before.txt"

echo
echo "========================================"
echo "Capabilities found"
echo "========================================"

if ((${#FINDINGS[@]} == 0)); then
    echo "None."
    echo "PASS: no file capabilities found."
    exit 0
fi

printf '  %s\n' "${FINDINGS[@]}"

echo
echo "========================================"
echo "cap_setuid / cap_setgid findings"
echo "========================================"

if ! printf '%s\n' "${FINDINGS[@]}" | grep -E 'cap_set(uid|gid)'; then
    echo "None."
fi

echo
echo "========================================"
echo "Classification + automatic cleanup"
echo "========================================"

kept=0
removed=0
failed=0

for entry in "${FINDINGS[@]}"; do
    [[ -n "$entry" ]] || continue

    file="${entry%% *}"

    if [[ -n "${ALLOWED[$entry]+x}" ]]; then
        echo "EXPECTED:   $entry"
        ((++kept))
        continue
    fi

    echo "UNEXPECTED: $entry"

    # Remove all capabilities from this unexpected file.
    if setcap -r -- "$file"; then
        echo "REMOVED:    $file"
        ((++removed))
    else
        echo "FAILED:     $file"
        ((++failed))
    fi
done

mapfile -t AFTER < <(getcap -r / 2>/dev/null || true)
printf '%s\n' "${AFTER[@]}" > "$BACKUP_DIR/capabilities-after.txt"

echo
echo "========================================"
echo "Final capabilities"
echo "========================================"

if ((${#AFTER[@]} == 0)); then
    echo "None."
else
    printf '  %s\n' "${AFTER[@]}"
fi

echo
echo "Summary:"
echo "  Kept allowlisted: $kept"
echo "  Unexpected removed: $removed"
echo "  Failed removals: $failed"
echo "  Backup/report directory: $BACKUP_DIR"

echo
echo "Remaining cap_setuid / cap_setgid:"
if ! printf '%s\n' "${AFTER[@]}" | grep -E 'cap_set(uid|gid)'; then
    echo "PASS: none remain."
fi

if ((failed > 0)); then
    echo
    echo "WARNING: one or more unexpected capabilities could not be removed."
    exit 1
fi

echo
echo "DONE."
