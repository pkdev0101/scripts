stemd_hardening.sh


#!/usr/bin/env bash
# Secure systemd configuration for Ubuntu 24.04 / systemd
#
# Uses drop-in files under /etc/systemd/*.conf.d instead of overwriting
# distribution-provided configuration files.
#
# Hardens:
#   - systemd-journald
#   - systemd-resolved
#   - systemd-logind
#   - systemd-coredump
#   - systemd manager defaults
#
# Run:
#   sudo bash systemd_hardening.sh
#
# NOTE:
#   KillUserProcesses=yes terminates processes that belong to a user's login
#   session when that session ends. If the machine intentionally relies on
#   detached user processes (for example tmux/screen without lingering),
#   review that setting before using this script.

set -Eeuo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "ERROR: Run as root: sudo bash $0" >&2
    exit 1
fi

timestamp="$(date +'%Y%m%d-%H%M%S')"
backup_dir="/var/backups/systemd-hardening-$timestamp"
mkdir -p "$backup_dir"

echo "Backup directory: $backup_dir"

backup_path() {
    local path="$1"
    if [[ -e "$path" ]]; then
        cp -a --parents "$path" "$backup_dir/"
    fi
}

write_dropin() {
    local directory="$1"
    local filename="$2"
    local content="$3"

    mkdir -p "$directory"
    chmod 755 "$directory"

    local path="$directory/$filename"
    backup_path "$path"

    printf '%s\n' "$content" > "$path"
    chown root:root "$path"
    chmod 644 "$path"

    echo "Wrote: $path"
}

###############################################################################
# 1. systemd-journald
###############################################################################
# Keep useful security/audit logs instead of allowing extremely small limits.
# Persistent storage survives reboots. Compression reduces disk usage.
# Seal=yes enables Forward Secure Sealing when sealing keys are available.

journald_conf='[Journal]
Storage=persistent
Compress=yes
Seal=yes
SystemMaxUse=200M
RuntimeMaxUse=50M
SystemMaxFileSize=25M
RuntimeMaxFileSize=10M
MaxRetentionSec=1month
ForwardToSyslog=no
ForwardToKMsg=no
ForwardToConsole=no
ForwardToWall=yes'

write_dropin \
    "/etc/systemd/journald.conf.d" \
    "60-security-hardening.conf" \
    "$journald_conf"

# Ensure the persistent journal directory exists with expected ownership/mode.
mkdir -p /var/log/journal
chown root:systemd-journal /var/log/journal 2>/dev/null || chown root:root /var/log/journal
chmod 2755 /var/log/journal

###############################################################################
# 2. systemd-resolved
###############################################################################
# Disable local multicast name-resolution protocols that are usually
# unnecessary on a managed server and can expose local name-resolution traffic.
#
# DNSSEC=allow-downgrade requests DNSSEC validation when the network supports
# it, while avoiding a total DNS outage on networks that do not.

resolved_conf='[Resolve]
LLMNR=no
MulticastDNS=no
DNSSEC=allow-downgrade
DNSStubListener=yes
ReadEtcHosts=yes'

write_dropin \
    "/etc/systemd/resolved.conf.d" \
    "60-security-hardening.conf" \
    "$resolved_conf"

###############################################################################
# 3. systemd-logind
###############################################################################
# Kill processes associated with a login session after that user logs out.
# Root is excluded so system administration is not unexpectedly disrupted.

logind_conf='[Login]
KillUserProcesses=yes
KillExcludeUsers=root
RemoveIPC=yes'

write_dropin \
    "/etc/systemd/logind.conf.d" \
    "60-security-hardening.conf" \
    "$logind_conf"

###############################################################################
# 4. systemd-coredump
###############################################################################
# Core dumps can contain credentials, keys, tokens, and other process memory.
# Disable storage and processing of core dumps on this hardened image.

coredump_conf='[Coredump]
Storage=none
ProcessSizeMax=0'

write_dropin \
    "/etc/systemd/coredump.conf.d" \
    "60-security-hardening.conf" \
    "$coredump_conf"

###############################################################################
# 5. systemd manager defaults
###############################################################################
# Prevent services from creating core dumps by default.
# Use conservative timeouts rather than changing service-specific behavior.

system_conf='[Manager]
DefaultLimitCORE=0
DefaultTimeoutStopSec=90s'

write_dropin \
    "/etc/systemd/system.conf.d" \
    "60-security-hardening.conf" \
    "$system_conf"

###############################################################################
# Validate configuration files where systemd provides verification commands
###############################################################################

echo
echo "Reloading systemd manager configuration..."
systemctl daemon-reload

# Restart/reload the affected daemons. journald is restarted last so its own
# restart messages are captured in the new journal.
if systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
    systemctl restart systemd-resolved.service
fi

if systemctl list-unit-files systemd-logind.service >/dev/null 2>&1; then
    # Restarting logind can affect active sessions on some systems, so reload
    # first and only restart if reload is unsupported.
    systemctl reload systemd-logind.service 2>/dev/null || \
        systemctl restart systemd-logind.service
fi

systemctl restart systemd-journald.service

###############################################################################
# Verification
###############################################################################

echo
echo "============================================================"
echo "SYSTEMD HARDENING VERIFICATION"
echo "============================================================"

echo
echo "[journald]"
systemd-analyze cat-config systemd/journald.conf 2>/dev/null | \
    grep -E '^(Storage|Compress|Seal|SystemMaxUse|RuntimeMaxUse|SystemMaxFileSize|RuntimeMaxFileSize|MaxRetentionSec|ForwardToSyslog|ForwardToKMsg|ForwardToConsole|ForwardToWall)=' \
    || true

echo
echo "[resolved]"
systemd-analyze cat-config systemd/resolved.conf 2>/dev/null | \
    grep -E '^(LLMNR|MulticastDNS|DNSSEC|DNSStubListener|ReadEtcHosts)=' \
    || true

echo
echo "[logind]"
systemd-analyze cat-config systemd/logind.conf 2>/dev/null | \
    grep -E '^(KillUserProcesses|KillExcludeUsers|RemoveIPC)=' \
    || true

echo
echo "[coredump]"
systemd-analyze cat-config systemd/coredump.conf 2>/dev/null | \
    grep -E '^(Storage|ProcessSizeMax)=' \
    || true

echo
echo "[system manager]"
systemd-analyze cat-config systemd/system.conf 2>/dev/null | \
    grep -E '^(DefaultLimitCORE|DefaultTimeoutStopSec)=' \
    || true

echo
echo "[service status]"
systemctl --no-pager --full is-active systemd-journald.service || true
systemctl --no-pager --full is-active systemd-resolved.service 2>/dev/null || true
systemctl --no-pager --full is-active systemd-logind.service 2>/dev/null || true

echo
echo "[journal disk usage]"
journalctl --disk-usage 2>/dev/null || true

echo
echo "Done."
echo "Backups: $backup_dir"
echo
echo "Important:"
echo "- LLMNR and mDNS are disabled."
echo "- Journald uses persistent, compressed logs with sane size limits."
echo "- User-session processes are killed on logout, except root."
echo "- Core dump storage is disabled."
echo "- Reboot once after applying this on a competition image, then verify networking and login behavior."
