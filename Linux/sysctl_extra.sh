#!/bin/bash
set -euo pipefail

sysctl_path="/etc/sysctl.conf"

# Detect distro and kernel version for compatibility checks
KERNEL_VERSION=$(uname -r | cut -d. -f1-2)
KERNEL_MAJOR=$(echo "$KERNEL_VERSION" | cut -d. -f1)
KERNEL_MINOR=$(echo "$KERNEL_VERSION" | cut -d. -f2)

# Function to compare kernel versions (returns 0 if current >= target)
kernel_ge() {
    local target_major=$1 target_minor=$2
    if [[ $KERNEL_MAJOR -gt $target_major ]]; then return 0; fi
    if [[ $KERNEL_MAJOR -eq $target_major ]] && [[ $KERNEL_MINOR -ge $target_minor ]]; then return 0; fi
    return 1
}

# Detect distro
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    DISTRO="${ID:-unknown}"
    DISTRO_VERSION="${VERSION_ID:-unknown}"
else
    DISTRO="unknown"
    DISTRO_VERSION="unknown"
fi

echo "=== System Info ==="
echo "Distro: $DISTRO $DISTRO_VERSION"
echo "Kernel: $(uname -r)"
echo "Architecture: $(uname -m)"
echo "====================="

declare -a sysctrl_locations=(
    "/etc/sysctl.d/*.conf" 
    "/run/sysctl.d/*.conf" 
    "/usr/local/lib/sysctl.d/*.conf" 
    "/usr/lib/sysctl.d/*.conf" 
    "/lib/sysctl.d/*.conf" 
    "/etc/sysctl.conf"
    )

for i in "${sysctrl_locations[@]}"
do
   sudo cat $i
   echo "Confirm no bad settings in $i above"
   echo "==========================="
done

if ! [[ -f "$sysctl_path" ]]; then
    echo "$sysctl_path not found - it will be created"
    sudo touch "$sysctl_path"
else
    echo "$sysctl_path found, continuing"
fi

echo "Removing obsolete/invalid entries left over from earlier runs of this script"
sudo sed -i -E \
    -e '/^[[:space:]]*net\.ipv6\.conf\.eth0\.use_tempaddr[[:space:]]*=/d' \
    -e '/^[[:space:]]*net\.ipv6\.conf\.wlan0\.use_tempaddr[[:space:]]*=/d' \
    "$sysctl_path"

set_sysctl() {
    local key="$1"
    local value="$2"
    local optional="${3:-false}"

    # Check if parameter exists by attempting to read it
    if ! sudo sysctl "$key" >/dev/null 2>&1; then
        if [[ "$optional" == "true" ]]; then
            echo "[SKIP] Parameter '$key' not available in this kernel (optional)"
            return 0
        else
            echo "[WARN] Parameter '$key' not available - attempting to set anyway"
        fi
    fi

    sudo sed -i -E "/^[[:space:]]*${key//./\\.}[[:space:]]*=/d" "$sysctl_path"
    echo "$key = $value" | sudo tee -a "$sysctl_path" > /dev/null
}

set_sysctl "net.ipv4.ip_forward" "0"
set_sysctl "net.ipv4.conf.all.rp_filter" "1"
set_sysctl "net.ipv4.conf.default.rp_filter" "1"
set_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "1"
set_sysctl "net.ipv4.conf.all.accept_source_route" "0"
set_sysctl "net.ipv6.conf.all.accept_source_route" "0"
set_sysctl "net.ipv4.conf.default.accept_source_route" "0"
set_sysctl "net.ipv6.conf.default.accept_source_route" "0"
set_sysctl "net.ipv4.conf.all.send_redirects" "0"
set_sysctl "net.ipv4.conf.default.send_redirects" "0"
set_sysctl "net.ipv4.tcp_syncookies" "1"
set_sysctl "net.ipv4.tcp_max_syn_backlog" "2048"
set_sysctl "net.ipv4.tcp_synack_retries" "2"
set_sysctl "net.ipv4.tcp_syn_retries" "5"
set_sysctl "net.ipv4.conf.all.log_martians" "1"
set_sysctl "net.ipv4.icmp_ignore_bogus_error_responses" "1"
set_sysctl "net.ipv4.conf.all.accept_redirects" "0"
set_sysctl "net.ipv6.conf.all.accept_redirects" "0"
set_sysctl "net.ipv4.conf.default.accept_redirects" "0"
set_sysctl "net.ipv6.conf.default.accept_redirects" "0"
set_sysctl "net.ipv4.icmp_echo_ignore_all" "1"
set_sysctl "net.ipv4.conf.all.secure_redirects" "0"
set_sysctl "net.ipv4.conf.default.secure_redirects" "0"
set_sysctl "kernel.exec-shield" "1"
set_sysctl "kernel.randomize_va_space" "2"

# IPv6 hardening: disable IPv6 completely (not recommended for Mint, use ra acceptance restrictions instead)
# Uncomment below ONLY if IPv6 is not needed on this system
set_sysctl "net.ipv6.conf.all.disable_ipv6" "1"
set_sysctl "net.ipv6.conf.default.disable_ipv6" "1"
set_sysctl "net.ipv6.conf.lo.disable_ipv6" "1"
# For Linux Mint, restrict IPv6 RA (Router Advertisements) instead of full disablement:
set_sysctl "net.ipv4.conf.default.log_martians" "1"
set_sysctl "net.ipv4.conf.lo.disable_xfrm" "0"
set_sysctl "net.ipv6.conf.all.accept_ra_rtr_pref" "0"
set_sysctl "net.ipv6.conf.default.accept_ra_rtr_pref" "0"
set_sysctl "net.ipv6.conf.all.accept_ra_pinfo" "0"
set_sysctl "net.ipv6.conf.default.accept_ra_pinfo" "0"
set_sysctl "net.ipv6.conf.all.accept_ra_defrtr" "0"
set_sysctl "net.ipv6.conf.default.accept_ra_defrtr" "0"
set_sysctl "net.ipv6.conf.all.autoconf" "0"
set_sysctl "net.ipv6.conf.default.autoconf" "0"
set_sysctl "net.ipv6.conf.all.dad_transmits" "0"
set_sysctl "net.ipv6.conf.default.dad_transmits" "0"
set_sysctl "vm.swappiness" "10"
set_sysctl "net.ipv4.tcp_timestamps" "0"
set_sysctl "kernel.ctrl-alt-del" "0"
set_sysctl "fs.protected_symlinks" "1"
sudo grep -qxF "#Prevent malicious FIFO writes" "$sysctl_path" || echo "#Prevent malicious FIFO writes" | sudo tee -a "$sysctl_path" > /dev/null
set_sysctl "fs.protected_fifos" "2"
set_sysctl "vm.unprivileged_userfaultfd" "0"
set_sysctl "kernel.sysrq" "0"
set_sysctl "net.ipv4.tcp_rfc1337" "1"
set_sysctl "kernel.perf_event_paranoid" "2"
set_sysctl "kernel.kptr_restrict" "2"
set_sysctl "kernel.unprivileged_bpf_disabled" "1"
set_sysctl "fs.suid_dumpable" "0"
set_sysctl "kernel.watchdog" "1"
set_sysctl "kernel.watchdog_thresh" "15"
set_sysctl "net.ipv4.tcp_sack" "0"
set_sysctl "vm.memory_failure_early_kill" "1"
set_sysctl "dev.tty.ldisc_autoload" "0"
set_sysctl "fs.protected_hardlinks" "1"
set_sysctl "kernel.yama.ptrace_scope" "1"
set_sysctl "kernel.core_uses_pid" "1"
set_sysctl "kernel.dmesg_restrict" "1"
set_sysctl "vm.mmap_min_addr" "65536"
set_sysctl "kernel.modules_disabled" "0"
set_sysctl "user.max_user_namespaces" "0"
# dev.tty.legacy_tiocsti added in kernel 5.17
set_sysctl "dev.tty.legacy_tiocsti" "0" true
# kernel.warn_limit and kernel.oops_limit added in kernel 5.17
set_sysctl "kernel.warn_limit" "1" true
set_sysctl "kernel.oops_limit" "1" true
set_sysctl "fs.protected_regular" "2"
set_sysctl "net.core.bpf_jit_harden" "2"
set_sysctl "kernel.kexec_load_disabled" "1"
set_sysctl "net.ipv6.icmp.echo_ignore_all" "1"
# Architecture-specific: x86_64 only - sets ASLR bits for mmap
set_sysctl "vm.mmap_rnd_bits" "32" true
set_sysctl "vm.mmap_rnd_compat_bits" "16" true
set_sysctl "kernel.unprivileged_userns_clone" "0"
# kernel.deny_new_usb added in kernel 5.2
set_sysctl "kernel.deny_new_usb" "1" true
set_sysctl "kernel.core_pattern" "core"
set_sysctl "net.ipv6.conf.all.use_tempaddr" "2"
set_sysctl "net.ipv6.conf.default.use_tempaddr" "2"

set_sysctl "net.ipv6.conf.all.router_solicitations" "0"
set_sysctl "net.ipv6.conf.default.router_solicitations" "0"
set_sysctl "net.ipv6.conf.all.max_addresses" "1"
set_sysctl "net.ipv6.conf.default.max_addresses" "1"
# Kernel panic and printk settings - widely supported
set_sysctl "kernel.panic" "10"
set_sysctl "kernel.printk" "3 3 3 3"
set_sysctl "net.ipv6.conf.all.accept_ra" "0"
set_sysctl "net.ipv6.conf.default.accept_ra" "0"
set_sysctl "net.ipv4.tcp_dsack" "1"
# tcp_fack was removed in kernel 5.18+ (deprecated TCP optimization)
set_sysctl "net.ipv4.tcp_fack" "0" true

# Disable io_uring: recurring source of local privilege-escalation CVEs since 2021
# Available in kernel 5.10+, should be available on Linux Mint 21
set_sysctl "kernel.io_uring_disabled" "2" true

# Anti ARP-spoofing/cache-poisoning
set_sysctl "net.ipv4.conf.all.arp_ignore" "1"
set_sysctl "net.ipv4.conf.default.arp_ignore" "1"
set_sysctl "net.ipv4.conf.all.arp_announce" "2"
set_sysctl "net.ipv4.conf.default.arp_announce" "2"

# Rate-limit outbound ICMP error responses
set_sysctl "net.ipv4.icmp_ratelimit" "100"
set_sysctl "net.ipv4.icmp_ratemask" "6168"

# Mitigate CVE-2016-5696 style off-path blind TCP injection
set_sysctl "net.ipv4.tcp_challenge_ack_limit" "1000000000"

sudo sysctl --system

echo "Sysctl Settings above applied ..."
echo " "

# Hide process information from other unprivileged users.
# Back up /etc/fstab, persist hidepid=2, and apply it immediately.
echo "Applying /proc hidepid=2 process-hiding policy..."

FSTAB="/etc/fstab"
FSTAB_BACKUP="/root/fstab-backup-$(date +%Y%m%d-%H%M%S)"

if [[ -f "$FSTAB" ]]; then
    sudo cp -a "$FSTAB" "$FSTAB_BACKUP"

    # Remove an existing explicit proc /proc entry so only one managed
    # persistent entry remains.
    sudo sed -i -E \
        '/^[[:space:]]*proc[[:space:]]+\/proc[[:space:]]+proc[[:space:]]+/d' \
        "$FSTAB"

    echo 'proc /proc proc defaults,hidepid=2 0 0' | sudo tee -a "$FSTAB" > /dev/null
    echo "Persistent /proc hidepid=2 entry written to $FSTAB"
    echo "fstab backup: $FSTAB_BACKUP"
else
    echo "WARNING: $FSTAB not found; persistent hidepid=2 entry was not written."
fi

if sudo mount -o remount,hidepid=2 /proc 2>/dev/null; then
    echo "hidepid=2 applied to /proc"
else
    echo "WARNING: Could not remount /proc with hidepid=2 immediately."
    echo "The persistent fstab setting can take effect after reboot."
fi

echo "Current /proc mount options:"
findmnt -no TARGET,OPTIONS /proc 2>/dev/null || true
echo " "

limits_path="/etc/security/limits.conf"

if ! [[ -f "$limits_path" ]]; then
    echo "$limits_path not found - it will be created"
    sudo touch "$limits_path"
fi

set_limit() {
    local domain="$1" type="$2" item="$3" value="$4"
    sudo sed -i -E "/^[[:space:]]*${domain}[[:space:]]+${type}[[:space:]]+${item}[[:space:]]+/d" "$limits_path"
    printf '%s\t%s\t%s\t%s\n' "$domain" "$type" "$item" "$value" | sudo tee -a "$limits_path" > /dev/null
}

sudo grep -qxF "# Disable core dumps for all users" "$limits_path" || echo "# Disable core dumps for all users" | sudo tee -a "$limits_path" > /dev/null
set_limit "*" "soft" "core" "0"
set_limit "*" "hard" "core" "0"

sudo grep -qxF "# Include root explicitly" "$limits_path" || echo "# Include root explicitly" | sudo tee -a "$limits_path" > /dev/null
set_limit "root" "soft" "core" "0"
set_limit "root" "hard" "core" "0"

echo "Core dump limits applied to $limits_path"
echo " "

set_systemd_conf() {
    local file="$1" section="$2" key="$3" value="$4"

    if ! [[ -f "$file" ]]; then
        echo "$file not found - it will be created"
        sudo mkdir -p "$(dirname "$file")"
        sudo touch "$file"
    fi

    # Remove any existing occurrence of this key (commented or not, in any
    # section) so it can be re-added once, in the right place.
    sudo sed -i -E "/^[[:space:]]*#?[[:space:]]*${key}[[:space:]]*=/d" "$file"

    if sudo grep -qE "^[[:space:]]*\[${section}\][[:space:]]*$" "$file"; then
        sudo sed -i -E "0,/^[[:space:]]*\[${section}\][[:space:]]*$/{s//[${section}]\n${key}=${value}/}" "$file"
    else
        printf '\n[%s]\n%s=%s\n' "$section" "$key" "$value" | sudo tee -a "$file" > /dev/null
    fi
}

echo "Applying LOGIND.conf and RESOLVED.conf settings (ICC-2024)"

set_systemd_conf "/etc/systemd/logind.conf" "Login" "KillUserProcesses" "yes"
set_systemd_conf "/etc/systemd/resolved.conf" "Resolve" "LLMNR" "no"

echo "KillUserProcesses=yes set in /etc/systemd/logind.conf"
echo "LLMNR=no set in /etc/systemd/resolved.conf"

if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        sudo systemctl restart systemd-resolved
        echo "systemd-resolved restarted to apply LLMNR setting"
    fi
    echo "NOTE: logind.conf changes require restarting systemd-logind (or a reboot) to take effect."
    echo "      Restarting systemd-logind can disrupt active sessions, so it was not done automatically."
fi

echo ""
echo "=== Linux Mint 21 Compatibility Notes ==="
echo "The following adjustments were made for Linux Mint 21 compatibility:"
echo ""
echo "1. IPv6 Disabling - ENABLED"
echo "   - net.ipv6.conf.all.disable_ipv6=1"
echo "   - net.ipv6.conf.default.disable_ipv6=1"
echo "   - net.ipv6.conf.lo.disable_ipv6=1"
echo "   - Verify the competition image does not require IPv6."
echo ""
echo "2. Process Hiding - ENABLED"
echo "   - /proc is configured with hidepid=2"
echo "   - This restricts unprivileged users from viewing other users' process details."
echo ""
echo "3. Optional/Conditional Parameters (marked with 'true' flag):"
echo "   - net.ipv4.tcp_fack (removed in kernel 5.18+)"
echo "   - vm.mmap_rnd_bits / vm.mmap_rnd_compat_bits (x86_64 architecture-specific)"
echo "   - kernel.deny_new_usb (added in kernel 5.2)"
echo "   - kernel.io_uring_disabled (added in kernel 5.10)"
echo "   - dev.tty.legacy_tiocsti (added in kernel 5.17)"
echo "   - kernel.warn_limit / kernel.oops_limit (added in kernel 5.17)"
echo ""
echo "   These will be skipped silently if not available on your system."
echo ""
echo "=== Local Policy Verification ==="
sysctl net.ipv6.conf.all.disable_ipv6 2>/dev/null || true
sysctl net.ipv6.conf.default.disable_ipv6 2>/dev/null || true
sysctl net.ipv6.conf.lo.disable_ipv6 2>/dev/null || true
sysctl kernel.randomize_va_space 2>/dev/null || true
sysctl kernel.sysrq 2>/dev/null || true
sysctl dev.tty.ldisc_autoload 2>/dev/null || true
sysctl kernel.kptr_restrict 2>/dev/null || true
sysctl net.ipv4.conf.all.rp_filter 2>/dev/null || true
sysctl net.ipv4.conf.default.rp_filter 2>/dev/null || true
findmnt -no TARGET,OPTIONS /proc 2>/dev/null || true
echo ""
echo "System detected: $DISTRO $DISTRO_VERSION (Kernel: $(uname -r))"
echo "============================================"
