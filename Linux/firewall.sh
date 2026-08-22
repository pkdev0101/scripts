rary
/
firewall_repair_hardened.sh


#!/usr/bin/env bash

# ============================================================
# FULL UFW / NFTABLES FIREWALL REPAIR
#
# Intended for Debian / Ubuntu / Linux Mint systems.
#
# Repair order:
#
#   1. Backup firewall configuration
#   2. Detect active/configured SSH ports
#   3. Reset UFW to defaults
#   4. Try enabling UFW
#   5. If failed -> reinstall UFW
#   6. Try again
#   7. If failed -> repair blocked/broken Netfilter modules
#   8. Try again
#   9. If failed -> reinstall nftables + iptables
#  10. Final reset + enable
#
# DEFAULT POLICY:
#
#   Incoming = DENY
#   Outgoing = ALLOW
#   Routed   = DENY
#   Logging  = ON
#
# ============================================================

set -u


# ============================================================
# SETTINGS
# ============================================================

LOG="/var/log/firewall_repair.log"

BACKUP_DIR="/root/firewall_backup_$(date +%Y%m%d_%H%M%S)"

FINAL_SUCCESS=0

SSH_PORTS=""


# ============================================================
# OUTPUT HELPERS
# ============================================================

log() {

    echo \
        "[$(date '+%Y-%m-%d %H:%M:%S')] $*" \
        | tee -a "$LOG"
}


section() {

    echo
    echo "================================================================================"
    echo "$1"
    echo "================================================================================"
}


# ============================================================
# ROOT CHECK
# ============================================================

if [ "$(id -u)" -ne 0 ]; then

    echo
    echo "ERROR: Run this script as root."
    echo
    echo "sudo bash $0"
    echo

    exit 1

fi


# ============================================================
# BACKUP
# ============================================================

backup_firewall() {

    section "BACKING UP FIREWALL CONFIGURATION"

    mkdir -p "$BACKUP_DIR"


    # --------------------------------------------------------
    # UFW
    # --------------------------------------------------------

    if [ -d /etc/ufw ]; then

        cp -a \
            /etc/ufw \
            "$BACKUP_DIR/ufw" \
            2>/dev/null || true

        log "Backed up /etc/ufw"

    fi


    if [ -f /etc/default/ufw ]; then

        cp -a \
            /etc/default/ufw \
            "$BACKUP_DIR/default-ufw" \
            2>/dev/null || true

        log "Backed up /etc/default/ufw"

    fi


    # --------------------------------------------------------
    # hosts.deny
    # --------------------------------------------------------

    if [ -f /etc/hosts.deny ]; then

        cp -a \
            /etc/hosts.deny \
            "$BACKUP_DIR/hosts.deny" \
            2>/dev/null || true

        log "Backed up /etc/hosts.deny"

    fi


    # --------------------------------------------------------
    # UFW before.rules
    # --------------------------------------------------------

    if [ -f /etc/ufw/before.rules ]; then

        cp -a \
            /etc/ufw/before.rules \
            "$BACKUP_DIR/before.rules" \
            2>/dev/null || true

        log "Backed up /etc/ufw/before.rules"

    fi


    # --------------------------------------------------------
    # Modprobe
    # --------------------------------------------------------

    if [ -d /etc/modprobe.d ]; then

        cp -a \
            /etc/modprobe.d \
            "$BACKUP_DIR/modprobe.d" \
            2>/dev/null || true

        log "Backed up /etc/modprobe.d"

    fi


    # --------------------------------------------------------
    # nftables
    # --------------------------------------------------------

    if [ -f /etc/nftables.conf ]; then

        cp -a \
            /etc/nftables.conf \
            "$BACKUP_DIR/nftables.conf" \
            2>/dev/null || true

    fi


    if command -v nft >/dev/null 2>&1; then

        nft list ruleset \
            >"$BACKUP_DIR/nftables-rules-before.txt" \
            2>&1 || true

    fi


    # --------------------------------------------------------
    # iptables
    # --------------------------------------------------------

    if command -v iptables-save >/dev/null 2>&1; then

        iptables-save \
            >"$BACKUP_DIR/iptables-before.txt" \
            2>&1 || true

    fi


    # --------------------------------------------------------
    # UFW status
    # --------------------------------------------------------

    if command -v ufw >/dev/null 2>&1; then

        ufw status verbose \
            >"$BACKUP_DIR/ufw-status-before.txt" \
            2>&1 || true

    fi


    log "Backup directory: $BACKUP_DIR"
}


# ============================================================
# DETECT SSH BEFORE RESETTING FIREWALL
# ============================================================

detect_ssh() {

    section "DETECTING SSH"

    SSH_PORTS=""


    # --------------------------------------------------------
    # Check running sshd listeners
    # --------------------------------------------------------

    if command -v ss >/dev/null 2>&1; then

        SSH_PORTS="$(

            ss -lntp \
                2>/dev/null |

            awk '
                /sshd/ {
                    address=$4
                    sub(/^.*:/, "", address)
                    print address
                }
            ' |

            grep -E '^[0-9]+$' |

            sort -nu

        )"

    fi


    # --------------------------------------------------------
    # Check sshd effective configuration
    # --------------------------------------------------------

    if [ -z "$SSH_PORTS" ] &&
       command -v sshd >/dev/null 2>&1
    then

        SSH_PORTS="$(

            sshd -T \
                2>/dev/null |

            awk '
                $1=="port" {
                    print $2
                }
            ' |

            grep -E '^[0-9]+$' |

            sort -nu

        )"

    fi


    if [ -n "$SSH_PORTS" ]; then

        log "Detected SSH port(s):"

        for PORT in $SSH_PORTS; do

            echo "  TCP $PORT"

        done

    else

        log "No SSH port detected."

    fi
}


# ============================================================
# APPLY CLEAN UFW DEFAULTS
# ============================================================

configure_ufw_defaults() {

    section "CONFIGURING CLEAN UFW DEFAULTS"


    if ! command -v ufw >/dev/null 2>&1; then

        log "UFW command unavailable."

        return 1

    fi


    # --------------------------------------------------------
    # Additional UFW / host hardening
    # --------------------------------------------------------

    # Match the requested UFW configuration.
    # WARNING: IPV6=no means UFW will not manage IPv6 rules.
    # Only use this when IPv6 is intentionally disabled/not required.
    if [ -f /etc/default/ufw ]; then

        if grep -qE '^[[:space:]]*IPV6=' /etc/default/ufw; then
            sed -Ei 's/^[[:space:]]*IPV6=.*/IPV6=no/' /etc/default/ufw
        else
            printf '\nIPV6=no\n' >> /etc/default/ufw
        fi

        log "Set /etc/default/ufw IPV6=no"

    fi


    # TCP Wrappers host deny rule requested by the hardening guide.
    # Modern services may not use TCP Wrappers, but this keeps the
    # requested configuration in place without duplicating the line.
    if [ -f /etc/hosts.deny ]; then

        if ! grep -qE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL([[:space:]]|$)' /etc/hosts.deny; then
            printf '\nALL: ALL\n' >> /etc/hosts.deny
            log "Added ALL: ALL to /etc/hosts.deny"
        else
            log "/etc/hosts.deny already contains ALL: ALL"
        fi

    fi


    # Add the requested custom chain declaration to the UFW filter table.
    # Insert only once, directly after the first *filter line.
    if [ -f /etc/ufw/before.rules ]; then

        if ! grep -qF ':ufw-http-logdrop - [0:0]' /etc/ufw/before.rules; then

            awk '
                BEGIN { added=0 }
                {
                    print
                    if (!added && $0 ~ /^[[:space:]]*\*filter[[:space:]]*$/) {
                        print ":ufw-http-logdrop - [0:0]"
                        added=1
                    }
                }
            ' /etc/ufw/before.rules > /etc/ufw/before.rules.tmp

            if grep -qF ':ufw-http-logdrop - [0:0]' /etc/ufw/before.rules.tmp; then
                cat /etc/ufw/before.rules.tmp > /etc/ufw/before.rules
                log "Added :ufw-http-logdrop - [0:0] to /etc/ufw/before.rules"
            else
                log "[WARNING] Could not find *filter table in /etc/ufw/before.rules"
            fi

            rm -f /etc/ufw/before.rules.tmp

        else

            log "/etc/ufw/before.rules already contains ufw-http-logdrop chain"

        fi

    fi


    log "Resetting existing UFW rules..."

    ufw --force reset \
        >>"$LOG" \
        2>&1 || true


    # --------------------------------------------------------
    # Default policies
    # --------------------------------------------------------

    log "Default incoming: DENY"

    ufw default deny incoming \
        >>"$LOG" \
        2>&1


    log "Default outgoing: ALLOW"

    ufw default allow outgoing \
        >>"$LOG" \
        2>&1


    log "Default routed: DENY"

    ufw default deny routed \
        >>"$LOG" \
        2>&1


    # --------------------------------------------------------
    # Logging
    # --------------------------------------------------------

    log "Setting UFW logging level to HIGH..."

    if ! ufw logging high \
        >>"$LOG" \
        2>&1
    then

        log "[WARNING] UFW logging HIGH failed; trying FULL..."

        ufw logging full \
            >>"$LOG" \
            2>&1 || true

    fi


    # --------------------------------------------------------
    # Preserve detected SSH
    # --------------------------------------------------------

    if [ -n "$SSH_PORTS" ]; then

        for PORT in $SSH_PORTS; do

            log "Allowing detected SSH port $PORT/tcp"

            ufw allow "$PORT/tcp" \
                >>"$LOG" \
                2>&1

        done

    fi

}


# ============================================================
# TRY TO ENABLE UFW
# ============================================================

try_enable_ufw() {

    section "TRYING TO ENABLE UFW"

    OUTPUT="$(
        ufw --force enable 2>&1
    )"

    RESULT=$?


    echo "$OUTPUT"

    echo "$OUTPUT" \
        >>"$LOG"


    if [ "$RESULT" -eq 0 ]; then

        sleep 1


        if ufw status 2>/dev/null |
            grep -qi "Status: active"
        then

            log "[SUCCESS] UFW is active."

            return 0

        fi

    fi


    log "[FAILED] UFW could not be enabled."

    return 1
}


# ============================================================
# REINSTALL UFW
# ============================================================

reinstall_ufw() {

    section "REINSTALLING UFW"

    if ! command -v apt-get >/dev/null 2>&1; then

        log "apt-get unavailable."

        return 1

    fi


    log "Running UFW package reinstall..."


    DEBIAN_FRONTEND=noninteractive \
    apt-get install \
        --reinstall \
        -y \
        ufw \
        >>"$LOG" \
        2>&1


    RESULT=$?


    if [ "$RESULT" -eq 0 ]; then

        log "[OK] UFW package reinstalled."

        systemctl daemon-reload \
            >>"$LOG" \
            2>&1 || true

        return 0

    fi


    log "[FAILED] UFW package reinstall failed."

    return 1
}


# ============================================================
# REPAIR BLOCKED NETFILTER MODULES
# ============================================================

repair_netfilter_modules() {

    section "REPAIRING NETFILTER / NFTABLES KERNEL MODULES"


    FIREWALL_MODULES=(

        nf_tables
        nfnetlink
        nf_conntrack

        ip_tables
        iptable_filter
        iptable_nat

    )


    # ========================================================
    # SEARCH FOR BLACKLIST / INSTALL OVERRIDES
    # ========================================================

    log "Searching /etc/modprobe.d for blocked firewall modules..."


    BLOCKED_FILES="$(

        grep -RIlE \
        '^[[:space:]]*(blacklist|install)[[:space:]]+(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)([[:space:]]|$)' \
        /etc/modprobe.d \
        2>/dev/null \
        || true

    )"


    if [ -n "$BLOCKED_FILES" ]; then

        echo
        echo "Blocking configuration found:"


        while IFS= read -r FILE; do

            [ -z "$FILE" ] && continue


            echo "  $FILE"


            mkdir -p \
                "$BACKUP_DIR/repaired-modprobe"


            cp -a \
                "$FILE" \
                "$BACKUP_DIR/repaired-modprobe/$(basename "$FILE").backup" \
                2>/dev/null || true


            log "Repairing $FILE"


            # ------------------------------------------------
            # Comment blacklist lines
            # ------------------------------------------------

            sed -Ei \
                's/^([[:space:]]*)(blacklist[[:space:]]+(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)([[:space:]].*)?)$/\1# FIREWALL-REPAIR: \2/' \
                "$FILE"


            # ------------------------------------------------
            # Comment malicious/broken install overrides
            #
            # Examples:
            #
            # install nf_tables /bin/true
            # install nf_tables /bin/false
            # ------------------------------------------------

            sed -Ei \
                's/^([[:space:]]*)(install[[:space:]]+(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)[[:space:]]+.*)$/\1# FIREWALL-REPAIR: \2/' \
                "$FILE"


        done <<< "$BLOCKED_FILES"

    else

        log "[OK] No obvious Netfilter module blocks found."

    fi


    # ========================================================
    # REBUILD MODULE DATABASE
    # ========================================================

    if command -v depmod >/dev/null 2>&1; then

        log "Running depmod..."

        depmod -a \
            >>"$LOG" \
            2>&1 || true

    fi


    # ========================================================
    # LOAD MODULES
    # ========================================================

    for MODULE in "${FIREWALL_MODULES[@]}"; do

        log "Loading $MODULE..."


        modprobe "$MODULE" \
            >>"$LOG" \
            2>&1 || true

    done


    # ========================================================
    # VERIFY
    # ========================================================

    echo
    echo "Loaded firewall modules:"
    echo


    lsmod 2>/dev/null |
        grep -E \
        '^(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)' \
        || true


    # --------------------------------------------------------
    # nf_tables check
    # --------------------------------------------------------

    if lsmod 2>/dev/null |
        awk '{print $1}' |
        grep -qx "nf_tables"
    then

        log "[OK] nf_tables loaded."

    else

        log "[WARNING] nf_tables is still not loaded."

        modprobe -v nf_tables \
            2>&1 \
            | tee -a "$LOG" \
            || true

    fi


    # --------------------------------------------------------
    # nf_conntrack check
    # --------------------------------------------------------

    if lsmod 2>/dev/null |
        awk '{print $1}' |
        grep -qx "nf_conntrack"
    then

        log "[OK] nf_conntrack loaded."

    else

        log "[WARNING] nf_conntrack is not loaded."

    fi


    # ========================================================
    # TEST NFT INTERFACE
    # ========================================================

    if command -v nft >/dev/null 2>&1; then

        if nft list ruleset \
            >/dev/null \
            2>&1
        then

            log "[OK] nftables kernel interface works."

        else

            log "[WARNING] nft cannot read kernel ruleset."

        fi

    fi

}


# ============================================================
# REINSTALL NFTABLES / IPTABLES
# ============================================================

reinstall_firewall_backend() {

    section "REINSTALLING NFTABLES / IPTABLES"

    if ! command -v apt-get >/dev/null 2>&1; then

        log "apt-get unavailable."

        return 1

    fi


    log "Reinstalling nftables and iptables..."


    DEBIAN_FRONTEND=noninteractive \
    apt-get install \
        --reinstall \
        -y \
        nftables \
        iptables \
        >>"$LOG" \
        2>&1


    RESULT=$?


    if [ "$RESULT" -eq 0 ]; then

        log "[OK] Firewall backend packages reinstalled."

        return 0

    fi


    log "[FAILED] Firewall backend reinstall failed."

    return 1
}


# ============================================================
# CLEAR BROKEN RUNTIME RULESET
# ============================================================

clear_runtime_rules() {

    section "CLEARING BROKEN NFTABLES RUNTIME STATE"


    if ! command -v nft >/dev/null 2>&1; then

        return

    fi


    nft list ruleset \
        >"$BACKUP_DIR/nftables-before-flush.txt" \
        2>&1 || true


    log "Flushing nftables runtime ruleset..."


    nft flush ruleset \
        >>"$LOG" \
        2>&1 || true

}


# ============================================================
# START
# ============================================================

section "FULL FIREWALL REPAIR"

log "Starting firewall repair."


# ============================================================
# STEP 1 — BACKUP
# ============================================================

backup_firewall


# ============================================================
# STEP 2 — DETECT SSH
# ============================================================

detect_ssh


# ============================================================
# STEP 3 — MAKE SURE UFW EXISTS
# ============================================================

if ! command -v ufw >/dev/null 2>&1; then

    section "INSTALLING MISSING UFW"

    if command -v apt-get >/dev/null 2>&1; then

        DEBIAN_FRONTEND=noninteractive \
        apt-get install \
            -y \
            ufw \
            >>"$LOG" \
            2>&1 || true

    fi

fi


# ============================================================
# STEP 4 — NORMAL UFW RESET
# ============================================================

configure_ufw_defaults


# ============================================================
# STEP 5 — FIRST ENABLE
# ============================================================

if try_enable_ufw; then

    FINAL_SUCCESS=1

fi


# ============================================================
# STEP 6 — REINSTALL UFW IF NORMAL RESET FAILED
# ============================================================

if [ "$FINAL_SUCCESS" -eq 0 ]; then

    section "NORMAL UFW REPAIR FAILED"

    log "Attempting package-level UFW repair."


    reinstall_ufw || true


    configure_ufw_defaults


    if try_enable_ufw; then

        FINAL_SUCCESS=1

    fi

fi


# ============================================================
# STEP 7 — REPAIR NFTABLES / NETFILTER MODULES
# ============================================================

if [ "$FINAL_SUCCESS" -eq 0 ]; then

    section "UFW REINSTALL DID NOT FIX FIREWALL"

    log "Checking underlying Netfilter kernel configuration."


    repair_netfilter_modules


    configure_ufw_defaults


    if try_enable_ufw; then

        FINAL_SUCCESS=1

    fi

fi


# ============================================================
# STEP 8 — REINSTALL BACKEND PACKAGES
# ============================================================

if [ "$FINAL_SUCCESS" -eq 0 ]; then

    section "NETFILTER REPAIR DID NOT FIX FIREWALL"

    log "Attempting nftables/iptables package repair."


    reinstall_firewall_backend || true


    # Repair module configuration again after reinstall

    repair_netfilter_modules


    # Clear runtime state before UFW recreates it

    clear_runtime_rules


    configure_ufw_defaults


    if try_enable_ufw; then

        FINAL_SUCCESS=1

    fi

fi


# ============================================================
# FINAL STATUS
# ============================================================

section "FINAL FIREWALL STATUS"


echo
echo "--------------------"
echo "UFW"
echo "--------------------"
echo


ufw status verbose \
    2>&1 || true


echo
echo "--------------------"
echo "NETFILTER MODULES"
echo "--------------------"
echo


lsmod 2>/dev/null |
    grep -E \
    '^(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)' \
    || true


echo
echo "--------------------"
echo "NFTABLES TEST"
echo "--------------------"
echo


if command -v nft >/dev/null 2>&1; then

    if nft list ruleset \
        >/dev/null \
        2>&1
    then

        echo "[OK] nftables interface responding"

    else

        echo "[FAILED] nftables interface not responding"

    fi

else

    echo "[FAILED] nft command unavailable"

fi


# ============================================================
# CHECK IPTABLES
# ============================================================

echo
echo "--------------------"
echo "IPTABLES TEST"
echo "--------------------"
echo


if command -v iptables >/dev/null 2>&1; then

    iptables -L \
        -n \
        >/dev/null \
        2>&1


    if [ "$?" -eq 0 ]; then

        echo "[OK] iptables responding"

    else

        echo "[FAILED] iptables returned an error"

    fi

else

    echo "[FAILED] iptables unavailable"

fi


# ============================================================
# RESULT
# ============================================================

echo
echo "================================================================================"


if [ "$FINAL_SUCCESS" -eq 1 ]; then

    echo "SUCCESS: FIREWALL REPAIRED AND UFW ENABLED"

    log "Firewall repair successful."

else

    echo "FAILED: FIREWALL COULD NOT BE AUTOMATICALLY REPAIRED"

    log "Automatic firewall repair failed."

fi


echo "================================================================================"


echo
echo "Expected configuration:"
echo
echo "  UFW:      ENABLED"
echo "  Incoming: DENY"
echo "  Outgoing: ALLOW"
echo "  Routed:   DENY"
echo "  Logging:  HIGH (FULL fallback)"
echo "  UFW IPv6: DISABLED (IPV6=no)"
echo "  hosts.deny: ALL: ALL"
echo "  before.rules chain: ufw-http-logdrop"


if [ -n "$SSH_PORTS" ]; then

    echo
    echo "Automatically preserved SSH ports:"

    for PORT in $SSH_PORTS; do

        echo "  $PORT/tcp"

    done

fi


echo
echo "Backup directory:"
echo "  $BACKUP_DIR"

echo
echo "Log:"
echo "  $LOG"

echo


# ============================================================
# FAILURE DIAGNOSTICS
# ============================================================

if [ "$FINAL_SUCCESS" -eq 0 ]; then

    section "FAILURE DIAGNOSTICS"


    echo
    echo "--- ufw service ---"
    echo

    systemctl status ufw \
        --no-pager \
        2>&1 || true


    echo
    echo "--- recent ufw logs ---"
    echo

    journalctl \
        -u ufw \
        --no-pager \
        -n 30 \
        2>&1 || true


    echo
    echo "--- modprobe nf_tables ---"
    echo

    modprobe -v nf_tables \
        2>&1 || true


    echo
    echo "--- modprobe nf_conntrack ---"
    echo

    modprobe -v nf_conntrack \
        2>&1 || true


    echo
    echo "--- blocked modules ---"
    echo

    grep -RniE \
        '^[[:space:]]*(blacklist|install)[[:space:]]+(nf_tables|nfnetlink|nf_conntrack|ip_tables|iptable_filter|iptable_nat)([[:space:]]|$)' \
        /etc/modprobe.d \
        2>/dev/null || true

fi


# ============================================================
# EXIT
# ============================================================

if [ "$FINAL_SUCCESS" -eq 1 ]; then

    exit 0

else

    exit 1

fi
