#!/usr/bin/env bash
#
# samba_harden_ubuntu_mint.sh
#
# Samba hardening for:
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#   - Linux Mint 21.x
#
# Designed around the Debian/Ubuntu Samba package layout:
#   /etc/samba/smb.conf
#   smbd.service
#   nmbd.service (when used)
#   samba-ad-dc.service (only when already active)
#
# Main goals:
#   - Back up smb.conf before changes
#   - Disable SMB1/NT1
#   - Require signing
#   - Require SMB3 encryption where supported by the installed Samba
#   - Restrict guest/anonymous access
#   - Disable usershares
#   - Preserve existing share paths, valid users and read/write settings
#   - Harden /srv/samba without changing ownership
#   - Audit optional TLS files/directives safely
#   - Do not alter UFW unless CONFIGURE_UFW=1
#   - Validate with testparm and roll back on failure
#
# Optional:
#   CONFIGURE_UFW=1
#       Add the distro Samba UFW profile.
#
#   REQUIRE_SMB3=0
#       Optional compatibility override that permits SMB2.1+.
#       Default is SMB3, matching the original hardening policy.
#
# Example:
#   sudo ./samba_harden_ubuntu_mint_v4.sh
#
# SMB2.1+ compatibility override:
#   sudo env REQUIRE_SMB3=0 ./samba_harden_ubuntu_mint_v4.sh
#

set -Eeuo pipefail
umask 077

CONF="/etc/samba/smb.conf"
SAMBA_SHARE_DIR="${SAMBA_SHARE_DIR:-/srv/samba}"
TLS_DIR="${TLS_DIR:-/etc/samba/tls}"

CONFIGURE_UFW="${CONFIGURE_UFW:-0}"
REQUIRE_SMB3="${REQUIRE_SMB3:-1}"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/samba-hardening-backup-${TIMESTAMP}"
BACKUP_CONF="${BACKUP_DIR}/smb.conf"

section() {
    echo
    echo "=========================================================="
    echo "$*"
    echo "=========================================================="
}

info()    { echo "[*] $*"; }
success() { echo "[+] $*"; }
warn()    { echo "[!] $*"; }
error()   { echo "[-] $*" >&2; }

die() {
    error "$*"
    exit 1
}

require_root() {
    [[ $EUID -eq 0 ]] || die "Run this script with sudo/root."
}

detect_os() {
    [[ -r /etc/os-release ]] || die "/etc/os-release not found."

    # shellcheck disable=SC1091
    . /etc/os-release

    case "${ID:-}" in
        ubuntu)
            case "${VERSION_ID:-}" in
                22.04|24.04) ;;
                *)
                    die "Supported Ubuntu releases: 22.04 and 24.04."
                    ;;
            esac
            ;;
        linuxmint)
            case "${VERSION_ID:-}" in
                21|21.*) ;;
                *)
                    die "Supported Linux Mint release: 21.x."
                    ;;
            esac
            ;;
        *)
            die "Supported systems: Ubuntu 22.04/24.04 and Linux Mint 21.x."
            ;;
    esac

    success "Detected OS: ${PRETTY_NAME:-unknown}"
}

check_samba() {
    section "1. CHECKING SAMBA"

    [[ -f "$CONF" ]] || die "$CONF not found. Configure Samba before hardening."

    command -v testparm >/dev/null 2>&1 ||
        die "testparm not found. Install the Samba packages first."

    command -v smbd >/dev/null 2>&1 ||
        die "smbd not found. Install the Samba server first."

    SAMBA_VERSION="$(smbd --version 2>/dev/null || true)"
    success "Samba: ${SAMBA_VERSION:-unknown version}"

    if ! testparm -s "$CONF" >/dev/null 2>&1; then
        testparm -s "$CONF" || true
        die "Existing smb.conf is invalid. Fix it before hardening."
    fi

    if ! grep -qiE '^[[:space:]]*\[global\][[:space:]]*$' "$CONF"; then
        die "[global] section not found in $CONF."
    fi

    success "Existing smb.conf passes testparm."
}

backup_config() {
    section "2. CREATING BACKUP"

    mkdir -p "$BACKUP_DIR"
    cp -a "$CONF" "$BACKUP_CONF"

    if command -v getfacl >/dev/null 2>&1; then
        getfacl -p "$CONF" > "$BACKUP_DIR/smb.conf.acl" 2>/dev/null || true
    fi

    if command -v ufw >/dev/null 2>&1; then
        ufw status verbose > "$BACKUP_DIR/ufw-status.txt" 2>&1 || true
    fi

    success "Backup: $BACKUP_CONF"
}

service_unit_exists() {
    local unit="$1"
    systemctl list-unit-files "$unit" --no-legend 2>/dev/null |
        awk -v u="$unit" '$1 == u { found=1 } END { exit(found ? 0 : 1) }'
}

restart_existing_samba_services() {
    local restarted=0
    local critical_failed=0

    # smbd is the critical service for a normal standalone Samba file server.
    if service_unit_exists "smbd.service"; then
        restarted=1
        info "Restarting smbd..."

        if ! systemctl restart smbd; then
            error "smbd failed to restart."
            critical_failed=1
        elif ! systemctl is-active --quiet smbd; then
            error "smbd is not active after restart."
            critical_failed=1
        else
            success "smbd restarted and is active."
        fi
    fi

    # nmbd provides legacy NetBIOS name/browse service. It is not required
    # for modern direct SMB access over TCP/445. In loopback-only labs it
    # can time out because there is no usable broadcast interface.
    if service_unit_exists "nmbd.service"; then
        if systemctl is-active --quiet nmbd ||
           systemctl is-enabled --quiet nmbd 2>/dev/null; then

            info "Restarting nmbd (non-critical)..."

            if systemctl restart nmbd; then
                success "nmbd restarted."
            else
                warn "nmbd failed to restart."
                warn "This is non-fatal for SMB over TCP/445."
                warn "Stopping failed nmbd instance and continuing."
                systemctl stop nmbd >/dev/null 2>&1 || true
                systemctl reset-failed nmbd >/dev/null 2>&1 || true
            fi
        fi
    fi

    # If the machine is already operating as an AD DC, samba-ad-dc is
    # critical. Never enable or start AD-DC mode automatically.
    if service_unit_exists "samba-ad-dc.service" &&
       systemctl is-active --quiet samba-ad-dc; then

        restarted=1
        info "Restarting active samba-ad-dc..."

        if ! systemctl restart samba-ad-dc; then
            error "samba-ad-dc failed to restart."
            critical_failed=1
        elif ! systemctl is-active --quiet samba-ad-dc; then
            error "samba-ad-dc is not active after restart."
            critical_failed=1
        else
            success "samba-ad-dc restarted and is active."
        fi
    fi

    if [[ "$critical_failed" -ne 0 ]]; then
        return 1
    fi

    if [[ "$restarted" -eq 0 ]]; then
        return 2
    fi

    return 0
}

restore_backup() {
    echo
    warn "Restoring original smb.conf..."
    cp -a "$BACKUP_CONF" "$CONF"

    if testparm -s "$CONF" >/dev/null 2>&1; then
        restart_existing_samba_services >/dev/null 2>&1 || true
        success "Original Samba configuration restored."
    else
        error "Backup restored, but the original configuration fails testparm."
    fi

    exit 1
}

# Safely update one setting in [global].
# Existing duplicate active entries for the same setting in [global]
# are collapsed to one managed value.
set_global_setting() {
    local setting="$1"
    local value="$2"
    local tmp

    tmp="$(mktemp)"

    awk -v key="$setting" -v val="$value" '
        function trim(s) {
            sub(/^[[:space:]]+/, "", s)
            sub(/[[:space:]]+$/, "", s)
            return s
        }

        BEGIN {
            IGNORECASE=1
            in_global=0
            global_seen=0
            setting_seen=0
        }

        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            sec=$0
            gsub(/^[[:space:]]*\[/, "", sec)
            gsub(/\][[:space:]]*$/, "", sec)
            sec=tolower(trim(sec))

            in_global=(sec=="global")
            print

            if (in_global && !global_seen) {
                print "   " key " = " val
                global_seen=1
                setting_seen=1
            }
            next
        }

        {
            if (in_global) {
                work=$0
                sub(/^[[:space:]]*/, "", work)

                if (work !~ /^[#;]/ && index(work, "=") > 0) {
                    lhs=work
                    sub(/=.*/, "", lhs)
                    lhs=tolower(trim(lhs))

                    if (lhs == tolower(key)) {
                        if (!setting_seen) {
                            print "   " key " = " val
                            setting_seen=1
                        }
                        next
                    }
                }
            }

            print
        }
    ' "$CONF" > "$tmp"

    cat "$tmp" > "$CONF"
    rm -f "$tmp"
}

# Remove an active setting from [global] while preserving comments and all
# service/share sections. Useful when Samba's secure default is preferable to
# writing a deprecated compatibility parameter explicitly.
remove_global_setting() {
    local setting="$1"
    local tmp

    tmp="$(mktemp)"

    awk -v key="$setting" '
        function trim(s) {
            sub(/^[[:space:]]+/, "", s)
            sub(/[[:space:]]+$/, "", s)
            return s
        }

        BEGIN {
            IGNORECASE=1
            in_global=0
        }

        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            sec=$0
            gsub(/^[[:space:]]*\[/, "", sec)
            gsub(/\][[:space:]]*$/, "", sec)
            sec=tolower(trim(sec))
            in_global=(sec=="global")
            print
            next
        }

        {
            if (in_global) {
                work=$0
                sub(/^[[:space:]]*/, "", work)

                if (work !~ /^[#;]/ && index(work, "=") > 0) {
                    lhs=work
                    sub(/=.*/, "", lhs)
                    lhs=tolower(trim(lhs))

                    if (lhs == tolower(key)) {
                        next
                    }
                }
            }

            print
        }
    ' "$CONF" > "$tmp"

    cat "$tmp" > "$CONF"
    rm -f "$tmp"
}

# Test one global setting against the locally installed Samba before applying.
set_global_setting_if_supported() {
    local setting="$1"
    local value="$2"
    local test_conf

    test_conf="$(mktemp)"
    cp "$CONF" "$test_conf"

    CONF_ORIGINAL="$CONF"
    CONF="$test_conf"
    set_global_setting "$setting" "$value"
    CONF="$CONF_ORIGINAL"

    if testparm -s "$test_conf" >/dev/null 2>&1; then
        set_global_setting "$setting" "$value"
        rm -f "$test_conf"
        return 0
    fi

    rm -f "$test_conf"
    warn "Installed Samba rejected: $setting = $value"
    warn "Setting skipped."
    return 1
}

harden_protocols() {
    section "3. HARDENING SMB PROTOCOLS"

    if [[ "$REQUIRE_SMB3" == "1" ]]; then
        set_global_setting_if_supported "server min protocol" "SMB3" || restore_backup
        set_global_setting_if_supported "client min protocol" "SMB3" || restore_backup
        success "SMB3 minimum required."
    else
        set_global_setting_if_supported "server min protocol" "SMB2_10" || restore_backup
        set_global_setting_if_supported "client min protocol" "SMB2_10" || restore_backup
        success "SMB1/NT1 disabled; SMB2.1+ retained for compatibility."
    fi
}

harden_authentication() {
    section "4. HARDENING AUTHENTICATION"

    set_global_setting_if_supported "obey pam restrictions" "yes" || true
    set_global_setting_if_supported "pam password change" "yes" || true
    set_global_setting_if_supported "restrict anonymous" "2" || true
    set_global_setting_if_supported "map to guest" "Never" || true

    # Original policy: null passwords = no.
    # Samba 4.15 on Mint 21 already defaults to "no", and some builds warn
    # when the legacy option is written explicitly. Remove an explicit value
    # so the secure built-in default applies, then verify the effective value.
    remove_global_setting "null passwords"

    NULL_PASSWORDS_EFFECTIVE="$(
        testparm -s --parameter-name='null passwords' "$CONF" 2>/dev/null |
        tail -n 1 | tr '[:upper:]' '[:lower:]' | xargs || true
    )"

    case "$NULL_PASSWORDS_EFFECTIVE" in
        no|false|0)
            success "Null-password logins disabled by Samba's secure default."
            ;;
        *)
            warn "Could not verify Samba's null-password default."
            warn "Applying explicit null passwords = no as a fallback."
            set_global_setting_if_supported "null passwords" "no" || restore_backup
            ;;
    esac

    success "Anonymous and blank-password access restricted."
}

harden_usershares() {
    section "5. HARDENING USERSHARES"

    set_global_setting_if_supported "usershare max shares" "0" || true
    set_global_setting_if_supported "usershare allow guests" "no" || true

    success "Usershares restricted."
}

harden_signing_encryption() {
    section "6. HARDENING SIGNING AND ENCRYPTION"

    set_global_setting_if_supported "server signing" "mandatory" ||
        restore_backup

    # Applies when Samba initiates SMB client connections.
    set_global_setting_if_supported "client signing" "required" || true

    # SMB transport encryption exists for SMB3.  Test locally because
    # accepted values/default behavior can differ between Samba generations.
    # "smb encrypt" in the original script is a synonym.  Use the
    # canonical Samba 4.15+ name so testparm reports it clearly.
    if set_global_setting_if_supported "server smb encrypt" "required"; then
        success "SMB3 transport encryption required."
    else
        warn "Could not enforce global SMB encryption on this Samba build."
    fi

    success "SMB signing required."
}

disable_guest_share_flags() {
    section "7. DISABLING EXPLICIT GUEST SHARE FLAGS"

    local tmp
    tmp="$(mktemp)"

    awk '
        BEGIN {
            IGNORECASE=1
            in_global=0
        }

        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            sec=$0
            low=tolower(sec)
            in_global=(low ~ /^[[:space:]]*\[global\][[:space:]]*$/)
            print
            next
        }

        {
            if (!in_global) {
                line=$0
                work=line
                sub(/^[[:space:]]*/, "", work)

                if (work !~ /^[#;]/ && index(work, "=") > 0) {
                    lhs=work
                    rhs=work

                    sub(/=.*/, "", lhs)
                    sub(/^[^=]*=/, "", rhs)

                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", rhs)

                    lhs=tolower(lhs)
                    rhs=tolower(rhs)

                    if ((lhs=="guest ok" || lhs=="public" || lhs=="only guest") &&
                        (rhs=="yes" || rhs=="true" || rhs=="1")) {
                        print "   " lhs " = no"
                        next
                    }
                }
            }

            print
        }
    ' "$CONF" > "$tmp"

    cat "$tmp" > "$CONF"
    rm -f "$tmp"

    # guest account is a global-only parameter. The deliberately insecure
    # test lab may place it inside a share; remove such misplaced copies.
    tmp="$(mktemp)"
    awk '
        BEGIN { IGNORECASE=1; in_global=0 }

        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
            low=tolower($0)
            in_global=(low ~ /^[[:space:]]*\[global\][[:space:]]*$/)
            print
            next
        }

        {
            work=$0
            sub(/^[[:space:]]*/, "", work)

            if (!in_global && work !~ /^[#;]/ && index(work, "=") > 0) {
                lhs=work
                sub(/=.*/, "", lhs)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
                lhs=tolower(lhs)

                if (lhs=="guest account") {
                    next
                }
            }

            print
        }
    ' "$CONF" > "$tmp"

    cat "$tmp" > "$CONF"
    rm -f "$tmp"

    success "Existing shares were preserved."
    success "Explicit guest/public=yes settings changed to no."
    success "Misplaced per-share guest account directives removed."
}

harden_share_permissions() {
    section "8. HARDENING $SAMBA_SHARE_DIR"

    if [[ ! -d "$SAMBA_SHARE_DIR" ]]; then
        warn "$SAMBA_SHARE_DIR does not exist; skipping filesystem hardening."
        return 0
    fi

    info "Preserving existing owners/groups and owner/group mode bits."

    chmod o-rwx "$SAMBA_SHARE_DIR" || true
    chmod g+s "$SAMBA_SHARE_DIR" || true

    find "$SAMBA_SHARE_DIR" \
        -xdev \
        -type d \
        -exec chmod o-rwx,g+s {} + 2>/dev/null || true

    find "$SAMBA_SHARE_DIR" \
        -xdev \
        -type f \
        -exec chmod o-rwx {} + 2>/dev/null || true

    WORLD_WRITABLE="$(
        find "$SAMBA_SHARE_DIR" -xdev -perm -0002 -print 2>/dev/null || true
    )"

    if [[ -n "$WORLD_WRITABLE" ]]; then
        warn "World-writable content remains:"
        echo "$WORLD_WRITABLE"
    else
        success "No world-writable content remains under $SAMBA_SHARE_DIR."
    fi

    SYMLINKS="$(
        find "$SAMBA_SHARE_DIR" -xdev -type l -print 2>/dev/null || true
    )"

    if [[ -n "$SYMLINKS" ]]; then
        warn "Symbolic links found; review manually:"
        echo "$SYMLINKS"
    else
        success "No symbolic links found."
    fi

    SPECIAL_FILES="$(
        find "$SAMBA_SHARE_DIR" \
            -xdev \
            ! -type f \
            ! -type d \
            ! -type l \
            -print 2>/dev/null || true
    )"

    if [[ -n "$SPECIAL_FILES" ]]; then
        warn "Special files found; review manually:"
        echo "$SPECIAL_FILES"
    else
        success "No unusual special files found."
    fi
}

harden_tls_files_and_optional_settings() {
    section "9. SAMBA TLS REVIEW"

    if [[ ! -d "$TLS_DIR" ]]; then
        info "$TLS_DIR does not exist; optional Samba TLS-file checks skipped."
        return 0
    fi

    chown root:root "$TLS_DIR"
    chmod 0755 "$TLS_DIR"

    if [[ -f "$TLS_DIR/server.key" ]]; then
        chown root:root "$TLS_DIR/server.key"
        chmod 0600 "$TLS_DIR/server.key"
        success "server.key -> root:root 0600"
    fi

    if [[ -f "$TLS_DIR/server.crt" ]]; then
        chown root:root "$TLS_DIR/server.crt"
        chmod 0644 "$TLS_DIR/server.crt"
        success "server.crt -> root:root 0644"
    fi

    if [[ -f "$TLS_DIR/ca.pem" ]]; then
        chown root:root "$TLS_DIR/ca.pem"
        chmod 0644 "$TLS_DIR/ca.pem"
        success "ca.pem -> root:root 0644"
    fi

    # Original policy also specified:
    #   tls enabled = yes
    #   tls verify peer = as_strict_as_possible
    #
    # On Samba 4.15 (Mint 21 / Ubuntu 22.04 generation), these are already
    # the secure defaults. Account for them by verifying the effective values
    # rather than writing unnecessary duplicate/default directives.
    TLS_ENABLED_EFFECTIVE="$(
        testparm -s --parameter-name='tls enabled' "$CONF" 2>/dev/null |
        tail -n 1 | tr '[:upper:]' '[:lower:]' | xargs || true
    )"
    TLS_VERIFY_EFFECTIVE="$(
        testparm -s --parameter-name='tls verify peer' "$CONF" 2>/dev/null |
        tail -n 1 | xargs || true
    )"

    if [[ "$TLS_ENABLED_EFFECTIVE" != "yes" ]]; then
        set_global_setting_if_supported "tls enabled" "yes" || true
    else
        success "Effective tls enabled = yes."
    fi

    if [[ "$TLS_VERIFY_EFFECTIVE" != "as_strict_as_possible" ]]; then
        set_global_setting_if_supported \
            "tls verify peer" "as_strict_as_possible" || true
    else
        success "Effective tls verify peer = as_strict_as_possible."
    fi

    # These certificate directives affect Samba components that use TLS,
    # particularly AD-DC-related services; SMB3 file-share encryption itself
    # is controlled separately by server smb encrypt.
    if [[ -f "$TLS_DIR/server.key" && -f "$TLS_DIR/server.crt" ]]; then
        info "Testing optional Samba TLS certificate directives..."

        set_global_setting_if_supported \
            "tls keyfile" "$TLS_DIR/server.key" || true

        set_global_setting_if_supported \
            "tls certfile" "$TLS_DIR/server.crt" || true

        if [[ -f "$TLS_DIR/ca.pem" ]]; then
            set_global_setting_if_supported \
                "tls cafile" "$TLS_DIR/ca.pem" || true
        fi

        if [[ -f "$TLS_DIR/crl.pem" ]]; then
            chown root:root "$TLS_DIR/crl.pem"
            chmod 0644 "$TLS_DIR/crl.pem"
            set_global_setting_if_supported \
                "tls crlfile" "$TLS_DIR/crl.pem" || true
        fi
    fi
}

harden_config_permissions() {
    section "10. HARDENING SAMBA CONFIG PERMISSIONS"

    chown root:root "$CONF"
    chmod 0644 "$CONF"

    # Remove world-write from the Samba config tree, but preserve packaged
    # ownership/group permissions instead of recursively replacing them.
    find /etc/samba -xdev -type f -perm -0002 -exec chmod o-w {} + 2>/dev/null || true
    find /etc/samba -xdev -type d -perm -0002 -exec chmod o-w {} + 2>/dev/null || true

    success "$CONF -> root:root 0644"
}

configure_ufw() {
    section "11. UFW REVIEW"

    if ! command -v ufw >/dev/null 2>&1; then
        info "UFW is not installed."
        return 0
    fi

    ufw status numbered 2>/dev/null || true

    if [[ "$CONFIGURE_UFW" != "1" ]]; then
        info "UFW left unchanged."
        info "Run with CONFIGURE_UFW=1 if Samba should be reachable through UFW."
        return 0
    fi

    if ufw app info Samba >/dev/null 2>&1; then
        ufw allow Samba
        success "Allowed packaged UFW Samba profile."
    elif ufw app info samba >/dev/null 2>&1; then
        ufw allow samba
        success "Allowed packaged UFW samba profile."
    else
        warn "Packaged Samba UFW profile not found."
        warn "No manual ports were opened automatically."
    fi

    if ufw status 2>/dev/null | grep -qi '^Status: active'; then
        ufw reload >/dev/null 2>&1 || true
    fi
}

validate_and_restart() {
    section "12. VALIDATING SAMBA"

    if ! testparm -s "$CONF"; then
        restore_backup
    fi

    success "testparm accepted hardened smb.conf."

    section "13. RESTARTING SAMBA"

    set +e
    restart_existing_samba_services
    rc=$?
    set -e

    case "$rc" in
        0)
            success "Critical Samba service(s) restarted successfully."
            ;;
        2)
            warn "No critical Samba service was detected to restart."
            warn "Configuration was validated, but verify the service layout manually."
            ;;
        *)
            error "A critical Samba service failed to restart."
            journalctl -u smbd -u samba-ad-dc \
                -n 40 --no-pager 2>/dev/null || true
            restore_backup
            ;;
    esac
}

verify() {
    section "14. SECURITY SUMMARY"

    echo
    echo "---- Effective security settings ------------------------"
    testparm -s --parameter-name='server min protocol' 2>/dev/null || true
    testparm -s --parameter-name='client min protocol' 2>/dev/null || true
    testparm -s --parameter-name='server signing' 2>/dev/null || true
    testparm -s --parameter-name='client signing' 2>/dev/null || true
    testparm -s --parameter-name='server smb encrypt' 2>/dev/null || true

    echo
    grep -Ei \
        '^[[:space:]]*(server min protocol|client min protocol|server signing|client signing|server smb encrypt|smb encrypt|restrict anonymous|map to guest|null passwords|usershare max shares|usershare allow guests)[[:space:]]*=' \
        "$CONF" || true

    echo
    echo "---- Shares ---------------------------------------------"
    grep -E \
        '^[[:space:]]*\[[^]]+\]|^[[:space:]]*(path|guest ok|public|only guest|read only|valid users|browseable|write list)[[:space:]]*=' \
        "$CONF" || true

    echo
    echo "---- Samba listeners ------------------------------------"
    ss -ltnup 2>/dev/null |
        grep -E ':(137|138|139|445)[[:space:]]' || true

    echo
    echo "---- Service status -------------------------------------"
    for service in smbd nmbd samba-ad-dc; do
        if service_unit_exists "${service}.service"; then
            printf "%-14s %s\n" "$service:" \
                "$(systemctl is-active "$service" 2>/dev/null || true)"
        fi
    done

    if [[ -d "$SAMBA_SHARE_DIR" ]]; then
        echo
        echo "---- $SAMBA_SHARE_DIR permissions -----------------------"
        find "$SAMBA_SHARE_DIR" \
            -xdev \
            -maxdepth 3 \
            -printf '%M %u:%g %p\n' \
            2>/dev/null || true
    fi
}

create_helper() {
    section "15. CREATING SECURITY CHECK HELPER"

    cat > /usr/local/bin/samba-security-check <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=========================================================="
echo "SAMBA SECURITY CHECK"
echo "=========================================================="

echo
echo "---- testparm --------------------------------------------"
testparm -s /etc/samba/smb.conf 2>&1 || true

echo
echo "---- Security settings ----------------------------------"
grep -Ei \
'^[[:space:]]*(server min protocol|client min protocol|server signing|client signing|server smb encrypt|smb encrypt|restrict anonymous|map to guest|null passwords|usershare max shares|usershare allow guests)[[:space:]]*=' \
/etc/samba/smb.conf 2>/dev/null || true

echo
echo "---- Guest-enabled shares -------------------------------"
grep -niEi \
'^[[:space:]]*(guest ok|public|only guest)[[:space:]]*=[[:space:]]*(yes|true|1)' \
/etc/samba/smb.conf 2>/dev/null || true

echo
echo "---- Listeners -------------------------------------------"
ss -ltnup 2>/dev/null |
grep -E ':(137|138|139|445)[[:space:]]' || true

echo
echo "---- Services --------------------------------------------"
for service in smbd nmbd samba-ad-dc; do
    if systemctl list-unit-files "${service}.service" --no-legend 2>/dev/null |
        awk -v u="${service}.service" '$1 == u { found=1 } END { exit(found ? 0 : 1) }'; then
        printf "%-14s %s\n" "$service:" \
            "$(systemctl is-active "$service" 2>/dev/null || true)"
    fi
done

echo
echo "---- World-writable Samba config ------------------------"
find /etc/samba -xdev -perm -0002 -ls 2>/dev/null || true
EOF

    chown root:root /usr/local/bin/samba-security-check
    chmod 0755 /usr/local/bin/samba-security-check

    success "Created: /usr/local/bin/samba-security-check"
}

require_root

section "SAMBA SECURITY HARDENING"

detect_os
check_samba
backup_config
harden_protocols
harden_authentication
harden_usershares
harden_signing_encryption
disable_guest_share_flags
harden_share_permissions
harden_tls_files_and_optional_settings
harden_config_permissions
configure_ufw
validate_and_restart
verify
create_helper

section "SAMBA HARDENING COMPLETE"

success "Samba hardening completed."
echo
info "Supported systems:"
echo "    Ubuntu 22.04 LTS"
echo "    Ubuntu 24.04 LTS"
echo "    Linux Mint 21.x"
echo
info "Backup:"
echo "    $BACKUP_CONF"
echo
info "Useful checks:"
echo "    sudo testparm -s"
echo "    sudo samba-security-check"
echo "    sudo systemctl status smbd"
echo
info "Default protocol policy: SMB3-only (matches original script)."
echo
info "Optional SMB2.1+ compatibility override:"
echo "    sudo env REQUIRE_SMB3=0 ./samba_harden_ubuntu_mint_v4.sh"
echo
info "Optional UFW configuration:"
echo "    sudo env CONFIGURE_UFW=1 ./samba_harden_ubuntu_mint_v4.sh"
echo "=========================================================="