#!/usr/bin/env bash
#
# nginx_harden_fixed.sh
#
# Nginx security hardening for:
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#   - Linux Mint 21.x
#   - Linux Mint 22.x
#   - Debian 11 / 12 / 13
#
# Designed as the Nginx counterpart to an Apache hardening script.
#
# It:
#   - backs up /etc/nginx before changes
#   - hides Nginx version information
#   - applies conservative timeout / keepalive hardening
#   - disables directory indexing and ETags
#   - adds common security headers
#   - blocks TRACE/TRACK, dotfiles, and common backup/config files
#   - hardens TLS defaults when SSL is used
#   - audits WebDAV/status/access-log settings
#   - removes an explicit "backdoor" module configuration if found
#   - hardens configuration ACLs and permissions
#   - optionally enables ModSecurity where the distro package is available
#   - validates with nginx -t and automatically restores on failure
#
# Optional:
#   ENABLE_MODSECURITY=1 sudo ./nginx_harden_fixed.sh
#
# Default behavior does NOT install ModSecurity because the Ubuntu package
# availability differs between supported releases.
#

set -Eeuo pipefail
umask 077

NGINX_DIR="/etc/nginx"
MAIN_CONF="/etc/nginx/nginx.conf"
GLOBAL_HARDEN_CONF="/etc/nginx/conf.d/zz-security-hardening.conf"
SERVER_HARDEN_SNIPPET="/etc/nginx/snippets/zz-security-hardening-server.conf"
BACKUP_DIR="$(mktemp -d /root/nginx-backup-XXXXXXXX)"
ENABLE_MODSECURITY="${ENABLE_MODSECURITY:-0}"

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

restore_backup() {
    echo
    warn "Nginx hardening validation failed."
    info "Restoring original Nginx configuration..."

    if [[ -d "$BACKUP_DIR/nginx" ]]; then
        rm -rf "$NGINX_DIR"
        cp -a "$BACKUP_DIR/nginx" "$NGINX_DIR"

        if nginx -t >/dev/null 2>&1; then
            if systemctl is-active --quiet nginx; then
                systemctl reload nginx 2>/dev/null || true
            fi
            success "Original Nginx configuration restored."
        else
            error "Backup was restored, but nginx -t still reports an error."
            error "Review the pre-existing configuration manually."
        fi
    else
        error "Backup directory is unavailable: $BACKUP_DIR/nginx"
    fi

    exit 1
}

# ==============================================================================
# BASIC CHECKS
# ==============================================================================

section "NGINX SECURITY HARDENING"

[[ $EUID -eq 0 ]] || die "Run this script with sudo/root."

[[ -r /etc/os-release ]] || die "/etc/os-release is missing."

# shellcheck disable=SC1091
. /etc/os-release

SUPPORTED=0

case "${ID:-}" in
    ubuntu)
        case "${VERSION_ID:-}" in
            22.04|24.04)
                SUPPORTED=1
                ;;
        esac
        ;;
    linuxmint)
        case "${VERSION_ID:-}" in
            21|21.*|22|22.*)
                SUPPORTED=1
                ;;
        esac
        ;;
    debian)
        case "${VERSION_ID:-}" in
            11|12|13)
                SUPPORTED=1
                ;;
        esac
        ;;
esac

[[ "$SUPPORTED" -eq 1 ]] || \
    die "Supported targets are Debian 11/12/13, Ubuntu 22.04/24.04 and Linux Mint 21.x/22.x."

success "Detected OS: ${PRETTY_NAME:-unknown}"

[[ -d "$NGINX_DIR" ]] || \
    die "/etc/nginx does not exist. Nginx does not appear to be installed."

command -v nginx >/dev/null 2>&1 || die "nginx command was not found."
command -v systemctl >/dev/null 2>&1 || die "systemctl command was not found."

NGINX_VERSION="$(nginx -v 2>&1 | sed -n 's|^nginx version: nginx/||p')"
success "Detected Nginx: ${NGINX_VERSION:-unknown}"

# Verify the existing configuration before changing it. Do not harden a broken
# starting configuration because rollback would simply restore a broken state.
if ! nginx -t; then
    die "Existing Nginx configuration is invalid. Fix it before hardening."
fi

# ==============================================================================
# BACKUP
# ==============================================================================

section "BACKING UP NGINX CONFIGURATION"

mkdir -p "$BACKUP_DIR"
cp -a "$NGINX_DIR" "$BACKUP_DIR/nginx"

success "Backup created:"
echo "    $BACKUP_DIR/nginx"

# ==============================================================================
# GLOBAL HTTP HARDENING
# ==============================================================================

section "APPLYING GLOBAL NGINX HARDENING"

mkdir -p /etc/nginx/conf.d /etc/nginx/snippets

cat > "$GLOBAL_HARDEN_CONF" <<'EOF'
# Managed by nginx_harden_fixed.sh
#
# This file is loaded in the http{} context by the standard Debian/Ubuntu/Mint
# /etc/nginx/nginx.conf.

# Hide Nginx version information in generated error pages and Server headers.
server_tokens off;

# Do not generate directory indexes unless a more-specific context explicitly
# overrides this setting.
autoindex off;

# Avoid exposing filesystem-derived ETag metadata.
etag off;

# Connection/request timeout hardening.
keepalive_timeout 5s;
keepalive_requests 100;
client_header_timeout 15s;
client_body_timeout 15s;
send_timeout 30s;
reset_timedout_connection on;

# Avoid passing common application technology disclosure headers from upstreams.
proxy_hide_header X-Powered-By;
fastcgi_hide_header X-Powered-By;

# Generic security headers. These values are intentionally conservative so they
# do not impose an application-specific Content-Security-Policy.
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

# Retained for parity with legacy security checklists. Modern browsers rely on
# CSP instead of this header.
add_header X-XSS-Protection "1; mode=block" always;

# TLS defaults that are safe to add globally without duplicating the standard
# Ubuntu/Mint nginx.conf directives. ssl_protocols and
# ssl_prefer_server_ciphers are hardened in-place in nginx.conf below.
ssl_session_tickets off;
ssl_ciphers "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
EOF

# Defensive cleanup: these directives are commonly already present in the
# Debian/Ubuntu/Mint nginx.conf http{} block. They must never remain in this managed
# conf.d file because duplicate http-context definitions can make nginx -t fail.
sed -i -E \
    '/^[[:space:]]*ssl_protocols[[:space:]]+/Id;
     /^[[:space:]]*ssl_prefer_server_ciphers[[:space:]]+/Id' \
    "$GLOBAL_HARDEN_CONF"

chown root:root "$GLOBAL_HARDEN_CONF"
chmod 0644 "$GLOBAL_HARDEN_CONF"

success "Global hardening written:"
echo "    $GLOBAL_HARDEN_CONF"

if grep -Eq \
    '^[[:space:]]*(ssl_protocols|ssl_prefer_server_ciphers)[[:space:]]+' \
    "$GLOBAL_HARDEN_CONF"; then
    die "Internal safety check failed: duplicate-prone TLS directives remain in $GLOBAL_HARDEN_CONF"
fi

# Confirm that the distro's nginx.conf includes conf.d in the http context.
if ! grep -Eq \
    '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf;' \
    "$MAIN_CONF"; then

    warn "The standard conf.d/*.conf include was not found in nginx.conf."
    warn "The hardening file may not be active on this non-standard configuration."
fi

# ==============================================================================
# HARDEN STANDARD UBUNTU/MINT TLS DIRECTIVES IN NGINX.CONF
# ==============================================================================

section "HARDENING MAIN NGINX TLS SETTINGS"

# Debian/Ubuntu/Mint normally define ssl_protocols and ssl_prefer_server_ciphers
# directly in the http{} block of /etc/nginx/nginx.conf. Defining them again
# from conf.d can produce duplicate-directive failures, so update them in place.
set_nginx_main_directive() {
    local directive="$1"
    local value="$2"

    if grep -Eq "^[[:space:]]*${directive}[[:space:]]+" "$MAIN_CONF"; then
        sed -i -E \
            "s|^([[:space:]]*)${directive}[[:space:]]+[^;]+;|\1${directive} ${value};|" \
            "$MAIN_CONF"
        success "$directive -> $value"
    else
        warn "$directive was not found in $MAIN_CONF."
        warn "It was not appended automatically because placement must remain inside http{}."
    fi
}

set_nginx_main_directive "ssl_protocols" "TLSv1.2 TLSv1.3"
set_nginx_main_directive "ssl_prefer_server_ciphers" "on"

# ==============================================================================
# SERVER-LEVEL HARDENING
# ==============================================================================

section "CREATING SERVER-LEVEL SECURITY RULES"

cat > "$SERVER_HARDEN_SNIPPET" <<'EOF'
# Managed by nginx_harden_fixed.sh
#
# This snippet is intended for a server{} context.

# Explicitly reject TRACE and TRACK.
if ($request_method = TRACE) {
    return 405;
}

if ($request_method = TRACK) {
    return 405;
}

# Deny dotfiles/dot-directories while allowing ACME /.well-known/.
if ($uri ~ "(^|/)\.(?!well-known(?:/|$))") {
    return 404;
}

# Deny common backup, source, configuration and dump files.
if ($uri ~* "\.(?:bak|backup|old|orig|save|swp|swo|tmp|conf|ini|log|sql|sh)$") {
    return 404;
}
EOF

chown root:root "$SERVER_HARDEN_SNIPPET"
chmod 0644 "$SERVER_HARDEN_SNIPPET"

success "Server hardening snippet created:"
echo "    $SERVER_HARDEN_SNIPPET"

# ==============================================================================
# APPLY SERVER SNIPPET TO ENABLED SITES
# ==============================================================================

section "APPLYING HARDENING TO ENABLED VIRTUAL HOSTS"

declare -A SEEN_TARGETS=()
SITE_FILES_MODIFIED=0
SITE_FILES_SKIPPED=0

shopt -s nullglob

for enabled in /etc/nginx/sites-enabled/*; do
    [[ -e "$enabled" || -L "$enabled" ]] || continue

    target="$(readlink -f "$enabled" 2>/dev/null || true)"

    if [[ -z "$target" || ! -f "$target" ]]; then
        warn "Skipping unresolved enabled site: $enabled"
        ((SITE_FILES_SKIPPED+=1))
        continue
    fi

    if [[ -n "${SEEN_TARGETS[$target]:-}" ]]; then
        continue
    fi
    SEEN_TARGETS["$target"]=1

    # Remove our exact previous managed include lines, then insert one directly
    # after each conventional "server {" declaration. This makes reruns
    # idempotent without disturbing unrelated configuration.
    sed -i \
        '\|include /etc/nginx/snippets/zz-security-hardening-server.conf; # nginx-security-hardening-managed|d' \
        "$target"

    if grep -Eq '^[[:space:]]*server[[:space:]]*\{[[:space:]]*(#.*)?$' "$target"; then
        sed -i -E \
            '/^[[:space:]]*server[[:space:]]*\{[[:space:]]*(#.*)?$/a\
    include /etc/nginx/snippets/zz-security-hardening-server.conf; # nginx-security-hardening-managed' \
            "$target"

        success "Hardened enabled site: $target"
        ((SITE_FILES_MODIFIED+=1))
    elif grep -Eq '^[[:space:]]*server[[:space:]]*\{' "$target"; then
        warn "Non-standard server{} declaration in: $target"
        warn "Server-level snippet was not inserted automatically."
        ((SITE_FILES_SKIPPED+=1))
    else
        info "No server{} block found in: $target"
    fi
done

shopt -u nullglob

if [[ "$SITE_FILES_MODIFIED" -eq 0 ]]; then
    warn "No standard enabled virtual-host files were modified."
    warn "If your server blocks live elsewhere, manually add this inside each server{}:"
    echo "    include /etc/nginx/snippets/zz-security-hardening-server.conf;"
fi

# ==============================================================================
# OVERRIDE OBVIOUSLY WEAK LOCAL SETTINGS
# ==============================================================================

section "CORRECTING OBVIOUSLY WEAK OVERRIDES"

# A server/location-specific value can override the global value. Correct a
# limited set of clearly weaker active settings without rewriting virtual hosts.
while IFS= read -r -d '' conf; do
    [[ "$conf" == "$GLOBAL_HARDEN_CONF" ]] && continue
    [[ "$conf" == "$SERVER_HARDEN_SNIPPET" ]] && continue

    sed -i -E \
        's/^([[:space:]]*)server_tokens[[:space:]]+on[[:space:]]*;/\1server_tokens off;/I' \
        "$conf"

    sed -i -E \
        's/^([[:space:]]*)autoindex[[:space:]]+on[[:space:]]*;/\1autoindex off;/I' \
        "$conf"

    sed -i -E \
        's/^([[:space:]]*)ssl_session_tickets[[:space:]]+on[[:space:]]*;/\1ssl_session_tickets off;/I' \
        "$conf"

done < <(find "$NGINX_DIR" -xdev -type f -name '*.conf' -print0)

success "Weak server_tokens/autoindex/session-ticket overrides corrected where found."

# ==============================================================================
# REVIEW WEBDAV / STATUS / LOGGING
# ==============================================================================

section "REVIEWING NGINX FEATURES OF SECURITY INTEREST"

if nginx -V 2>&1 | grep -q -- '--with-http_dav_module'; then
    info "Nginx was compiled with the HTTP DAV module."
    DAV_HITS="$(
        grep -RniE \
            '^[[:space:]]*dav_methods[[:space:]]+' \
            "$NGINX_DIR" \
            --include='*.conf' \
            2>/dev/null || true
    )"

    if [[ -n "$DAV_HITS" ]]; then
        warn "Active WebDAV method directives were found:"
        echo "$DAV_HITS"
        warn "They were not removed automatically because some applications require WebDAV."
    else
        success "No active dav_methods directives found."
    fi
else
    success "HTTP DAV module is not compiled into this Nginx build."
fi

STATUS_HITS="$(
    grep -RniE \
        '^[[:space:]]*stub_status([[:space:]]+on)?[[:space:]]*;' \
        "$NGINX_DIR" \
        --include='*.conf' \
        2>/dev/null || true
)"

if [[ -n "$STATUS_HITS" ]]; then
    warn "stub_status is configured:"
    echo "$STATUS_HITS"
    warn "Ensure its location is restricted to localhost or trusted monitoring hosts."
else
    success "No stub_status endpoint found."
fi

LOG_OFF_HITS="$(
    grep -RniE \
        '^[[:space:]]*access_log[[:space:]]+off[[:space:]]*;' \
        "$NGINX_DIR" \
        --include='*.conf' \
        2>/dev/null || true
)"

if [[ -n "$LOG_OFF_HITS" ]]; then
    warn "Some contexts disable access logging:"
    echo "$LOG_OFF_HITS"
    warn "Review these manually if request auditing is required."
else
    success "No explicit 'access_log off' directives found."
fi

# ==============================================================================
# REMOVE EXPLICIT BACKDOOR MODULE ARTIFACTS
# ==============================================================================

section "CHECKING FOR EXPLICIT BACKDOOR MODULE CONFIGURATION"

BACKDOOR_FOUND=0

for file in \
    /etc/nginx/modules-enabled/backdoor.conf \
    /etc/nginx/modules-available/backdoor.conf \
    /etc/nginx/conf.d/backdoor.conf
do
    if [[ -e "$file" || -L "$file" ]]; then
        BACKDOOR_FOUND=1
        mkdir -p "$BACKUP_DIR/removed-nginx-items"
        cp -a "$file" \
            "$BACKUP_DIR/removed-nginx-items/$(echo "${file#/}" | tr '/' '_')" \
            2>/dev/null || true
        rm -f "$file"
        success "Removed: $file"
    fi
done

BACKDOOR_LOAD_HITS="$(
    grep -RniE \
        '^[[:space:]]*load_module[[:space:]].*backdoor' \
        "$NGINX_DIR" \
        --include='*.conf' \
        2>/dev/null || true
)"

if [[ -n "$BACKDOOR_LOAD_HITS" ]]; then
    warn "Suspicious load_module line containing 'backdoor' remains:"
    echo "$BACKDOOR_LOAD_HITS"
    warn "Review it manually before exposing Nginx."
elif [[ "$BACKDOOR_FOUND" -eq 0 ]]; then
    success "No explicit backdoor.conf module artifact found."
fi

# Show all dynamic modules for review rather than blindly disabling legitimate
# modules that may be required by an application.
MODULE_LINES="$(
    grep -RniE \
        '^[[:space:]]*load_module[[:space:]]+' \
        "$NGINX_DIR" \
        --include='*.conf' \
        2>/dev/null || true
)"

if [[ -n "$MODULE_LINES" ]]; then
    info "Configured dynamic modules:"
    echo "$MODULE_LINES"
fi

# ==============================================================================
# OPTIONAL MODSECURITY
# ==============================================================================

section "MODSECURITY"

if [[ "$ENABLE_MODSECURITY" == "1" ]]; then
    info "ModSecurity was explicitly requested."

    export DEBIAN_FRONTEND=noninteractive

    if command -v apt-cache >/dev/null 2>&1 && apt-cache show libnginx-mod-http-modsecurity >/dev/null 2>&1; then
        apt-get update -qq

        if apt-get install -y libnginx-mod-http-modsecurity modsecurity-crs; then
            success "Nginx ModSecurity package installed."

            MODSEC_CONF="/etc/nginx/modsecurity.conf"

            if [[ -f "$MODSEC_CONF" ]]; then
                if grep -qiE '^[[:space:]]*SecRuleEngine[[:space:]]+' "$MODSEC_CONF"; then
                    sed -i -E \
                        's/^[[:space:]]*SecRuleEngine[[:space:]]+.*/SecRuleEngine On/I' \
                        "$MODSEC_CONF"
                else
                    printf '\nSecRuleEngine On\n' >> "$MODSEC_CONF"
                fi

                chown root:root "$MODSEC_CONF"
                chmod 0644 "$MODSEC_CONF"
            fi

            if [[ -f /etc/nginx/modsecurity_includes.conf ]]; then
                cat > /etc/nginx/conf.d/zz-modsecurity-hardening.conf <<'EOF'
# Managed by nginx_harden_fixed.sh
modsecurity on;
modsecurity_rules_file /etc/nginx/modsecurity_includes.conf;
EOF
                chmod 0644 /etc/nginx/conf.d/zz-modsecurity-hardening.conf
                chown root:root /etc/nginx/conf.d/zz-modsecurity-hardening.conf
                success "ModSecurity enabled in the Nginx http{} context."
            else
                warn "/etc/nginx/modsecurity_includes.conf was not found."
                warn "ModSecurity package is installed but global enforcement was not added."
            fi
        else
            warn "Could not install the Nginx ModSecurity package."
            warn "Continuing without ModSecurity."
        fi
    else
        warn "libnginx-mod-http-modsecurity is unavailable in the configured repositories."
        warn "Continuing without ModSecurity."
    fi
else
    info "ModSecurity installation not requested."
    info "To attempt it on a release where the package is available:"
    echo "    ENABLE_MODSECURITY=1 sudo $0"
fi

# ==============================================================================
# CONFIGURATION ACL HARDENING
# ==============================================================================

section "HARDENING NGINX CONFIGURATION ACLS"

ACL_BACKUP="$BACKUP_DIR/nginx-acls.txt"

if command -v getfacl >/dev/null 2>&1; then
    getfacl -R -p "$NGINX_DIR" > "$ACL_BACKUP" 2>/dev/null || true

    success "ACL backup saved:"
    echo "    $ACL_BACKUP"

    EXTENDED_ACLS="$(
        getfacl -R -p "$NGINX_DIR" 2>/dev/null |
        grep -E '^(user|group):[^:]+' || true
    )"

    if [[ -n "$EXTENDED_ACLS" ]]; then
        warn "Extended named-user/group ACLs found in $NGINX_DIR:"
        echo "$EXTENDED_ACLS"

        if command -v setfacl >/dev/null 2>&1; then
            info "Removing extended ACLs from Nginx configuration..."

            while IFS= read -r target; do
                [[ -e "$target" ]] || continue
                setfacl -b "$target" 2>/dev/null || true
            done < <(
                find "$NGINX_DIR" -xdev \( -type f -o -type d \) -print
            )

            success "Extended ACL entries removed."
        else
            warn "setfacl is unavailable. Install package 'acl' to remove them."
        fi
    else
        success "No extended named-user/group ACLs found."
    fi
else
    warn "getfacl is unavailable. Install package 'acl' for ACL auditing."
fi

# ==============================================================================
# CONFIG FILE PERMISSIONS
# ==============================================================================

section "SECURING NGINX CONFIGURATION PERMISSIONS"

find "$NGINX_DIR" -xdev -type d -exec chmod o-w {} + 2>/dev/null || true
find "$NGINX_DIR" -xdev -type f -exec chmod o-w {} + 2>/dev/null || true

if [[ -f "$MAIN_CONF" ]]; then
    chown root:root "$MAIN_CONF"
    chmod 0644 "$MAIN_CONF"
    success "$MAIN_CONF -> root:root 644"
fi

chown root:root "$GLOBAL_HARDEN_CONF" "$SERVER_HARDEN_SNIPPET"
chmod 0644 "$GLOBAL_HARDEN_CONF" "$SERVER_HARDEN_SNIPPET"

WORLD_WRITABLE_CONF="$(
    find "$NGINX_DIR" -xdev -type f -perm -0002 -print 2>/dev/null || true
)"

if [[ -n "$WORLD_WRITABLE_CONF" ]]; then
    warn "World-writable Nginx configuration files remain:"
    echo "$WORLD_WRITABLE_CONF"
else
    success "No world-writable Nginx configuration files found."
fi

# ==============================================================================
# TLS PRIVATE KEY PERMISSION REVIEW
# ==============================================================================

section "REVIEWING TLS PRIVATE KEY PERMISSIONS"

KEY_PATHS="$(
    grep -RhE \
        '^[[:space:]]*ssl_certificate_key[[:space:]]+' \
        "$NGINX_DIR" \
        --include='*.conf' \
        2>/dev/null |
    sed -E \
        's/^[[:space:]]*ssl_certificate_key[[:space:]]+([^;]+);.*/\1/' |
    tr -d '"' |
    sort -u || true
)"

if [[ -n "$KEY_PATHS" ]]; then
    while IFS= read -r key; do
        [[ -n "$key" ]] || continue

        # Variables cannot be resolved statically.
        if [[ "$key" == *'$'* ]]; then
            warn "Variable-based TLS key path; review manually: $key"
            continue
        fi

        if [[ -e "$key" ]]; then
            mode="$(stat -Lc '%a' "$key" 2>/dev/null || echo unknown)"
            owner="$(stat -Lc '%U:%G' "$key" 2>/dev/null || echo unknown)"

            echo "    $mode $owner $key"

            # Do not rewrite certificate key ownership automatically because
            # ACME clients such as Certbot may manage these paths.
            if [[ "$mode" != "600" && "$mode" != "640" && "$mode" != "400" && "$mode" != "440" ]]; then
                warn "Private key permissions may be too broad: $key"
            fi
        else
            warn "Configured TLS key does not currently exist: $key"
        fi
    done <<< "$KEY_PATHS"
else
    info "No ssl_certificate_key directives found."
fi

# ==============================================================================
# UFW REVIEW
# ==============================================================================

section "REVIEWING UFW"

if command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -qi '^Status: active'; then
        success "UFW is active."
        ufw status numbered 2>/dev/null | grep -Ei 'Nginx|80/tcp|443/tcp' || \
            info "No Nginx/HTTP/HTTPS UFW rule displayed."

        info "No firewall ports were opened automatically by this hardening script."
    else
        warn "UFW is installed but inactive."
        info "No firewall ports were opened automatically."
    fi
else
    warn "UFW is not installed."
fi

# ==============================================================================
# VALIDATE CONFIGURATION
# ==============================================================================

section "VALIDATING NGINX CONFIGURATION"

echo
info "TLS directive locations before nginx -t:"
grep -RniE \
    '^[[:space:]]*(ssl_protocols|ssl_prefer_server_ciphers|ssl_session_tickets|ssl_ciphers)[[:space:]]+' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
if ! nginx -t; then
    restore_backup
fi

# Confirm the global file is actually in the parsed configuration.
if nginx -T 2>&1 | grep -Fq "# Managed by nginx_harden_fixed.sh"; then
    success "Hardening configuration is present in effective Nginx config."
else
    warn "The generated hardening marker was not found in 'nginx -T'."
    warn "The configuration may use a non-standard include hierarchy."
fi

success "Nginx configuration test passed."

# ==============================================================================
# RESTART NGINX
# ==============================================================================

section "RELOADING NGINX"

if ! systemctl is-active --quiet nginx; then
    warn "Nginx is not currently running. Configuration validated; leaving service stopped."
    info "Start it later with: sudo systemctl start nginx"
elif systemctl reload nginx; then
    success "Nginx reloaded successfully."
else
    error "Nginx reload failed."

    echo
    error "Recent service messages:"
    journalctl -u nginx.service -n 30 --no-pager 2>/dev/null || true

    restore_backup
fi

if systemctl is-active --quiet nginx; then
    success "Nginx is active."
else
    info "Nginx remains stopped; no service was started automatically."
fi

# ==============================================================================
# CREATE SECURITY CHECK HELPER
# ==============================================================================

section "CREATING NGINX SECURITY CHECK HELPER"

cat > /usr/local/bin/nginx-security-check <<'HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

echo "=========================================================="
echo "NGINX SECURITY CHECK"
echo "=========================================================="

echo
echo "---- Version ----------------------------------------------"
nginx -v 2>&1 || true

echo
echo "---- Configuration validation ----------------------------"
nginx -t 2>&1 || true

echo
echo "---- Global hardening ------------------------------------"
cat /etc/nginx/conf.d/zz-security-hardening.conf 2>/dev/null || true

echo
echo "---- Enabled sites / hardening include -------------------"
grep -RniF \
    'include /etc/nginx/snippets/zz-security-hardening-server.conf;' \
    /etc/nginx/sites-enabled /etc/nginx/sites-available \
    2>/dev/null || true

echo
echo "---- Weak overrides --------------------------------------"
grep -RniE \
    '^[[:space:]]*(server_tokens[[:space:]]+on|autoindex[[:space:]]+on|ssl_session_tickets[[:space:]]+on|ssl_protocols.*(TLSv1(\.0)?|TLSv1\.1))' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
echo "---- WebDAV ----------------------------------------------"
grep -RniE \
    '^[[:space:]]*dav_methods[[:space:]]+' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
echo "---- stub_status -----------------------------------------"
grep -RniE \
    '^[[:space:]]*stub_status([[:space:]]+on)?[[:space:]]*;' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
echo "---- Access logging disabled -----------------------------"
grep -RniE \
    '^[[:space:]]*access_log[[:space:]]+off[[:space:]]*;' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
echo "---- World-writable Nginx config -------------------------"
find /etc/nginx -xdev -type f -perm -0002 -ls 2>/dev/null || true

echo
echo "---- Dynamic modules -------------------------------------"
grep -RniE \
    '^[[:space:]]*load_module[[:space:]]+' \
    /etc/nginx \
    --include='*.conf' \
    2>/dev/null || true

echo
echo "---- Service ---------------------------------------------"
systemctl --no-pager --full status nginx 2>/dev/null | head -15 || true
HELPER

chmod 0755 /usr/local/bin/nginx-security-check
chown root:root /usr/local/bin/nginx-security-check

success "Created: /usr/local/bin/nginx-security-check"

# ==============================================================================
# FINAL VERIFICATION / SUMMARY
# ==============================================================================

section "NGINX SECURITY SUMMARY"

echo
echo "---- Effective hardening directives ----------------------"

nginx -T 2>/dev/null |
    grep -Ei \
        '^[[:space:]]*(server_tokens|autoindex|etag|keepalive_timeout|keepalive_requests|client_header_timeout|client_body_timeout|send_timeout|reset_timedout_connection|ssl_protocols|ssl_ciphers|ssl_session_tickets|ssl_prefer_server_ciphers|add_header)[[:space:]]+' |
    head -100 || true

echo
echo "---- Enabled sites ---------------------------------------"

ls -l /etc/nginx/sites-enabled 2>/dev/null || true

echo
echo "---- Server hardening snippet ----------------------------"

cat "$SERVER_HARDEN_SNIPPET"

echo
echo "---- Dynamic modules -------------------------------------"

nginx -V 2>&1 | sed -n '1,3p' || true

echo
echo "---- Configuration permissions ---------------------------"

stat -c '%A %a %U:%G %n' "$MAIN_CONF" "$GLOBAL_HARDEN_CONF" "$SERVER_HARDEN_SNIPPET" \
    2>/dev/null || true

echo
echo "---- Service ---------------------------------------------"

systemctl --no-pager --full status nginx 2>/dev/null | head -15 || true

echo
echo "=========================================================="
success "Nginx hardening complete."
success "Backup:"
echo "    $BACKUP_DIR/nginx"
echo
echo "Useful verification:"
echo "    sudo nginx -t"
echo "    sudo nginx -T"
echo "    sudo nginx-security-check"
echo
echo "Important manual review:"
echo "  - Test every application after hardening."
echo "  - Review WebDAV if dav_methods is configured."
echo "  - Restrict stub_status to trusted hosts if it is required."
echo "  - Review TLS private-key permissions reported above."
echo "  - Add an application-specific CSP only after testing the site."
echo "=========================================================="
