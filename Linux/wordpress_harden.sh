#!/usr/bin/env bash
#
# wordpress_harden_ubuntu_mint.sh
#
# WordPress security hardening for:
#   - Linux Mint 21.x (Ubuntu 22.04 base)
#   - Ubuntu 22.04 LTS
#   - Ubuntu 24.04 LTS
#
# Designed for Apache 2.4 and the normal www-data account used by Ubuntu/Mint.
# It does not hard-code a PHP version, so it works with the distribution PHP
# version (commonly PHP 8.1 on Mint 21 / Ubuntu 22.04 and PHP 8.3 on Ubuntu 24.04).
#
# Usage:
#   sudo ./wordpress_harden_ubuntu_mint.sh
#   sudo ./wordpress_harden_ubuntu_mint.sh /var/www/wordpress.local
#

set -Eeuo pipefail
umask 077

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

log_info()    { echo "[*] $*"; }
log_success() { echo "[+] $*"; }
log_warn()    { echo "[!] $*"; }
log_error()   { echo "[-] $*" >&2; }

die() {
    log_error "$*"
    exit 1
}

if [[ $EUID -ne 0 ]]; then
    die "This script must be run as root or with sudo."
fi

section "WORDPRESS SECURITY HARDENING"

# ==============================================================================
# 1. OPERATING SYSTEM / SERVICE DETECTION
# ==============================================================================

section "1. DETECTING OPERATING SYSTEM"

SUPPORTED_OS=0

if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release

    log_success "Detected OS: ${PRETTY_NAME:-unknown}"

    case "${ID:-}" in
        linuxmint)
            case "${VERSION_ID:-}" in
                21|21.*)
                    SUPPORTED_OS=1
                    log_success "Supported Linux Mint 21.x detected"
                    ;;
            esac
            ;;
        ubuntu)
            case "${VERSION_ID:-}" in
                22.04|24.04)
                    SUPPORTED_OS=1
                    log_success "Supported Ubuntu ${VERSION_ID} detected"
                    ;;
            esac
            ;;
    esac

    # Mint and other derivatives may expose Ubuntu in ID_LIKE.
    if [[ "$SUPPORTED_OS" -eq 0 && "${ID_LIKE:-}" == *ubuntu* ]]; then
        log_warn "Ubuntu-family OS detected, but this exact release was not one of the tested targets."
    elif [[ "$SUPPORTED_OS" -eq 0 ]]; then
        log_warn "This script was designed for Linux Mint 21.x, Ubuntu 22.04, and Ubuntu 24.04."
    fi
else
    log_warn "/etc/os-release was not available; continuing with runtime checks."
fi

WEBSERVER_USER="www-data"
WEBSERVER_GROUP="www-data"

id "$WEBSERVER_USER" >/dev/null 2>&1 || \
    die "The expected Ubuntu/Mint web-server account 'www-data' was not found."

if command -v apache2ctl >/dev/null 2>&1; then
    log_success "Apache detected"
else
    log_warn "Apache was not detected. File/config hardening can continue, but Apache validation will be skipped."
fi

if command -v php >/dev/null 2>&1; then
    PHP_VERSION="$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null || true)"
    if [[ -n "$PHP_VERSION" ]]; then
        log_success "Detected PHP: $PHP_VERSION"
    else
        log_warn "PHP command exists but its version could not be read."
    fi
else
    log_warn "PHP CLI was not detected."
fi

# ==============================================================================
# 2. DETECT WORDPRESS INSTALLATIONS
# ==============================================================================

section "2. DETECTING WORDPRESS INSTALLATIONS"

WP_INSTALLS=()

add_wp_install() {
    local candidate="$1"
    local existing

    [[ -d "$candidate" ]] || return 0
    [[ -f "$candidate/wp-config.php" ]] || return 0
    [[ -f "$candidate/wp-settings.php" ]] || return 0

    candidate="$(readlink -f "$candidate")"

    for existing in "${WP_INSTALLS[@]:-}"; do
        [[ "$existing" == "$candidate" ]] && return 0
    done

    WP_INSTALLS+=("$candidate")
    log_success "Found WordPress installation: $candidate"
}

if [[ -n "${1:-}" ]]; then
    REQUESTED_PATH="$(readlink -f "$1" 2>/dev/null || true)"
    [[ -n "$REQUESTED_PATH" ]] || die "Could not resolve WordPress path: $1"

    add_wp_install "$REQUESTED_PATH"
    (( ${#WP_INSTALLS[@]} > 0 )) || \
        die "No valid WordPress installation found at: $REQUESTED_PATH"
else
    # Explicit/common paths.
    for candidate in \
        /var/www/wordpress.local \
        /var/www/html \
        /var/www/wordpress \
        /srv/www/wordpress \
        /opt/wordpress \
        /usr/share/nginx/html
    do
        add_wp_install "$candidate"
    done

    # Discover additional installs. This correctly expands real paths instead
    # of relying on quoted shell globs such as /home/*/public_html.
    while IFS= read -r config_file; do
        add_wp_install "$(dirname "$config_file")"
    done < <(
        find /var/www /srv/www /home /opt \
            -maxdepth 6 \
            -type f \
            -name wp-config.php \
            2>/dev/null || true
    )
fi

(( ${#WP_INSTALLS[@]} > 0 )) || \
    die "No WordPress installations found. Pass the path explicitly if needed."

log_success "Total WordPress installations: ${#WP_INSTALLS[@]}"

# ==============================================================================
# 3. BACKUP
# ==============================================================================

section "3. CREATING BACKUPS"

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_ROOT="/root/wordpress-hardening-backup-${STAMP}"
mkdir -p "$BACKUP_ROOT"

declare -A INSTALL_BACKUPS=()

for WP_PATH in "${WP_INSTALLS[@]}"; do
    SAFE_NAME="${WP_PATH#/}"
    SAFE_NAME="${SAFE_NAME//\//__}"
    INSTALL_BACKUP="$BACKUP_ROOT/$SAFE_NAME"
    INSTALL_BACKUPS["$WP_PATH"]="$INSTALL_BACKUP"

    mkdir -p "$INSTALL_BACKUP"

    cp -a -- "$WP_PATH/wp-config.php" "$INSTALL_BACKUP/wp-config.php"

    if [[ -f "$WP_PATH/.htaccess" ]]; then
        cp -a -- "$WP_PATH/.htaccess" "$INSTALL_BACKUP/root.htaccess"
    fi

    if [[ -f "$WP_PATH/wp-content/uploads/.htaccess" ]]; then
        cp -a -- "$WP_PATH/wp-content/uploads/.htaccess" \
            "$INSTALL_BACKUP/uploads.htaccess"
    fi

    log_success "Backed up configuration for: $WP_PATH"
done

log_success "Backup root: $BACKUP_ROOT"

# ==============================================================================
# wp-config.php HELPERS
# ==============================================================================

set_wp_define() {
    local file="$1"
    local name="$2"
    local php_value="$3"
    local tmp

    tmp="$(mktemp)"

    awk -v wanted="$name" '
        BEGIN {
            replaced = 0
            inserted = 0
        }

        {
            line = $0

            # Replace an existing define() for this exact constant.
            pattern = "^[[:space:]]*define[[:space:]]*\\([[:space:]]*[\047\"]" wanted "[\047\"]"

            if (line ~ pattern) {
                if (!replaced) {
                    print "__WP_REPLACEMENT__"
                    replaced = 1
                }
                next
            }

            # If it does not already exist, place it before WordPress boots.
            if (!replaced && !inserted &&
                (line ~ /That.s all, stop editing/ ||
                 line ~ /^[[:space:]]*require_once[[:space:]]+ABSPATH.*wp-settings\.php/)) {
                print "__WP_REPLACEMENT__"
                inserted = 1
            }

            print line
        }

        END {
            if (!replaced && !inserted) {
                print "__WP_REPLACEMENT__"
            }
        }
    ' "$file" > "$tmp"

    # The replacement text is known/trusted constants controlled by this script.
    local replacement
    replacement="define('${name}', ${php_value});"

    awk -v repl="$replacement" '
        $0 == "__WP_REPLACEMENT__" { print repl; next }
        { print }
    ' "$tmp" > "${tmp}.2"

    # Keep original ownership and mode while writing atomically.
    local uid gid mode
    uid="$(stat -c '%u' "$file")"
    gid="$(stat -c '%g' "$file")"
    mode="$(stat -c '%a' "$file")"

    install -o "$uid" -g "$gid" -m "$mode" "${tmp}.2" "$file"
    rm -f "$tmp" "${tmp}.2"
}

# ==============================================================================
# 4. HARDEN WORDPRESS CONFIGURATION
# ==============================================================================

section "4. HARDENING WORDPRESS CONFIGURATION"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    WP_CONFIG="$WP_PATH/wp-config.php"

    log_info "Hardening: $WP_PATH"

    # Prevent editors in wp-admin from modifying PHP theme/plugin files.
    set_wp_define "$WP_CONFIG" "DISALLOW_FILE_EDIT" "true"

    # Keep WordPress debugging off on a hardened site.
    set_wp_define "$WP_CONFIG" "WP_DEBUG" "false"
    set_wp_define "$WP_CONFIG" "WP_DEBUG_DISPLAY" "false"

    # Allow WordPress core security/maintenance updates.
    # We intentionally DO NOT set DISALLOW_FILE_MODS=true because doing so
    # conflicts with WordPress/plugin/theme update workflows.
    set_wp_define "$WP_CONFIG" "WP_AUTO_UPDATE_CORE" "true"

    log_success "  DISALLOW_FILE_EDIT = true"
    log_success "  WP_DEBUG = false"
    log_success "  WP_DEBUG_DISPLAY = false"
    log_success "  WP_AUTO_UPDATE_CORE = true"
done

# ==============================================================================
# 5. FILE PERMISSIONS
# ==============================================================================

section "5. HARDENING FILE PERMISSIONS"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Setting permissions for: $WP_PATH"

    # Normal WordPress read permissions.
    find "$WP_PATH" -xdev -type d -exec chmod 0755 {} +
    find "$WP_PATH" -xdev -type f -exec chmod 0644 {} +

    # wp-config.php contains database credentials. Apache needs read access,
    # so root:www-data + 0640 is restrictive without making the site unreadable.
    chown root:"$WEBSERVER_GROUP" "$WP_PATH/wp-config.php"
    chmod 0640 "$WP_PATH/wp-config.php"

    # Uploads must be writable by the web server for normal media uploads.
    if [[ -d "$WP_PATH/wp-content/uploads" ]]; then
        chown -R "$WEBSERVER_USER:$WEBSERVER_GROUP" "$WP_PATH/wp-content/uploads"
        find "$WP_PATH/wp-content/uploads" -type d -exec chmod 0755 {} +
        find "$WP_PATH/wp-content/uploads" -type f -exec chmod 0644 {} +
    fi

    log_success "  wp-config.php: root:${WEBSERVER_GROUP} 0640"
    log_success "  WordPress directories: 0755"
    log_success "  WordPress files: 0644"
done

# ==============================================================================
# 6. APACHE / .HTACCESS HARDENING
# ==============================================================================

section "6. CONFIGURING APACHE .HTACCESS SECURITY"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Configuring .htaccess for: $WP_PATH"

    # Preserve WordPress's normal front-controller rewriting while adding
    # Apache 2.4-compatible protections. Do not place <Directory> blocks inside
    # .htaccess; Apache does not allow that context.
    cat > "$WP_PATH/.htaccess" <<'HTACCESS'
# BEGIN WordPress Security Lab Hardening

Options -Indexes

<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>

# Prevent direct web access to configuration/metadata files.
<Files "wp-config.php">
    Require all denied
</Files>

<Files ".htaccess">
    Require all denied
</Files>

<FilesMatch "^(license\.txt|readme\.html|readme\.txt|readme\.md)$">
    Require all denied
</FilesMatch>

# XML-RPC is disabled for this hardened lab. Remove this block if the site
# intentionally uses a service that requires xmlrpc.php.
<Files "xmlrpc.php">
    Require all denied
</Files>

# END WordPress Security Lab Hardening
HTACCESS

    chmod 0644 "$WP_PATH/.htaccess"

    # Block PHP execution specifically inside uploads. Keeping this rule in an
    # uploads-local .htaccess avoids accidentally denying legitimate WordPress
    # core/plugin/theme PHP files.
    if [[ -d "$WP_PATH/wp-content/uploads" ]]; then
        cat > "$WP_PATH/wp-content/uploads/.htaccess" <<'UPLOADS_HTACCESS'
# Prevent uploaded files from being executed as PHP.
<FilesMatch "\.(?i:php|php[0-9]+|phtml|pht|phar)$">
    Require all denied
</FilesMatch>

Options -ExecCGI
UPLOADS_HTACCESS

        chown "$WEBSERVER_USER:$WEBSERVER_GROUP" \
            "$WP_PATH/wp-content/uploads/.htaccess"
        chmod 0644 "$WP_PATH/wp-content/uploads/.htaccess"
    fi

    log_success "Apache .htaccess rules written"
done

# ==============================================================================
# 7. DATABASE CONFIGURATION CHECK
# ==============================================================================

section "7. CHECKING WORDPRESS DATABASE CONFIGURATION"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    WP_CONFIG="$WP_PATH/wp-config.php"

    # Only report the configured database username; never print DB_PASSWORD.
    DB_USER_VALUE="$(
        sed -nE "s/^[[:space:]]*define[[:space:]]*\([[:space:]]*['\"]DB_USER['\"][[:space:]]*,[[:space:]]*['\"]([^'\"]*)['\"].*/\1/p" \
            "$WP_CONFIG" | head -1
    )"

    if [[ -z "$DB_USER_VALUE" ]]; then
        log_warn "$WP_PATH: Could not determine DB_USER from wp-config.php"
    elif [[ "$DB_USER_VALUE" == "root" ]]; then
        log_warn "$WP_PATH: WordPress is configured to use database account 'root'."
        log_warn "Use a dedicated database account limited to the WordPress database."
    else
        log_success "$WP_PATH: dedicated database user configured: $DB_USER_VALUE"
    fi
done

# ==============================================================================
# 8. REMOVE/RESTRICT DEBUG LOG
# ==============================================================================

section "8. CHECKING WORDPRESS DEBUG LOGS"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    DEBUG_LOG="$WP_PATH/wp-content/debug.log"

    if [[ -f "$DEBUG_LOG" ]]; then
        chmod 0640 "$DEBUG_LOG"
        chown "$WEBSERVER_USER:$WEBSERVER_GROUP" "$DEBUG_LOG"
        log_warn "Existing debug log retained but restricted: $DEBUG_LOG"
        log_info "Remove it when it is no longer needed."
    else
        log_success "No wp-content/debug.log present"
    fi
done

# ==============================================================================
# 9. SECURITY / UPDATE HELPERS
# ==============================================================================

section "9. CREATING WORDPRESS HELPER COMMANDS"

cat > /usr/local/bin/wordpress-security-check <<'SECURITY_HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

WP_PATH="${1:-.}"

if [[ ! -f "$WP_PATH/wp-config.php" || ! -f "$WP_PATH/wp-settings.php" ]]; then
    echo "ERROR: Not a WordPress installation: $WP_PATH" >&2
    exit 1
fi

echo "=== WordPress Security Check ==="
echo
echo "WordPress path: $WP_PATH"
echo
echo "World-writable files/directories:"
find "$WP_PATH" -xdev \( -type f -o -type d \) -perm -0002 -print 2>/dev/null | head -50
echo
echo "PHP-like files inside uploads:"
find "$WP_PATH/wp-content/uploads" -type f \
    \( -iname "*.php" -o -iname "*.phtml" -o -iname "*.phar" -o -iname "*.pht" \) \
    -print 2>/dev/null | head -50
echo
echo "wp-config.php permissions:"
stat -c '%U:%G %a %n' "$WP_PATH/wp-config.php" 2>/dev/null || true
SECURITY_HELPER

chmod 0755 /usr/local/bin/wordpress-security-check

cat > /usr/local/bin/wordpress-update <<'UPDATE_HELPER'
#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Run this helper with sudo." >&2
    exit 1
fi

WP_PATH="${1:-.}"
WPCLI="/usr/local/lib/wp-cli.phar"
WPCLI_URL="https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"

if [[ ! -f "$WP_PATH/wp-config.php" || ! -f "$WP_PATH/wp-settings.php" ]]; then
    echo "ERROR: Not a WordPress installation: $WP_PATH" >&2
    exit 1
fi

if [[ ! -f "$WPCLI" ]]; then
    echo "[*] Installing WP-CLI to $WPCLI"
    command -v curl >/dev/null 2>&1 || {
        echo "ERROR: curl is required to download WP-CLI." >&2
        exit 1
    }
    mkdir -p /usr/local/lib
    curl -fsSL "$WPCLI_URL" -o "$WPCLI"
    chmod 0755 "$WPCLI"
fi

# Some hardened CLI PHP profiles disable proc_open(). Override that directive
# for this administrative WP-CLI process only.
WP=(php -d disable_functions= "$WPCLI" --path="$WP_PATH" --allow-root)

echo "[*] Current WordPress version:"
"${WP[@]}" core version

echo "[*] Updating WordPress core..."
"${WP[@]}" core update

echo "[*] Updating plugins..."
"${WP[@]}" plugin update --all

echo "[*] Updating themes..."
"${WP[@]}" theme update --all

echo "[+] WordPress updates complete"
UPDATE_HELPER

chmod 0755 /usr/local/bin/wordpress-update

log_success "Created /usr/local/bin/wordpress-security-check"
log_success "Created /usr/local/bin/wordpress-update"

# ==============================================================================
# 10. VALIDATION
# ==============================================================================

section "10. VALIDATING HARDENED WORDPRESS"

VALIDATION_FAILED=0

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Validating: $WP_PATH"

    # Verify PHP syntax of wp-config.php without executing WordPress.
    if command -v php >/dev/null 2>&1; then
        if php -d disable_functions= -l "$WP_PATH/wp-config.php" >/dev/null 2>&1; then
            log_success "  wp-config.php PHP syntax valid"
        else
            log_error "  wp-config.php contains a PHP syntax error"
            VALIDATION_FAILED=1
        fi
    fi

    MODE="$(stat -c '%a' "$WP_PATH/wp-config.php" 2>/dev/null || true)"
    OWNER="$(stat -c '%U:%G' "$WP_PATH/wp-config.php" 2>/dev/null || true)"

    if [[ "$MODE" == "640" && "$OWNER" == "root:${WEBSERVER_GROUP}" ]]; then
        log_success "  wp-config.php permissions valid ($OWNER $MODE)"
    else
        log_warn "  Unexpected wp-config.php ownership/mode: $OWNER $MODE"
    fi

    if grep -q "DISALLOW_FILE_EDIT" "$WP_PATH/wp-config.php"; then
        log_success "  DISALLOW_FILE_EDIT configured"
    else
        log_error "  DISALLOW_FILE_EDIT missing"
        VALIDATION_FAILED=1
    fi

    if [[ -f "$WP_PATH/wp-content/uploads/.htaccess" ]]; then
        log_success "  uploads PHP-execution protection present"
    else
        log_warn "  uploads .htaccess not present"
    fi
done

if command -v apache2ctl >/dev/null 2>&1; then
    log_info "Checking Apache configuration..."
    if apache2ctl configtest; then
        log_success "Apache configuration test passed"
    else
        log_error "Apache configuration test failed"
        VALIDATION_FAILED=1
    fi
fi

# Reload Apache so changed .htaccess/config state is used by new requests.
if systemctl is-active --quiet apache2 2>/dev/null; then
    if systemctl reload apache2; then
        log_success "Apache reloaded successfully"
    else
        log_warn "Apache reload failed. Existing server process was left running."
        VALIDATION_FAILED=1
    fi
fi

# ==============================================================================
# 11. SUMMARY
# ==============================================================================

section "WORDPRESS HARDENING SUMMARY"

echo "Supported targets:"
echo "  - Linux Mint 21.x"
echo "  - Ubuntu 22.04 LTS"
echo "  - Ubuntu 24.04 LTS"
echo
echo "Installations processed: ${#WP_INSTALLS[@]}"
echo "Backup location:        $BACKUP_ROOT"
echo
echo "Applied:"
echo "  - Disabled WordPress theme/plugin source editor"
echo "  - Disabled WordPress debug display"
echo "  - Enabled automatic WordPress core updates"
echo "  - Protected wp-config.php as root:www-data 0640"
echo "  - Standardized directories/files to 0755/0644"
echo "  - Kept uploads writable by www-data"
echo "  - Disabled PHP execution in wp-content/uploads"
echo "  - Disabled XML-RPC at Apache level"
echo "  - Protected configuration/readme files"
echo "  - Disabled directory listings"
echo "  - Added security/update helper commands"
echo
echo "Useful checks:"
for WP_PATH in "${WP_INSTALLS[@]}"; do
    echo "  wordpress-security-check '$WP_PATH'"
    echo "  sudo wordpress-update '$WP_PATH'"
done

if [[ "$VALIDATION_FAILED" -ne 0 ]]; then
    echo
    log_warn "Hardening completed with one or more validation warnings/errors."
    log_warn "Review the messages above before treating the installation as ready."
    exit 1
fi

echo
log_success "WordPress hardening completed successfully."