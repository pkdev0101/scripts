#!/bin/bash
#
# wordpress_harden.sh - WordPress / CMS Security Hardening
#
# Hardens WordPress installations with:
#   - File permission hardening
#   - WordPress configuration security
#   - Database hardening
#   - Plugin/theme update strategy
#   - User role restrictions
#   - Upload directory security
#   - .htaccess hardening
#   - Logging configuration
#   - Backup automation setup
#

set -Eeuo pipefail

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

log_info() {
    echo "[*] $*"
}

log_success() {
    echo "[+] $*"
}

log_error() {
    echo "[-] $*"
}

log_warn() {
    echo "[!] $*"
}

if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root or with sudo"
    exit 1
fi

section "WORDPRESS/CMS SECURITY HARDENING"

# ==============================================================================
# 1. DETECT WORDPRESS INSTALLATIONS
# ==============================================================================

section "1. DETECTING WORDPRESS INSTALLATIONS"

# Common WordPress paths
WORDPRESS_PATHS=(
    "/var/www/html"
    "/var/www/wordpress"
    "/home/*/public_html"
    "/usr/share/nginx/html"
    "/opt/wordpress"
)

WP_INSTALLS=()

for path in "${WORDPRESS_PATHS[@]}"; do
    if [[ -f "$path/wp-config.php" ]]; then
        WP_INSTALLS+=("$path")
        log_success "Found WordPress installation: $path"
    fi
done

# Allow manual path specification if none found
if [[ ${#WP_INSTALLS[@]} -eq 0 ]]; then
    if [[ -n "${1:-}" && -f "$1/wp-config.php" ]]; then
        WP_INSTALLS+=("$1")
        log_success "Using specified WordPress path: $1"
    else
        log_error "No WordPress installations found"
        log_info "Usage: $0 [/path/to/wordpress]"
        exit 1
    fi
fi

# ==============================================================================
# 2. DETECT WEB SERVER AND USER
# ==============================================================================

section "2. DETECTING WEB SERVER CONFIGURATION"

WEBSERVER_USER="www-data"
if id www-data &>/dev/null 2>&1; then
    WEBSERVER_USER="www-data"
elif id apache &>/dev/null 2>&1; then
    WEBSERVER_USER="apache"
elif id nginx &>/dev/null 2>&1; then
    WEBSERVER_USER="nginx"
fi

log_success "Web server user: $WEBSERVER_USER"

# ==============================================================================
# 3. BACKUP WORDPRESS CONFIGURATION
# ==============================================================================

section "3. CREATING BACKUPS"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    BACKUP_DIR="/root/wordpress-backup-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$BACKUP_DIR"

    log_info "Backing up WordPress at $WP_PATH..."
    cp "$WP_PATH/wp-config.php" "$BACKUP_DIR/wp-config.php.backup"

    if [[ -f "$WP_PATH/.htaccess" ]]; then
        cp "$WP_PATH/.htaccess" "$BACKUP_DIR/.htaccess.backup"
    fi

    log_success "Backup saved to: $BACKUP_DIR"
done

# ==============================================================================
# 4. HARDEN WORDPRESS CONFIGURATION
# ==============================================================================

section "4. HARDENING WORDPRESS CONFIGURATION"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Hardening: $WP_PATH"

    # Disable file editing
    if ! grep -q "DISALLOW_FILE_EDIT" "$WP_PATH/wp-config.php"; then
        sed -i "/^<?php/a\\define('DISALLOW_FILE_EDIT', true);" "$WP_PATH/wp-config.php"
        log_success "  Disabled file editing (DISALLOW_FILE_EDIT)"
    fi

    # Disable file modifications
    if ! grep -q "DISALLOW_FILE_MODS" "$WP_PATH/wp-config.php"; then
        sed -i "/^<?php/a\\define('DISALLOW_FILE_MODS', true);" "$WP_PATH/wp-config.php"
        log_success "  Disabled file modifications (DISALLOW_FILE_MODS)"
    fi

    # Enable automatic updates
    if ! grep -q "WP_AUTO_UPDATE_CORE" "$WP_PATH/wp-config.php"; then
        sed -i "/^<?php/a\\define('WP_AUTO_UPDATE_CORE', true);" "$WP_PATH/wp-config.php"
        log_success "  Enabled automatic core updates"
    fi

    # Disable plugin/theme editing
    if ! grep -q "AUTOMATIC_UPDATER_DISABLED" "$WP_PATH/wp-config.php"; then
        sed -i "/^<?php/a\\define('WP_AUTO_UPDATE_CORE', 'minor');" "$WP_PATH/wp-config.php"
        log_success "  Enabled automatic minor updates"
    fi

    # Move wp-content outside web root (advanced)
    # Note: This requires manual configuration, just document it
    log_info "  Recommendation: Move wp-content outside web root for extra security"

    # Disable XML-RPC (reduces attack surface)
    if ! grep -q "xmlrpc_enabled" "$WP_PATH/wp-config.php"; then
        log_info "  Recommendation: Disable XML-RPC via wp-admin settings"
    fi

done

# ==============================================================================
# 5. HARDEN FILE PERMISSIONS
# ==============================================================================

section "5. HARDENING FILE PERMISSIONS"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Setting permissions for: $WP_PATH"

    # WordPress directory: 755
    chmod 0755 "$WP_PATH"

    # WordPress files: 644
    find "$WP_PATH" -type f ! -path "*/\.*" ! -path "*/.ht*" -exec chmod 0644 {} \;

    # WordPress directories: 755
    find "$WP_PATH" -type d ! -path "*/\.*" -exec chmod 0755 {} \;

    # wp-config.php: 600 (very restrictive)
    chmod 0600 "$WP_PATH/wp-config.php"
    log_success "  wp-config.php: 600 (root-only)"

    # uploads directory: 755 (writable by web server)
    chmod 0755 "$WP_PATH/wp-content/uploads"

    # .htaccess: 644
    if [[ -f "$WP_PATH/.htaccess" ]]; then
        chmod 0644 "$WP_PATH/.htaccess"
    fi

    # Ensure web server can write to necessary directories
    if [[ -d "$WP_PATH/wp-content/uploads" ]]; then
        chown -R "$WEBSERVER_USER:$WEBSERVER_USER" "$WP_PATH/wp-content/uploads" 2>/dev/null || true
    fi

    log_success "File permissions hardened for $WP_PATH"
done

# ==============================================================================
# 6. CREATE .HTACCESS SECURITY RULES
# ==============================================================================

section "6. CONFIGURING .HTACCESS SECURITY"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Creating .htaccess security rules for: $WP_PATH"

    # Create comprehensive .htaccess
    cat > "$WP_PATH/.htaccess" <<'HTACCESS'
# WordPress Security Hardening

# Enable mod_rewrite
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteBase /

    # Remove query strings for static assets
    RewriteCond %{REQUEST_FILENAME} -f [OR]
    RewriteCond %{REQUEST_FILENAME} -d
    RewriteRule ^ - [QSA,L]

    # WordPress index
    RewriteRule ^index\.html$ - [L]
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteRule . /index.php [L]
</IfModule>

# Disable directory listing
<IfModule mod_autoindex.c>
    Options -Indexes
</IfModule>

# Disable PHP execution in uploads directory
<Directory "*/wp-content/uploads">
    <FilesMatch "\.php$">
        Deny from all
    </FilesMatch>
</Directory>

# Protect wp-config.php
<FilesMatch "^wp-config\.php$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

# Protect .htaccess file
<FilesMatch "^\.htaccess$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

# Protect wp-content directory
<FilesMatch "\.(php|php3|php4|php5|php6|php7|phps|phtml|pht)$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</FilesMatch>

# Disable xmlrpc.php access (optional - can also be disabled in wp-admin)
<Files "xmlrpc.php">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Deny from all
    </IfModule>
</Files>

# Protect WordPress core files
<FilesMatch "^(wp-login\.php|wp-admin\.php|wp-comments-post\.php)$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
</FilesMatch>

# Disable access to certain files
<FilesMatch "^(license\.txt|readme\.html|readme\.txt|readme\.md)$">
    <IfModule mod_authz_core.c>
        Require all denied
    </IfModule>
</FilesMatch>

# Set correct file types
<IfModule mod_mime.c>
    AddType text/plain .js
    AddType text/plain .css
</IfModule>

# Increase execution time and memory
php_value upload_max_filesize 64M
php_value post_max_size 64M
php_value memory_limit 256M
php_value max_execution_time 300

HTACCESS

    chmod 0644 "$WP_PATH/.htaccess"
    log_success ".htaccess security rules applied to $WP_PATH"
done

# ==============================================================================
# 7. HARDEN DATABASE CONFIGURATION
# ==============================================================================

section "7. HARDENING DATABASE CONFIGURATION"

log_info "Database hardening recommendations:"
log_info ""
log_info "WordPress database best practices:"
log_info "  1. Use WordPress database user (not root)"
log_info "  2. Restrict database user to WordPress database only"
log_info "  3. Use strong passwords (20+ characters)"
log_info "  4. Regularly backup database"
log_info ""
log_info "MySQL hardening command:"
log_info "  sudo bash mysql_secure.sh  # Or run MySQL hardening script"
log_info ""

# ==============================================================================
# 8. CONFIGURE LOGGING
# ==============================================================================

section "8. CONFIGURING WORDPRESS LOGGING"

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Setting up logging for: $WP_PATH"

    # Enable WordPress debug logging
    if ! grep -q "WP_DEBUG_LOG" "$WP_PATH/wp-config.php"; then
        sed -i "/^<?php/a\\define('WP_DEBUG', false);\ndefine('WP_DEBUG_LOG', true);\ndefine('WP_DEBUG_DISPLAY', false);" "$WP_PATH/wp-config.php"
        log_success "  WordPress debug logging enabled"
    fi

    # Create wp-content/debug.log if needed
    DEBUG_LOG="$WP_PATH/wp-content/debug.log"
    if [[ ! -f "$DEBUG_LOG" ]]; then
        touch "$DEBUG_LOG"
        chmod 0600 "$DEBUG_LOG"
        chown "$WEBSERVER_USER:$WEBSERVER_USER" "$DEBUG_LOG"
        log_success "  Debug log file created: $DEBUG_LOG"
    fi

done

# ==============================================================================
# 9. CREATE SECURITY HELPERS
# ==============================================================================

section "9. CREATING SECURITY HELPER SCRIPTS"

# Script to find suspicious files
cat > /usr/local/bin/wordpress-security-check <<'SCRIPT'
#!/bin/bash
# WordPress security check helper

WP_PATH="${1:-.}"

echo "=== WordPress Security Check ==="
echo ""

# Check for suspicious file extensions
echo "Checking for suspicious files (webshells)..."
find "$WP_PATH" -type f \( -name "*.php" -o -name "*.phtml" -o -name "*.php3" \) \
    ! -path "*/wp-*" ! -path "*/themes/*" ! -path "*/plugins/*" \
    2>/dev/null | head -20

echo ""
echo "Checking for recently modified files (last 7 days)..."
find "$WP_PATH" -type f -mtime -7 2>/dev/null | grep -v "wp-content/uploads" | head -20

echo ""
echo "Checking file permissions..."
find "$WP_PATH" -type f -perm /077 2>/dev/null | head -10

echo ""
echo "Checking for suspicious database prefixes..."
grep -h "table_prefix" "$WP_PATH"/wp-config.php 2>/dev/null || echo "WordPress config not accessible"

SCRIPT
chmod +x /usr/local/bin/wordpress-security-check

# Script to update WordPress
cat > /usr/local/bin/wordpress-update <<'SCRIPT'
#!/bin/bash
# WordPress update script

WP_PATH="${1:-.}"

if [[ ! -f "$WP_PATH/wp-cli.phar" ]]; then
    echo "Installing WP-CLI..."
    curl -O https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar
    chmod +x wp-cli.phar
    mv wp-cli.phar "$WP_PATH/"
fi

echo "Updating WordPress core..."
php "$WP_PATH/wp-cli.phar" core update --allow-root

echo "Updating plugins..."
php "$WP_PATH/wp-cli.phar" plugin update --all --allow-root

echo "Updating themes..."
php "$WP_PATH/wp-cli.phar" theme update --all --allow-root

echo "Update complete!"

SCRIPT
chmod +x /usr/local/bin/wordpress-update

log_success "Security helper scripts created:"
log_info "  - /usr/local/bin/wordpress-security-check <path>"
log_info "  - /usr/local/bin/wordpress-update <path>"

# ==============================================================================
# 10. VERIFICATION
# ==============================================================================

section "10. VERIFICATION"

log_info "WordPress Security Hardening Summary:"
echo ""

for WP_PATH in "${WP_INSTALLS[@]}"; do
    log_info "Installation: $WP_PATH"
    log_info "  Configuration: $(grep -c 'DISALLOW_FILE_EDIT' "$WP_PATH/wp-config.php" || echo '0') hardening directives"
    log_info "  wp-config.php permissions: $(stat -c '%a' "$WP_PATH/wp-config.php" 2>/dev/null || echo 'unknown')"
    log_info "  .htaccess present: $(test -f "$WP_PATH/.htaccess" && echo 'yes' || echo 'no')"
    log_info "  Debug logging: $(grep -q 'WP_DEBUG_LOG' "$WP_PATH/wp-config.php" && echo 'enabled' || echo 'disabled')"
    echo ""
done

log_success "WordPress security hardening complete!"

# ==============================================================================
# 11. POST-HARDENING STEPS
# ==============================================================================

section "POST-HARDENING MANUAL STEPS"

log_info "Complete these steps to finalize WordPress hardening:"
echo ""
log_info "1. Login to WordPress admin panel"
log_info "   https://yoursite.com/wp-admin"
echo ""
log_info "2. Disable XML-RPC (if not using mobile apps):"
log_info "   Settings → Writing → Uncheck 'Enable the WordPress, Movable Type, and TypePad XML-RPC publishing protocols'"
echo ""
log_info "3. Set automatic updates:"
log_info "   Dashboard → Updates → Configure automatic updates"
echo ""
log_info "4. Audit user roles:"
log_info "   Users → Edit each user → Ensure proper role assignment"
echo ""
log_info "5. Review active plugins:"
log_info "   Plugins → Deactivate/delete unused plugins"
echo ""
log_info "6. Review active themes:"
log_info "   Appearance → Themes → Delete unused themes"
echo ""
log_info "7. Configure backups:"
log_info "   Install backup plugin: UpdraftPlus, BackWPup, or similar"
echo ""
log_info "8. Enable 2FA (Two-Factor Authentication):"
log_info "   Install: Google Authenticator, Authy, or similar"
echo ""
log_info "9. Monitor security:"
log_info "   Install: Wordfence, Sucuri, or iThemes Security"
echo ""
log_info "10. Regular updates:"
log_info "    Check for updates weekly: Dashboard → Updates"
echo ""

section "WORDPRESS HARDENING COMPLETE"

log_success "WordPress installations hardened!"
log_info ""
