#!/bin/bash
#
# php_harden.sh - Comprehensive PHP security hardening
#
# Finds ALL php.ini files on the system and applies complete
# security hardening configuration including:
#   - Disable dangerous functions
#   - Hide PHP version
#   - Disable error display (enable logging)
#   - Secure session handling
#   - Database security
#   - File upload restrictions
#   - Remote file inclusion prevention
#

set -Eeuo pipefail

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: This script must be run as root or with sudo"
    exit 1
fi

section "PHP SECURITY HARDENING"

# Backup directory
BACKUP_DIR="/root/php-harden-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

echo "[+] Backup directory: $BACKUP_DIR"

section "FINDING ALL PHP.INI FILES ON SYSTEM"

# Method 1: Use php -i to find php.ini locations
PHP_INI_FILES=()

# Get php.ini for CLI
if command -v php >/dev/null 2>&1; then
    CLI_INI=$(php -i 2>/dev/null | grep "^Loaded Configuration File" | cut -d' ' -f4- | xargs 2>/dev/null || true)
    if [[ -n "$CLI_INI" && "$CLI_INI" != "none" && -f "$CLI_INI" ]]; then
        PHP_INI_FILES+=("$CLI_INI")
        echo "[+] CLI php.ini: $CLI_INI"
    fi
fi

# Get php.ini for Apache (if using mod_php)
if command -v php-cgi >/dev/null 2>&1; then
    CGI_INI=$(php-cgi -i 2>/dev/null | grep "^Loaded Configuration File" | cut -d' ' -f4- | xargs 2>/dev/null || true)
    if [[ -n "$CGI_INI" && "$CGI_INI" != "none" && -f "$CGI_INI" ]]; then
        # Check if already in list
        if [[ ! " ${PHP_INI_FILES[@]} " =~ " ${CGI_INI} " ]]; then
            PHP_INI_FILES+=("$CGI_INI")
            echo "[+] CGI php.ini: $CGI_INI"
        fi
    fi
fi

# Get php.ini for FPM (if installed)
if command -v php-fpm >/dev/null 2>&1; then
    FPM_INI=$(php-fpm -i 2>/dev/null | grep "^Loaded Configuration File" | cut -d' ' -f4- | xargs 2>/dev/null || true)
    if [[ -n "$FPM_INI" && "$FPM_INI" != "none" && -f "$FPM_INI" ]]; then
        if [[ ! " ${PHP_INI_FILES[@]} " =~ " ${FPM_INI} " ]]; then
            PHP_INI_FILES+=("$FPM_INI")
            echo "[+] FPM php.ini: $FPM_INI"
        fi
    fi
fi

# Method 2: Search filesystem for php.ini files
echo
echo "[*] Searching filesystem for additional php.ini files..."

while IFS= read -r ini_file; do
    if [[ -f "$ini_file" && ! " ${PHP_INI_FILES[@]:-} " =~ " ${ini_file} " ]]; then
        PHP_INI_FILES+=("$ini_file")
        echo "[+] Found: $ini_file"
    fi
done < <(find /etc -name "php.ini" 2>/dev/null || true)

# Also check /usr/local/etc
while IFS= read -r ini_file; do
    if [[ -f "$ini_file" && ! " ${PHP_INI_FILES[@]:-} " =~ " ${ini_file} " ]]; then
        PHP_INI_FILES+=("$ini_file")
        echo "[+] Found: $ini_file"
    fi
done < <(find /usr/local/etc -name "php.ini" 2>/dev/null || true)

if [[ ${#PHP_INI_FILES[@]} -eq 0 ]]; then
    echo "[-] ERROR: No php.ini files found!"
    echo "[*] Checked: CLI, CGI, FPM, /etc, /usr/local/etc"
    exit 1
fi

echo
echo "[+] Total php.ini files found: ${#PHP_INI_FILES[@]}"

section "BACKING UP PHP.INI FILES"

declare -A PHP_INI_BACKUPS=()

for php_ini in "${PHP_INI_FILES[@]}"; do
    # Preserve the full path in the backup filename so multiple files named
    # php.ini (apache2/cli/fpm) cannot overwrite one another.
    backup_name="${php_ini#/}"
    backup_name="${backup_name//\//__}"
    backup_path="$BACKUP_DIR/${backup_name}.backup"

    cp -a -- "$php_ini" "$backup_path"
    PHP_INI_BACKUPS["$php_ini"]="$backup_path"

    echo "[+] Backed up: $php_ini"
    echo "    -> $backup_path"
done

section "COMPREHENSIVE PHP SECURITY HARDENING"

# Define all security settings as key=value pairs
declare -A PHP_SETTINGS=(
    # Core engine settings
    ["engine"]="On"
    ["short_open_tag"]="Off"

    # Dangerous functions - CRITICAL
    ["disable_functions"]="exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,eval,assert,create_function"
    ["disable_classes"]=""
    ["enable_dl"]="Off"

    # Version/Information disclosure
    ["expose_php"]="Off"

    # Execution time and limits
    ["max_execution_time"]="30"
    ["max_input_time"]="60"
    ["memory_limit"]="128M"

    # Error handling - CRITICAL
    ["error_reporting"]="E_ALL & ~E_DEPRECATED & ~E_STRICT"
    ["display_errors"]="Off"
    ["display_startup_errors"]="Off"
    ["log_errors"]="On"
    ["ignore_repeated_errors"]="On"
    ["ignore_repeated_source"]="On"
    ["report_memleaks"]="Off"

    # Output and buffering
    ["output_buffering"]="4096"
    ["zlib.output_compression"]="Off"
    ["implicit_flush"]="Off"

    # Precision
    ["precision"]="14"
    ["serialize_precision"]="-1"

    # Garbage collection
    ["zend.enable_gc"]="On"
    ["zend.exception_ignore_args"]="Off"
    ["zend.exception_string_param_max_len"]="0"
    ["zend.assertions"]="-1"

    # Variable handling
    ["variables_order"]="GPCS"
    ["request_order"]="GP"
    ["register_argc_argv"]="Off"
    ["auto_globals_jit"]="On"

    # File uploads - CRITICAL
    ["file_uploads"]="On"
    ["upload_max_filesize"]="2M"
    ["max_file_uploads"]="5"
    ["post_max_size"]="8M"

    # Remote file inclusion - CRITICAL
    ["allow_url_fopen"]="Off"
    ["allow_url_include"]="Off"

    # MIME types and encoding
    ["default_mimetype"]="text/html"
    ["default_charset"]="UTF-8"

    # Directories
    ["doc_root"]=""
    ["user_dir"]=""
    ["auto_prepend_file"]=""
    ["auto_append_file"]=""

    # Network and timeout
    ["default_socket_timeout"]="60"
    ["cli_server.color"]="Off"

    # Database settings - CRITICAL
    ["pdo_mysql.default_socket"]=""
    ["mysqli.max_persistent"]="0"
    ["mysqli.allow_persistent"]="Off"
    ["mysqli.max_links"]="5"
    ["mysqli.default_port"]="3306"
    ["mysqli.default_socket"]=""
    ["mysqli.default_host"]=""
    ["mysqli.default_user"]=""
    ["mysqli.default_pw"]=""
    ["mysqli.reconnect"]="Off"

    # MySQL native driver
    ["mysqlnd.collect_statistics"]="Off"
    ["mysqlnd.collect_memory_statistics"]="Off"

    # PostgreSQL
    ["pgsql.allow_persistent"]="Off"
    ["pgsql.auto_reset_persistent"]="Off"
    ["pgsql.max_persistent"]="0"
    ["pgsql.max_links"]="5"
    ["pgsql.ignore_notice"]="1"
    ["pgsql.log_notice"]="0"

    # ODBC
    ["odbc.allow_persistent"]="Off"
    ["odbc.check_persistent"]="Off"
    ["odbc.max_persistent"]="0"
    ["odbc.max_links"]="5"
    ["odbc.defaultlrl"]="1024"
    ["odbc.defaultbinmode"]="1"

    # BCMath
    ["bcmath.scale"]="0"

    # Session security - CRITICAL
    ["session.save_handler"]="files"
    ["session.use_strict_mode"]="1"
    ["session.use_cookies"]="1"
    ["session.use_only_cookies"]="1"
    ["session.name"]="PHPSESSID"
    ["session.auto_start"]="0"
    ["session.cookie_lifetime"]="0"
    ["session.cookie_path"]="/"
    ["session.cookie_domain"]=""
    ["session.cookie_httponly"]="1"
    ["session.cookie_samesite"]="Strict"
    ["session.serialize_handler"]="php"
    ["session.gc_probability"]="1"
    ["session.gc_divisor"]="1000"
    ["session.gc_maxlifetime"]="1440"
    ["session.referer_check"]=""
    ["session.cache_limiter"]="nocache"
    ["session.cache_expire"]="180"
    ["session.use_trans_sid"]="0"
    ["session.sid_length"]="26"
    ["session.trans_sid_tags"]="a=href,area=href,frame=src,form="
    ["session.sid_bits_per_character"]="5"

    # Mail
    ["SMTP"]="localhost"
    ["smtp_port"]="25"
    ["mail.add_x_header"]="Off"

    # Tidy
    ["tidy.clean_output"]="Off"

    # SOAP
    ["soap.wsdl_cache_enabled"]="1"
    ["soap.wsdl_cache_dir"]="/tmp"
    ["soap.wsdl_cache_ttl"]="86400"
    ["soap.wsdl_cache_limit"]="5"

    # LDAP
    ["ldap.max_links"]="-1"
)

# Safely set a php.ini directive without embedding values inside a sed
# substitution. This avoids failures/corruption when values contain '/', '&',
# backslashes, spaces, or other sed replacement characters.
set_php_ini_value() {
    local file="$1"
    local key="$2"
    local value="$3"
    local out

    out="$(mktemp)"

    awk -v wanted_key="$key" -v wanted_value="$value" '
        BEGIN { found = 0 }

        /^[[:space:]]*[;#]?[[:space:]]*[^=]+[[:space:]]*=/ {
            line = $0
            lhs = line
            sub(/=.*/, "", lhs)

            gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
            sub(/^[;#][[:space:]]*/, "", lhs)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)

            if (lhs == wanted_key) {
                print wanted_key " = " wanted_value
                found = 1
                next
            }
        }

        { print }

        END {
            if (!found) {
                print wanted_key " = " wanted_value
            }
        }
    ' "$file" > "$out"

    cat "$out" > "$file"
    rm -f "$out"
}

for php_ini in "${PHP_INI_FILES[@]}"; do
    echo
    echo "[*] Processing: $php_ini"

    # Create a temporary file for modifications
    TEMP_INI=$(mktemp)
    cp "$php_ini" "$TEMP_INI"

    # Process each setting
    for key in "${!PHP_SETTINGS[@]}"; do
        value="${PHP_SETTINGS[$key]}"

        if grep -Eq "^[[:space:]]*[;#]?[[:space:]]*${key//./\\.}[[:space:]]*=" "$TEMP_INI"; then
            set_php_ini_value "$TEMP_INI" "$key" "$value"
            echo "    [+] Updated: $key = $value"
        else
            set_php_ini_value "$TEMP_INI" "$key" "$value"
            echo "    [+] Added: $key = $value"
        fi
    done

    # Replace original while preserving its existing owner/group/mode.
    ini_uid="$(stat -c '%u' "$php_ini")"
    ini_gid="$(stat -c '%g' "$php_ini")"
    ini_mode="$(stat -c '%a' "$php_ini")"

    install -o "$ini_uid" -g "$ini_gid" -m "$ini_mode" "$TEMP_INI" "$php_ini"
    rm -f "$TEMP_INI"
done

section "CREATING PHP ERROR LOG"

touch /var/log/php_errors.log
chmod 640 /var/log/php_errors.log

# Set ownership based on web server
if id www-data >/dev/null 2>&1; then
    chown www-data:adm /var/log/php_errors.log 2>/dev/null || chown www-data:www-data /var/log/php_errors.log
elif id apache >/dev/null 2>&1; then
    chown apache:apache /var/log/php_errors.log 2>/dev/null || true
fi

echo "[+] Created: /var/log/php_errors.log"

# Update php.ini files to point to this log
for php_ini in "${PHP_INI_FILES[@]}"; do
    if grep -q "^error_log" "$php_ini"; then
        sed -Ei 's|^[[:space:]]*error_log[[:space:]]*=.*|error_log = /var/log/php_errors.log|' "$php_ini"
    else
        echo "error_log = /var/log/php_errors.log" >> "$php_ini"
    fi
done

section "RESTARTING WEB SERVICES"

RESTART_FAILED=0

# Restart Apache if running
if systemctl is-active --quiet apache2 2>/dev/null; then
    echo "[*] Restarting Apache..."
    if systemctl restart apache2 2>/dev/null; then
        echo "[+] Apache restarted successfully"
    else
        echo "[-] ERROR: Apache restart failed"
        RESTART_FAILED=1
    fi
elif systemctl is-active --quiet httpd 2>/dev/null; then
    echo "[*] Restarting Apache (httpd)..."
    if systemctl restart httpd 2>/dev/null; then
        echo "[+] Apache restarted successfully"
    else
        echo "[-] ERROR: Apache restart failed"
        RESTART_FAILED=1
    fi
fi

# Restart PHP-FPM if running
for fpm_service in $(systemctl list-units --type=service --all 2>/dev/null | grep -E 'php.*-fpm|php-fpm' | awk '{print $1}' || true); do
    if systemctl is-active --quiet "$fpm_service" 2>/dev/null; then
        echo "[*] Restarting $fpm_service..."
        if systemctl restart "$fpm_service" 2>/dev/null; then
            echo "[+] $fpm_service restarted successfully"
        else
            echo "[-] ERROR: $fpm_service restart failed"
            RESTART_FAILED=1
        fi
    fi
done

# Restart Nginx if running
if systemctl is-active --quiet nginx 2>/dev/null; then
    echo "[*] Restarting Nginx..."
    if systemctl restart nginx 2>/dev/null; then
        echo "[+] Nginx restarted successfully"
    else
        echo "[-] ERROR: Nginx restart failed"
        RESTART_FAILED=1
    fi
fi

if [[ $RESTART_FAILED -eq 1 ]]; then
    echo
    echo "[!] WARNING: One or more web services failed to restart"
    echo "[*] Rolling back changes..."

    for php_ini in "${PHP_INI_FILES[@]}"; do
        backup_path="${PHP_INI_BACKUPS[$php_ini]:-}"
        if [[ -n "$backup_path" && -f "$backup_path" ]]; then
            cp -a -- "$backup_path" "$php_ini"
            echo "[+] Restored: $php_ini"
        else
            echo "[!] No backup found for: $php_ini"
        fi
    done

    echo "[*] Restarting web services with original config..."
    systemctl restart apache2 2>/dev/null || true
    systemctl restart httpd 2>/dev/null || true
    systemctl restart nginx 2>/dev/null || true
    for fpm_service in $(systemctl list-units --type=service --all 2>/dev/null | grep -E 'php.*-fpm|php-fpm' | awk '{print $1}' || true); do
        systemctl restart "$fpm_service" 2>/dev/null || true
    done

    exit 1
fi

section "VERIFICATION"

echo "[*] PHP configuration settings applied:"
echo

for php_ini in "${PHP_INI_FILES[@]}"; do
    echo "[*] File: $php_ini"
    echo "    [PHP section settings]:"
    grep -E "^(engine|expose_php|display_errors|log_errors|disable_functions|allow_url)" "$php_ini" | head -10 || echo "    (settings being verified)"
    echo
done

section "CRITICAL SECURITY SETTINGS VERIFICATION"

for php_ini in "${PHP_INI_FILES[@]}"; do
    echo "[*] Checking: $php_ini"

    # Check disable_functions
    if grep -q "^disable_functions" "$php_ini"; then
        FUNCS=$(grep "^disable_functions" "$php_ini" | cut -d= -f2- | xargs)
        if [[ "$FUNCS" =~ "exec" && "$FUNCS" =~ "system" && "$FUNCS" =~ "passthru" ]]; then
            echo "    [+] Dangerous functions disabled"
        else
            echo "    [-] WARNING: Some dangerous functions may not be disabled"
        fi
    else
        echo "    [-] WARNING: disable_functions not set"
    fi

    # Check expose_php
    if grep -q "^expose_php\s*=\s*Off" "$php_ini"; then
        echo "    [+] PHP version hidden"
    else
        echo "    [-] WARNING: expose_php not set to Off"
    fi

    # Check error display
    if grep -q "^display_errors\s*=\s*Off" "$php_ini"; then
        echo "    [+] Error display disabled"
    else
        echo "    [-] WARNING: display_errors not set to Off"
    fi

    # Check error logging
    if grep -q "^log_errors\s*=\s*On" "$php_ini"; then
        echo "    [+] Error logging enabled"
    else
        echo "    [-] WARNING: log_errors not set to On"
    fi

    # Check remote file inclusion
    if grep -q "^allow_url_fopen\s*=\s*Off" "$php_ini"; then
        echo "    [+] Remote file inclusion disabled (fopen)"
    else
        echo "    [-] WARNING: allow_url_fopen not set to Off"
    fi

    if grep -q "^allow_url_include\s*=\s*Off" "$php_ini"; then
        echo "    [+] Remote file inclusion disabled (include)"
    else
        echo "    [-] WARNING: allow_url_include not set to Off"
    fi

    echo
done

section "SUMMARY"

echo "[+] PHP security hardening complete!"
echo
echo "Files hardened: ${#PHP_INI_FILES[@]}"
echo "Backup location: $BACKUP_DIR"
echo "Error log: /var/log/php_errors.log"
echo
echo "Verification commands:"
echo "  # Check all php.ini files:"
echo "  php -i | grep 'Loaded Configuration File'"
echo "  php-fpm -i | grep 'Loaded Configuration File'  (if using FPM)"
echo
echo "  # Verify critical settings:"
echo "  grep '^expose_php\|^disable_functions\|^display_errors\|^log_errors' /path/to/php.ini"
echo
echo "  # Test PHP functionality:"
echo "  php -v"
echo "  curl http://localhost -I"
echo
echo "  # Monitor error logs:"
echo "  tail -f /var/log/php_errors.log"