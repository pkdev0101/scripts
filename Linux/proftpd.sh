#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'
umask 077

# ============================================================
# ProFTPD hardening for Ubuntu / Linux Mint / Debian
#
# This script:
#   - backs up /etc/proftpd before changes
#   - preserves the existing proftpd.conf structure/comments
#   - updates/adds security directives in the main server context
#   - removes dangerous DisplayLogin references such as /etc/nbanner
#   - secures any remaining banner file permissions
#   - checks /etc/proftpd/proftpd.conf ownership/permissions
#   - validates config with proftpd -t before restart
#   - restores the backup if validation/restart fails
#
# Screenshot requirements covered:
#   ServerIdent off
#   RequireValidShell on
#   AllowStoreRestart off
#   MaxLoginAttempts 10
#   ShowSymlinks off
#   mod_copy disabled in modules.conf
#   AllowEmptyPasswords off
#   RootLogin off
#   UseIPv6 off
#   TLSStapling on (when mod_tls supports it)
#   no dangerous DisplayLogin /etc/nbanner
#   no anonymous writes
#   chroot users to their home directory
#   TLS protocol restriction
#   CreateHome directory mode 755
#   config/banner permission checks
# ============================================================

CONFIG="/etc/proftpd/proftpd.conf"
PROFTPD_DIR="/etc/proftpd"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/proftpd-backup-$STAMP"
REPORT="/root/proftpd-audit-$STAMP.txt"

echo "=========================================================="
echo "                  PROFTPD HARDENING"
echo "=========================================================="

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "ERROR: run as root:"
    echo "  sudo bash $0"
    exit 1
fi

if ! command -v proftpd >/dev/null 2>&1; then
    echo "ERROR: proftpd is not installed."
    echo "Install it first with:"
    echo "  sudo apt install proftpd-core"
    exit 1
fi

if [[ ! -f "$CONFIG" ]]; then
    echo "ERROR: $CONFIG does not exist."
    exit 1
fi

# ============================================================
# BACKUP
# ============================================================

echo
echo "[*] Backing up ProFTPD configuration..."

mkdir -p "$BACKUP_DIR"
cp -a "$PROFTPD_DIR" "$BACKUP_DIR/proftpd"

echo "[+] Backup created:"
echo "    $BACKUP_DIR/proftpd"

restore_backup() {
    echo
    echo "[!] Restoring original ProFTPD configuration..."
    rm -rf "$PROFTPD_DIR"
    cp -a "$BACKUP_DIR/proftpd" "$PROFTPD_DIR"

    systemctl restart proftpd 2>/dev/null || true

    echo "[+] Restore complete."
    echo "[+] Backup retained at: $BACKUP_DIR"
    exit 1
}

# ============================================================
# BASIC MODULE INVENTORY
# ============================================================

MODULES="$(proftpd -l 2>/dev/null || true)"

have_module() {
    grep -Fqi "$1" <<< "$MODULES"
}

echo
echo "[*] Loaded/compiled ProFTPD modules:"
printf '%s\n' "$MODULES"

# ============================================================
# EDIT MAIN CONFIG IN PLACE
# ============================================================

echo
echo "[*] Applying security directives to $CONFIG ..."

python3 - "$CONFIG" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
text = path.read_text()
lines = text.splitlines(True)

# ------------------------------------------------------------
# Helpers
# ------------------------------------------------------------

def is_comment(line: str) -> bool:
    return line.lstrip().startswith("#")

def directive_regex(key: str):
    return re.compile(rf'^[ \t]*{re.escape(key)}(?:[ \t]+.*)?$', re.I)

def set_global_directive(key: str, value: str):
    """
    Replace the first active top-level directive.
    If absent, insert before the first top-level block (<...>) or at EOF.
    Avoid editing directives inside <VirtualHost>, <Anonymous>, <Directory>, etc.
    """
    global lines

    depth = 0
    pat = directive_regex(key)

    # First pass: replace first active top-level directive.
    for i, line in enumerate(lines):
        stripped = line.strip()

        if stripped.startswith("</"):
            depth = max(0, depth - 1)

        if depth == 0 and not is_comment(line) and pat.match(stripped):
            indent = re.match(r'^\s*', line).group(0)
            lines[i] = f"{indent}{key} {value}\n"
            return

        if stripped.startswith("<") and not stripped.startswith("</") and not stripped.endswith("/>"):
            depth += 1

    # Second pass: insert before first top-level block.
    depth = 0
    insert_at = len(lines)

    for i, line in enumerate(lines):
        stripped = line.strip()
        if depth == 0 and stripped.startswith("<") and not stripped.startswith("</"):
            insert_at = i
            break
        if stripped.startswith("<") and not stripped.startswith("</") and not stripped.endswith("/>"):
            depth += 1
        elif stripped.startswith("</"):
            depth = max(0, depth - 1)

    managed = f"{key} {value}\n"
    lines.insert(insert_at, managed)

def remove_dangerous_displaylogin():
    global lines
    out = []
    pat = re.compile(r'^\s*DisplayLogin\s+(.+?)\s*$', re.I)

    for line in lines:
        if is_comment(line):
            out.append(line)
            continue

        m = pat.match(line)
        if not m:
            out.append(line)
            continue

        target = m.group(1).strip().strip('"').strip("'")

        # Explicit screenshot/backdoor case plus sensitive system files.
        dangerous = (
            target == "/etc/nbanner"
            or target.startswith("/etc/shadow")
            or target.startswith("/etc/gshadow")
            or target.startswith("/etc/passwd")
        )

        if dangerous:
            out.append(f"# SECURITY: removed dangerous DisplayLogin target: {target}\n")
        else:
            out.append(line)

    lines = out

remove_dangerous_displaylogin()

# General screenshot requirements.
set_global_directive("ServerIdent", "off")
set_global_directive("RequireValidShell", "on")
set_global_directive("AllowStoreRestart", "off")
set_global_directive("MaxLoginAttempts", "10")
set_global_directive("ShowSymlinks", "off")
set_global_directive("AllowEmptyPasswords", "off")
set_global_directive("RootLogin", "off")
set_global_directive("UseIPv6", "off")

# Chroot authenticated users to their home directories.
set_global_directive("DefaultRoot", "~")

# Ensure created home directories are not world-writable.
# Screenshot example: CreateHome on 550 dirmode 755 skel /etc/skel
set_global_directive("CreateHome", "on 550 dirmode 755 skel /etc/skel")

path.write_text("".join(lines))
PY

# ============================================================
# DISABLE mod_copy WITHOUT REMOVING OTHER MODULES
# ============================================================

echo
echo "[*] Disabling mod_copy in /etc/proftpd/modules.conf ..."

MODULES_CONF="/etc/proftpd/modules.conf"
if [[ -f "$MODULES_CONF" ]]; then
    python3 - "$MODULES_CONF" <<'PYMOD'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
lines = p.read_text().splitlines(keepends=True)
updated = []
for line in lines:
    if re.match(r'^\s*LoadModule\s+mod_copy\.c(?:\s*(?:#.*)?)?$', line, re.I):
        updated.append('# SECURITY: disabled mod_copy: ' + line.lstrip())
    else:
        updated.append(line)
p.write_text(''.join(updated))
PYMOD
else
    echo "[i] No modules.conf found; check other included configuration files for mod_copy."
fi

# Reject any remaining active mod_copy loading directive in the configuration tree.
if grep -RniE '^[[:space:]]*LoadModule[[:space:]]+mod_copy\.c([[:space:]]|$)' "$PROFTPD_DIR" --include='*.conf'; then
    echo "[!] An active mod_copy LoadModule directive remains; restoring backup."
    restore_backup
fi

# ============================================================
# ANONYMOUS WRITE PROTECTION
# ============================================================

echo
echo "[*] Ensuring anonymous FTP cannot write..."

python3 - "$CONFIG" <<'PY'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
text = p.read_text()
lines = text.splitlines(True)

# Add a WRITE deny block to every active <Anonymous ...> section
# that does not already contain one.
out = []
i = 0

while i < len(lines):
    line = lines[i]

    if line.lstrip().startswith("#") or not re.match(r'^\s*<Anonymous\b', line, re.I):
        out.append(line)
        i += 1
        continue

    block = [line]
    depth = 1
    i += 1

    while i < len(lines) and depth > 0:
        current = lines[i]
        stripped = current.strip()

        if re.match(r'^<Anonymous\b', stripped, re.I):
            depth += 1
        elif re.match(r'^</Anonymous>', stripped, re.I):
            depth -= 1

        block.append(current)
        i += 1

    joined = "".join(block)

    # If WRITE is already explicitly denied, keep the block.
    already_denied = bool(
        re.search(
            r'<Limit\s+WRITE\b[^>]*>.*?\bDenyAll\b.*?</Limit>',
            joined,
            re.I | re.S,
        )
    )

    if not already_denied and len(block) >= 2:
        # Insert before the closing </Anonymous>.
        block.insert(
            -1,
            "  # SECURITY: anonymous users may not upload/modify/delete files\n"
            "  <Limit WRITE>\n"
            "    DenyAll\n"
            "  </Limit>\n"
        )

    out.extend(block)

p.write_text("".join(out))
PY

# ============================================================
# TLS HARDENING
# ============================================================

TLS_CONF="/etc/proftpd/tls.conf"

if have_module "mod_tls.c"; then
    echo
    echo "[*] mod_tls detected; applying TLS hardening..."

    # Debian/Ubuntu commonly include tls.conf conditionally.
    # Use the existing tls.conf when present so we do not disturb main config layout.
    if [[ -f "$TLS_CONF" ]]; then
        python3 - "$TLS_CONF" <<'PY'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
lines = p.read_text().splitlines(True)

def set_directive(key, value):
    global lines
    pat = re.compile(rf'^[ \t]*{re.escape(key)}(?:[ \t]+.*)?$', re.I)

    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        if pat.match(line.strip()):
            indent = re.match(r'^\s*', line).group(0)
            lines[i] = f"{indent}{key} {value}\n"
            return

    # Prefer inserting inside an existing <IfModule mod_tls.c>.
    for i, line in enumerate(lines):
        if re.match(r'^\s*<IfModule\s+mod_tls\.c>\s*$', line, re.I):
            lines.insert(i + 1, f"  {key} {value}\n")
            return

    lines.append(f"\n{key} {value}\n")

set_directive("TLSEngine", "on")
set_directive("TLSProtocol", "TLSv1.2 TLSv1.3")
set_directive("TLSOptions", "NoSessionReuseRequired")

p.write_text("".join(lines))
PY
    else
        echo "[i] $TLS_CONF not present; TLS protocol settings were not created blindly."
    fi
else
    echo
    echo "[i] mod_tls is not compiled/loaded; TLS directives were not added."
fi

# ============================================================
# TLS STAPLING
#
# TLSStapling support varies by ProFTPD build/version.
# Try it only when mod_tls exists, validate, and revert the one directive
# if this build rejects it.
# ============================================================

TLS_STAPLING_ENABLED=0

if have_module "mod_tls.c"; then
    echo
    echo "[*] Testing TLSStapling support..."

    cp -a "$CONFIG" "$BACKUP_DIR/proftpd.conf.pre-stapling"

    # Add to main config because the scoring examples specifically search proftpd.conf.
    python3 - "$CONFIG" <<'PY'
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
lines = p.read_text().splitlines(True)
pat = re.compile(r'^\s*TLSStapling(?:\s+.*)?$', re.I)

for i, line in enumerate(lines):
    if line.lstrip().startswith("#"):
        continue
    if pat.match(line.strip()):
        lines[i] = "TLSStapling on\n"
        break
else:
    # Insert before first block so it remains in server context.
    insert_at = len(lines)
    for i, line in enumerate(lines):
        if line.strip().startswith("<") and not line.strip().startswith("</"):
            insert_at = i
            break
    lines.insert(insert_at, "TLSStapling on\n")

p.write_text("".join(lines))
PY

    if proftpd -t -c "$CONFIG" >/tmp/proftpd-stapling-test.out 2>&1; then
        TLS_STAPLING_ENABLED=1
        echo "[+] TLSStapling on accepted by this ProFTPD build."
    else
        echo "[i] TLSStapling is not accepted by this ProFTPD build."
        echo "[i] Removing that directive to avoid breaking the service."
        cp -a "$BACKUP_DIR/proftpd.conf.pre-stapling" "$CONFIG"
        cat /tmp/proftpd-stapling-test.out || true
    fi
fi

# ============================================================
# CONFIG / INCLUDE PERMISSIONS
# ============================================================

echo
echo "[*] Securing ProFTPD configuration permissions..."

chown root:root "$CONFIG"
chmod 600 "$CONFIG"

# Main ProFTPD configuration tree must not be writable by normal users.
find "$PROFTPD_DIR" -xdev -type d -exec chown root:root {} + 2>/dev/null || true
find "$PROFTPD_DIR" -xdev -type d -exec chmod go-w {} + 2>/dev/null || true

while IFS= read -r -d '' f; do
    chown root:root "$f"
    chmod go-w "$f"
done < <(
    find "$PROFTPD_DIR" -xdev -type f -print0 2>/dev/null
)

# Reassert stricter permission on main config.
chmod 600 "$CONFIG"

# ============================================================
# DISPLAYLOGIN / BANNER FILE PERMISSIONS
# ============================================================

echo
echo "[*] Securing configured login-banner files..."

mapfile -t BANNERS < <(
    grep -RhiE '^[[:space:]]*DisplayLogin[[:space:]]+' "$PROFTPD_DIR" 2>/dev/null |
    sed -E 's/^[[:space:]]*DisplayLogin[[:space:]]+//' |
    sed -E 's/^["'\'']|["'\'']$//g' |
    sort -u
)

for banner in "${BANNERS[@]:-}"; do
    [[ -n "$banner" ]] || continue

    # Relative banners are typically relative to the FTP root/user cwd and cannot
    # safely be resolved globally here. Report rather than guessing.
    if [[ "$banner" != /* ]]; then
        echo "[i] Relative DisplayLogin banner for manual review: $banner"
        continue
    fi

    if [[ -e "$banner" ]]; then
        chown root:root "$banner" 2>/dev/null || true
        chmod 644 "$banner" 2>/dev/null || true
        echo "[+] Secured banner: $banner"
    else
        echo "[i] Configured banner does not currently exist: $banner"
    fi
done

# Explicitly inspect common FTP banner locations for world-write.
for banner in /srv/ftp/welcome.msg /srv/ftp/.message /etc/proftpd/welcome.msg; do
    if [[ -e "$banner" ]]; then
        chown root:root "$banner" 2>/dev/null || true
        chmod 644 "$banner" 2>/dev/null || true
    fi
done

# ============================================================
# AUDIT EXTENDED ACLS
# ============================================================

echo
echo "[*] Checking ProFTPD config ACLs..."

if command -v getfacl >/dev/null 2>&1; then
    getfacl -R -p "$PROFTPD_DIR" > "$BACKUP_DIR/proftpd-acls-before-cleanup.txt" 2>/dev/null || true

    NAMED_ACLS="$(
        getfacl -R -p "$PROFTPD_DIR" 2>/dev/null |
        grep -E '^(user|group):[^:]+' || true
    )"

    if [[ -n "$NAMED_ACLS" ]]; then
        echo "[!] Extended named-user/group ACLs found:"
        echo "$NAMED_ACLS"

        if command -v setfacl >/dev/null 2>&1; then
            echo "[*] Removing extended ACLs from ProFTPD configuration tree..."
            find "$PROFTPD_DIR" -xdev \( -type f -o -type d \) -exec setfacl -b {} + 2>/dev/null || true
            echo "[+] Extended ACLs removed."
        fi
    else
        echo "[+] No named extended ACLs found."
    fi
fi

# ============================================================
# VALIDATION
# ============================================================

echo
echo "=========================================================="
echo "                 VALIDATING PROFTPD"
echo "=========================================================="

VALIDATE_LOG="/tmp/proftpd-config-validation.$$"

if ! proftpd -t -c "$CONFIG" >"$VALIDATE_LOG" 2>&1; then
    echo "[!] ProFTPD configuration validation failed:"
    cat "$VALIDATE_LOG" || true
    rm -f "$VALIDATE_LOG"
    restore_backup
fi

cat "$VALIDATE_LOG" || true
rm -f "$VALIDATE_LOG"

echo "[+] ProFTPD configuration validation passed."

# ============================================================
# SERVICE RESTART
# ============================================================

echo
echo "[*] Restarting ProFTPD..."

systemctl enable proftpd >/dev/null 2>&1 || true

if ! systemctl restart proftpd; then
    echo "[!] ProFTPD restart failed."
    journalctl -u proftpd --no-pager -n 50 || true
    restore_backup
fi

if ! systemctl is-active --quiet proftpd; then
    echo "[!] ProFTPD is not active after restart."
    restore_backup
fi

echo "[+] ProFTPD is active."

# ============================================================
# FINAL SECURITY AUDIT
# ============================================================

echo
echo "=========================================================="
echo "                 PROFTPD SECURITY AUDIT"
echo "=========================================================="

{
    echo "ProFTPD hardening report"
    echo "Generated: $(date)"
    echo
    echo "---- Main config directives ----"
    grep -nEi \
        '^[[:space:]]*(ServerIdent|RequireValidShell|AllowStoreRestart|MaxLoginAttempts|ShowSymlinks|AllowEmptyPasswords|RootLogin|UseIPv6|DefaultRoot|CreateHome|TLSStapling)[[:space:]]+' \
        "$CONFIG" || true

    echo
    echo "---- Dangerous DisplayLogin references ----"
    grep -RniE \
        '^[[:space:]]*DisplayLogin[[:space:]]+(/etc/nbanner|/etc/shadow|/etc/gshadow|/etc/passwd)' \
        "$PROFTPD_DIR" 2>/dev/null || true

    echo
    echo "---- All DisplayLogin directives ----"
    grep -RniE '^[[:space:]]*DisplayLogin[[:space:]]+' "$PROFTPD_DIR" 2>/dev/null || true

    echo
    echo "---- Anonymous WRITE policy ----"
    grep -RniE '<Anonymous|<Limit[[:space:]]+WRITE|DenyAll' "$PROFTPD_DIR" 2>/dev/null || true

    echo
    echo "---- TLS settings ----"
    grep -RniE \
        '^[[:space:]]*(TLSEngine|TLSProtocol|TLSOptions|TLSStapling)[[:space:]]+' \
        "$PROFTPD_DIR" 2>/dev/null || true

    echo
    echo "---- Configuration permissions ----"
    stat -c '%A %a %U:%G %n' "$CONFIG" 2>/dev/null || true

    find "$PROFTPD_DIR" -xdev -type f -perm /022 \
        -exec stat -c 'WRITABLE CONFIG: %A %a %U:%G %n' {} \; 2>/dev/null || true

    echo
    echo "---- Banner permissions ----"
    for banner in /srv/ftp/welcome.msg /srv/ftp/.message /etc/proftpd/welcome.msg; do
        [[ -e "$banner" ]] || continue
        stat -c '%A %a %U:%G %n' "$banner" 2>/dev/null || true
    done

    echo
    echo "---- ProFTPD status ----"
    systemctl is-active proftpd 2>/dev/null || true

    echo
    echo "---- Listener ----"
    ss -lntp 2>/dev/null | grep -E 'proftpd|:21([[:space:]]|$)' || true
} | tee "$REPORT"

# ============================================================
# EXPLICIT SCREENSHOT CHECKS
# ============================================================

echo
echo "=========================================================="
echo "                 SCREENSHOT CHECKS"
echo "=========================================================="

check_directive() {
    local key="$1"
    local value="$2"

    if grep -qiE "^[[:space:]]*${key}[[:space:]]+${value}[[:space:]]*$" "$CONFIG"; then
        echo "PASS: $key $value"
    else
        echo "REVIEW/FAIL: $key $value not found exactly in $CONFIG"
    fi
}

check_directive "ServerIdent" "off"
check_directive "RequireValidShell" "on"
check_directive "AllowStoreRestart" "off"
check_directive "MaxLoginAttempts" "10"
check_directive "ShowSymlinks" "off"
check_directive "AllowEmptyPasswords" "off"
check_directive "RootLogin" "off"
check_directive "UseIPv6" "off"
check_directive "DefaultRoot" "~"

if grep -RqiE '^[[:space:]]*LoadModule[[:space:]]+mod_copy\.c([[:space:]]|$)' "$PROFTPD_DIR" --include='*.conf'; then
    echo "FAIL: mod_copy is still configured to load"
else
    echo "PASS: no active mod_copy LoadModule directive found"
fi

if proftpd -l 2>/dev/null | grep -qi 'mod_copy.c'; then
    echo "REVIEW: mod_copy appears in compiled-in modules; commenting LoadModule may not disable a static module"
fi


if (( TLS_STAPLING_ENABLED )); then
    check_directive "TLSStapling" "on"
else
    echo "INFO: TLSStapling not enabled because this ProFTPD build rejected/does not support it."
fi

if grep -RqiE \
    '^[[:space:]]*DisplayLogin[[:space:]]+(/etc/nbanner|/etc/shadow|/etc/gshadow|/etc/passwd)' \
    "$PROFTPD_DIR" 2>/dev/null; then
    echo "FAIL: dangerous DisplayLogin reference still present"
else
    echo "PASS: no dangerous DisplayLogin /etc/nbanner or sensitive-file reference"
fi

CONFIG_MODE="$(stat -c '%a' "$CONFIG" 2>/dev/null || true)"
CONFIG_OWNER="$(stat -c '%U:%G' "$CONFIG" 2>/dev/null || true)"

if [[ "$CONFIG_OWNER" == "root:root" && "$CONFIG_MODE" == "600" ]]; then
    echo "PASS: $CONFIG is root:root mode 600"
else
    echo "REVIEW: $CONFIG is $CONFIG_OWNER mode $CONFIG_MODE"
fi

echo
echo "=========================================================="
echo "[+] ProFTPD hardening completed."
echo "[+] Configuration: $CONFIG"
echo "[+] Backup:        $BACKUP_DIR/proftpd"
echo "[+] Audit report:  $REPORT"
echo
echo "The script intentionally validates before restart and restores"
echo "the original configuration if the hardened config is rejected."
echo "=========================================================="
