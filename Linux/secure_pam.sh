#!/usr/bin/env bash
set -euo pipefail

# Ubuntu / Linux Mint / Debian PAM hardening
#
# This script:
#   - backs up PAM/security configuration before changing anything
#   - verifies required PAM packages/modules are already installed (no apt/network changes)
#   - removes "nullok"/"nullok_secure" from common-auth/common-password
#   - hardens password quality
#   - enables pam_pwhistory password reuse protection (remember=5)
#   - configures pam_faillock with deny=5 and a 30-minute unlock
#   - enforces: auth required pam_faildelay.so delay=4000000
#   - fixes common PAM/config file ownership and permissions
#   - verifies required PAM modules exist
#   - prints the final active PAM rules
#
# It intentionally preserves unrelated comments and PAM service files.
#
# IMPORTANT:
# The source checklist contained "sucsess"; the valid PAM control keyword
# is "success". This script uses the correct syntax.
#
# Run:
#   sudo bash pam_harden_ubuntu_mint.sh

STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/pam-backup-$STAMP"

COMMON_AUTH="/etc/pam.d/common-auth"
COMMON_PASSWORD="/etc/pam.d/common-password"
COMMON_ACCOUNT="/etc/pam.d/common-account"
PWQUALITY="/etc/security/pwquality.conf"
FAILLOCK="/etc/security/faillock.conf"
LIMITS_CONF="/etc/security/limits.conf"

echo "=========================================================="
echo "                  PAM SECURITY HARDENING"
echo "=========================================================="

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run this script as root:"
    echo "  sudo bash $0"
    exit 1
fi

if [[ ! -d /etc/pam.d ]]; then
    echo "ERROR: /etc/pam.d does not exist."
    exit 1
fi

# ----------------------------------------------------------------------
# BACKUP
# ----------------------------------------------------------------------

echo
echo "[*] Backing up PAM/security configuration..."

mkdir -p "$BACKUP"
cp -a /etc/pam.d "$BACKUP/pam.d"
cp -a /etc/security "$BACKUP/security"
cp -a /etc/login.defs "$BACKUP/login.defs" 2>/dev/null || true

echo "[+] Backup created:"
echo "    $BACKUP"

restore_backup() {
    echo
    echo "[!] Restoring PAM configuration from backup..."
    rm -rf /etc/pam.d
    cp -a "$BACKUP/pam.d" /etc/pam.d

    rm -rf /etc/security
    cp -a "$BACKUP/security" /etc/security

    if [[ -f "$BACKUP/login.defs" ]]; then
        cp -a "$BACKUP/login.defs" /etc/login.defs
    fi

    echo "[+] Restored."
    exit 1
}

# ----------------------------------------------------------------------
# VERIFY REQUIRED PAM PACKAGES ARE PRESENT
# ----------------------------------------------------------------------
# Do NOT run apt update/install here. Competition images may have no network,
# and PAM package reinstalls can overwrite intended local configuration.

echo
echo "[*] Verifying required PAM packages are installed..."

REQUIRED_PACKAGES=(
    libpam0g
    libpam-modules
    libpam-modules-bin
    libpam-runtime
    libpam-pwquality
)

PKG_MISSING=0
for pkg in "${REQUIRED_PACKAGES[@]}"; do
    if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'ok installed'; then
        echo "[+] $pkg is installed"
    else
        echo "[!] Required package is missing: $pkg"
        PKG_MISSING=1
    fi
done

if [[ "$PKG_MISSING" -ne 0 ]]; then
    echo "[!] Install missing PAM package(s) from the approved repository, then rerun."
    echo "[!] No PAM stack changes have been made yet."
    exit 1
fi

# ----------------------------------------------------------------------
# VERIFY REQUIRED MODULES EXIST
# ----------------------------------------------------------------------

echo
echo "[*] Checking required PAM modules..."

PAM_MODULE_DIRS=(
    /lib/security
    /lib/x86_64-linux-gnu/security
    /usr/lib/security
    /usr/lib/x86_64-linux-gnu/security
)

find_pam_module() {
    local module="$1"
    local d
    for d in "${PAM_MODULE_DIRS[@]}"; do
        if [[ -f "$d/$module" ]]; then
            echo "$d/$module"
            return 0
        fi
    done
    return 1
}

REQUIRED_MODULES=(
    pam_unix.so
    pam_deny.so
    pam_permit.so
    pam_pwquality.so
    pam_pwhistory.so
    pam_faildelay.so
    pam_faillock.so
)

MISSING=0
for module in "${REQUIRED_MODULES[@]}"; do
    if path="$(find_pam_module "$module" 2>/dev/null)"; then
        echo "[+] $module -> $path"
    else
        echo "[!] Missing required module: $module"
        MISSING=1
    fi
done

if [[ "$MISSING" -ne 0 ]]; then
    echo "[!] Required PAM module(s) are missing. No PAM stack changes will be kept."
    restore_backup
fi

# ----------------------------------------------------------------------
# PASSWORD QUALITY
# ----------------------------------------------------------------------

echo
echo "[*] Hardening password quality policy..."

touch "$PWQUALITY"

set_kv() {
    local file="$1"
    local key="$2"
    local value="$3"

    if grep -qEi "^[[:space:]]*${key}[[:space:]]*=" "$file"; then
        sed -i -E \
            "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|I" \
            "$file"
    else
        printf '%s = %s\n' "$key" "$value" >> "$file"
    fi
}

set_kv "$PWQUALITY" "retry" "3"
set_kv "$PWQUALITY" "minlen" "14"
set_kv "$PWQUALITY" "difok" "4"
set_kv "$PWQUALITY" "minclass" "4"
set_kv "$PWQUALITY" "dcredit" "-1"
set_kv "$PWQUALITY" "ucredit" "-1"
set_kv "$PWQUALITY" "lcredit" "-1"
set_kv "$PWQUALITY" "ocredit" "-1"
set_kv "$PWQUALITY" "maxrepeat" "2"
set_kv "$PWQUALITY" "maxsequence" "3"
set_kv "$PWQUALITY" "maxclassrepeat" "4"
set_kv "$PWQUALITY" "usercheck" "1"  # reject passwords containing the username
set_kv "$PWQUALITY" "gecoscheck" "1"
set_kv "$PWQUALITY" "dictcheck" "1"
set_kv "$PWQUALITY" "enforcing" "1"
set_kv "$PWQUALITY" "enforce_for_root" "1"

# Keep libpwquality's palindrome check enabled.
# The scoring guidance for this image states that an active "palindrome=1"
# override disables palindrome checking, so remove that override wherever it
# appears rather than adding it.
sed -i -E '/^[[:space:]]*palindrome[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$/d' "$PWQUALITY"
if [[ -d /etc/security/pwquality.conf.d ]]; then
    while IFS= read -r -d '' f; do
        sed -i -E '/^[[:space:]]*palindrome[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$/d' "$f"
    done < <(find /etc/security/pwquality.conf.d -maxdepth 1 -type f -name '*.conf' -print0)
fi

chown root:root "$PWQUALITY"
chmod 644 "$PWQUALITY"

echo "[+] Password-quality policy hardened."

# ----------------------------------------------------------------------
# ACCESS.CONF HARDENING
# Remove insecure :ALL:ALL line that allows authenticated users from anywhere
# ----------------------------------------------------------------------

echo
echo "[*] Hardening /etc/security/access.conf ..."

ACCESS_CONF="/etc/security/access.conf"
if [[ -f "$ACCESS_CONF" ]]; then
    # Backup if not already backed up
    if [[ ! -f "$BACKUP/access.conf" ]]; then
        cp "$ACCESS_CONF" "$BACKUP/access.conf"
    fi

    # Remove the insecure :ALL:ALL line (allows authenticated users from anywhere)
    if grep -q ':ALL:ALL' "$ACCESS_CONF"; then
        sed -i '/:ALL:ALL/d' "$ACCESS_CONF"
        echo "[+] Removed insecure :ALL:ALL line from $ACCESS_CONF"
    else
        echo "[+] No insecure :ALL:ALL line found in $ACCESS_CONF"
    fi

    # Set proper permissions
    chown root:root "$ACCESS_CONF"
    chmod 644 "$ACCESS_CONF"
    echo "[+] Access control policy hardened."
else
    echo "[!] $ACCESS_CONF not found (may not be configured)"
fi

# ----------------------------------------------------------------------
# LIMITS.CONF HARDENING
#
# Requested baseline:
#   * hard core 0
#   * hard maxlogins 10
# ----------------------------------------------------------------------

echo
echo "[*] Hardening /etc/security/limits.conf ..."

touch "$LIMITS_CONF"

set_limits_line() {
    local pattern="$1"
    local replacement="$2"

    if grep -qE "$pattern" "$LIMITS_CONF"; then
        sed -i -E "s|$pattern.*|$replacement|" "$LIMITS_CONF"
    else
        printf '%s\n' "$replacement" >> "$LIMITS_CONF"
    fi
}

set_limits_line '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+' '* hard core 0'
set_limits_line '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+maxlogins[[:space:]]+' '* hard maxlogins 10'

chown root:root "$LIMITS_CONF"
chmod 644 "$LIMITS_CONF"

echo "[+] limits.conf hardened:"
echo "    * hard core 0"
echo "    * hard maxlogins 10"

# ----------------------------------------------------------------------
# FAILLOCK POLICY
# ----------------------------------------------------------------------

echo
echo "[*] Configuring account lockout policy..."

touch "$FAILLOCK"

set_kv "$FAILLOCK" "deny" "5"
set_kv "$FAILLOCK" "unlock_time" "1800"
set_kv "$FAILLOCK" "fail_interval" "900"
set_kv "$FAILLOCK" "silent" "1"
set_kv "$FAILLOCK" "even_deny_root" "1"

chown root:root "$FAILLOCK"
chmod 644 "$FAILLOCK"

echo "[+] pam_faillock policy: deny=5, fail_interval=900, unlock_time=1800, even_deny_root."

# ----------------------------------------------------------------------
# EDIT common-password IN PLACE
#
# Preserve comments/format as much as possible.
# ----------------------------------------------------------------------

echo
echo "[*] Hardening $COMMON_PASSWORD ..."

python3 - "$COMMON_PASSWORD" <<'PY'
import re, sys
from pathlib import Path

p = Path(sys.argv[1])
text = p.read_text()
lines = text.splitlines(True)

# Remove nullok/nullok_secure tokens from active PAM lines only.
cleaned = []
for line in lines:
    if not line.lstrip().startswith("#"):
        line = re.sub(r'(?<!\S)nullok_secure(?!\S)', '', line)
        line = re.sub(r'(?<!\S)nullok(?!\S)', '', line)
        line = re.sub(r'[ \t]{2,}', ' ', line) if line.strip() else line
    cleaned.append(line)
lines = cleaned

pwquality_line = (
    "password requisite pam_pwquality.so retry=3 minlen=14 difok=4 minclass=4 "
    "dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1 maxrepeat=2 "
    "maxsequence=3 maxclassrepeat=4 reject_username gecoscheck=1 enforce_for_root\n"
)

# Explicit password-history module required by the checklist/scoring.
pwhistory_line = (
    "password required pam_pwhistory.so remember=5 use_authtok\n"
)

unix_line = (
    "password [success=1 default=ignore] pam_unix.so "
    "obscure use_authtok try_first_pass yescrypt\n"
)

deny_line = "password requisite pam_deny.so\n"
permit_line = "password required pam_permit.so\n"

def replace_first(module, newline):
    global lines
    pat = re.compile(r'^\s*password\b.*\b' + re.escape(module) + r'\b', re.I)
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        if pat.search(line):
            lines[i] = newline
            return True
    return False

found_pwq = replace_first("pam_pwquality.so", pwquality_line)
found_pwhistory = replace_first("pam_pwhistory.so", pwhistory_line)
found_unix = replace_first("pam_unix.so", unix_line)
found_deny = replace_first("pam_deny.so", deny_line)
found_permit = replace_first("pam_permit.so", permit_line)

# Remove duplicate active entries for the modules we manage.
managed = {
    "pam_pwquality.so": pwquality_line,
    "pam_pwhistory.so": pwhistory_line,
    "pam_unix.so": unix_line,
    "pam_deny.so": deny_line,
    "pam_permit.so": permit_line,
}

seen = set()
new_lines = []
for line in lines:
    if line.lstrip().startswith("#"):
        new_lines.append(line)
        continue

    matched = None
    for mod in managed:
        if re.search(r'^\s*password\b.*\b' + re.escape(mod) + r'\b', line, re.I):
            matched = mod
            break

    if matched:
        if matched in seen:
            continue
        seen.add(matched)
    new_lines.append(line)

lines = new_lines

# If any managed line is absent, append in safe order.
missing = [m for m in managed if m not in seen]
if missing:
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    lines.append("\n# PAM hardening managed entries\n")
    for mod in (
        "pam_pwquality.so",
        "pam_pwhistory.so",
        "pam_unix.so",
        "pam_deny.so",
        "pam_permit.so",
    ):
        if mod not in seen:
            lines.append(managed[mod])

p.write_text("".join(lines))
PY

# ----------------------------------------------------------------------
# EDIT common-auth
#
# Correct pam_faillock integration uses preauth + authfail.
# This is safer/more complete than a single "auth required pam_faillock" line.
# ----------------------------------------------------------------------

echo "[*] Hardening $COMMON_AUTH ..."

python3 - "$COMMON_AUTH" <<'PY'
import re, sys
from pathlib import Path

p = Path(sys.argv[1])
lines = p.read_text().splitlines(True)

# Remove nullok/nullok_secure from active lines.
tmp = []
for line in lines:
    if not line.lstrip().startswith("#"):
        line = re.sub(r'(?<!\S)nullok_secure(?!\S)', '', line)
        line = re.sub(r'(?<!\S)nullok(?!\S)', '', line)
        if line.strip():
            # Keep leading indentation while normalizing excessive internal spaces.
            lead = re.match(r'^\s*', line).group(0)
            body = line[len(lead):]
            body = re.sub(r'[ \t]{2,}', ' ', body)
            line = lead + body
    tmp.append(line)
lines = tmp

# Remove active managed lines so we can reinsert one clean stack.
managed_mods = (
    "pam_faillock.so",
    "pam_faildelay.so",
    "pam_unix.so",
    "pam_deny.so",
    "pam_permit.so",
)

kept = []
insert_at = None

for line in lines:
    if line.lstrip().startswith("#"):
        kept.append(line)
        continue

    if re.match(r'^\s*auth\b', line):
        if any(mod in line for mod in managed_mods):
            if insert_at is None:
                insert_at = len(kept)
            continue

    kept.append(line)

if insert_at is None:
    # Put managed auth stack near the beginning of the file, after initial comments/blanks.
    insert_at = 0
    while insert_at < len(kept):
        s = kept[insert_at].strip()
        if s == "" or s.startswith("#"):
            insert_at += 1
        else:
            break

stack = [
    "# PAM hardening managed auth stack\n",
    "auth required pam_faildelay.so delay=4000000\n",
    "auth required pam_faillock.so preauth silent deny=5 unlock_time=1800 even_deny_root\n",
    "auth [success=3 default=ignore] pam_unix.so\n",
    "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=1800 even_deny_root\n",
    "auth sufficient pam_faillock.so authsucc deny=5 unlock_time=1800 even_deny_root\n",
    "auth requisite pam_deny.so\n",
    "auth required pam_permit.so\n",
]

kept[insert_at:insert_at] = stack
p.write_text("".join(kept))
PY

# ----------------------------------------------------------------------
# ENSURE common-account USES pam_faillock
# ----------------------------------------------------------------------

echo "[*] Ensuring faillock account check exists in $COMMON_ACCOUNT ..."

if [[ -f "$COMMON_ACCOUNT" ]]; then
    if ! grep -qE '^[[:space:]]*account[[:space:]].*pam_faillock\.so' "$COMMON_ACCOUNT"; then
        printf '\n# PAM hardening: enforce faillock account state\naccount required pam_faillock.so\n' \
            >> "$COMMON_ACCOUNT"
    fi
fi

# ----------------------------------------------------------------------
# PERMISSIONS / OWNERSHIP
# ----------------------------------------------------------------------

echo
echo "[*] Securing PAM configuration ownership and permissions..."

chown root:root /etc/pam.d
chmod 755 /etc/pam.d

find /etc/pam.d -xdev -type f -exec chown root:root {} +
find /etc/pam.d -xdev -type f -exec chmod 644 {} +

chown root:root /etc/security
chmod 755 /etc/security

# Normal security policy files should not be writable by non-root.
find /etc/security -xdev -type f -exec chown root:root {} + 2>/dev/null || true
find /etc/security -xdev -type f -perm /022 -exec chmod go-w {} + 2>/dev/null || true

chmod 644 "$PWQUALITY" "$FAILLOCK"

echo "[+] PAM/security configuration permissions secured."

# ----------------------------------------------------------------------
# BASIC SAFETY CHECKS
# ----------------------------------------------------------------------

echo
echo "[*] Running PAM configuration safety checks..."

for f in "$COMMON_AUTH" "$COMMON_PASSWORD" "$COMMON_ACCOUNT"; do
    [[ -f "$f" ]] || {
        echo "[!] Missing required file: $f"
        restore_backup
    }

    if grep -qEi '(^|[[:space:]])nullok(_secure)?([[:space:]]|$)' "$f"; then
        echo "[!] nullok/nullok_secure still present in $f"
        restore_backup
    fi
done

# Catch the common typo from the source checklist.
if grep -RniE '\bsucsess\b' /etc/pam.d 2>/dev/null; then
    echo "[!] Invalid PAM control keyword 'sucsess' found."
    restore_backup
fi

# Verify the exact failed-login delay rule required by the checklist/scoring:
#   auth required pam_faildelay.so delay=4000000
if ! grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_faildelay\.so[[:space:]]+delay=4000000([[:space:]]|$)' "$COMMON_AUTH"; then
    echo "[!] Required 4-second pam_faildelay rule is missing from $COMMON_AUTH"
    restore_backup
fi

# Verify password-complexity rule exists before pam_unix.
#
# IMPORTANT: do not verify all options with one order-sensitive regex.
# The PAM line may contain the same valid options in a different order.
PWQ_LINE="$(grep -nE '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so([[:space:]]|$)' "$COMMON_PASSWORD" | head -n1 | cut -d: -f1 || true)"
UNIX_LINE="$(grep -nE '^[[:space:]]*password[[:space:]].*pam_unix\.so([[:space:]]|$)' "$COMMON_PASSWORD" | head -n1 | cut -d: -f1 || true)"

if [[ -z "$PWQ_LINE" || -z "$UNIX_LINE" || "$PWQ_LINE" -ge "$UNIX_LINE" ]]; then
    echo "[!] pam_pwquality rule is missing or is not before pam_unix."
    restore_backup
fi

PWQ_ACTIVE="$(grep -E '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so([[:space:]]|$)' "$COMMON_PASSWORD" | head -n1 || true)"

for token in \
    'retry=3' \
    'minlen=14' \
    'difok=4' \
    'minclass=4' \
    'dcredit=-1' \
    'ucredit=-1' \
    'lcredit=-1' \
    'ocredit=-1' \
    'maxrepeat=2' \
    'maxsequence=3' \
    'maxclassrepeat=4' \
    'reject_username' \
    'gecoscheck=1' \
    'enforce_for_root'
do
    if ! grep -qw -- "$token" <<<"$PWQ_ACTIVE"; then
        echo "[!] pam_pwquality rule is missing required option: $token"
        restore_backup
    fi
done

# Verify the pwquality.conf values we explicitly manage.
for spec in \
    'minlen[[:space:]]*=[[:space:]]*14' \
    'difok[[:space:]]*=[[:space:]]*4' \
    'minclass[[:space:]]*=[[:space:]]*4' \
    'dcredit[[:space:]]*=[[:space:]]*-1' \
    'ucredit[[:space:]]*=[[:space:]]*-1' \
    'lcredit[[:space:]]*=[[:space:]]*-1' \
    'ocredit[[:space:]]*=[[:space:]]*-1' \
    'maxrepeat[[:space:]]*=[[:space:]]*2' \
    'maxsequence[[:space:]]*=[[:space:]]*3' \
    'maxclassrepeat[[:space:]]*=[[:space:]]*4' \
    'usercheck[[:space:]]*=[[:space:]]*1' \
    'gecoscheck[[:space:]]*=[[:space:]]*1' \
    'enforce_for_root[[:space:]]*=[[:space:]]*1'
do
    if ! grep -qE "^[[:space:]]*$spec([[:space:]]*(#.*)?)?$" "$PWQUALITY"; then
        echo "[!] Required pwquality setting is missing: $spec"
        restore_backup
    fi
done

# Verify palindrome checking has not been disabled by an active palindrome=1
# override in pwquality.conf or pwquality.conf.d.
if grep -qE '^[[:space:]]*palindrome[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$' "$PWQUALITY"; then
    echo "[!] palindrome=1 is active in $PWQUALITY and would disable the required palindrome check."
    restore_backup
fi

if [[ -d /etc/security/pwquality.conf.d ]] &&
   grep -RqsE '^[[:space:]]*palindrome[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$' /etc/security/pwquality.conf.d; then
    echo "[!] palindrome=1 is active in /etc/security/pwquality.conf.d and would disable the required palindrome check."
    restore_backup
fi

echo "[+] Palindrome checking remains enabled (no active palindrome=1 override)."

# Verify password history is implemented using pam_pwhistory.
if ! grep -qE '^[[:space:]]*password[[:space:]]+required[[:space:]]+pam_pwhistory\.so.*remember=5.*use_authtok' "$COMMON_PASSWORD"; then
    echo "[!] Required pam_pwhistory remember=5 use_authtok rule is missing."
    restore_backup
fi

# Verify screenshot-style faillock rules.
if ! grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_faillock\.so[[:space:]]+preauth.*deny=5.*unlock_time=1800.*even_deny_root' "$COMMON_AUTH"; then
    echo "[!] pam_faillock preauth deny=5 unlock_time=1800 even_deny_root rule is missing."
    restore_backup
fi

if ! grep -qE '^[[:space:]]*auth[[:space:]]+\[default=die\][[:space:]]+pam_faillock\.so[[:space:]]+authfail.*deny=5.*unlock_time=1800.*even_deny_root' "$COMMON_AUTH"; then
    echo "[!] pam_faillock authfail deny=5 unlock_time=1800 even_deny_root rule is missing."
    restore_backup
fi

if ! grep -qE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_faillock\.so[[:space:]]+authsucc.*deny=5.*unlock_time=1800.*even_deny_root' "$COMMON_AUTH"; then
    echo "[!] pam_faillock authsucc deny=5 unlock_time=1800 even_deny_root rule is missing."
    restore_backup
fi


if ! grep -qE '^[[:space:]]*auth[[:space:]]+\[success=3[[:space:]]+default=ignore\][[:space:]]+pam_unix\.so([[:space:]]|$)' "$COMMON_AUTH"; then
    echo "[!] Required pam_unix [success=3 default=ignore] control is missing."
    restore_backup
fi

if ! grep -qE '^[[:space:]]*even_deny_root[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$' "$FAILLOCK"; then
    echo "[!] even_deny_root is not enabled in $FAILLOCK."
    restore_backup
fi

# Verify every active pam_*.so token referenced by our common stacks exists.
MODULE_FAILURE=0
while read -r mod; do
    [[ -n "$mod" ]] || continue
    if ! find_pam_module "$mod" >/dev/null 2>&1; then
        echo "[!] Referenced module does not exist: $mod"
        MODULE_FAILURE=1
    fi
done < <(
    grep -hE '^[[:space:]]*(auth|account|password|session)[[:space:]]+' \
        "$COMMON_AUTH" "$COMMON_PASSWORD" "$COMMON_ACCOUNT" 2>/dev/null |
    grep -oE 'pam_[A-Za-z0-9_-]+\.so' |
    sort -u
)

if [[ "$MODULE_FAILURE" -ne 0 ]]; then
    restore_backup
fi

echo "[+] Basic PAM checks passed."

# ----------------------------------------------------------------------
# FINAL SUMMARY
# ----------------------------------------------------------------------

echo
echo "=========================================================="
echo "                    PAM SECURITY SUMMARY"
echo "=========================================================="

echo
echo "---- common-password -------------------------------------"
grep -nE '^[[:space:]]*password[[:space:]]+' "$COMMON_PASSWORD" || true

echo
echo "---- common-auth -----------------------------------------"
grep -nE '^[[:space:]]*auth[[:space:]]+' "$COMMON_AUTH" || true

echo
echo "---- common-account --------------------------------------"
grep -nE '^[[:space:]]*account[[:space:]]+' "$COMMON_ACCOUNT" || true

echo
echo "---- pwquality.conf --------------------------------------"
grep -nE '^[[:space:]]*(retry|minlen|difok|minclass|dcredit|ucredit|lcredit|ocredit|maxrepeat|maxsequence|maxclassrepeat|usercheck|gecoscheck|dictcheck|enforcing|enforce_for_root)[[:space:]]*=' \
    "$PWQUALITY" || true

echo
echo "---- limits.conf -----------------------------------------"
grep -nE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+(core|maxlogins)[[:space:]]+'     "$LIMITS_CONF" || true

echo
echo "---- faillock.conf ---------------------------------------"
grep -nE '^[[:space:]]*(deny|unlock_time|fail_interval|silent|even_deny_root)[[:space:]]*=' \
    "$FAILLOCK" || true

echo
echo "---- Requested PAM scoring checks -------------------------"
echo "Root lockout:"
grep -nE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*even_deny_root' "$COMMON_AUTH" || true

echo "Palindrome checking:"
echo "  enabled by absence of active palindrome=1 overrides"
grep -RniE '^[[:space:]]*palindrome[[:space:]]*=' "$PWQUALITY" /etc/security/pwquality.conf.d 2>/dev/null || true

echo "Password history:"
grep -nE '^[[:space:]]*password[[:space:]]+required[[:space:]]+pam_pwhistory\.so.*remember=5' "$COMMON_PASSWORD" || true

echo "Minimum password classes:"
grep -nE '^[[:space:]]*minclass[[:space:]]*=[[:space:]]*4' "$PWQUALITY" || true
grep -nE '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so.*minclass=4' "$COMMON_PASSWORD" || true

echo "---- Password security requirement verification ----------"

echo "Password complexity:"
grep -nE '^[[:space:]]*password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so' "$COMMON_PASSWORD" || true

echo "Password history:"
grep -nE '^[[:space:]]*password[[:space:]]+required[[:space:]]+pam_pwhistory\.so' "$COMMON_PASSWORD" || true

echo "Account lockout:"
grep -nE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so' "$COMMON_AUTH" || true

echo
echo "---- Access control policy verification ----------------"
if [[ -f "$ACCESS_CONF" ]]; then
    if grep -q ':ALL:ALL' "$ACCESS_CONF"; then
        echo "[!] ALERT: Insecure :ALL:ALL still present in $ACCESS_CONF"
    else
        echo "[+] :ALL:ALL removed from access control policy"
    fi
    stat -c '%A %a %U:%G %n' "$ACCESS_CONF" 2>/dev/null || true
else
    echo "[INFO] $ACCESS_CONF not found"
fi

echo "---- PAM file permissions -------------------------------"
stat -c '%A %a %U:%G %n' \
    "$COMMON_AUTH" \
    "$COMMON_PASSWORD" \
    "$COMMON_ACCOUNT" \
    "$PWQUALITY" \
    "$FAILLOCK" \
    "$LIMITS_CONF" \
    "$ACCESS_CONF" 2>/dev/null || true

echo
echo "=========================================================="
echo "[+] PAM hardening complete."
echo "[+] Backup: $BACKUP"
echo
echo "Rollback if needed:"
echo "  sudo rm -rf /etc/pam.d /etc/security"
echo "  sudo cp -a '$BACKUP/pam.d' /etc/pam.d"
echo "  sudo cp -a '$BACKUP/security' /etc/security"
echo "=========================================================="
