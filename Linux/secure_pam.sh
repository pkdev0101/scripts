
#!/usr/bin/env bash
# ============================================================
# PAM HARDENING - DEBIAN / UBUNTU / LINUX MINT
#
# Requirements:
#   Password length: 14
#   Uppercase: 1
#   Lowercase: 1
#   Digit: 1
#   Special character: 1
#   Enforce for root: yes
#
#   Failed attempts: 5
#   Failure window: 900 seconds
#   Lockout: 1800 seconds
#   Root lockout: enabled
#
# Usage:
#   sudo bash pam_hardening.sh
#
# IMPORTANT:
# Run from a VM console with snapshot/recovery access.
# Keep an existing admin session open while testing.
# ============================================================

set -Eeuo pipefail

# ------------------------------------------------------------
# 1. ROOT AND OS CHECKS
# ------------------------------------------------------------

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run with sudo bash $0"
    exit 1
fi

if [[ ! -r /etc/os-release ]]; then
    echo "ERROR: Cannot identify operating system."
    exit 1
fi

source /etc/os-release

case "${ID:-}" in
    debian|ubuntu|linuxmint)
        echo "Detected: ${PRETTY_NAME:-Linux}"
        ;;
    *)
        echo "ERROR: Unsupported distribution."
        exit 1
        ;;
esac

AUTH="/etc/pam.d/common-auth"
ACCOUNT="/etc/pam.d/common-account"
PASSWORD="/etc/pam.d/common-password"

PWQUALITY="/etc/security/pwquality.conf"
FAILLOCK="/etc/security/faillock.conf"

# ------------------------------------------------------------
# 2. CREATE BACKUP
# ------------------------------------------------------------

BACKUP="$(mktemp -d /root/pam-backup-XXXXXXXX)"
chmod 700 "$BACKUP"

echo
echo "[*] Creating PAM backup..."

cp -a /etc/pam.d "$BACKUP/"
cp -a /etc/security "$BACKUP/"

echo "[OK] Backup saved to: $BACKUP"

# ------------------------------------------------------------
# 3. VERIFY FILES AND PAM MODULES
# ------------------------------------------------------------

for file in "$AUTH" "$ACCOUNT" "$PASSWORD"; do
    if [[ ! -f "$file" ]]; then
        echo "ERROR: Missing $file"
        exit 1
    fi
done

for module in \
    pam_unix.so \
    pam_pwquality.so \
    pam_faillock.so
do
    if ! find /lib /usr/lib \
        -type f -name "$module" \
        -print -quit 2>/dev/null | grep -q .; then

        echo "ERROR: Missing PAM module: $module"
        echo "No PAM configuration modified."
        exit 1
    fi
done

# ------------------------------------------------------------
# 4. VALIDATE EXISTING PAM STACK
# ------------------------------------------------------------

# Reject custom authentication providers.
# Their control flow must be reviewed individually.

if grep -Eq \
'pam_(sss|ldap|krb5|winbind|systemd_home)\.so' \
"$AUTH" "$ACCOUNT" "$PASSWORD"; then

    echo "ERROR: Custom authentication provider detected."
    echo "No PAM configuration modified."
    exit 1
fi

python3 - "$AUTH" "$ACCOUNT" "$PASSWORD" <<'PY'
import re
import sys
from pathlib import Path

auth = Path(sys.argv[1])
account = Path(sys.argv[2])
password = Path(sys.argv[3])

def active(path):
    return [
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
    ]

a = active(auth)
c = active(account)
p = active(password)

auth_patterns = [
    r"auth\s+\[success=1\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?",
    r"auth\s+requisite\s+pam_deny\.so",
    r"auth\s+required\s+pam_permit\.so",
]

if len(a) != 3:
    raise SystemExit(
        "Unsupported common-auth layout. No changes made."
    )

for pattern, line in zip(auth_patterns, a):
    if not re.fullmatch(pattern, line):
        raise SystemExit(
            "Unexpected authentication rule. No changes made."
        )

if any("pam_faillock.so" in line for line in a + c):
    raise SystemExit(
        "Existing faillock integration detected. No changes made."
    )

allowed_password = {
    "pam_unix.so",
    "pam_deny.so",
    "pam_permit.so",
    "pam_pwquality.so",
    "pam_pwhistory.so",
}

for line in p:
    modules = re.findall(r"pam_[\w-]+\.so", line)

    if any(m not in allowed_password for m in modules):
        raise SystemExit(
            "Custom password module detected. No changes made."
        )

allowed_account = {
    "pam_unix.so",
    "pam_deny.so",
    "pam_permit.so",
}

for line in c:
    modules = re.findall(r"pam_[\w-]+\.so", line)

    if any(m not in allowed_account for m in modules):
        raise SystemExit(
            "Custom account module detected. No changes made."
        )

if not any("pam_unix.so" in line for line in c):
    raise SystemExit(
        "Missing pam_unix account rule. No changes made."
    )

if sum("pam_unix.so" in line for line in p) != 1:
    raise SystemExit(
        "Unexpected password stack. No changes made."
    )

print("[OK] PAM stack validated.")
PY

# ------------------------------------------------------------
# 5. CONFIGURE PASSWORD QUALITY
# ------------------------------------------------------------

echo
echo "[*] Configuring password complexity..."

cat > "$PWQUALITY" <<'EOF'
# Password quality requirements

retry = 3
minlen = 14
minclass = 4

dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1

enforcing = 1
enforce_for_root = 1
EOF

chown root:root "$PWQUALITY"
chmod 644 "$PWQUALITY"

# ------------------------------------------------------------
# 6. CONFIGURE ACCOUNT LOCKOUT
# ------------------------------------------------------------

echo
echo "[*] Configuring account lockout..."

cat > "$FAILLOCK" <<'EOF'
# Account lockout policy

deny = 5
fail_interval = 900
unlock_time = 1800

even_deny_root
root_unlock_time = 1800
silent
EOF

chown root:root "$FAILLOCK"
chmod 644 "$FAILLOCK"

# ------------------------------------------------------------
# 7. UPDATE PAM STACKS
# ------------------------------------------------------------

echo
echo "[*] Updating PAM authentication rules..."

python3 - "$AUTH" "$ACCOUNT" "$PASSWORD" <<'PY'
import re
import sys
from pathlib import Path

auth = Path(sys.argv[1])
account = Path(sys.argv[2])
password = Path(sys.argv[3])

# ---------------------------------------------------------
# common-auth
# ---------------------------------------------------------

lines = auth.read_text().splitlines()

unix_idx = next(
    i for i, line in enumerate(lines)
    if re.match(
        r"^\s*auth\s+\[success=1\s+default=ignore\]"
        r"\s+pam_unix\.so",
        line
    )
)

# Successful authentication skips authfail.
# authsucc resets the failed-login counter.

lines[unix_idx] = re.sub(
    r"\[success=1\s+default=ignore\]",
    "[success=2 default=ignore]",
    lines[unix_idx]
)

lines.insert(
    unix_idx,
    "auth required pam_faillock.so preauth silent"
)

unix_idx += 1

lines.insert(
    unix_idx + 1,
    "auth [default=die] pam_faillock.so authfail"
)

lines.insert(
    unix_idx + 2,
    "auth sufficient pam_faillock.so authsucc"
)

auth.write_text("\n".join(lines) + "\n")

# ---------------------------------------------------------
# common-account
# ---------------------------------------------------------

lines = account.read_text().splitlines()

insert_at = next(
    (
        i for i, line in enumerate(lines)
        if re.match(r"^\s*account\s+", line)
    ),
    len(lines)
)

lines.insert(
    insert_at,
    "account required pam_faillock.so"
)

account.write_text("\n".join(lines) + "\n")

# ---------------------------------------------------------
# common-password
# ---------------------------------------------------------

lines = password.read_text().splitlines()

# Remove any existing active pwquality rules.
lines = [
    line for line in lines
    if not (
        re.match(r"^\s*password\s+", line)
        and "pam_pwquality.so" in line
    )
]

unix_idx = next(
    i for i, line in enumerate(lines)
    if re.match(r"^\s*password\s+", line)
    and "pam_unix.so" in line
)

lines.insert(
    unix_idx,
    "password requisite pam_pwquality.so "
    "retry=3 minlen=14 "
    "dcredit=-1 ucredit=-1 "
    "ocredit=-1 lcredit=-1 "
    "enforce_for_root"
)

# Ensure pam_unix can reuse the password already
# collected by pam_pwquality.

unix_idx += 1

if "use_authtok" not in lines[unix_idx]:
    lines[unix_idx] += " use_authtok"

password.write_text("\n".join(lines) + "\n")

print("[OK] PAM configuration updated.")
PY

# ------------------------------------------------------------
# 8. SECURE FILE PERMISSIONS
# ------------------------------------------------------------

echo
echo "[*] Securing PAM configuration permissions..."

for file in "$AUTH" "$ACCOUNT" "$PASSWORD"; do
    chown root:root "$file"
    chmod 644 "$file"
done

# ------------------------------------------------------------
# 9. VERIFY PASSWORD COMPLEXITY
# ------------------------------------------------------------

echo
echo "========================================"
echo "PASSWORD COMPLEXITY"
echo "========================================"

grep -nE \
'^[[:space:]]*password[[:space:]].*pam_pwquality\.so' \
"$PASSWORD" || true

grep -E \
'^[[:space:]]*(minlen|minclass|dcredit|ucredit|ocredit|lcredit|enforce_for_root)[[:space:]]*=' \
"$PWQUALITY" || true

# ------------------------------------------------------------
# 10. VERIFY ACCOUNT LOCKOUT
# ------------------------------------------------------------

echo
echo "========================================"
echo "ACCOUNT LOCKOUT"
echo "========================================"

grep -nE \
'^[[:space:]]*auth[[:space:]].*pam_faillock\.so' \
"$AUTH" || true

grep -nE \
'^[[:space:]]*account[[:space:]].*pam_faillock\.so' \
"$ACCOUNT" || true

grep -E \
'^[[:space:]]*(deny|fail_interval|unlock_time|even_deny_root|root_unlock_time)' \
"$FAILLOCK" || true

# ------------------------------------------------------------
# 11. FINAL SUMMARY
# ------------------------------------------------------------

echo
echo "========================================"
echo "PAM HARDENING COMPLETE"
echo "========================================"

echo "[OK] Password complexity configured."
echo "[OK] Root password complexity configured."
echo "[OK] Account lockout configured."
echo "[OK] Root lockout configured."
echo "[OK] PAM backup created."
echo
echo "Backup directory: $BACKUP"
echo
echo "IMPORTANT:"
echo "Keep your current admin session open."
echo "Test a new login before closing it."
echo "If authentication fails, restore from"
echo "the backup using VM console recovery."
echo
echo "Done."
