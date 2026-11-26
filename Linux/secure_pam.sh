
#!/usr/bin/env bash

# ============================================================
# PAM & Account Lockout Hardening
# Supported: Debian, Ubuntu, Linux Mint
# Run as root from a VM console with a snapshot.
# ============================================================

set -Eeuo pipefail
umask 077

# ============================================================
# 1. Configuration
# ============================================================

MIN_LENGTH=14
PASSWORD_HISTORY=5
LOCKOUT_ATTEMPTS=5
FAIL_INTERVAL=900
UNLOCK_TIME=1800
INACTIVE_DAYS=30

# ============================================================
# 2. Helper Functions
# ============================================================

info() {
    printf '\033[1;36m[INFO]\033[0m %s\n' "$*"
}

success() {
    printf '\033[1;32m[PASS]\033[0m %s\n' "$*"
}

error() {
    printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2
}

section() {
    printf '\n========================================\n'
    printf '%s\n' "$*"
    printf '========================================\n'
}

# ============================================================
# 3. Preflight Checks
# ============================================================

section "Preflight Checks"

if [[ $EUID -ne 0 ]]; then
    error "Run this script with sudo."
    exit 1
fi

source /etc/os-release

case "${ID:-}" in
    debian|ubuntu|linuxmint)
        success "Supported OS: $PRETTY_NAME"
        ;;
    *)
        error "Unsupported operating system."
        exit 1
        ;;
esac

for cmd in python3 mktemp cp chmod chown grep find install; do
    command -v "$cmd" >/dev/null || {
        error "Missing command: $cmd"
        exit 1
    }
done

for module in \
    pam_unix.so \
    pam_pwquality.so \
    pam_pwhistory.so \
    pam_faillock.so
do
    if find /lib /usr/lib -type f \
        -name "$module" -print -quit 2>/dev/null |
        grep -q .
    then
        success "Found $module"
    else
        error "Missing PAM module: $module"
        exit 1
    fi
done

# ============================================================
# 4. Create Backups
# ============================================================

section "Configuration Backup"

BACKUP=$(mktemp -d /root/pam-backup-XXXXXXXX)
WORK=$(mktemp -d /root/pam-stage-XXXXXXXX)

trap 'rm -rf -- "$WORK"' EXIT

cp -a /etc/pam.d "$BACKUP/"
cp -a /etc/security "$BACKUP/"
cp -a /etc/default/useradd "$BACKUP/useradd"

chmod 700 "$BACKUP"

success "Backup created: $BACKUP"

# ============================================================
# 5. Validate and Stage Configuration
# ============================================================

section "Validating PAM Configuration"

python3 - "$WORK" \
    "$MIN_LENGTH" \
    "$PASSWORD_HISTORY" \
    "$LOCKOUT_ATTEMPTS" \
    "$FAIL_INTERVAL" \
    "$UNLOCK_TIME" \
    "$INACTIVE_DAYS" <<'PY'

from pathlib import Path
import re
import sys

work = Path(sys.argv[1])
minlen, history, deny, interval, unlock, inactive = sys.argv[2:]

pam = Path("/etc/pam.d")
security = Path("/etc/security")

MARKER = "# Managed by pam_hardening_complete.sh"


def read_active(path):
    original = path.read_text()
    active = [
        line.strip()
        for line in original.splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
    ]
    return original, active


def validate_stack(lines, patterns, name):
    if len(lines) != len(patterns):
        raise SystemExit(
            f"Unsupported {name}: unexpected rule count. "
            "No live configuration changed."
        )

    for pattern, line in zip(patterns, lines):
        if not re.fullmatch(pattern, line):
            raise SystemExit(
                f"Unsupported {name} rule: {line}\n"
                "No live configuration changed."
            )


def replace_active(original, rules):
    comments = [
        line for line in original.splitlines()
        if (not line.strip()
            or line.lstrip().startswith("#"))
        and line.strip() != MARKER
    ]

    return "\n".join(
        comments + [MARKER] + rules
    ) + "\n"


def update_config(path, settings, separator=" = "):
    """
    Preserve unrelated settings and comments.
    Replace managed settings and remove active duplicates.
    """

    original = path.read_text() if path.exists() else ""
    output = []
    seen = set()

    for line in original.splitlines():
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            output.append(line)
            continue

        key = re.split(r"\s*=\s*|\s+", stripped, maxsplit=1)[0]

        if key not in settings:
            output.append(line)
            continue

        if key in seen:
            continue

        value = settings[key]

        if value is None:
            output.append(key)
        else:
            output.append(f"{key}{separator}{value}")

        seen.add(key)

    output.append("")
    output.append("# Managed security settings")

    for key, value in settings.items():
        if key not in seen:
            if value is None:
                output.append(key)
            else:
                output.append(f"{key}{separator}{value}")

    return "\n".join(output) + "\n"


# ------------------------------------------------------------
# Authentication Stack
# ------------------------------------------------------------

auth, auth_lines = read_active(pam / "common-auth")

# Recognize the original script's managed configuration.
if MARKER in auth:
    auth_lines = [
        line for line in auth_lines
        if not re.match(
            r"^auth\s+.*\bpam_faillock\.so\b",
            line
        )
    ]

validate_stack(
    auth_lines,
    [
        r"auth\s+\[success=1\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?",
        r"auth\s+requisite\s+pam_deny\.so",
        r"auth\s+required\s+pam_permit\.so",
    ],
    "common-auth"
)

auth_rules = [
    "auth requisite pam_faillock.so preauth silent",
    auth_lines[0],
    "auth [default=die] pam_faillock.so authfail",
    "auth sufficient pam_faillock.so authsucc",
    auth_lines[1],
    auth_lines[2],
]

(work / "common-auth").write_text(
    replace_active(auth, auth_rules)
)

print("[PASS] Authentication lockout staged")


# ------------------------------------------------------------
# Account Stack
# ------------------------------------------------------------

account, account_lines = read_active(
    pam / "common-account"
)

if MARKER in account:
    account_lines = [
        line for line in account_lines
        if not re.match(
            r"^account\s+.*\bpam_faillock\.so\b",
            line
        )
    ]

validate_stack(
    account_lines,
    [
        r"account\s+\[success=1\s+new_authtok_reqd=done\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?",
        r"account\s+requisite\s+pam_deny\.so",
        r"account\s+required\s+pam_permit\.so",
    ],
    "common-account"
)

account_rules = [
    "account required pam_faillock.so"
] + account_lines

(work / "common-account").write_text(
    replace_active(account, account_rules)
)

print("[PASS] Account lockout enforcement staged")


# ------------------------------------------------------------
# Password Stack
# ------------------------------------------------------------

password, password_lines = read_active(
    pam / "common-password"
)

if MARKER in password:
    password_lines = [
        line for line in password_lines
        if not re.match(
            r"^password\s+.*\bpam_(pwquality|pwhistory)\.so\b",
            line
        )
    ]

validate_stack(
    password_lines,
    [
        r"password\s+\[success=1\s+default=ignore\]\s+pam_unix\.so(?:\s+.*)?",
        r"password\s+requisite\s+pam_deny\.so",
        r"password\s+required\s+pam_permit\.so",
    ],
    "common-password"
)

unix_rule = password_lines[0]

# Remove obsolete or conflicting password options.
unix_rule = re.sub(
    r"\s+(?:remember|minlen)=\S+",
    "",
    unix_rule
)

if "use_authtok" not in unix_rule.split():
    unix_rule += " use_authtok"

password_rules = [
    f"password requisite pam_pwquality.so retry=3 minlen={minlen} enforce_for_root",
    f"password requisite pam_pwhistory.so remember={history} use_authtok enforce_for_root",
    unix_rule,
    password_lines[1],
    password_lines[2],
]

(work / "common-password").write_text(
    replace_active(password, password_rules)
)

print("[PASS] Password length and history staged")


# ------------------------------------------------------------
# Password Complexity
# ------------------------------------------------------------

quality_settings = {
    "retry": "3",
    "minlen": minlen,
    "minclass": "4",
    "dcredit": "-1",
    "ucredit": "-1",
    "lcredit": "-1",
    "ocredit": "-1",
    "maxrepeat": "2",
    "maxclassrepeat": "3",
    "enforcing": "1",
    "enforce_for_root": None,
}

(work / "pwquality.conf").write_text(
    update_config(
        security / "pwquality.conf",
        quality_settings
    )
)

print("[PASS] Password complexity staged")


# ------------------------------------------------------------
# Failed Login Lockout
# ------------------------------------------------------------

faillock_settings = {
    "deny": deny,
    "fail_interval": interval,
    "unlock_time": unlock,
    "even_deny_root": None,
    "root_unlock_time": unlock,
    "silent": None,
}

(work / "faillock.conf").write_text(
    update_config(
        security / "faillock.conf",
        faillock_settings
    )
)

print("[PASS] Failed login lockout policy staged")


# ------------------------------------------------------------
# Inactive Account Policy
# ------------------------------------------------------------

(work / "useradd").write_text(
    update_config(
        Path("/etc/default/useradd"),
        {"INACTIVE": inactive},
        separator="="
    )
)

print("[PASS] Inactive account policy staged")


# ------------------------------------------------------------
# Session Logging
# ------------------------------------------------------------

_, session_lines = read_active(
    pam / "common-session"
)

if not any(
    re.search(r"^session\s+.*\bpam_unix\.so\b", line)
    for line in session_lines
):
    raise SystemExit(
        "Missing pam_unix session rule. "
        "No live configuration changed."
    )

print("[PASS] Existing PAM session rule preserved")
print("[PASS] All proposed configurations staged")

PY

# ============================================================
# 6. Rollback Function
# ============================================================

rollback() {
    rc=$?
    trap - ERR
    set +e

    error "Installation failed. Restoring backups."

    for name in common-auth common-account common-password; do
        cp -a "$BACKUP/pam.d/$name" "/etc/pam.d/$name"
    done

    for name in pwquality.conf faillock.conf; do
        if [[ -e "$BACKUP/security/$name" ]]; then
            cp -a "$BACKUP/security/$name" \
                "/etc/security/$name"
        else
            rm -f "/etc/security/$name"
        fi
    done

    cp -a "$BACKUP/useradd" /etc/default/useradd

    error "Rollback attempted. Verify restored files."
    exit "$rc"
}

# ============================================================
# 7. Install Configuration
# ============================================================

section "Installing Hardened Configuration"

trap rollback ERR

for name in pwquality.conf faillock.conf; do
    install -o root -g root -m 644 \
        "$WORK/$name" "/etc/security/$name"

    success "Installed /etc/security/$name"
done

for name in common-auth common-account common-password; do
    install -o root -g root -m 644 \
        "$WORK/$name" "/etc/pam.d/$name"

    success "Installed /etc/pam.d/$name"
done

install -o root -g root -m 644 \
    "$WORK/useradd" /etc/default/useradd

success "Installed inactive account policy"

# ============================================================
# 8. Verify Installed Files
# ============================================================

section "Configuration Verification"

for name in common-auth common-account common-password; do
    cmp "$WORK/$name" "/etc/pam.d/$name"
done

for name in pwquality.conf faillock.conf; do
    cmp "$WORK/$name" "/etc/security/$name"
done

cmp "$WORK/useradd" /etc/default/useradd

success "Installed files match staged configurations"

trap - ERR

echo
info "Authentication rules:"
grep -nE '^[[:space:]]*auth.*pam_(faillock|unix)' \
    /etc/pam.d/common-auth

echo
info "Account rules:"
grep -nE '^[[:space:]]*account.*pam_faillock' \
    /etc/pam.d/common-account

echo
info "Password rules:"
grep -nE '^[[:space:]]*password.*pam_(pwquality|pwhistory|unix)' \
    /etc/pam.d/common-password

echo
info "Lockout settings:"
grep -Ev '^[[:space:]]*(#|$)' \
    /etc/security/faillock.conf

echo
info "Password quality settings:"
grep -Ev '^[[:space:]]*(#|$)' \
    /etc/security/pwquality.conf

echo
info "Inactive account setting:"
grep '^INACTIVE=' /etc/default/useradd

# ============================================================
# 9. Final Summary
# ============================================================

section "Hardening Summary"

success "PAM account lockout configured"
success "Minimum password length: $MIN_LENGTH"
success "Password history: $PASSWORD_HISTORY"
success "Password complexity enforced"
success "Failed login threshold: $LOCKOUT_ATTEMPTS"
success "Failure interval: $FAIL_INTERVAL seconds"
success "Unlock time: $UNLOCK_TIME seconds"
success "Root-inclusive lockout configured"
success "New-user password inactivity: $INACTIVE_DAYS days"
success "Existing session configuration preserved"
success "Configuration backup retained"

echo
info "Backup directory: $BACKUP"

echo
echo "IMPORTANT:"
echo "Keep your existing administrator session open."
echo "Test authentication in a separate session."
echo "Do not log out until authentication is verified."
echo "Existing users' inactivity settings were not changed."
echo "Configuration verification is not a live login test."
