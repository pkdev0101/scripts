
#!/usr/bin/env bash

# ============================================================
# PAM Security Hardening
# Debian / Ubuntu / Linux Mint
#
# Features:
#   - Failed authentication lockout
#   - Password length and complexity
#   - Password history
#   - Inactive account policy
#   - Configuration backup and rollback
#   - Preservation of existing PAM modules
# ============================================================

set -Eeuo pipefail
umask 077

# ==================== SETTINGS ==============================

MIN_LENGTH=14
HISTORY=5
DENY=5
FAIL_INTERVAL=900
UNLOCK_TIME=1800
INACTIVE=30

# ==================== FUNCTIONS =============================

info() {
    printf '\033[1;36m[INFO]\033[0m %s\n' "$*"
}

pass() {
    printf '\033[1;32m[PASS]\033[0m %s\n' "$*"
}

fail() {
    printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2
}

section() {
    printf '\n========================================\n'
    printf '%s\n' "$*"
    printf '========================================\n'
}

# ==================== PREFLIGHT =============================

section "Preflight Checks"

[[ $EUID -eq 0 ]] || {
    fail "Run with sudo bash $0"
    exit 1
}

source /etc/os-release

case "${ID:-}" in
    debian|ubuntu|linuxmint)
        pass "Supported OS: $PRETTY_NAME"
        ;;
    *)
        fail "Unsupported OS"
        exit 1
        ;;
esac

for cmd in python3 find grep cp install cmp mktemp; do
    command -v "$cmd" >/dev/null || {
        fail "Missing command: $cmd"
        exit 1
    }
done

for module in \
    pam_unix.so \
    pam_faillock.so \
    pam_pwquality.so \
    pam_pwhistory.so
do
    if find /lib /usr/lib -type f \
        -name "$module" -print -quit 2>/dev/null |
        grep -q .
    then
        pass "Found $module"
    else
        fail "Missing $module"
        exit 1
    fi
done

# ==================== BACKUP ================================

section "Configuration Backup"

BACKUP=$(mktemp -d /root/pam-backup-XXXXXXXX)
WORK=$(mktemp -d /root/pam-stage-XXXXXXXX)

trap 'rm -rf -- "$WORK"' EXIT

cp -a /etc/pam.d "$BACKUP/"
cp -a /etc/security "$BACKUP/"
cp -a /etc/default/useradd "$BACKUP/useradd"

pass "Backup created: $BACKUP"

# ==================== ROLLBACK ==============================

cat > "$BACKUP/restore.sh" <<'RESTORE'
#!/usr/bin/env bash
set -e

[[ $EUID -eq 0 ]] || exit 1

BACKUP="$(cd "$(dirname "$0")" && pwd)"

for file in common-auth common-account common-password; do
    cp -a "$BACKUP/pam.d/$file" "/etc/pam.d/$file"
done

for file in faillock.conf pwquality.conf; do
    if [[ -e "$BACKUP/security/$file" ]]; then
        cp -a "$BACKUP/security/$file" "/etc/security/$file"
    else
        rm -f "/etc/security/$file"
    fi
done

cp -a "$BACKUP/useradd" /etc/default/useradd

echo "Original PAM configuration restored."
RESTORE

chmod 700 "$BACKUP/restore.sh"

# ==================== STAGE CONFIGURATION ===================

section "Analyzing Existing PAM Configuration"

python3 - "$WORK" "$MIN_LENGTH" "$HISTORY" \
    "$DENY" "$FAIL_INTERVAL" "$UNLOCK_TIME" "$INACTIVE" <<'PY'

from pathlib import Path
import re
import sys

work = Path(sys.argv[1])

minlen, history, deny, interval, unlock, inactive = (
    map(int, sys.argv[2:])
)

pam = Path("/etc/pam.d")
security = Path("/etc/security")

MARKER = "# secure_pam.sh managed rule"


def abort(message):
    raise SystemExit(
        f"[FAIL] {message}\n"
        "No live configuration changed."
    )


def read(path):
    return path.read_text().splitlines()


def active(line):
    return bool(line.strip()) and not line.lstrip().startswith("#")


def module(line, kind, name):
    return (
        active(line)
        and re.match(rf"^\s*{kind}\s+", line)
        and re.search(rf"\b{re.escape(name)}(?:\s|$)", line)
    )


def indexes(lines, kind, name):
    return [
        i for i, line in enumerate(lines)
        if module(line, kind, name)
    ]


def unique(lines, kind, name):
    matches = indexes(lines, kind, name)

    if len(matches) != 1:
        abort(f"Expected one {kind} {name} rule")

    return matches[0]


def write(name, lines):
    (work / name).write_text(
        "\n".join(lines) + "\n"
    )


def option(line, key, value, minimum=False):
    pattern = rf"(?<!\S){re.escape(key)}=(\S+)"
    matches = re.findall(pattern, line)

    if minimum:
        try:
            value = max([int(value)] + [int(v) for v in matches])
        except ValueError:
            abort(f"Invalid value for {key}")

    line = re.sub(pattern, "", line).rstrip()

    return f"{line} {key}={value}"


def flag(line, name):
    if name not in line.split():
        line += f" {name}"

    return line


def update_config(path, settings, separator=" = "):
    lines = read(path) if path.exists() else []
    output = []
    seen = set()

    for line in lines:
        if not active(line):
            output.append(line)
            continue

        key = re.split(
            r"\s*=\s*|\s+",
            line.strip(),
            maxsplit=1
        )[0]

        if key not in settings:
            output.append(line)
            continue

        if key in seen:
            continue

        value = settings[key]

        output.append(
            key if value is None
            else f"{key}{separator}{value}"
        )

        seen.add(key)

    for key, value in settings.items():
        if key not in seen:
            output.append(
                key if value is None
                else f"{key}{separator}{value}"
            )

    return output


# ============================================================
# AUTHENTICATION
# ============================================================

auth = read(pam / "common-auth")

existing = indexes(auth, "auth", "pam_faillock.so")

if existing:
    # Do not silently replace independently configured
    # authentication policies.
    if MARKER not in auth:
        abort("Existing unmanaged faillock authentication rules")

    auth = [
        line for line in auth
        if not module(line, "auth", "pam_faillock.so")
        and line.strip() != MARKER
    ]

    for i, line in enumerate(auth):
        if module(line, "auth", "pam_unix.so"):
            auth[i] = re.sub(
                r"\bsuccess=2\b", "success=1", line
            )

unix = unique(auth, "auth", "pam_unix.so")
deny_idx = unique(auth, "auth", "pam_deny.so")
permit = unique(auth, "auth", "pam_permit.so")

active_auth = [
    i for i, line in enumerate(auth) if active(line)
]

# Validate the standard local authentication core.
# Additional modules after pam_permit are allowed.
if active_auth[:3] != [unix, deny_idx, permit]:
    abort("Nonstandard authentication core")

if not re.match(
    r"^\s*auth\s+\[success=1\s+default=ignore\]"
    r"\s+pam_unix\.so(?:\s|$)",
    auth[unix]
):
    abort("Unsupported pam_unix authentication control")

if not re.match(
    r"^\s*auth\s+requisite\s+pam_deny\.so\s*$",
    auth[deny_idx]
):
    abort("Unexpected pam_deny control")

if not re.match(
    r"^\s*auth\s+required\s+pam_permit\.so\s*$",
    auth[permit]
):
    abort("Unexpected pam_permit control")

# Preserve known standard supplementary modules.
allowed_tail = {
    "pam_ecryptfs.so",
    "pam_cap.so",
    "pam_gnome_keyring.so",
}

for i in active_auth[3:]:
    line = auth[i]

    match = re.match(
        r"^\s*auth\s+(required|optional)\s+(\S+)",
        line
    )

    if not match or match.group(2) not in allowed_tail:
        abort(f"Unrecognized authentication rule: {line}")

output = []

for i, line in enumerate(auth):

    if i == unix:
        output.append(MARKER)
        output.append(
            "auth requisite pam_faillock.so preauth silent"
        )

        # Successful authentication skips authfail
        # and pam_deny, reaching pam_permit.
        output.append(
            re.sub(r"\bsuccess=1\b", "success=2", line)
        )

        output.append(
            "auth [default=die] pam_faillock.so authfail"
        )

    elif i == permit:
        output.append(line)

        # Required, not sufficient: subsequent modules
        # must continue to execute.
        output.append(
            "auth required pam_faillock.so authsucc"
        )

    else:
        output.append(line)

write("common-auth", output)

print("[PASS] Authentication lockout staged")
print("[PASS] Supplementary authentication modules preserved")


# ============================================================
# ACCOUNT MANAGEMENT
# ============================================================

account = read(pam / "common-account")

if not indexes(account, "account", "pam_faillock.so"):
    first = next(
        (i for i, line in enumerate(account) if active(line)),
        len(account)
    )

    account.insert(
        first,
        "account required pam_faillock.so"
    )

elif len(indexes(account, "account", "pam_faillock.so")) != 1:
    abort("Duplicate account faillock rules")

write("common-account", account)

print("[PASS] Account lockout staged")


# ============================================================
# PASSWORD MANAGEMENT
# ============================================================

password = read(pam / "common-password")

unix = unique(password, "password", "pam_unix.so")
deny_idx = unique(password, "password", "pam_deny.so")
permit = unique(password, "password", "pam_permit.so")

active_password = [
    i for i, line in enumerate(password) if active(line)
]

if not (
    active_password.index(deny_idx)
    == active_password.index(unix) + 1
    and active_password.index(permit)
    == active_password.index(deny_idx) + 1
):
    abort("Unexpected password stack control flow")

if not re.match(
    r"^\s*password\s+\[success=1\s+default=ignore\]"
    r"\s+pam_unix\.so(?:\s|$)",
    password[unix]
):
    abort("Unsupported password pam_unix control")

quality = indexes(
    password, "password", "pam_pwquality.so"
)

if len(quality) > 1:
    abort("Duplicate pam_pwquality rules")

if not quality:
    password.insert(
        unix,
        "password requisite pam_pwquality.so retry=3"
    )

quality = unique(
    password, "password", "pam_pwquality.so"
)

unix = unique(password, "password", "pam_unix.so")

if quality >= unix:
    abort("Password quality module must precede pam_unix")

rule = password[quality]

# Preserve existing settings such as difok, maxsequence,
# reject_username, gecoscheck and other module options.

rule = option(rule, "minlen", minlen, minimum=True)

for key, value in {
    "dcredit": -1,
    "ucredit": -1,
    "lcredit": -1,
    "ocredit": -1,
}.items():
    match = re.search(
        rf"(?<!\S){key}=(-?\d+)", rule
    )

    if match:
        value = min(value, int(match.group(1)))

    rule = option(rule, key, value)

for key, value in {
    "maxrepeat": 2,
    "maxclassrepeat": 3,
}.items():
    match = re.search(
        rf"(?<!\S){key}=(\d+)", rule
    )

    if match and int(match.group(1)) > 0:
        value = min(value, int(match.group(1)))

    rule = option(rule, key, value)

rule = flag(rule, "enforce_for_root")

password[quality] = rule

# Preserve the highest existing password history value.
history_values = [history]

for line in password:
    if (
        module(line, "password", "pam_unix.so")
        or module(line, "password", "pam_pwhistory.so")
    ):
        history_values.extend(
            int(v) for v in re.findall(
                r"(?<!\S)remember=(\d+)", line
            )
        )

history = max(history_values)

history_rules = indexes(
    password, "password", "pam_pwhistory.so"
)

if len(history_rules) > 1:
    abort("Duplicate pam_pwhistory rules")

if history_rules:
    idx = history_rules[0]

    if not quality < idx < unix:
        abort("Unexpected password history placement")

    history_rule = password[idx]

    history_rule = re.sub(
        r"^\s*password\s+(required|requisite)\s+",
        "password requisite ",
        history_rule
    )

    if not re.match(
        r"^password requisite pam_pwhistory\.so",
        history_rule
    ):
        abort("Unsupported password history control")

    history_rule = option(
        history_rule, "remember", history
    )

    history_rule = flag(history_rule, "use_authtok")
    history_rule = flag(history_rule, "enforce_for_root")

    password[idx] = history_rule

else:
    password.insert(
        unix,
        "password requisite pam_pwhistory.so "
        f"remember={history} use_authtok enforce_for_root"
    )

unix = unique(password, "password", "pam_unix.so")

# History now handled by pam_pwhistory.
# Preserve yescrypt, obscure and other hashing options.
password[unix] = re.sub(
    r"\s+remember=\S+",
    "",
    password[unix]
)

password[unix] = flag(
    password[unix].rstrip(),
    "use_authtok"
)

write("common-password", password)

print("[PASS] Password quality preserved and hardened")
print("[PASS] Password history configured")
print("[PASS] Existing password hashing preserved")
print("[PASS] Keyring and encryption modules preserved")


# ============================================================
# FAILLOCK CONFIGURATION
# ============================================================

faillock = {
    "deny": deny,
    "fail_interval": interval,
    "unlock_time": unlock,
    "even_deny_root": None,
    "root_unlock_time": unlock,
    "silent": None,
}

write(
    "faillock.conf",
    update_config(
        security / "faillock.conf",
        faillock
    )
)

print("[PASS] Failed login policy staged")


# ============================================================
# PASSWORD QUALITY CONFIGURATION
# ============================================================

quality_config = {
    "minlen": minlen,
    "minclass": 4,
    "dcredit": -1,
    "ucredit": -1,
    "lcredit": -1,
    "ocredit": -1,
    "maxrepeat": 2,
    "maxclassrepeat": 3,
    "enforcing": 1,
    "enforce_for_root": None,
}

# Avoid lowering stronger existing global numeric policies.
quality_path = security / "pwquality.conf"

if quality_path.exists():
    for line in read(quality_path):
        if not active(line):
            continue

        match = re.match(
            r"^\s*(\w+)\s*=\s*(-?\d+)\s*$", line
        )

        if not match:
            continue

        key, value = match.group(1), int(match.group(2))

        if key in ("minlen", "minclass"):
            quality_config[key] = max(
                quality_config[key], value
            )

        elif key in ("dcredit", "ucredit", "lcredit", "ocredit"):
            quality_config[key] = min(
                quality_config[key], value
            )

        elif key in ("maxrepeat", "maxclassrepeat") and value > 0:
            quality_config[key] = min(
                quality_config[key], value
            )

write(
    "pwquality.conf",
    update_config(quality_path, quality_config)
)

print("[PASS] Global password quality policy staged")


# ============================================================
# INACTIVE ACCOUNT POLICY
# ============================================================

write(
    "useradd",
    update_config(
        Path("/etc/default/useradd"),
        {"INACTIVE": inactive},
        separator="="
    )
)

print("[PASS] Inactive account policy staged")


# ============================================================
# SESSION MANAGEMENT
# ============================================================

for name in (
    "common-session",
    "common-session-noninteractive"
):
    path = pam / name

    if path.exists():
        lines = read(path)

        if not indexes(lines, "session", "pam_unix.so"):
            print(f"[WARN] No pam_unix session rule in {name}")
        else:
            print(f"[PASS] {name} preserved")

print("[PASS] All configuration files staged")

PY

# ==================== INSTALLATION ==========================

section "Installing Configuration"

rollback() {
    rc=$?
    trap - ERR

    fail "Installation failed. Restoring configuration."

    if bash "$BACKUP/restore.sh"; then
        pass "Rollback completed"
    else
        fail "Rollback failed. Backup: $BACKUP"
    fi

    exit "$rc"
}

trap rollback ERR

for file in faillock.conf pwquality.conf; do
    install -o root -g root -m 644 \
        "$WORK/$file" "/etc/security/$file"

    pass "Installed /etc/security/$file"
done

for file in common-auth common-account common-password; do
    install -o root -g root -m 644 \
        "$WORK/$file" "/etc/pam.d/$file"

    pass "Installed /etc/pam.d/$file"
done

install -o root -g root -m 644 \
    "$WORK/useradd" /etc/default/useradd

pass "Installed inactive account policy"

# ==================== VERIFICATION ==========================

section "Verification"

for file in common-auth common-account common-password; do
    cmp "$WORK/$file" "/etc/pam.d/$file"
done

for file in faillock.conf pwquality.conf; do
    cmp "$WORK/$file" "/etc/security/$file"
done

cmp "$WORK/useradd" /etc/default/useradd

pass "All installed files match staged configurations"

trap - ERR

echo
info "Authentication configuration"

grep -Ev '^[[:space:]]*(#|$)' \
    /etc/pam.d/common-auth

echo
info "Account configuration"

grep -Ev '^[[:space:]]*(#|$)' \
    /etc/pam.d/common-account

echo
info "Password configuration"

grep -Ev '^[[:space:]]*(#|$)' \
    /etc/pam.d/common-password

echo
info "Lockout configuration"

grep -Ev '^[[:space:]]*(#|$)' \
    /etc/security/faillock.conf

echo
info "Inactive account configuration"

grep '^INACTIVE=' /etc/default/useradd

# ==================== SUMMARY ===============================

section "Hardening Summary"

pass "PAM account lockout configured"
pass "Minimum password length configured"
pass "Password history configured"
pass "Password complexity configured"
pass "Inactive account policy configured"
pass "Existing supplementary modules preserved"
pass "Session configuration preserved"
pass "Configuration backup retained"

echo
info "Backup: $BACKUP"
info "Rollback: sudo bash $BACKUP/restore.sh"

echo
echo "IMPORTANT:"
echo "Keep your existing administrator session open."
echo "Test a separate login before logging out."
echo "Configuration checks do not prove authentication works."
