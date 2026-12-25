#!/usr/bin/env bash
# Miscellaneous hardening: NFS, TCP wrappers, PATH and screen locking

set -euo pipefail

[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

backup=$(mktemp -d /var/backups/misc-hardening-XXXXXX)
#!/usr/bin/env bash
# Miscellaneous hardening: NFS, TCP wrappers, PATH,
# screen locking and sudo developer mode

set -euo pipefail

[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

backup=$(mktemp -d /var/backups/misc-hardening-XXXXXX)
echo "Backups: $backup"

# ==================================================
# NFS ROOT SQUASHING
# ==================================================

echo 'Configuring NFS root squashing...'

if [[ -f /etc/exports ]]; then
    cp -a /etc/exports "$backup/exports"

    sed -i -E '/^[[:space:]]*#/! s/\bno_root_squash\b/root_squash/g' /etc/exports

    if ! cmp -s /etc/exports "$backup/exports"; then
        if command -v exportfs >/dev/null && systemctl is-active --quiet nfs-server.service; then
            if ! exportfs -ra; then
                cp -a "$backup/exports" /etc/exports
                exportfs -ra || true

                echo 'NFS reload failed; original configuration restored.' >&2
                exit 1
            fi
        else
            echo 'NFS configuration updated; no active NFS server reloaded.'
        fi
    fi

    cat /etc/exports
else
    echo 'No /etc/exports; skipping NFS.'
fi

if [[ -d /etc/exports.d ]]; then
    grep -nHE '^[[:space:]]*[^#].*no_root_squash' \
        /etc/exports.d/*.exports 2>/dev/null || true
fi

# ==================================================
# TCP WRAPPERS DEFAULT DENY
# ==================================================

echo 'Configuring TCP wrappers...'

if [[ -f /etc/hosts.deny ]]; then
    cp -a /etc/hosts.deny "$backup/hosts.deny"
else
    install -m 644 /dev/null /etc/hosts.deny
fi

if ! grep -Eq '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL[[:space:]]*(#.*)?$' /etc/hosts.deny; then
    printf '\nALL: ALL\n' >> /etc/hosts.deny
fi

echo 'TCP wrappers configuration:'

grep -nE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' \
    /etc/hosts.deny

echo 'Review /etc/hosts.allow and any required remote access.'

# ==================================================
# PATH SECURITY HARDENING
# ==================================================

echo 'Configuring secure PATH...'

if [[ -f /etc/environment ]]; then
    cp -a /etc/environment "$backup/environment"

    python3 - /etc/environment <<'PYTHON'
import pathlib, re, sys, os, stat

p = pathlib.Path(sys.argv[1])
original = p.read_text()

def clean(m):
    prefix, value = m.groups()
    value = value.strip()

    quote = value[0] if value and value[0] in ('"', "'") else ''

    if quote:
        if not value.endswith(quote):
            print('WARNING: unusual PATH syntax; review manually.')
            return m.group(0)

        value = value[1:-1]

    elif '#' in value or any(c.isspace() for c in value):
        print('WARNING: unusual PATH syntax; review manually.')
        return m.group(0)

    parts = value.split(':')

    kept = [
        x for x in parts
        if x
        and x.startswith('/')
        and os.path.normpath(x) != '/tmp'
        and not os.path.realpath(x).startswith('/tmp/')
        and os.path.realpath(x) != '/tmp'
    ]

    if not kept:
        print('WARNING: no safe absolute PATH entries remain; review manually.')
        return m.group(0)

    print('Original PATH:', value)
    print('Updated PATH:', ':'.join(kept))

    for x in kept:
        try:
            info = os.stat(x)

            if info.st_uid != 0 or info.st_mode & 0o022:
                print('WARNING: review potentially writable PATH directory:', x)

        except OSError:
            print('WARNING: PATH directory unavailable:', x)

    return prefix + quote + ':'.join(kept) + quote

updated, count = re.subn(
    r'^([ \t]*PATH[ \t]*=[ \t]*)([^\n]*)$',
    clean,
    original,
    flags=re.M
)

if not count:
    print('No PATH assignment found; no changes made.')

if updated != original:
    p.write_text(updated)
PYTHON

    echo 'Configured PATH:'

    grep -nE '^[[:space:]]*PATH[[:space:]]*=' \
        /etc/environment || true

    echo 'Log out and back in to apply the new environment.'

else
    echo 'No /etc/environment; skipping PATH hardening.'
fi

# ==================================================
# AUTOMATIC SCREEN LOCKING
# ==================================================

echo 'Configuring automatic screen locking...'

if command -v dconf >/dev/null 2>&1; then

    # Back up existing dconf configuration
    if [[ -d /etc/dconf ]]; then
        cp -a /etc/dconf "$backup/dconf"
    fi

    mkdir -p /etc/dconf/profile
    mkdir -p /etc/dconf/db/local.d/locks

    # Enable system-wide dconf database
    if [[ ! -f /etc/dconf/profile/user ]]; then

        printf 'user-db:user\nsystem-db:local\n' \
            > /etc/dconf/profile/user

    elif ! grep -qxF 'system-db:local' /etc/dconf/profile/user; then

        printf '\nsystem-db:local\n' \
            >> /etc/dconf/profile/user

    fi

    # GNOME and MATE screen locking settings
    cat > /etc/dconf/db/local.d/99-screen-lock <<'EOF'
[org/gnome/desktop/screensaver]
lock-enabled=true
idle-activation-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/mate/screensaver]
lock-enabled=true
idle-activation-enabled=true
lock-delay=0

[org/mate/desktop/session]
idle-delay=5
EOF

    # Prevent users from overriding security settings
    cat > /etc/dconf/db/local.d/locks/99-screen-lock <<'EOF'
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/idle-activation-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
/org/mate/screensaver/lock-enabled
/org/mate/screensaver/idle-activation-enabled
/org/mate/screensaver/lock-delay
/org/mate/desktop/session/idle-delay
EOF

    # Ensure configuration is readable by desktop users
    chmod 755 /etc/dconf
    chmod 755 /etc/dconf/profile
    chmod 755 /etc/dconf/db
    chmod 755 /etc/dconf/db/local.d
    chmod 755 /etc/dconf/db/local.d/locks

    chmod 644 /etc/dconf/profile/user
    chmod 644 /etc/dconf/db/local.d/99-screen-lock
    chmod 644 /etc/dconf/db/local.d/locks/99-screen-lock

    # Compile system-wide dconf database
    dconf update

    echo 'Screen lock configuration applied:'
    cat /etc/dconf/db/local.d/99-screen-lock

    echo 'Log out and back in to apply system-wide settings.'

else
    echo 'dconf unavailable; skipping screen lock hardening.'
fi

# ==================================================
# SUDO DEVELOPER MODE HARDENING
# ==================================================

echo 'Disabling sudo developer mode...'

if [[ -f /etc/sudo.conf ]]; then

    # Back up original sudo configuration
    cp -a /etc/sudo.conf "$backup/sudo.conf"

    # Remove existing active developer_mode settings
    sed -i -E '/^[[:space:]]*Set[[:space:]]+developer_mode([[:space:]]|$)/d' /etc/sudo.conf

    # Explicitly disable developer mode
    printf '\nSet developer_mode false\n' >> /etc/sudo.conf

    # Secure ownership and permissions
    chown root:root /etc/sudo.conf
    chmod 644 /etc/sudo.conf

    # Validate sudo configuration
    if ! sudo -V > "$backup/sudo-validation.log" 2>&1 || \
        grep -qiE 'error|invalid|unknown|unsupported' "$backup/sudo-validation.log"; then

        # Restore original configuration if validation fails
        cp -a "$backup/sudo.conf" /etc/sudo.conf

        echo 'Sudo validation failed; original configuration restored.' >&2

    else

        echo 'Sudo developer mode disabled.'

        grep -nE '^[[:space:]]*Set[[:space:]]+developer_mode' \
            /etc/sudo.conf

    fi

else
    echo 'No /etc/sudo.conf; skipping sudo developer mode hardening.'
fi

# ==================================================
# COMPLETION
# ==================================================

echo
echo '=========================================='
echo 'Miscellaneous hardening complete.'
echo "Backups saved to: $backup"
echo '=========================================='

echo "Backups: $backup"

# ==================================================
# NFS ROOT SQUASHING
# ==================================================

echo 'Configuring NFS root squashing...'

if [[ -f /etc/exports ]]; then
    cp -a /etc/exports "$backup/exports"

    sed -i -E '/^[[:space:]]*#/! s/\bno_root_squash\b/root_squash/g' /etc/exports

    if ! cmp -s /etc/exports "$backup/exports"; then
        if command -v exportfs >/dev/null && systemctl is-active --quiet nfs-server.service; then
            if ! exportfs -ra; then
                cp -a "$backup/exports" /etc/exports
                exportfs -ra || true

                echo 'NFS reload failed; original configuration restored.' >&2
                exit 1
            fi
        else
            echo 'NFS configuration updated; no active NFS server reloaded.'
        fi
    fi

    cat /etc/exports
else
    echo 'No /etc/exports; skipping NFS.'
fi

if [[ -d /etc/exports.d ]]; then
    grep -nHE '^[[:space:]]*[^#].*no_root_squash' \
        /etc/exports.d/*.exports 2>/dev/null || true
fi

# ==================================================
# TCP WRAPPERS DEFAULT DENY
# ==================================================

echo 'Configuring TCP wrappers...'

if [[ -f /etc/hosts.deny ]]; then
    cp -a /etc/hosts.deny "$backup/hosts.deny"
else
    install -m 644 /dev/null /etc/hosts.deny
fi

if ! grep -Eq '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL[[:space:]]*(#.*)?$' /etc/hosts.deny; then
    printf '\nALL: ALL\n' >> /etc/hosts.deny
fi

echo 'TCP wrappers configuration:'

grep -nE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' \
    /etc/hosts.deny

echo 'Review /etc/hosts.allow and any required remote access.'

# ==================================================
# PATH SECURITY HARDENING
# ==================================================

echo 'Configuring secure PATH...'

if [[ -f /etc/environment ]]; then
    cp -a /etc/environment "$backup/environment"

    python3 - /etc/environment <<'PYTHON'
import pathlib, re, sys, os, stat

p = pathlib.Path(sys.argv[1])
original = p.read_text()

def clean(m):
    prefix, value = m.groups()
    value = value.strip()

    quote = value[0] if value and value[0] in ('"', "'") else ''

    if quote:
        if not value.endswith(quote):
            print('WARNING: unusual PATH syntax; review manually.')
            return m.group(0)

        value = value[1:-1]

    elif '#' in value or any(c.isspace() for c in value):
        print('WARNING: unusual PATH syntax; review manually.')
        return m.group(0)

    parts = value.split(':')

    kept = [
        x for x in parts
        if x
        and x.startswith('/')
        and os.path.normpath(x) != '/tmp'
        and not os.path.realpath(x).startswith('/tmp/')
        and os.path.realpath(x) != '/tmp'
    ]

    if not kept:
        print('WARNING: no safe absolute PATH entries remain; review manually.')
        return m.group(0)

    print('Original PATH:', value)
    print('Updated PATH:', ':'.join(kept))

    for x in kept:
        try:
            info = os.stat(x)

            if info.st_uid != 0 or info.st_mode & 0o022:
                print('WARNING: review potentially writable PATH directory:', x)

        except OSError:
            print('WARNING: PATH directory unavailable:', x)

    return prefix + quote + ':'.join(kept) + quote

updated, count = re.subn(
    r'^([ \t]*PATH[ \t]*=[ \t]*)([^\n]*)$',
    clean,
    original,
    flags=re.M
)

if not count:
    print('No PATH assignment found; no changes made.')

if updated != original:
    p.write_text(updated)
PYTHON

    echo 'Configured PATH:'

    grep -nE '^[[:space:]]*PATH[[:space:]]*=' \
        /etc/environment || true

    echo 'Log out and back in to apply the new environment.'

else
    echo 'No /etc/environment; skipping PATH hardening.'
fi

# ==================================================
# AUTOMATIC SCREEN LOCKING
# ==================================================

echo 'Configuring automatic screen locking...'

if command -v dconf >/dev/null 2>&1; then

    # Back up existing dconf configuration
    if [[ -d /etc/dconf ]]; then
        cp -a /etc/dconf "$backup/dconf"
    fi

    mkdir -p /etc/dconf/profile
    mkdir -p /etc/dconf/db/local.d/locks

    # Enable system-wide dconf database
    if [[ ! -f /etc/dconf/profile/user ]]; then

        printf 'user-db:user\nsystem-db:local\n' \
            > /etc/dconf/profile/user

    elif ! grep -qxF 'system-db:local' /etc/dconf/profile/user; then

        printf '\nsystem-db:local\n' \
            >> /etc/dconf/profile/user

    fi

    # GNOME and MATE screen locking settings
    cat > /etc/dconf/db/local.d/99-screen-lock <<'EOF'
[org/gnome/desktop/screensaver]
lock-enabled=true
idle-activation-enabled=true
lock-delay=uint32 0

[org/gnome/desktop/session]
idle-delay=uint32 300

[org/mate/screensaver]
lock-enabled=true
idle-activation-enabled=true
lock-delay=0

[org/mate/desktop/session]
idle-delay=5
EOF

    # Prevent users from overriding security settings
    cat > /etc/dconf/db/local.d/locks/99-screen-lock <<'EOF'
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/idle-activation-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
/org/mate/screensaver/lock-enabled
/org/mate/screensaver/idle-activation-enabled
/org/mate/screensaver/lock-delay
/org/mate/desktop/session/idle-delay
EOF

    # Ensure configuration is readable by desktop users
    chmod 755 /etc/dconf
    chmod 755 /etc/dconf/profile
    chmod 755 /etc/dconf/db
    chmod 755 /etc/dconf/db/local.d
    chmod 755 /etc/dconf/db/local.d/locks

    chmod 644 /etc/dconf/profile/user
    chmod 644 /etc/dconf/db/local.d/99-screen-lock
    chmod 644 /etc/dconf/db/local.d/locks/99-screen-lock

    # Compile system-wide dconf database
    dconf update

    echo 'Screen lock configuration applied:'
    cat /etc/dconf/db/local.d/99-screen-lock

    echo 'Log out and back in to apply system-wide settings.'

else
    echo 'dconf unavailable; skipping screen lock hardening.'
fi

# ==================================================
# COMPLETION
# ==================================================

echo
echo '=========================================='
echo 'Miscellaneous hardening complete.'
echo "Backups saved to: $backup"
echo '=========================================='
