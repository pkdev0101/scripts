#!/usr/bin/env bash
# Miscellaneous hardening: NFS, TCP wrappers and PATH
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
backup=$(mktemp -d /var/backups/misc-hardening-XXXXXX)
echo "Backups: $backup"

# NFS root squashing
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
    grep -nHE '^[[:space:]]*[^#].*no_root_squash' /etc/exports.d/*.exports 2>/dev/null || true
fi

# TCP wrappers default deny
if [[ -f /etc/hosts.deny ]]; then
    cp -a /etc/hosts.deny "$backup/hosts.deny"
else
    install -m 644 /dev/null /etc/hosts.deny
fi
if ! grep -Eq '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL[[:space:]]*(#.*)?$' /etc/hosts.deny; then
    printf '\nALL: ALL\n' >> /etc/hosts.deny
fi

echo 'TCP wrappers configuration:'
grep -nE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' /etc/hosts.deny
echo 'Review /etc/hosts.allow and any required remote access.'
# PATH security hardening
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
    kept = [x for x in parts if x and x.startswith('/') and os.path.normpath(x) != '/tmp' and not os.path.realpath(x).startswith('/tmp/') and os.path.realpath(x) != '/tmp']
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
updated, count = re.subn(r'^(\s*PATH[ \t]*=[ \t]*)([^\n]*)$', clean, original, flags=re.M)
if not count:
    print('No PATH assignment found; no changes made.')
if updated != original:
    p.write_text(updated)
PYTHON
    echo 'Configured PATH:'
    grep -nE '^[[:space:]]*PATH[[:space:]]*=' /etc/environment || true
    echo 'Log out and back in to apply the new environment.'
else
    echo 'No /etc/environment; skipping PATH hardening.'
fi

echo 'Done.'
