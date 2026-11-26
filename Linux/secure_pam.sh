#!/usr/bin/env bash
# PAM hardening for standard Debian / Ubuntu / Mint local authentication.

set -Eeuo pipefail
umask 077

# 1. Preflight checks
if [[ $EUID != 0 ]]; then
    echo 'Run with sudo bash secure_pam.sh'
    exit 1
fi

. /etc/os-release
case "$ID" in
    debian|ubuntu|linuxmint) ;;
    *) exit 1 ;;
esac

for m in pam_unix pam_faillock pam_pwquality pam_pwhistory; do
    if [[ -z $(find /lib /usr/lib -name "$m.so" -print -quit 2>/dev/null) ]]; then
        echo "Missing $m"
        exit 1
    fi
done

# 2. Backup and staging
BACKUP=$(mktemp -d /root/pam-backup-XXXXXXXX)
WORK=$(mktemp -d /root/pam-stage-XXXXXXXX)
trap 'rm -rf -- "$WORK"' EXIT

cp -a /etc/pam.d /etc/security "$BACKUP/"
cp -a /etc/default/useradd "$BACKUP/useradd"
echo "Backup: $BACKUP"

# 3. Recovery script
cat > "$BACKUP/restore.sh" <<'RESTORE'
#!/usr/bin/env bash
set -e

B=$(cd "$(dirname "$0")" && pwd)

for n in common-auth common-account common-password; do
    cp -a "$B/pam.d/$n" "/etc/pam.d/$n"
done

for n in faillock.conf pwquality.conf; do
    if [[ -e "$B/security/$n" ]]; then
        cp -a "$B/security/$n" "/etc/security/$n"
    else
        rm -f "/etc/security/$n"
    fi
done

cp -a "$B/useradd" /etc/default/useradd
RESTORE
chmod 700 "$BACKUP/restore.sh"

# 4. Validate and stage configuration
python3 - "$WORK" <<'PY'
from pathlib import Path
import re, sys
w = Path(sys.argv[1])
p = Path('/etc/pam.d')
s = Path('/etc/security')
marker = '# secure_pam.sh managed rule'

def read(path):
    return path.read_text().splitlines() if path.exists() else []

def active(x):
    return bool(x.strip()) and (not x.lstrip().startswith('#'))

def parse(x):
    return re.fullmatch('\\s*(\\S+)\\s+(\\[[^\\]]+\\]|\\S+)\\s+(\\S+)(?:\\s+(.*?))?\\s*', x)

def rules(lines):
    return [parse(x) for x in lines if active(x)]

def abort(msg):
    raise SystemExit(msg + '; no live changes made')

def write(n, lines):
    out = []
    for x in lines:
        if n.startswith('common-') and active(x):
            m = parse(x)
            if not m:
                abort('Unrecognized PAM syntax')
            k, c, mod, args = m.groups()
            x = f'{k:<10} {c:<46} {mod}' + (' ' + args if args else '')
        out.append(x)
    (w / n).write_text('\n'.join(out) + '\n')

def config(path, settings, sep=' = '):
    out = []
    seen = set()
    for x in read(path):
        key = re.split('\\s*=\\s*|\\s+', x.strip(), maxsplit=1)[0]
        if active(x) and key in settings:
            if key in seen:
                continue
            seen.add(key)
            v = settings[key]
            x = key if v is None else key + sep + str(v)
        out.append(x)
    for key, v in settings.items():
        if key not in seen:
            out.append(key if v is None else key + sep + str(v))
    return out

def opts(x, settings, flags=()):
    m = parse(x)
    k, c, mod, args = m.groups()
    a = (args or '').split()
    for key, v in settings.items():
        old = [t.split('=', 1)[1] for t in a if t.startswith(key + '=')]
        if old:
            z = int(old[-1])
            v = max(v, z) if key in ('minlen', 'remember') else min(v, z) if key.endswith('credit') or z > 0 else v
        a = [t for t in a if not t.startswith(key + '=')]
        a.append(f'{key}={v}')
    for f in flags:
        if f not in a:
            a.append(f)
    return ' '.join([k, c, mod, *a])

# Authentication stack
a = read(p / 'common-auth')
if any((active(x) and 'pam_faillock.so' in x for x in a)):
    if marker not in a:
        abort('Unmanaged faillock stack')
    a = [x for x in a if not (active(x) and 'pam_faillock.so' in x) and x != marker]
    a = [re.sub('\\bsuccess=2\\b', 'success=1', x) if active(x) and 'pam_unix.so' in x else x for x in a]
r = rules(a)
if any((m is None for m in r)):
    abort('Unsupported authentication syntax')
if [m.group(2, 3) for m in r[:3]] != [('[success=1 default=ignore]', 'pam_unix.so'), ('requisite', 'pam_deny.so'), ('required', 'pam_permit.so')]:
    abort('Unsupported authentication core')
if any((m.group(2) not in ('required', 'optional') or m.group(3) not in ('pam_ecryptfs.so', 'pam_cap.so', 'pam_gnome_keyring.so') for m in r[3:])):
    abort('Unsupported authentication tail')
out = []
for x in a:
    if active(x) and 'pam_unix.so' in x:
        out += [marker, 'auth requisite pam_faillock.so preauth silent', re.sub('\\bsuccess=1\\b', 'success=2', x), 'auth [default=die] pam_faillock.so authfail']
    else:
        out.append(x)
    if active(x) and 'pam_permit.so' in x:
        out.append('auth required pam_faillock.so authsucc')
write('common-auth', out)

# Account stack
a = read(p / 'common-account')
r = rules(a)
if any((m is None for m in r)):
    abort('Unsupported account syntax')
f = [m for m in r if m.group(3) == 'pam_faillock.so']
if f and (len(f) != 1 or r[0] != f[0] or f[0].group(2) != 'required'):
    abort('Unsupported account faillock rule')
if not f:
    a.insert(next((i for i, x in enumerate(a) if active(x))), 'account required pam_faillock.so')
write('common-account', a)

# Password stack
a = read(p / 'common-password')
r = rules(a)
if any((m is None for m in r)):
    abort('Unsupported password syntax')
mods = [m.group(3) for m in r]
if mods.count('pam_unix.so') != 1:
    abort('Unsupported password stack')
i = mods.index('pam_unix.so')
if mods[i:i + 3] != ['pam_unix.so', 'pam_deny.so', 'pam_permit.so'] or r[i].group(2) != '[success=1 default=ignore]':
    abort('Unsupported password control flow')
if mods[:i] not in ([], ['pam_pwquality.so'], ['pam_pwquality.so', 'pam_pwhistory.so']):
    abort('Unsupported password prefix')
if any((m.group(2) not in ('optional', 'required') or m.group(3) not in ('pam_gnome_keyring.so', 'pam_ecryptfs.so') for m in r[i + 3:])):
    abort('Unsupported password tail')
h = max([5] + [int(v) for x in a if active(x) for v in re.findall('\\bremember=(\\d+)', x)])
quality = next((x for x in a if active(x) and 'pam_pwquality.so' in x), 'password requisite pam_pwquality.so retry=3')
if parse(quality).group(2) != 'requisite':
    abort('Unsupported quality control')
quality = opts(quality, {'minlen': 14, 'dcredit': -1, 'ucredit': -1, 'lcredit': -1, 'ocredit': -1, 'maxrepeat': 2, 'maxclassrepeat': 3}, ['enforce_for_root'])
hist = next((x for x in a if active(x) and 'pam_pwhistory.so' in x), 'password requisite pam_pwhistory.so')
hist = re.sub('^\\s*password\\s+required\\s+', 'password requisite ', hist)
if parse(hist).group(2) != 'requisite':
    abort('Unsupported history control')
hist = opts(hist, {'remember': h}, ['use_authtok', 'enforce_for_root'])
out = []
for x in a:
    if active(x) and any((m in x for m in ('pam_pwquality.so', 'pam_pwhistory.so'))):
        continue
    if active(x) and 'pam_unix.so' in x:
        out.extend([quality, hist])
        x = re.sub('\\s+remember=\\S+', '', x).rstrip()
        if 'use_authtok' not in x.split():
            x += ' use_authtok'
    out.append(x)
write('common-password', out)

# Lockout policy
write('faillock.conf', config(s / 'faillock.conf', {'deny': 5, 'fail_interval': 900, 'unlock_time': 1800, 'even_deny_root': None, 'root_unlock_time': 1800, 'silent': None}))

# Password quality policy
q = {'minlen': 14, 'minclass': 4, 'dcredit': -1, 'ucredit': -1, 'lcredit': -1, 'ocredit': -1, 'maxrepeat': 2, 'maxclassrepeat': 3, 'enforcing': 1, 'enforce_for_root': None}
for x in read(s / 'pwquality.conf'):
    m = re.fullmatch('\\s*(\\w+)\\s*=\\s*(-?\\d+)\\s*', x)
    if m and m[1] in q and isinstance(q[m[1]], int):
        k = m[1]
        v = int(m[2])
        q[k] = max(q[k], v) if k in ('minlen', 'minclass', 'enforcing') else min(q[k], v) if k.endswith('credit') or v > 0 else q[k]
write('pwquality.conf', config(s / 'pwquality.conf', q))

# New-user inactivity
write('useradd', config(Path('/etc/default/useradd'), {'INACTIVE': 30}, '='))
print('Staged configuration; session files unchanged.')
PY

# 5. Install with rollback on error
rollback() {
    rc=$?
    trap - ERR
    bash "$BACKUP/restore.sh" || echo "Restore failed: $BACKUP"
    exit "$rc"
}

trap rollback ERR

for n in faillock.conf pwquality.conf; do
    install -o root -g root -m 644 "$WORK/$n" "/etc/security/$n"
    cmp "$WORK/$n" "/etc/security/$n"
done

for n in common-auth common-account common-password; do
    install -o root -g root -m 644 "$WORK/$n" "/etc/pam.d/$n"
    cmp "$WORK/$n" "/etc/pam.d/$n"
done

install -o root -g root -m 644 "$WORK/useradd" /etc/default/useradd
cmp "$WORK/useradd" /etc/default/useradd
trap - ERR

# 6. Verification and recovery instructions
for n in /etc/pam.d/common-{auth,account,password} \
         /etc/security/{faillock,pwquality}.conf \
         /etc/default/useradd; do
    echo "===== $n ====="
    grep -Ev '^[[:space:]]*(#|$)' "$n" || true
done

echo "Backup: $BACKUP"
echo "Rollback from open root shell: bash $BACKUP/restore.sh"
echo 'Keep root shell open and test a separate login. Existing user inactivity unchanged.'
