#!/bin/bash
#
# login_defs.sh - Harden /etc/login.defs password and account security settings
#
# Sets:
#   - Password aging policy (max/min days, warning age)
#   - Failed login logging
#   - GECOS field restrictions (prevent impersonation via full name changes)
#   - PATH environment hardening (remove /tmp from PATH)
#   - Environment variable hardening in /etc/environment (remove /tmp)
#

set -Eeuo pipefail

echo "[*] Hardening /etc/login.defs..."

# Password aging - stricter for maximum security
sed -i "/PASS_MAX_DAYS/d" /etc/login.defs
echo "PASS_MAX_DAYS 60" >> /etc/login.defs
sed -i "/PASS_MIN_DAYS/d" /etc/login.defs
echo "PASS_MIN_DAYS 7" >> /etc/login.defs
sed -i "/PASS_WARN_AGE/d" /etc/login.defs
echo "PASS_WARN_AGE 14" >> /etc/login.defs

# Password length - align with PAM pwquality minimum (14 chars)
sed -i "/PASS_MIN_LEN/d" /etc/login.defs
echo "PASS_MIN_LEN 14" >> /etc/login.defs
sed -i "/PASS_MAX_LEN/d" /etc/login.defs
echo "PASS_MAX_LEN 90" >> /etc/login.defs

# Logging - comprehensive failed login tracking
sed -i "/^FAILLOG_ENAB/d" /etc/login.defs
echo "FAILLOG_ENAB yes" >> /etc/login.defs
sed -i "/^LOG_UNKFAIL_ENAB/d" /etc/login.defs
echo "LOG_UNKFAIL_ENAB yes" >> /etc/login.defs
sed -i "/^LOG_OK_LOGINS/d" /etc/login.defs
echo "LOG_OK_LOGINS yes" >> /etc/login.defs

# Account restrictions - prevent GECOS field modifications
sed -i "/^CHFN_RESTRICT/d" /etc/login.defs
echo "CHFN_RESTRICT" >> /etc/login.defs

# Login security - reduce brute force window
sed -i "/^LOGIN_TIMEOUT/d" /etc/login.defs
echo "LOGIN_TIMEOUT 30" >> /etc/login.defs
sed -i "/^LOGIN_RETRIES/d" /etc/login.defs
echo "LOGIN_RETRIES 3" >> /etc/login.defs

# Remove /tmp from PATH (privilege escalation vector)
# /tmp is world-writable and attackers can place malicious binaries there
sed -i "/^ENV_PATH/d" /etc/login.defs
echo 'ENV_PATH    PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games' >> /etc/login.defs

# Also harden /etc/environment (system-wide PATH, affects all users including root)
if [ -f /etc/environment ]; then
    # Remove /tmp from PATH in /etc/environment
    sed -i 's|:/tmp:|:|g' /etc/environment
    sed -i 's|:/tmp$||g' /etc/environment
    sed -i 's|^PATH="/tmp:|PATH="/usr/local/bin:|g' /etc/environment
    sed -i 's|^PATH=/tmp:|PATH=/usr/local/bin:|g' /etc/environment
fi

echo
echo "[+] /etc/login.defs hardened successfully"
echo
echo "========== Configured Hardening Settings =========="
echo ""
echo "Password Aging Policy:"
echo "  - PASS_MAX_DAYS:     $(grep '^PASS_MAX_DAYS' /etc/login.defs | awk '{print $2}') days (force change every 2 months)"
echo "  - PASS_MIN_DAYS:     $(grep '^PASS_MIN_DAYS' /etc/login.defs | awk '{print $2}') days (prevent frequent changes)"
echo "  - PASS_WARN_AGE:     $(grep '^PASS_WARN_AGE' /etc/login.defs | awk '{print $2}') days (warn before expiry)"
echo ""
echo "Password Complexity:"
echo "  - PASS_MIN_LEN:      $(grep '^PASS_MIN_LEN' /etc/login.defs | awk '{print $2}') chars (login.defs minimum)"
echo "  - PASS_MAX_LEN:      $(grep '^PASS_MAX_LEN' /etc/login.defs | awk '{print $2}') chars (prevent truncation)"
echo "  (Note: PAM pwquality enforces stricter minclass=4, minlen=14)"
echo ""
echo "Logging & Monitoring:"
echo "  - FAILLOG_ENAB:      $(grep '^FAILLOG_ENAB' /etc/login.defs | awk '{print $2}') (log failed attempts)"
echo "  - LOG_UNKFAIL_ENAB:  $(grep '^LOG_UNKFAIL_ENAB' /etc/login.defs | awk '{print $2}') (log unknown users)"
echo "  - LOG_OK_LOGINS:     $(grep '^LOG_OK_LOGINS' /etc/login.defs | awk '{print $2}') (log successful logins)"
echo ""
echo "Account Security:"
echo "  - CHFN_RESTRICT:     $(grep '^CHFN_RESTRICT' /etc/login.defs | awk '{print $2 (NF>1 ? " " $3 : "")}'  || echo '(empty - all fields restricted for non-root)')"
echo ""
echo "Login Limits:"
echo "  - LOGIN_TIMEOUT:     $(grep '^LOGIN_TIMEOUT' /etc/login.defs | awk '{print $2}') seconds (30s to prevent hanging)"
echo "  - LOGIN_RETRIES:     $(grep '^LOGIN_RETRIES' /etc/login.defs | awk '{print $2}') retries (3 attempts max)"
echo ""
echo "Environment Hardening:"
echo "  - ENV_PATH:          $(grep '^ENV_PATH' /etc/login.defs | cut -d' ' -f2-)"
echo ""
echo "Security Notes:"
echo "  ✅ Passwords expire every 60 days (maximum security)"
echo "  ✅ Cannot change password more than once per week (prevents brute force)"
echo "  ✅ 14-day warning before password expires (better user experience)"
echo "  ✅ Minimum 14 characters (aligned with PAM pwquality.so requirement)"
echo "  ✅ All login attempts logged (complete audit trail)"
echo "  ✅ GECOS field restricted (prevent impersonation via name changes)"
echo "  ✅ /tmp removed from PATH (prevent privilege escalation)"
if [ -f /etc/environment ]; then
    echo "  ✅ /etc/environment also cleaned (removed /tmp from PATH)"
fi
echo ""
echo "====================================================="
