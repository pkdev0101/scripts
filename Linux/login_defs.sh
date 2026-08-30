#!/bin/bash
#
# login_defs.sh - Harden /etc/login.defs password and account security settings
#
# Sets:
#   - Password aging policy (max/min days, warning age)
#   - Failed login logging
#   - GECOS field restrictions (prevent impersonation via full name changes)
#

set -Eeuo pipefail

echo "[*] Hardening /etc/login.defs..."

sed -i "/PASS_MAX_DAYS/d" /etc/login.defs
echo "PASS_MAX_DAYS 80" >> /etc/login.defs
sed -i "/PASS_MIN_DAYS/d" /etc/login.defs
echo "PASS_MIN_DAYS 10" >> /etc/login.defs
sed -i "/PASS_WARN_AGE/d" /etc/login.defs
echo "PASS_WARN_AGE 7" >> /etc/login.defs
sed -i "/PASS_MIN_LEN/d" /etc/login.defs
echo "PASS_MIN_LEN 10" >> /etc/login.defs
sed -i "/^FAILLOG_ENAB/d" /etc/login.defs
echo "FAILLOG_ENAB yes" >> /etc/login.defs
sed -i "/^LOG_UNKFAIL_ENAB/d" /etc/login.defs
echo "LOG_UNKFAIL_ENAB yes" >> /etc/login.defs
sed -i "/^CHFN_RESTRICT/d" /etc/login.defs
echo "CHFN_RESTRICT" >> /etc/login.defs

echo
echo "[+] /etc/login.defs hardened successfully"
echo
echo "Configured settings:"
echo "  - PASS_MAX_DAYS: $(grep '^PASS_MAX_DAYS' /etc/login.defs | awk '{print $2}')"
echo "  - PASS_MIN_DAYS: $(grep '^PASS_MIN_DAYS' /etc/login.defs | awk '{print $2}')"
echo "  - PASS_WARN_AGE: $(grep '^PASS_WARN_AGE' /etc/login.defs | awk '{print $2}')"
echo "  - PASS_MIN_LEN: $(grep '^PASS_MIN_LEN' /etc/login.defs | awk '{print $2}')"
echo "  - FAILLOG_ENAB: $(grep '^FAILLOG_ENAB' /etc/login.defs | awk '{print $2}')"
echo "  - LOG_UNKFAIL_ENAB: $(grep '^LOG_UNKFAIL_ENAB' /etc/login.defs | awk '{print $2}')"
echo "  - CHFN_RESTRICT: $(grep '^CHFN_RESTRICT' /etc/login.defs | awk '{print $2 (NF>1 ? " " $3 : "")}'  || echo '(empty - all fields restricted for non-root)')"
echo
echo "Note: CHFN_RESTRICT empty value prevents unprivileged users from modifying GECOS field"
echo "      This prevents impersonation attempts via changing full name/phone information"
