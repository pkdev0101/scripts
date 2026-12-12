#!/usr/bin/env bash
# Debian / Ubuntu / Mint Squid hardening; run as root.
set -Eeuo pipefail
[[ $EUID == 0 ]] || { echo 'Run with sudo'; exit 1; }
command -v squid >/dev/null || { echo 'Squid not installed'; exit 1; }
conf=/etc/squid/squid.conf
[[ -f $conf ]] || { echo 'Squid configuration not found'; exit 1; }
backup=$(mktemp -d /root/squid-backup.XXXXXXXX)
cp -a /etc/squid "$backup/"
echo "Backup: $backup"
systemctl cat squid > "$backup/service.txt"
echo '=== Existing configuration and suspicious directives ==='
grep -RInE '^[[:space:]]*(include|url_rewrite_program|redirect_program|external_acl_type|cache_peer|http_access|acl|cache_dir|cache_effective_user|http_port)' /etc/squid || true
find /etc/squid -name '.*' -ls
getent passwd proxy || true
getent group proxy || true
systemctl cat squid
ps -eo user,pid,args | grep '[s]quid' || true
read -rp 'Authorized client CIDR (e.g. 192.168.1.0/24; blank = localhost only): ' cidr
if [[ -n $cidr ]]; then
 python3 -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1],strict=True); assert n.prefixlen > 0' "$cidr" || { echo 'Invalid or unrestricted CIDR'; exit 1; }
fi
read -rp 'Replace existing Squid config with standalone hardened config? [y/N] ' answer
[[ $answer == [yY] ]] || exit 0
# Preserve active listener directives, including those in included files.
listeners=$(squid -k parse 2>&1 | sed -nE 's/^.*Processing: ((http_port|https_port)[[:space:]].*)$/\1/p')
[[ -n $listeners ]] || { echo 'Cannot determine existing listeners; no changes made.'; exit 1; }
printf 'Preserving listeners:\n%s\n' "$listeners"
read -rp 'Enable README-specific 10000 MB UFS disk cache? [y/N] ' cache
candidate=$(mktemp /etc/squid/.hardening.XXXXXXXX)
trap 'rm -f "$candidate"' EXIT
cat > "$candidate" <<CFG
$listeners
acl local_clients src 127.0.0.1/32 ::1/128
acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
http_access deny to_localhost
acl blocked_linklocal dst 169.254.0.0/16 fe80::/10
http_access deny blocked_linklocal
http_access allow local_clients
CFG
if [[ -n $cidr ]]; then printf 'acl authorized_clients src %s\nhttp_access allow authorized_clients\n' "$cidr" >> "$candidate"; fi
cat >> "$candidate" <<'CFG'
http_access deny all
forwarded_for delete
httpd_suppress_version_string on
reply_header_access X-Cache deny all
reply_header_access X-Cache-Lookup deny all
cache_effective_user proxy
access_log daemon:/var/log/squid/access.log squid
CFG
echo 'via off' >> "$candidate"
if [[ $cache == [yY] ]]; then
 df -h /var/spool
 echo 'cache_dir ufs /var/spool/squid 10000 16 256' >> "$candidate"
fi
# A standalone config intentionally does not load old includes or rewrite helpers.
squid -k parse -f "$candidate" || { echo 'Unsupported directive or syntax error; no config installed'; exit 1; }
getent passwd proxy >/dev/null || { echo 'Expected proxy account missing'; exit 1; }
usermod -s /usr/sbin/nologin proxy
passwd -l proxy || true
install -d -o proxy -g proxy -m 0750 /var/log/squid
chmod o-rwx /var/log/squid
find /var/log/squid -maxdepth 1 -type f -exec chmod o-rwx {} +
install -o root -g proxy -m 0640 "$candidate" "$conf"
if [[ $cache == [yY] ]]; then
 install -d -o proxy -g proxy -m 0750 /var/spool/squid
fi
if ! systemctl restart squid; then
 echo 'Restart failed; restoring original configuration'
 cp -a "$backup/squid/squid.conf" "$conf"
 systemctl restart squid || true
 exit 1
fi
systemctl is-active squid
ps -eo user,pid,args | grep '[s]quid' || true
ss -lntp | grep squid || true
echo '=== Manual review ==='
echo 'Review proxy group members; remove only unauthorized users with gpasswd -d USER proxy.'
echo 'Review systemd User= overrides. A root launcher can be normal; workers should run as proxy.'
echo 'Do not force User=proxy without testing runtime, cache and log permissions.'
echo 'Review old helper binaries and hidden includes in backup; quarantine confirmed malicious files.'
echo 'Verify cache initialization and client connectivity. If needed, stop squid, run squid -z, then start squid.'
echo "Original configuration saved in $backup"
