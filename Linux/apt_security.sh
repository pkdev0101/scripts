#!/bin/bash
#
# apt_security.sh - Comprehensive APT security hardening for Debian/Ubuntu
#
# Scope: APT's own configuration, transport security, key trust, and
# update behavior only. Package install/removal lists live in
# packages.sh; filesystem permissions live in perms.sh - this script
# does not duplicate either.

set -u

echo "======================"
echo "APT security hardening"
echo "======================"

BACKUP="/var/backups/apt-security-$(date +%Y%m%d-%H%M%S)"
sudo mkdir -p "$BACKUP"
echo "Backing up current APT configuration to $BACKUP"
sudo cp -a /etc/apt/apt.conf "$BACKUP/apt.conf.bak" 2>/dev/null
sudo cp -a /etc/apt/apt.conf.d "$BACKUP/apt.conf.d.bak" 2>/dev/null
sudo cp -a /etc/apt/sources.list "$BACKUP/sources.list.bak" 2>/dev/null
sudo cp -a /etc/apt/sources.list.d "$BACKUP/sources.list.d.bak" 2>/dev/null
sudo cp -a /etc/apt/trusted.gpg "$BACKUP/trusted.gpg.bak" 2>/dev/null
sudo cp -a /etc/apt/trusted.gpg.d "$BACKUP/trusted.gpg.d.bak" 2>/dev/null

echo "======================"
echo "Writing hardened APT drop-in: /etc/apt/apt.conf.d/99-security-hardening"
echo "(alphabetically last, so it wins over any conflicting values already in 10periodic/20auto-upgrades/50unattended-upgrades)"
sudo tee /etc/apt/apt.conf.d/99-security-hardening >/dev/null <<'EOF'
// Managed by apt_security.sh - do not hand-edit, re-run the script instead

// Reject unauthenticated / unsigned packages and repos
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";

// Transport security
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::http::AllowRedirect "false";

// Sandbox the download/extraction workers
APT::Sandbox::Seccomp "1";

// Automatic security updates
APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "14";
APT::Periodic::Verbose "1";

Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
Unattended-Upgrade::Mail "root";
Unattended-Upgrade::MailOnlyOnError "true";
Unattended-Upgrade::SyslogEnable "true";
EOF
sudo chown root:root /etc/apt/apt.conf.d/99-security-hardening
sudo chmod 644 /etc/apt/apt.conf.d/99-security-hardening

echo "======================"
echo "Enabling automatic update services"
sudo systemctl enable --now unattended-upgrades.service 2>/dev/null
sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null

echo "======================"
echo "Checking for insecure settings already present in existing apt.conf.d files"
sudo grep -rniE 'AllowUnauthenticated[[:space:]]*"?true|AllowInsecureRepositories[[:space:]]*"?true|Verify-Peer[[:space:]]*"?false|Verify-Host[[:space:]]*"?false' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null
echo "Any hits above are overridden by 99-security-hardening but should still be cleaned up by hand."

echo "======================"
echo "Checking repository sources for insecure entries"
echo "--- Non-HTTPS repos ---"
sudo grep -rniE '^\s*deb(-src)?\s+http://' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
echo "--- Repos marked [trusted=yes] (signature checking disabled) ---"
sudo grep -rniE '\[trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
echo "--- deb-src lines (source package repos - remove if you don't build packages) ---"
sudo grep -rniE '^\s*deb-src\s' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
echo "Review any output above and fix/remove offending lines by hand."

echo "======================"
echo "Checking GPG trust store"
echo "--- Legacy global keyring /etc/apt/trusted.gpg (should ideally be empty - a key here trusts ALL repos) ---"
sudo gpg --no-default-keyring --keyring /etc/apt/trusted.gpg --list-keys 2>/dev/null
echo "--- Per-repo keys in /etc/apt/trusted.gpg.d ---"
sudo ls -l /etc/apt/trusted.gpg.d/ 2>/dev/null
echo "Remove any unexpected/unused keys with apt-key del <id> or by deleting the file in trusted.gpg.d."

echo "======================"
echo "Refreshing package lists and checking for signature problems"
sudo apt-get update 2>&1 | sudo tee "$BACKUP/apt-update.log"
grep -niE 'NO_PUBKEY|is not signed|could not be verified|untrusted' "$BACKUP/apt-update.log"
echo "Any signature warnings above indicate a broken or malicious repo."

echo "======================"
echo "Verifying installed package integrity against dpkg checksums"
if command -v debsums >/dev/null 2>&1; then
    MODIFIED_LOG="$BACKUP/debsums-modified.log"
    sudo debsums -c 2>/dev/null | sudo tee "$MODIFIED_LOG" >/dev/null
    MODIFIED_COUNT=$(wc -l < "$MODIFIED_LOG" | tr -d ' ')
    if [ "$MODIFIED_COUNT" -eq 0 ]; then
        echo "No modified files detected - all installed package files match their original checksums."
    else
        echo "Found $MODIFIED_COUNT file(s) modified from their original package:"
        printf "%-35s %s\n" "PACKAGE" "FILE"
        printf "%-35s %s\n" "-----------------------------------" "----"
        while IFS= read -r file; do
            [ -z "$file" ] && continue
            pkg=$(dpkg -S "$file" 2>/dev/null | cut -d: -f1)
            printf "%-35s %s\n" "${pkg:-unknown}" "$file"
        done < "$MODIFIED_LOG"
    fi
    echo "Full list saved to $MODIFIED_LOG"
else
    echo "debsums not installed - install it via packages.sh, then re-run this script to verify package integrity"
fi
echo "A file listed above was changed after its package was installed - investigate unexpected entries."

echo "======================"
echo "Checking file permissions/ownership against original package archives"
echo "(debsums only checks file content - this compares mode and owner too)"
echo "(only packages whose .deb is still cached in /var/cache/apt/archives can be checked)"
CACHE_DIR="/var/cache/apt/archives"
PERM_LOG="$BACKUP/debsums-perms-modified.log"
sudo sh -c ": > '$PERM_LOG'"
if command -v dpkg-deb >/dev/null 2>&1; then
    shopt -s nullglob
    DEBS=("$CACHE_DIR"/*.deb)
    shopt -u nullglob
    if [ "${#DEBS[@]}" -eq 0 ]; then
        echo "No cached .deb files found in $CACHE_DIR - nothing to compare."
        echo "Run 'sudo apt-get install --reinstall --download-only <package>' to cache one for checking."
    else
        CHECKED_PKGS=0
        for deb in "${DEBS[@]}"; do
            pkg=$(dpkg-deb -f "$deb" Package 2>/dev/null)
            [ -z "$pkg" ] && continue
            dpkg -s "$pkg" >/dev/null 2>&1 || continue
            CHECKED_PKGS=$((CHECKED_PKGS + 1))
            dpkg-deb -c "$deb" 2>/dev/null | while IFS= read -r line; do
                mode=$(echo "$line" | awk '{print $1}')
                owner=$(echo "$line" | awk '{print $2}')
                [ "${mode:0:1}" = "-" ] || continue
                path=$(echo "$line" | awk '{ $1=""; $2=""; $3=""; $4=""; $5=""; sub(/^ +/, ""); print }')
                path="${path#.}"
                [ -f "$path" ] || continue
                current_mode=$(stat -c "%A" "$path" 2>/dev/null)
                current_owner=$(stat -c "%U/%G" "$path" 2>/dev/null)
                if [ "$mode" != "$current_mode" ] || [ "$owner" != "$current_owner" ]; then
                    printf "%-35s %-12s -> %-12s %-16s -> %-16s %s\n" \
                        "$pkg" "$mode" "$current_mode" "$owner" "$current_owner" "$path" \
                        | sudo tee -a "$PERM_LOG" >/dev/null
                fi
            done
        done
        PERM_COUNT=$(wc -l < "$PERM_LOG" | tr -d ' ')
        echo "Checked $CHECKED_PKGS installed package(s) with a cached .deb."
        if [ "$PERM_COUNT" -eq 0 ]; then
            echo "No permission/ownership drift detected in checked packages."
        else
            echo "Found $PERM_COUNT file(s) with permission/ownership changed from their original package:"
            printf "%-35s %-12s    %-12s %-16s    %-16s %s\n" "PACKAGE" "EXPECTED" "CURRENT" "EXPECTED OWNER" "CURRENT OWNER" "FILE"
            printf "%-35s %-12s    %-12s %-16s    %-16s %s\n" "-----------------------------------" "--------" "-------" "--------------" "-------------" "----"
            cat "$PERM_LOG"
        fi
        echo "Full list saved to $PERM_LOG"
    fi
else
    echo "dpkg-deb not available - cannot compare against original package archives."
fi

echo "======================"
echo "Checking for a configured APT proxy (should be empty unless intentional)"
sudo grep -rni 'Acquire::.*Proxy' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null

echo "======================"
echo "Note: package allow/deny lists, held packages, and manually-installed packages"
echo "are managed in packages.sh, not here."
echo "======================"
echo "APT security hardening complete. Backup saved in $BACKUP"
