#!/bin/bash
#
# apt_security.sh - Comprehensive APT security hardening for Debian/Ubuntu
#
# Scope: APT's own configuration, transport security, key trust, and
# update behavior only. Package install/removal lists live in
# packages.sh; filesystem permissions live in perms.sh - this script
# does not duplicate either.

set -u

if command -v tput >/dev/null 2>&1 && [[ -t 1 ]]; then
    RED=$(tput setaf 1; tput bold)
    YELLOW=$(tput setaf 3; tput bold)
    CYAN=$(tput setaf 6; tput bold)
    RESET=$(tput sgr0)
else
    RED=""
    YELLOW=""
    CYAN=""
    RESET=""
fi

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
sudo cp -a /etc/update-manager/release-upgrades "$BACKUP/release-upgrades.bak" 2>/dev/null

echo "======================"
echo "Installing and enabling unattended-upgrades"
if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades
else
    echo "unattended-upgrades is already installed"
fi

sudo systemctl unmask unattended-upgrades.service 2>/dev/null || true
sudo systemctl enable unattended-upgrades.service 2>/dev/null || true
sudo systemctl start unattended-upgrades.service 2>/dev/null || true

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
Unattended-Upgrade::Verbose "true";
Unattended-Upgrade::Debug "false";
EOF
sudo chown root:root /etc/apt/apt.conf.d/99-security-hardening
sudo chmod 644 /etc/apt/apt.conf.d/99-security-hardening

echo "======================"
echo "Disabling release upgrades (do-release-upgrade / update-manager)"
if [ -f /etc/update-manager/release-upgrades ]; then
    if sudo grep -qE '^\s*Prompt\s*=' /etc/update-manager/release-upgrades; then
        sudo sed -i 's/^\s*Prompt\s*=.*/Prompt=never/' /etc/update-manager/release-upgrades
    else
        printf '\nPrompt=never\n' | sudo tee -a /etc/update-manager/release-upgrades >/dev/null
    fi
    echo "Set Prompt=never in /etc/update-manager/release-upgrades"
else
    echo "/etc/update-manager/release-upgrades not present (ubuntu-release-upgrader-core not installed) - nothing to disable"
fi

echo "======================"
echo "Enabling automatic update services"
sudo systemctl unmask unattended-upgrades.service 2>/dev/null || true
sudo systemctl enable --now unattended-upgrades.service 2>/dev/null || true
sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

echo "======================"
echo "Checking for insecure settings already present in existing apt.conf.d files"
sudo grep -rniE 'AllowUnauthenticated[[:space:]]*"?true|AllowInsecureRepositories[[:space:]]*"?true|Verify-Peer[[:space:]]*"?false|Verify-Host[[:space:]]*"?false' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null
echo "Any hits above are overridden by 99-security-hardening but should still be cleaned up by hand."

echo "======================"
echo "Scanning active APT repositories for unauthorized/suspicious entries"

REPO_REPORT="$BACKUP/apt-repository-review.txt"
SUSPICIOUS_REPO_REPORT="$BACKUP/apt-repository-suspicious.txt"
THIRD_PARTY_REPO_REPORT="$BACKUP/apt-repository-third-party.txt"

sudo sh -c ": > '$REPO_REPORT'"
sudo sh -c ": > '$SUSPICIOUS_REPO_REPORT'"
sudo sh -c ": > '$THIRD_PARTY_REPO_REPORT'"

# ----------------------------------------------------------
# Special case from the hardening checklist:
# Kali bleeding-edge repository should not be present on a
# normal Debian/Ubuntu workstation.
#
# Remove only when the file actually contains a Kali
# bleeding-edge repository. This avoids deleting an unrelated
# file merely because of its filename.
# ----------------------------------------------------------

BLEEDING_EDGE_FILE="/etc/apt/sources.list.d/bleeding-edge.list"

if [ -f "$BLEEDING_EDGE_FILE" ]; then

    if grep -qiE 'kali.*bleeding-edge|bleeding-edge.*kali|http\.kali\.org/kali.*kali-bleeding-edge' "$BLEEDING_EDGE_FILE"; then

        echo "[HIGH] Kali bleeding-edge repository found:"
        sudo nl -ba "$BLEEDING_EDGE_FILE" || true

        sudo cp -a "$BLEEDING_EDGE_FILE" "$BACKUP/bleeding-edge.list.removed.bak"

        sudo rm -f "$BLEEDING_EDGE_FILE"

        echo "[REMOVED] $BLEEDING_EDGE_FILE"
        echo "Backup saved as:"
        echo "  $BACKUP/bleeding-edge.list.removed.bak"

    else

        echo "[REVIEW] $BLEEDING_EDGE_FILE exists but does not match the expected Kali bleeding-edge pattern."

    fi

fi

# ----------------------------------------------------------
# Determine the local distro so third-party repositories can
# be called out without pretending the script knows the
# competition README's authorized-repository list.
# ----------------------------------------------------------

DISTRO_ID=""
DISTRO_LIKE=""

if [ -r /etc/os-release ]; then
    . /etc/os-release
    DISTRO_ID="${ID:-}"
    DISTRO_LIKE="${ID_LIKE:-}"
fi

echo "Detected distro: ${DISTRO_ID:-unknown} ${DISTRO_LIKE:+(like $DISTRO_LIKE)}"

# ----------------------------------------------------------
# Show EVERY active repository with file + line number.
#
# Supports both traditional .list entries and deb822 .sources
# files. Comments are excluded.
# ----------------------------------------------------------

echo
echo "---------------- ACTIVE APT REPOSITORIES ----------------"

{
    grep -RniE '^[[:space:]]*deb(-src)?[[:space:]]+' \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.list \
        2>/dev/null || true

    for source_file in /etc/apt/sources.list.d/*.sources; do
        [ -f "$source_file" ] || continue

        awk -v f="$source_file" '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*(Types|URIs|Suites|Components|Signed-By|Trusted|Allow-Insecure|Allow-Weak|Allow-Downgrade-To-Insecure):/ {
                printf "%s:%d:%s\n", f, NR, $0
            }
        ' "$source_file"
    done
} | tee "$REPO_REPORT"

echo
echo "Full active repository list:"
echo "  $REPO_REPORT"

# ----------------------------------------------------------
# High-confidence suspicious repository indicators.
# These are CANDIDATES for unauthorized repos, not proof.
# ----------------------------------------------------------

echo
echo "------------- SUSPICIOUS REPOSITORY CANDIDATES -----------"

{
    grep -RniEi \
        'kali|kali-rolling|kali-bleeding-edge|bleeding-edge|parrot|blackarch|pentoo|backbox|rolling|unstable|experimental|\[trusted[[:space:]]*=[[:space:]]*yes|allow-insecure|allow-weak|allow-downgrade-to-insecure' \
        /etc/apt/sources.list /etc/apt/sources.list.d \
        2>/dev/null || true
} | tee "$SUSPICIOUS_REPO_REPORT"

if [ ! -s "$SUSPICIOUS_REPO_REPORT" ]; then
    echo "No obvious high-risk repository strings found."
fi

echo
echo "Suspicious repository report:"
echo "  $SUSPICIOUS_REPO_REPORT"

# ----------------------------------------------------------
# Third-party repository review.
#
# On Ubuntu, flag active repos that are not Ubuntu archive /
# security mirrors. On Debian, flag active repos that are not
# Debian archive/security mirrors.
#
# This does NOT remove them because legitimate third-party
# software repositories may be required by the scenario.
# ----------------------------------------------------------

echo
echo "---------------- THIRD-PARTY REPOSITORIES ----------------"

if [[ "$DISTRO_ID" == "ubuntu" || "$DISTRO_LIKE" == *ubuntu* ]]; then

    grep -RniE '^[[:space:]]*deb(-src)?[[:space:]]+' \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.list \
        2>/dev/null |
    grep -Eiv \
        'archive\.ubuntu\.com|security\.ubuntu\.com|ports\.ubuntu\.com|old-releases\.ubuntu\.com' \
        | tee "$THIRD_PARTY_REPO_REPORT" || true

elif [[ "$DISTRO_ID" == "debian" || "$DISTRO_LIKE" == *debian* ]]; then

    grep -RniE '^[[:space:]]*deb(-src)?[[:space:]]+' \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.list \
        2>/dev/null |
    grep -Eiv \
        'deb\.debian\.org|security\.debian\.org|archive\.debian\.org' \
        | tee "$THIRD_PARTY_REPO_REPORT" || true

else

    echo "Unknown distro family; review the complete repository list manually."

fi

# Also display deb822 .sources URIs that are third-party.
for source_file in /etc/apt/sources.list.d/*.sources; do
    [ -f "$source_file" ] || continue

    while IFS= read -r line; do
        case "$DISTRO_ID:$DISTRO_LIKE" in
            ubuntu:*|*:*\ ubuntu*)
                echo "$line" | grep -Eqi \
                    'archive\.ubuntu\.com|security\.ubuntu\.com|ports\.ubuntu\.com|old-releases\.ubuntu\.com' \
                    && continue
                ;;
            debian:*|*:*\ debian*)
                echo "$line" | grep -Eqi \
                    'deb\.debian\.org|security\.debian\.org|archive\.debian\.org' \
                    && continue
                ;;
        esac

        printf "%s\n" "$line" | tee -a "$THIRD_PARTY_REPO_REPORT"

    done < <(
        awk -v f="$source_file" '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*URIs:/ {
                printf "%s:%d:%s\n", f, NR, $0
            }
        ' "$source_file"
    )
done

if [ ! -s "$THIRD_PARTY_REPO_REPORT" ]; then
    echo "No third-party repository candidates found."
fi

echo
echo "Third-party repository report:"
echo "  $THIRD_PARTY_REPO_REPORT"

echo
echo "IMPORTANT:"
echo "  A third-party repository is not automatically unauthorized."
echo "  Compare the entries above with the README / authorized-software list."
echo "  The script only auto-removes the exact Kali bleeding-edge case above."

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
echo "Checking for kernel updates"
CURRENT_KERNEL="$(uname -r 2>/dev/null || true)"
echo "Running kernel: ${CURRENT_KERNEL:-unknown}"

# Upgrade installed kernel meta-packages only. This avoids guessing a new
# kernel flavor that may not match the machine.
KERNEL_META_PACKAGES="$(
    dpkg-query -W -f='${binary:Package}\n' 2>/dev/null |
    grep -E '^(linux-generic|linux-image-generic|linux-headers-generic|linux-generic-hwe-[0-9.]+|linux-image-generic-hwe-[0-9.]+|linux-headers-generic-hwe-[0-9.]+)$' |
    sort -u || true
)"

if [ -n "$KERNEL_META_PACKAGES" ]; then
    echo "Installed kernel meta-package(s):"
    echo "$KERNEL_META_PACKAGES"
    echo
    echo "Upgrading installed kernel meta-packages if updates are available..."

    while IFS= read -r pkg; do
        [ -z "$pkg" ] && continue
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$pkg" || true
    done <<< "$KERNEL_META_PACKAGES"

    echo "Kernel package update check complete."
    echo "If a newer kernel was installed, reboot when appropriate."
else
    echo "No supported generic/HWE kernel meta-package detected."
    echo "No kernel package was changed automatically."
fi

echo "======================"
echo "Ensuring debsums is installed (needed for the content/config integrity checks below)"
if ! command -v debsums >/dev/null 2>&1; then
    echo "debsums not found - installing it now"
    sudo apt-get install -y debsums
fi
if command -v debsums >/dev/null 2>&1; then
    echo "debsums is available: $(command -v debsums)"
else
    echo "debsums install failed - integrity/config-drift checks below will be skipped"
fi

echo "======================"
echo "Verifying installed package integrity against dpkg checksums"
MODIFIED_LOG="$BACKUP/debsums-modified.log"
MODIFIED_COUNT=0
MODIFIED_REPORT=""
sudo sh -c ": > '$MODIFIED_LOG'"
if command -v debsums >/dev/null 2>&1; then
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
            line=$(printf "%-35s %s" "${pkg:-unknown}" "$file")
            echo "$line"
            MODIFIED_REPORT="${MODIFIED_REPORT}${line}"$'\n'
        done < "$MODIFIED_LOG"
    fi
    echo "Full list saved to $MODIFIED_LOG"
else
    echo "debsums still not available - skipping package content integrity check"
fi
echo "A file listed above was changed after its package was installed - investigate unexpected entries."

echo "======================"
echo "Checking configuration files (conffiles) against their package defaults"
echo "(debsums excludes conffiles above since edits there are often intentional -"
echo " this isolates just the conffiles that differ from what the package shipped)"
CONFIG_LOG="$BACKUP/debsums-config-modified.log"
CONFIG_COUNT=0
CONFIG_REPORT=""
sudo sh -c ": > '$CONFIG_LOG'"
if command -v debsums >/dev/null 2>&1; then
    sudo debsums -ce 2>/dev/null | sudo tee "$BACKUP/debsums-ce-all.log" >/dev/null
    comm -13 <(sort "$MODIFIED_LOG") <(sort "$BACKUP/debsums-ce-all.log") | sudo tee "$CONFIG_LOG" >/dev/null
    CONFIG_COUNT=$(wc -l < "$CONFIG_LOG" | tr -d ' ')
    if [ "$CONFIG_COUNT" -eq 0 ]; then
        echo "No configuration files differ from their package defaults."
    else
        echo "Found $CONFIG_COUNT configuration file(s) modified from their package default:"
        printf "%-35s %s\n" "PACKAGE" "FILE"
        printf "%-35s %s\n" "-----------------------------------" "----"
        while IFS= read -r file; do
            [ -z "$file" ] && continue
            pkg=$(dpkg -S "$file" 2>/dev/null | cut -d: -f1)
            line=$(printf "%-35s %s" "${pkg:-unknown}" "$file")
            echo "$line"
            CONFIG_REPORT="${CONFIG_REPORT}${line}"$'\n'
        done < "$CONFIG_LOG"
    fi
    echo "Full list saved to $CONFIG_LOG"
    echo "A changed conffile is often EXPECTED (e.g. a hardened sshd_config) - review, don't assume compromise."
else
    echo "debsums still not available - skipping configuration file drift check"
fi

echo "======================"
echo "Checking file permissions/ownership against original package archives"
echo "(debsums only checks file content - this compares mode and owner too)"
echo "(only packages whose .deb is still cached in /var/cache/apt/archives can be checked)"
CACHE_DIR="/var/cache/apt/archives"
PERM_LOG="$BACKUP/debsums-perms-modified.log"
PERM_COUNT=0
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
echo "Cross-checking the content/permission findings above for modified binaries"
echo "(a changed ELF executable or shared library is the highest-severity finding here -"
echo " it can mean a trojanized/backdoored binary rather than just a config tweak)"
BINARY_COUNT=0
BINARY_REPORT=""
if command -v file >/dev/null 2>&1; then
    BINARY_LOG="$BACKUP/debsums-binary-modified.log"
    sudo sh -c ": > '$BINARY_LOG'"
    CANDIDATES=$(mktemp)
    MERGED=$(mktemp)
    {
        [ -s "$MODIFIED_LOG" ] && awk '{print $0"\tcontent"}' "$MODIFIED_LOG"
        [ -s "$PERM_LOG" ] && awk '{print $NF"\tperms"}' "$PERM_LOG"
    } > "$CANDIDATES"

    if [ -s "$CANDIDATES" ]; then
        awk -F'\t' '{a[$1]=a[$1] (a[$1]==""?"":"+") $2} END{for (p in a) print p"\t"a[p]}' "$CANDIDATES" | sort > "$MERGED"
        while IFS=$'\t' read -r path reason; do
            [ -z "$path" ] && continue
            [ -f "$path" ] || continue
            if file -b "$path" 2>/dev/null | grep -q 'ELF'; then
                pkg=$(dpkg -S "$path" 2>/dev/null | cut -d: -f1)
                line=$(printf "%-35s %-14s %s" "${pkg:-unknown}" "$reason" "$path")
                echo "$line" | sudo tee -a "$BINARY_LOG" >/dev/null
                BINARY_REPORT="${BINARY_REPORT}${line}"$'\n'
            fi
        done < "$MERGED"
    fi
    rm -f "$CANDIDATES" "$MERGED"

    BINARY_COUNT=$(wc -l < "$BINARY_LOG" | tr -d ' ')
    if [ "$BINARY_COUNT" -eq 0 ]; then
        echo "No modified binaries found among the content/permission findings above."
    else
        echo "Found $BINARY_COUNT modified binary/binaries (see the CRITICAL section in the summary below):"
        printf "%-35s %-14s %s\n" "PACKAGE" "CHANGED" "FILE"
        printf "%-35s %-14s %s\n" "-----------------------------------" "--------------" "----"
        cat "$BINARY_LOG"
    fi
    echo "Full list saved to $BINARY_LOG"
else
    echo "'file' command not available - cannot classify findings as binaries."
fi

echo "======================"
echo "Checking held packages"
HELD_PACKAGES="$(apt-mark showhold 2>/dev/null || true)"

if [ -z "$HELD_PACKAGES" ]; then
    echo "No held packages found."
else
    echo "Held packages:"
    echo "$HELD_PACKAGES"
    echo
    echo "Held packages can prevent security/kernel updates."
    echo "Review them before unholding."

    UNHOLD_ALL="n"
    if [ -r /dev/tty ]; then
        printf "Unhold ALL packages listed above? [y/N] "
        read -r UNHOLD_ALL < /dev/tty
    fi

    case "$UNHOLD_ALL" in
        y|Y|yes|YES)
            while IFS= read -r pkg; do
                [ -z "$pkg" ] && continue
                echo "Unholding $pkg"
                sudo apt-mark unhold "$pkg" || true
            done <<< "$HELD_PACKAGES"
            ;;
        *)
            echo "Leaving held packages unchanged."
            echo "To unhold one package manually: sudo apt-mark unhold <package>"
            ;;
    esac
fi

echo "======================"
echo "Checking for a configured APT proxy (should be empty unless intentional)"
sudo grep -rni 'Acquire::.*Proxy' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null

echo "======================"
echo "Note: package allow/deny lists, held packages, and manually-installed packages"
echo "are managed in packages.sh, not here."
echo "======================"
echo "APT security hardening complete. Backup saved in $BACKUP"

# ----------------------------------------------------------------------
# Final summary: draw attention to every file that differs from its
# original package, whether by content (debsums) or by permissions/
# ownership (compared against the cached .deb archive).
# ----------------------------------------------------------------------
PKG_DRIFT_TOTAL=$((MODIFIED_COUNT + CONFIG_COUNT + PERM_COUNT))
BAR="=============================================================="
echo
echo "$BAR"
if [ "$PKG_DRIFT_TOTAL" -eq 0 ]; then
    printf '  %sNo package files differ from their original content or permissions.%s\n' "$YELLOW" "$RESET"
else
    printf '  %s/!\\ %d FILE(S) DIFFER FROM THEIR ORIGINAL PACKAGE /!\\%s\n' "$RED" "$PKG_DRIFT_TOTAL" "$RESET"
fi
echo "$BAR"
if [ "$BINARY_COUNT" -gt 0 ]; then
    printf '%s[ %d ] CRITICAL: modified binaries (ELF executables/libraries) - %s%s\n' "$RED" "$BINARY_COUNT" "$BINARY_LOG" "$RESET"
    printf '%s' "$BINARY_REPORT" | sed 's/^/      /'
    echo "      (already listed below too - called out separately as the highest-severity finding)"
    echo
fi
if [ "$MODIFIED_COUNT" -gt 0 ]; then
    printf '%s[ %d ] Content changed (debsums) - %s%s\n' "$RED" "$MODIFIED_COUNT" "$MODIFIED_LOG" "$RESET"
    printf '%s' "$MODIFIED_REPORT" | sed 's/^/      /'
    echo
fi
if [ "$CONFIG_COUNT" -gt 0 ]; then
    printf '%s[ %d ] Configuration (conffile) changed from package default - %s%s\n' "$CYAN" "$CONFIG_COUNT" "$CONFIG_LOG" "$RESET"
    printf '%s' "$CONFIG_REPORT" | sed 's/^/      /'
    echo "      (often expected/intentional - review rather than assume compromise)"
    echo
fi
if [ "$PERM_COUNT" -gt 0 ]; then
    printf '%s[ %d ] Permissions/ownership changed - %s%s\n' "$YELLOW" "$PERM_COUNT" "$PERM_LOG" "$RESET"
    sed 's/^/      /' "$PERM_LOG"
    echo
fi
echo "$BAR"

echo
echo "APT repository review files:"
echo "  All active repositories:     $REPO_REPORT"
echo "  Suspicious candidates:       $SUSPICIOUS_REPO_REPORT"
echo "  Third-party candidates:      $THIRD_PARTY_REPO_REPORT"

# ----------------------------------------------------------------------
# Offer to show, per file, what actually changed vs. the original file
# shipped in the installed .deb (requires the .deb still cached in
# /var/cache/apt/archives - same limitation as the permissions check above).
# ----------------------------------------------------------------------
show_original_diff() {
    local path="$1" pkg deb tmpdir
    pkg=$(dpkg -S "$path" 2>/dev/null | cut -d: -f1)
    if [ -z "$pkg" ]; then
        echo "  (owning package unknown for $path - cannot locate original)"
        return
    fi
    deb=""
    shopt -s nullglob
    for d in "$CACHE_DIR"/*.deb; do
        [ "$(dpkg-deb -f "$d" Package 2>/dev/null)" = "$pkg" ] && deb="$d"
    done
    shopt -u nullglob
    if [ -z "$deb" ]; then
        echo "  (no cached .deb for $pkg in $CACHE_DIR for $path - run 'sudo apt-get install --reinstall --download-only $pkg' then re-run this script)"
        return
    fi
    tmpdir=$(mktemp -d)
    if dpkg-deb -x "$deb" "$tmpdir" 2>/dev/null && [ -f "$tmpdir$path" ]; then
        echo "  --- $path (package: $pkg, original from $(basename "$deb")) ---"
        diff -u "$tmpdir$path" "$path" | sed 's/^/  /'
    else
        echo "  (could not extract $path from $(basename "$deb"))"
    fi
    rm -rf "$tmpdir"
}

if command -v dpkg-deb >/dev/null 2>&1 && { [ -s "$MODIFIED_LOG" ] || [ -s "$CONFIG_LOG" ]; }; then
    SHOW_DIFF="n"
    if [ -r /dev/tty ]; then
        printf '%sShow diffs for the content-changed file(s) above against the original package? [y/N] %s' "$CYAN" "$RESET"
        read -r SHOW_DIFF < /dev/tty
    fi
    case "$SHOW_DIFF" in
        y|Y|yes|YES)
            if [ -s "$MODIFIED_LOG" ]; then
                echo
                echo "--- Content changed (debsums) ---"
                while IFS= read -r f; do [ -n "$f" ] && show_original_diff "$f"; done < "$MODIFIED_LOG"
            fi
            if [ -s "$CONFIG_LOG" ]; then
                echo
                echo "--- Configuration files changed from package default ---"
                while IFS= read -r f; do [ -n "$f" ] && show_original_diff "$f"; done < "$CONFIG_LOG"
            fi
            ;;
        *)
            echo "Skipping diffs."
            ;;
    esac
fi
