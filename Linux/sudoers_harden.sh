#!/bin/bash
#
# sudoers_harden.sh - Harden /etc/sudoers for security
#
# Sets:
#   - Defaults use_pty (forces pseudo-terminal for all sudo commands)
#   - Defaults env_reset (ensures environment variables are reset)
#   - Removes insecure Defaults !env_reset (if present)
#
# Why this matters:
#   - use_pty blocks terminal injection attacks and process forking
#   - env_reset prevents privilege escalation via environment variable tampering
#

set -Eeuo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: run this script as root:"
    echo "  sudo bash $0"
    exit 1
fi

SUDOERS="/etc/sudoers"

echo "[*] Hardening $SUDOERS..."

# Backup sudoers before modifying
if [[ -f "$SUDOERS" ]]; then
    cp "$SUDOERS" "$SUDOERS.backup.$(date +%s)"
    echo "[+] Backup created: $SUDOERS.backup.*"
fi

# Use a temporary sudoers file for safe editing
TEMP_SUDOERS=$(mktemp)
trap "rm -f '$TEMP_SUDOERS'" EXIT

# Copy current sudoers to temp file
cp "$SUDOERS" "$TEMP_SUDOERS"

# Remove existing Defaults use_pty and Defaults env_reset lines to avoid duplicates
sed -i '/^Defaults[[:space:]]*use_pty/d' "$TEMP_SUDOERS"
sed -i '/^Defaults[[:space:]]*!env_reset/d' "$TEMP_SUDOERS"
sed -i '/^Defaults[[:space:]]*env_reset/d' "$TEMP_SUDOERS"

# Append hardened Defaults to end of file (safest approach for all distros/versions)
{
    echo ""
    echo "# Security hardening: pseudo-terminals and environment reset"
    echo "Defaults use_pty"
    echo "Defaults env_reset"
} >> "$TEMP_SUDOERS"

# Validate the new sudoers file syntax with visudo
if ! visudo -c -f "$TEMP_SUDOERS" 2>/dev/null; then
    echo "[!] ERROR: Invalid sudoers syntax detected by visudo. Aborting."
    echo "[!] Changes NOT applied. Original sudoers file is intact."
    exit 1
fi

# Apply the hardened sudoers
cp "$TEMP_SUDOERS" "$SUDOERS"
chmod 440 "$SUDOERS"
chown root:root "$SUDOERS"

echo "[+] Sudoers hardened successfully"
echo ""
echo "Configured settings:"
echo "  - Defaults use_pty: Pseudo-terminal for all sudo commands"
echo "  - Defaults env_reset: Environment variables reset on sudo"
echo ""
echo "Verification:"
grep -n "^Defaults[[:space:]]*use_pty" "$SUDOERS" || echo "[!] use_pty not found"
grep -n "^Defaults[[:space:]]*env_reset" "$SUDOERS" || echo "[!] env_reset not found"

# Check that !env_reset is NOT present
if grep -q "^Defaults[[:space:]]*!env_reset" "$SUDOERS"; then
    echo "[!] WARNING: Insecure !env_reset found in sudoers"
    exit 1
else
    echo "[+] No insecure !env_reset found"
fi

echo ""
echo "Notes:"
echo "  - use_pty blocks terminal injection and prevents process forking"
echo "  - env_reset prevents privilege escalation via environment tampering"
echo ""
echo "[+] Sudoers hardening complete"
