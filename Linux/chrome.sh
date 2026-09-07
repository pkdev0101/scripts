#!/bin/bash
#
# chrome.sh
#
# Machine-wide security and privacy policies for:
#   - Google Chrome on Debian/Ubuntu
#   - Chromium installed as a Debian package
#   - Chromium installed as an Ubuntu snap
#
# Policies apply to all users.
#
# Run:
#   chmod +x chrome.sh
#   sudo ./chrome.sh
#
# After running:
#   1. Fully close Chromium/Chrome.
#   2. Reopen it.
#   3. Visit chrome://policy
#   4. Click "Reload policies".
#

set -euo pipefail

###############################################################################
# Require root
###############################################################################

if [[ "${EUID}" -ne 0 ]]; then
    echo "Re-running this script with sudo..."
    exec sudo /bin/bash "$0" "$@"
fi

###############################################################################
# Requirements
###############################################################################

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to validate the policy JSON." >&2
    exit 1
fi

###############################################################################
# General setup
###############################################################################

echo "============================================================"
echo "Chrome / Chromium security hardening"
echo "============================================================"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/var/backups/chromium-policy-${TIMESTAMP}"

install -d -o root -g root -m 0700 "$BACKUP"

echo "Backup directory: $BACKUP"

###############################################################################
# Managed policy JSON
###############################################################################
#
# Notes:
#
# SafeBrowsingProtectionLevel:
#   0 = Safe Browsing disabled
#   1 = Standard Protection
#   2 = Enhanced Protection
#
# This script uses 1 because it provides Safe Browsing protection without
# forcing Enhanced Protection's additional data sharing.
#
# DeveloperToolsAvailability:
#   0 = Developer tools allowed except where restricted
#   1 = Developer tools fully allowed
#   2 = Developer tools disabled
#
# IncognitoModeAvailability:
#   0 = Incognito available
#   1 = Incognito disabled
#   2 = Incognito forced
#
###############################################################################

POLICY_JSON="$(cat <<'JSON'
{
  "PasswordManagerEnabled": false,
  "PasswordLeakDetectionEnabled": true,
  "AutofillAddressEnabled": false,
  "AutofillCreditCardEnabled": false,

  "IncognitoModeAvailability": 1,
  "DeveloperToolsAvailability": 2,
  "BrowserSignin": 0,
  "SyncDisabled": true,

  "MetricsReportingEnabled": false,
  "SafeBrowsingProtectionLevel": 1,
  "SafeBrowsingExtendedReportingEnabled": false,

  "SSLErrorOverrideAllowed": false,
  "AllowInsecureLocalhost": false,
  "HttpsOnlyMode": "force_enabled",
  "InsecureFormsWarningsEnabled": true,
  "DefaultInsecureContentSetting": 2,
  "EnableOnlineRevocationChecks": true,
  "QuicAllowed": false,
  "DnsOverHttpsMode": "off",

  "DefaultPopupsSetting": 2,
  "DefaultNotificationsSetting": 2,
  "DefaultGeolocationSetting": 2,
  "DefaultSensorsSetting": 2,
  "DefaultSerialGuardSetting": 2,
  "DefaultWebUsbGuardSetting": 2,
  "DefaultWebBluetoothGuardSetting": 2,
  "BlockThirdPartyCookies": true,

  "AutoplayAllowed": false,
  "SearchSuggestEnabled": false,
  "AlternateErrorPagesEnabled": false,
  "NetworkPredictionOptions": 2,
  "SpellcheckServiceEnabled": false,
  "TranslateEnabled": false,
  "BackgroundModeEnabled": false,
  "EnableMediaRouter": false,

  "RemoteDebuggingAllowed": false,
  "CommandLineFlagSecurityWarningsEnabled": true,
  "ExternalProtocolDialogShowAlwaysOpenCheckbox": false,
  "SitePerProcess": true,
  "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",

  "ComponentUpdatesEnabled": true,

  "PromptForDownloadLocation": true,
  "DownloadRestrictions": 1,
  "ImportAutofillFormData": false,
  "ImportSavedPasswords": false,
  "ImportHistory": false,

  "ClearBrowsingDataOnExitList": [
    "browsing_history",
    "download_history",
    "cookies_and_other_site_data",
    "cached_images_and_files",
    "password_signin",
    "autofill"
  ]
}
JSON
)"

###############################################################################
# Validate JSON
###############################################################################

TEMP_JSON="$(mktemp)"
trap 'rm -f "$TEMP_JSON"' EXIT

printf '%s\n' "$POLICY_JSON" > "$TEMP_JSON"

if ! python3 -m json.tool "$TEMP_JSON" >/dev/null; then
    echo "ERROR: The managed policy JSON is invalid." >&2
    exit 1
fi

echo "Policy JSON validation: OK"

###############################################################################
# Write a managed-policy file
###############################################################################

write_policy() {
    local policy_dir="$1"
    local policy_file="${policy_dir}/99-security-hardening.json"
    local backup_name

    # Turn a path such as:
    #   /etc/chromium/policies/managed
    # into:
    #   etc_chromium_policies_managed
    backup_name="${policy_dir#/}"
    backup_name="${backup_name//\//_}"

    install -d -o root -g root -m 0755 "$policy_dir"

    if [[ -e "$policy_file" || -L "$policy_file" ]]; then
        cp -a \
            "$policy_file" \
            "${BACKUP}/${backup_name}_99-security-hardening.json.bak"

        echo "Backed up existing policy:"
        echo "  $policy_file"
    fi

    # install replaces the file and enforces secure ownership and permissions.
    install \
        -o root \
        -g root \
        -m 0644 \
        "$TEMP_JSON" \
        "$policy_file"

    echo "Wrote managed policy:"
    echo "  $policy_file"
}

###############################################################################
# Detect browsers
###############################################################################

FOUND=0

###############################################################################
# Google Chrome
###############################################################################

if command -v google-chrome-stable >/dev/null 2>&1 ||
   command -v google-chrome >/dev/null 2>&1; then

    echo
    echo "Google Chrome detected."

    write_policy "/etc/opt/chrome/policies/managed"

    FOUND=1
fi

###############################################################################
# Chromium
###############################################################################

if command -v chromium >/dev/null 2>&1 ||
   command -v chromium-browser >/dev/null 2>&1; then

    echo
    echo "Chromium detected."

    # Normal Chromium Linux policy location.
    write_policy "/etc/chromium/policies/managed"

    # Ubuntu Chromium packages and Chromium snap policy location.
    write_policy "/etc/chromium-browser/policies/managed"

    FOUND=1
fi

###############################################################################
# Chromium snap support
###############################################################################

if command -v snap >/dev/null 2>&1 &&
   snap list chromium >/dev/null 2>&1; then

    echo
    echo "Ubuntu Chromium snap detected."

    SNAP_POLICY_PLUG="chromium:etc-chromium-browser-policies"

    CONNECTION_LINE="$(
        snap connections chromium 2>/dev/null |
        grep 'chromium:etc-chromium-browser-policies' || true
    )"

    if [[ "$CONNECTION_LINE" == *":system-files"* ]]; then
        echo "Chromium snap policy connection: connected"
    else
        echo "Chromium snap policy connection is not currently connected."
        echo "Attempting to connect it..."

        if snap connect "$SNAP_POLICY_PLUG" :system-files; then
            echo "Chromium snap policy connection: connected"
        else
            echo
            echo "WARNING: Could not connect the Chromium policy interface."
            echo "Policies were still written to:"
            echo "  /etc/chromium-browser/policies/managed"
            echo
            echo "Check manually with:"
            echo "  snap connections chromium"
        fi
    fi

    FOUND=1
fi

###############################################################################
# No browser found
###############################################################################

if [[ "$FOUND" -eq 0 ]]; then
    echo
    echo "ERROR: Google Chrome or Chromium was not detected." >&2
    echo "Install the browser and run this script again." >&2
    exit 1
fi

###############################################################################
# Final verification
###############################################################################

echo
echo "============================================================"
echo "Installed policy files"
echo "============================================================"

for file in \
    /etc/opt/chrome/policies/managed/99-security-hardening.json \
    /etc/chromium/policies/managed/99-security-hardening.json \
    /etc/chromium-browser/policies/managed/99-security-hardening.json
do
    if [[ -f "$file" ]]; then
        stat -c '%A %a %U:%G %n' "$file"
    fi
done

echo
echo "============================================================"
echo "Policy JSON"
echo "============================================================"

python3 -m json.tool "$TEMP_JSON"

echo
echo "============================================================"
echo "Completed"
echo "============================================================"
echo
echo "Fully close every Chrome/Chromium window."
echo
echo "Check for remaining Chromium processes with:"
echo "  pgrep -a chromium"
echo
echo "Then reopen the browser and visit:"
echo "  chrome://policy"
echo
echo "Click 'Reload policies'."
echo
echo "Policies should show:"
echo "  Source: Platform"
echo "  Level: Mandatory"
echo "  Status: OK"
echo
echo "Backup directory:"
echo "  $BACKUP"
