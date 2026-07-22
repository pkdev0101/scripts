#!/bin/bash
#
# chrome.sh - Secure configuration for Google Chrome / Chromium on
# Debian-based Linux (Ubuntu, Linux Mint).
#
# Chrome has no per-user prefs file like Firefox's user.js (see
# firefox.sh) - browser settings are only enforceable machine-wide via
# admin "managed policy" JSON files, which is what this script writes.
# Applies to ALL users on the machine, requires closing and reopening
# every Chrome/Chromium window to take effect. Verify at chrome://policy.

set -u

echo "======================"
echo "Chrome / Chromium security hardening"
echo "======================"

BACKUP="/var/backups/chrome-policy-$(date +%Y%m%d-%H%M%S)"
sudo mkdir -p "$BACKUP"

# Managed policy JSON. Blank lines are valid JSON whitespace (grouped
# for readability); the JSON spec does not allow comments, so the
# rationale for each group lives here instead:
#
#   - Password/autofill manager disabled (avoid local credential store)
#   - Sign-in, sync and telemetry disabled (no data leaves the machine
#     via account/metrics channels)
#   - Enhanced Safe Browsing, TLS 1.2 minimum, HTTPS-Only Mode forced,
#     cert-error click-through blocked, OCSP revocation checks on
#   - Popups/notifications/geolocation/sensors/USB/Bluetooth prompts
#     default to blocked, third-party cookies blocked
#   - Autoplay, search suggestions, network prediction, spellcheck
#     service and background mode disabled (reduce data sent to Google
#     and unnecessary background activity)
#   - Remote debugging disabled, site isolation on, WebRTC local IP
#     leak prevented, insecure command-line flags warned about
#   - Downloads: always prompt for location, dangerous downloads blocked
#   - Browsing data cleared automatically on every exit
POLICY_JSON='{
  "PasswordManagerEnabled": false,
  "PasswordLeakDetectionEnabled": true,
  "AutofillAddressEnabled": false,
  "AutofillCreditCardEnabled": false,

  "IncognitoModeAvailability": 1,
  "DeveloperToolsAvailability": 1,
  "BrowserSignin": 0,
  "SyncDisabled": true,

  "MetricsReportingEnabled": false,
  "SafeBrowsingProtectionLevel": 2,
  "SafeBrowsingExtendedReportingEnabled": false,

  "SSLVersionMin": "tls1.2",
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

  "PromptForDownloadLocation": true,
  "DownloadRestrictions": 1,
  "ImportAutofillFormData": false,
  "ImportSavedPasswords": false,
  "ImportHistory": false,

  "ClearBrowsingDataOnExitList": [
    "browsing_history",
    "download_history",
    "cookies_and_other_site_data",
    "cache",
    "password_signin",
    "autofill"
  ]
}'

write_policy() {
    local dir="$1"
    local file="$dir/99-security-hardening.json"

    sudo mkdir -p "$dir"

    if [ -f "$file" ]; then
        sudo cp -a "$file" "$BACKUP/$(basename "$dir")-99-security-hardening.json.bak"
    fi

    echo "$POLICY_JSON" | sudo tee "$file" >/dev/null
    sudo chown root:root "$file"
    sudo chmod 644 "$file"
    echo "Wrote $file"
}

FOUND=0

if command -v google-chrome-stable >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1; then
    echo "======================"
    echo "Google Chrome detected - writing managed policy"
    write_policy "/etc/opt/chrome/policies/managed"
    FOUND=1
fi

if command -v chromium-browser >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; then
    echo "======================"
    echo "Chromium detected - writing managed policy"
    if command -v snap >/dev/null 2>&1 && snap list chromium >/dev/null 2>&1; then
        echo "NOTE: Chromium is installed as a snap - snap confinement means it may"
        echo "not read /etc policy directories at all. If settings don't apply after"
        echo "restarting the browser, install google-chrome-stable (.deb) instead."
    fi
    write_policy "/etc/chromium-browser/policies/managed"
    write_policy "/etc/chromium/policies/managed"
    FOUND=1
fi

if [ "$FOUND" -eq 0 ]; then
    echo "No Google Chrome or Chromium installation found. Install one, then re-run this script."
    exit 1
fi

echo "======================"
echo "Done. Fully close (all windows) and reopen the browser for policies to take effect."
echo "Verify with chrome://policy - every setting above should show as 'OK', source 'Platform'."
echo "Backup of any pre-existing policy files saved in $BACKUP"
