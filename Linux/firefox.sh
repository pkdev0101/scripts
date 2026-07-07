#!/bin/bash

# Path to the Firefox profile directory
firefoxProfilePath="$HOME/.mozilla/firefox"

# Find the profile folder (assuming only one profile exists)
profileFolder=$(find "$firefoxProfilePath" -maxdepth 1 -type d -name "*.default-release")

if [ -z "$profileFolder" ]; then
  echo "No Firefox profile found in $firefoxProfilePath"
  exit 1
fi

# Path to user.js file (create if it doesn't exist)
userJsPath="$profileFolder/user.js"

# Create user.js if it doesn't exist
touch "$userJsPath"

# Configuration settings based on STIG recommendations and additional settings
stigSettings=(
  # V-251546: Allow only TLS 1.2 or above
  'user_pref("security.tls.version.min", 3);'

  # V-251545: Ensure the installed version is supported
  'user_pref("app.update.auto", true);'

  # V-251567: Enable fingerprinting protection
  'user_pref("privacy.trackingprotection.fingerprinting.enabled", true);'

  # V-251573: Configure New Tab page preferences
  'user_pref("browser.newtabpage.activity-stream.feeds.topsites", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.sponsored", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.pocket", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.snippets", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.highlights", false);'
  'user_pref("browser.newtabpage.activity-stream.feeds.search", false);'
  'user_pref("browser.newtabpage.activity-stream.default.sites", "");'

  # V-251580: Disable feedback reporting
  'user_pref("browser.feedback.reportSite.enabled", false);'

  # V-251558: Disable telemetry
  'user_pref("datareporting.healthreport.uploadEnabled", false);'
  'user_pref("toolkit.telemetry.enabled", false);'

  # V-252909: Disable Firefox Studies
  'user_pref("app.shield.optoutstudies.enabled", false);'

  # V-252908: Disable Pocket (already in new settings)
  'user_pref("extensions.pocket.enabled", false);'

  # V-251555: Prevent JavaScript from raising or lowering windows
  'user_pref("dom.disable_window_flip", true);'

  # V-251554: Prevent JavaScript from moving or resizing windows
  'user_pref("dom.disable_window_move_resize", true);'

  # V-251557: Disable installation of extensions
  'user_pref("xpinstall.enabled", false);'

  # V-251551: Disable form fill assistance
  'user_pref("browser.formfill.enable", false);'

  # V-251550: Prevent auto-download of unauthorized MIME types
  'user_pref("browser.helperApps.alwaysAsk.force", true);'

  # V-251553: Block pop-up windows
  'user_pref("dom.disable_open_during_load", true);'

  # V-251578: Disable Firefox Accounts
  'user_pref("identity.fxaccounts.enabled", false);'

  # V-251577: Disable DNS over HTTPS
  'user_pref("network.trr.mode", 5);'

  # V-251571: Disable deprecated ciphers
  'user_pref("security.ssl3.rsa_des_ede3_sha", false);'

  # V-251570: Disable extension recommendations
  'user_pref("browser.discovery.enabled", false);'

  # V-251552: Disable password store
  'user_pref("signon.rememberSignons", false);'

  # V-251581: Disable Encrypted Media Extensions (already in new settings)
  'user_pref("media.eme.enabled", false);'

  # V-251547: Prompt for certificate presentation
  'user_pref("security.default_personal_cert", "Ask Every Time");'

  # V-251568: Enable cryptomining protection
  'user_pref("privacy.trackingprotection.cryptomining.enabled", true);'

  # V-251569: Enable Enhanced Tracking Protection
  'user_pref("privacy.trackingprotection.enabled", true);'

  # V-251564: Disable search suggestions
  'user_pref("browser.search.suggest.enabled", false);'

  # V-251548: Disable automatic checks for updated search plugins
  'user_pref("browser.search.update", false);'

  # V-251549: Disable automatic updates for add-ons
  'user_pref("extensions.update.enabled", false);'

  # V-251563: Disable private browsing
  'user_pref("browser.privatebrowsing.autostart", false);'

  # V-251566: Disable network prediction
  'user_pref("network.predictor.enabled", false);'

  # V-251559: Disable development tools (already in new settings)
  'user_pref("devtools.policy.disabled", true);'

  # V-251565: Disable autoplay
  'user_pref("media.autoplay.default", 5);'

  # Additional settings (merged, excluding duplicates)
  'user_pref("security.OCSP.require", true);'
  'user_pref("security.cert_pinning.enforcement_level", 2);'
  'user_pref("security.remote_settings.crlite_filters.enabled", true);'
  'user_pref("security.pki.crlite_mode", 2);'
  'user_pref("network.http.referer.XOriginPolicy", 2);'
  'user_pref("network.http.referer.XOriginTrimmingPolicy", 2);'
  'user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);'
  'user_pref("media.peerconnection.ice.default_address_only", true);'
  'user_pref("media.peerconnection.ice.no_host", true);'
  'user_pref("webgl.disabled", true);'
  'user_pref("browser.download.useDownloadDir", false);'
  'user_pref("browser.download.manager.addToRecentDocs", false);'
  'user_pref("browser.contentblocking.category", "strict");'
  'user_pref("pdfjs.enableScripting", false);'
  'user_pref("privacy.userContext.enabled", true);'
  'user_pref("privacy.userContext.ui.enabled", true);'
  'user_pref("extensions.postDownloadThirdPartyPrompt", false);'
  'user_pref("privacy.sanitize.sanitizeOnShutdown", true);' # Overrides STIG V-251562, V-252881
  'user_pref("privacy.clearOnShutdown.cookies", true);'
  'user_pref("privacy.clearOnShutdown.offlineApps", true);'
  'user_pref("privacy.sanitize.timeSpan", 0);'
  'user_pref("privacy.resistFingerprinting", true);'
  'user_pref("privacy.window.maxInnerWidth", 1600);'
  'user_pref("privacy.window.maxInnerHeight", 900);'
  'user_pref("privacy.resistFingerprinting.letterboxing", false);'
  'user_pref("privacy.resistFingerprinting.block_mozAddonManager", true);'
  'user_pref("browser.link.open_newwindow.restriction", 0);'
)

# Create a temporary file for the updated user.js
tempFile=$(mktemp)

# Function to update or append a setting
update_or_append_setting() {
  local setting="$1"
  local key=$(echo "$setting" | grep -oP 'user_pref\("\K[^"]+' || true)
  
  if [ -n "$key" ]; then
    # Check if the key exists in user.js
    if grep -q "user_pref(\"$key\"" "$userJsPath"; then
      # Replace the existing line
      sed -i "s|user_pref(\"$key\".*|$setting|" "$userJsPath"
    else
      # Append the new setting
      echo "$setting" >> "$userJsPath"
    fi
  fi
}

# Read the current user.js to preserve non-STIG settings
cp "$userJsPath" "$tempFile"

# Process each STIG and additional setting
for setting in "${stigSettings[@]}"; do
  update_or_append_setting "$setting"
done

# Notify the user
echo "Firefox configuration has been updated to enforce security settings as per STIG recommendations and additional preferences."
