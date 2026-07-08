# Mozilla Firefox Security Technical Implementation Guide (STIG) Compliance Script
# Ensure you run this script with administrative privileges.

# Path to the Firefox user.js configuration file (typically located in the Firefox profile directory)
$firefoxProfilePath = "$env:APPDATA\Mozilla\Firefox\Profiles\*.default-release\user.js"

# Create user.js if it does not exist
if (-not (Test-Path $firefoxProfilePath)) {
    New-Item -Path $firefoxProfilePath -ItemType File
}

# Function to set preferences in user.js
function Set-FirefoxPreference {
    param (
        [string]$Preference,
        [string]$Value
    )
    Add-Content -Path $firefoxProfilePath -Value "user_pref(`"$Preference`", $Value);"
}

# Set Firefox to allow only TLS 1.2 or above
Set-FirefoxPreference "security.tls.version.min" "3"

# Ensure Firefox is running a supported version (managed via updates, no direct setting available)
# Make sure updates are controlled through a patch management system.

# Enable Firefox fingerprinting protection
Set-FirefoxPreference "privacy.resistFingerprinting" "true"

# Prevent data deletion upon shutdown
Set-FirefoxPreference "privacy.clearOnShutdown.cache" "false"
Set-FirefoxPreference "privacy.clearOnShutdown.cookies" "false"
Set-FirefoxPreference "privacy.clearOnShutdown.downloads" "false"
Set-FirefoxPreference "privacy.clearOnShutdown.formdata" "false"
Set-FirefoxPreference "privacy.clearOnShutdown.history" "false"
Set-FirefoxPreference "privacy.clearOnShutdown.sessions" "false"

# Disable New Tab page recommendations
Set-FirefoxPreference "browser.newtabpage.activity-stream.feeds.section.topstories" "false"
Set-FirefoxPreference "browser.newtabpage.activity-stream.feeds.topsites" "false"

# Disable Firefox feedback reporting
Set-FirefoxPreference "browser.feedback.enabled" "false"

# Disable background submission of information to Mozilla
Set-FirefoxPreference "datareporting.healthreport.uploadEnabled" "false"

# Disable Firefox Studies
Set-FirefoxPreference "app.shield.optoutstudies.enabled" "false"

# Disable Pocket integration
Set-FirefoxPreference "extensions.pocket.enabled" "false"

# Prevent JavaScript from raising or lowering windows
Set-FirefoxPreference "dom.disable_window_flip" "true"

# Prevent JavaScript from moving or resizing windows
Set-FirefoxPreference "dom.disable_window_move_resize" "true"

# Disable installation of extensions
Set-FirefoxPreference "xpinstall.enabled" "false"

# Disable form fill assistance
Set-FirefoxPreference "browser.formfill.enable" "false"

# Disable unauthorized MIME type auto-downloads
Set-FirefoxPreference "browser.helperApps.alwaysAsk.force" "true"

# Block pop-up windows
Set-FirefoxPreference "dom.disable_open_during_load" "true"

# Disable Firefox Accounts integration (Sync)
Set-FirefoxPreference "identity.fxaccounts.enabled" "false"

# Disable DNS over HTTPS
Set-FirefoxPreference "network.trr.mode" "5"

# Disable recommended extensions
Set-FirefoxPreference "browser.newtabpage.activity-stream.asrouter.userprefs.cfr.addons" "false"

# Disable deprecated ciphers
Set-FirefoxPreference "security.ssl3.rsa_des_ede3_sha" "false"
Set-FirefoxPreference "security.ssl3.rsa_aes_128_sha" "false"

# Disable extension recommendations
Set-FirefoxPreference "extensions.htmlaboutaddons.recommendations.enabled" "false"

# Disable use of password store
Set-FirefoxPreference "signon.rememberSignons" "false"

# Disable Encrypted Media Extensions (EME)
Set-FirefoxPreference "media.eme.enabled" "false"

# Prompt for certificate selection
Set-FirefoxPreference "security.default_personal_cert" "'Ask Every Time'"

# Enable cryptomining protection
Set-FirefoxPreference "privacy.trackingprotection.cryptomining.enabled" "true"

# Enable Enhanced Tracking Protection
Set-FirefoxPreference "privacy.trackingprotection.enabled" "true"

# Disable search suggestions
Set-FirefoxPreference "browser.search.suggest.enabled" "false"

# Disable automatic updates for search plugins
Set-FirefoxPreference "browser.search.update" "false"

# Disable automatic updates for add-ons and plugins
Set-FirefoxPreference "extensions.update.enabled" "false"

# Ensure DoD root certificates are installed
# Manual action required: Import DoD certificates into Firefox's certificate store.

# Prevent quick data deletion
Set-FirefoxPreference "privacy.sanitize.sanitizeOnShutdown" "false"

# Disable private browsing mode
Set-FirefoxPreference "browser.privatebrowsing.autostart" "false"

# Disable network prediction
Set-FirefoxPreference "network.predictor.enabled" "false"

# Disable developer tools
Set-FirefoxPreference "devtools.policy.disabled" "true"

# Disable autoplay
Set-FirefoxPreference "media.autoplay.default" "1"

# Display confirmation of compliance settings application
Write-Host "Mozilla Firefox STIG Compliance settings have been applied successfully."
Write-Host "Please add user.js to all the subdirectores in the following folder for more points: C:\Users\<Userame>\AppData\Roaming\Mozilla\Firefox\Profiles"