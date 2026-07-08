# Microsoft Edge Security Technical Implementation Guide (STIG) Compliance Script
# Ensure you run this script with administrative privileges.

# Set minimum supported TLS version to 1.2
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SSLVersionMin" -Value "tls1.2"

# Disable QUIC protocol
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "QuicAllowed" -Value 0

# Ensure Edge is running a supported version
# Note: No direct registry setting, ensure updates are managed through WSUS or other patch management tools.

# Disable importing of browser data (shortcuts, extensions, search engines, passwords, etc.)
$importSettings = @(
    "ImportAutofillFormData", "ImportBrowserSettings", "ImportExtensions", "ImportHomePage", 
    "ImportSearchEngine", "ImportShortcuts", "ImportStartupPageSettings", "ImportTopSites", 
    "ImportOpenTabs", "ImportSavedPasswords", "ImportCookies", "ImportPaymentInfo", "ImportBrowsingHistory"
)
foreach ($setting in $importSettings) {
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name $setting -Value 0
}

# Disable WebUSB
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "WebUsbAllowed" -Value 0

# Disable the built-in DNS client
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "BuiltInDnsClientEnabled" -Value 0

# Disable Password Manager
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "PasswordManagerEnabled" -Value 0

# Disable Autofill for addresses and credit cards
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "AutofillAddressEnabled" -Value 0
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "AutofillCreditCardEnabled" -Value 0

# Enforce saving of browser history
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "AllowDeletingBrowserHistory" -Value 0

# Disable Guest Mode
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "BrowserGuestModeEnabled" -Value 0

# Disable the Share Experience feature
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "ShareAllowed" -Value 0

# Disable the Collections feature
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "CollectionsEnabled" -Value 0

# Disable Network Prediction
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "NetworkPredictionOptions" -Value 2

# Disable Search Suggestions
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SearchSuggestEnabled" -Value 0

# Disable InPrivate Mode
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "InPrivateModeAvailability" -Value 1

# Disable site isolation for every site
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SitePerProcess" -Value 1

# Disable Web Bluetooth API
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "WebBluetoothBlocked" -Value 1

# Enable Microsoft Defender SmartScreen
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenEnabled" -Value 1

# Enable blocking of potentially unwanted apps
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenBlockPotentiallyUnwantedApps" -Value 1

# Disable Google Cast
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "CastReceiverEnabled" -Value 0

# Disable tracking prevention
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "TrackingPrevention" -Value 1

# Disable ad, search, and news personalization
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "PersonalizationReportingEnabled" -Value 0

# Disable site tracking of user's location
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DefaultGeolocationSetting" -Value 2

# Block dangerous downloads
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DownloadRestrictions" -Value 3

# Block plugins unless explicitly allowed
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "AllowedPluginTypes" -Value "application/x-shockwave-flash"

# Disable Data Synchronization
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SyncDisabled" -Value 1

# Disable Developer Tools
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DeveloperToolsAvailability" -Value 2

# Configure Download Location Prompt
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "PromptForDownloadLocation" -Value 1

# Enable session-only cookies
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DefaultCookiesSetting" -Value 2

# Disable Visual Search
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "VisualSearchEnabled" -Value 0

# Apply relaunch notification policy
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "RelaunchNotification" -Value 1

# Disable Autoplay
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "AutoplayAllowed" -Value 2

# Disable Copilot
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "ShowSidebar" -Value 0

# Disable user feedback
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "UserFeedbackAllowed" -Value 0

# Disable SmartScreen bypass
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenAllowOverride" -Value 0
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenForFiles" -Value 1

# Save this script as "Edge_STIG_Compliance.ps1" and run it as an administrator.

Write-Output "Microsoft Edge STIG Compliance settings have been applied successfully."
