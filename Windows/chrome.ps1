#requires -RunAsAdministrator

<#
    Chrome Hardening - with Procmon-Derived Policy Audit
    Adds Chrome policy detection and auditing to existing hardening
#>

# ============================================================
# LOGGING FUNCTIONS (Procmon Pattern)
# ============================================================

function Write-Pass { param([string]$Message) Write-Host "[PASS]  $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "[WARN]  $Message" -ForegroundColor Yellow }
function Write-Info { param([string]$Message) Write-Host "[INFO]  $Message" -ForegroundColor Gray }

# ============================================================
# PROCMON ENHANCEMENTS - PHASE 5 (Chrome)
# ============================================================

Write-Host ""
Write-Host "========== GOOGLE CHROME POLICY AUDIT ==========" -ForegroundColor Cyan

$ChromePolicyPath = "HKLM:\SOFTWARE\Policies\Google\Chrome"
if (Test-Path -LiteralPath $ChromePolicyPath) {
    Write-Pass "Machine-level Google Chrome policy key exists."
    Write-Info "Chrome policies configured:"
    try {
        Get-ItemProperty -LiteralPath $ChromePolicyPath -ErrorAction Stop |
            ForEach-Object { $_.PSObject.Properties } |
            Where-Object { $_.Name -notlike "PS*" } |
            ForEach-Object {
                $name = $_.Name
                $value = $_.Value
                if ($value -is [array]) {
                    Write-Host ("       {0}: {1}" -f $name, ($value -join ", "))
                } else {
                    Write-Host ("       {0}: {1}" -f $name, $value)
                }
            }
    } catch {
        Write-Warn "Unable to enumerate Chrome policies: $($_.Exception.Message)"
    }
} else {
    Write-Warn "Machine-level Google Chrome policy key does not exist."
}

Write-Host ""

# ============================================================
# CHROME HARDENING CONFIGURATION
# ============================================================

# Specify the path to the Chrome registry key
$chromeRegistryPath = "HKLM:\SOFTWARE\Policies\Google\Chrome"

# Create the registry key if it doesn't exist
if (-not (Test-Path $chromeRegistryPath)) {
New-Item -Path $chromeRegistryPath -Force
}

# Set registry values for security
Set-ItemProperty -Path $chromeRegistryPath -Name "IncognitoModeAvailability" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultCookiesSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "PasswordManagerEnabled" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultImagesSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "PluginsAllowedForUrls" -Value "@[{""url"": ""<all_urls>"", ""type"": ""*""}]"
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultPluginsSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultJavaScriptSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultGeolocationSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultNotificationsSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultPopupsSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultMixedScriptSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultInsecureContentSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultSiteSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "DefaultSecureSitesSetting" -Value 1
Set-ItemProperty -Path $chromeRegistryPath -Name "SSLVersionMin" -Value "tls1.2"
Set-ItemProperty -Path $chromeRegistryPath -Name "AllowOutdatedPlugins" -Value 0
Set-ItemProperty -Path $chromeRegistryPath -Name "RemoteAccessHostFirewallTraversal" -Value 0
Set-ItemProperty -Path $chromeRegistryPath -Name "InsecureHashesInTLSHandshakesEnabled" -Value 0

# Additional configurations
$additionalRegistryPath1 = "HKCU:\Software\Policies\Google\Chrome"
$additionalRegistryKey1 = "AlwaysOpenPdfExternally"
Set-ItemProperty -Path $additionalRegistryPath1 -Name $additionalRegistryKey1 -Value 1 -ErrorAction SilentlyContinue
$additionalRegistryPath2 = "HKLM:\SOFTWARE\WOW6432Node\Policies\Google"
Set-ItemProperty -Path $additionalRegistryPath2 -Name $registryKey2 -Value 1 -ErrorAction SilentlyContinue

Write-Host "Google Chrome registry values set to most secure and safe configuration, including additional configurations."

# Define the registry path for Chrome policies
$chromePolicies = "HKLM:\Software\Policies\Google\Chrome"

# Ensure the path exists
if (-not (Test-Path $chromePolicies)) {
New-Item -Path "HKLM:\Software\Policies\Google" -Name "Chrome" -Force
}

# STIG: Disable Network Prediction
New-ItemProperty -Path $chromePolicies -Name "DnsPrefetchingEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Metrics Reporting to Google
New-ItemProperty -Path $chromePolicies -Name "MetricsReportingEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Search Suggestions
New-ItemProperty -Path $chromePolicies -Name "SearchSuggestEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Importing of Saved Passwords
New-ItemProperty -Path $chromePolicies -Name "ImportSavedPasswords" -Value 0 -PropertyType DWord -Force

# STIG: Disable Background Processing
New-ItemProperty -Path $chromePolicies -Name "BackgroundModeEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Google Data Synchronization
New-ItemProperty -Path $chromePolicies -Name "SyncDisabled" -Value 1 -PropertyType DWord -Force

# STIG: Disable URL Protocol Schema javascript
New-ItemProperty -Path $chromePolicies -Name "DisabledSchemes" -Value "javascript" -PropertyType MultiString -Force

# STIG: Disable Cloud Print Sharing
New-ItemProperty -Path $chromePolicies -Name "CloudPrintProxyEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Incognito Mode
New-ItemProperty -Path $chromePolicies -Name "IncognitoModeAvailability" -Value 1 -PropertyType DWord -Force

# STIG: Enable Online Revocation Checks
New-ItemProperty -Path $chromePolicies -Name "OnlineOCSP" -Value 1 -PropertyType DWord -Force

# STIG: Disable Use of QUIC Protocol
New-ItemProperty -Path $chromePolicies -Name "QuicAllowed" -Value 0 -PropertyType DWord -Force

# STIG: Enable Session Only Cookies
New-ItemProperty -Path $chromePolicies -Name "RestoreOnStartup" -Value 4 -PropertyType DWord -Force

# STIG: Configure Download Restrictions
New-ItemProperty -Path $chromePolicies -Name "DownloadRestrictions" -Value 3 -PropertyType DWord -Force

# STIG: Ensure Browser History is Saved
New-ItemProperty -Path $chromePolicies -Name "SavingBrowserHistoryDisabled" -Value 0 -PropertyType DWord -Force

# Enable Chrome Enhanced Protection
New-ItemProperty -Path $chromePolicies -Name "SafeBrowsingProtectionLevel" -Value 2 -PropertyType DWord -Force

# STIG: Enable Safe Browsing
New-ItemProperty -Path $chromePolicies -Name "SafeBrowsingEnabled" -Value 1 -PropertyType DWord -Force

# STIG: Ensure Chrome is a Supported Version
# Manual check required, no direct policy available

# STIG: Prompt for Download Location
New-ItemProperty -Path $chromePolicies -Name "PromptForDownloadLocation" -Value 1 -PropertyType DWord -Force

# STIG: Disable Deletion of Browser History
New-ItemProperty -Path $chromePolicies -Name "AllowDeletingBrowserHistory" -Value 0 -PropertyType DWord -Force

# STIG: Disable Site Tracking Users Location
New-ItemProperty -Path $chromePolicies -Name "DefaultGeolocationSetting" -Value 2 -PropertyType DWord -Force

# STIG: Disable Password Manager
New-ItemProperty -Path $chromePolicies -Name "PasswordManagerEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Enable Default Search Provider
New-ItemProperty -Path $chromePolicies -Name "DefaultSearchProviderEnabled" -Value 1 -PropertyType DWord -Force

# STIG: Set Default Search Provider URL (Encrypted)
New-ItemProperty -Path $chromePolicies -Name "DefaultSearchProviderSearchURL" -Value "https://www.google.com/search?q={searchTerms}" -PropertyType String -Force

# STIG: Set Default Search Provider Name
New-ItemProperty -Path $chromePolicies -Name "DefaultSearchProviderName" -Value "Google" -PropertyType String -Force

# STIG: Allowlist Approved Extensions
New-ItemProperty -Path $chromePolicies -Name "ExtensionInstallAllowlist" -Value @("extension_id_1", "extension_id_2") -PropertyType MultiString -Force

# STIG: Blocklist All Extensions by Default
New-ItemProperty -Path $chromePolicies -Name "ExtensionInstallBlocklist" -Value @("*") -PropertyType MultiString -Force

# STIG: Disable Sites Ability to Show Pop-ups
New-ItemProperty -Path $chromePolicies -Name "DefaultPopupsSetting" -Value 2 -PropertyType DWord -Force

# STIG: Disable Web Bluetooth API
New-ItemProperty -Path $chromePolicies -Name "WebBluetoothScanningEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Import AutoFill Form Data
New-ItemProperty -Path $chromePolicies -Name "ImportAutofillFormData" -Value 0 -PropertyType DWord -Force

# STIG: Disable Guest Mode
New-ItemProperty -Path $chromePolicies -Name "BrowserGuestModeEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Firewall Traversal from Remote Host
New-ItemProperty -Path $chromePolicies -Name "NATTraversalEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable AutoFill for Addresses
New-ItemProperty -Path $chromePolicies -Name "AutofillAddressEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable AutoFill for Credit Cards
New-ItemProperty -Path $chromePolicies -Name "AutofillCreditCardEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Allowlist URLs for Autoplay Use
New-ItemProperty -Path $chromePolicies -Name "AutoplayAllowlist" -Value @("https://allowed-site.com") -PropertyType MultiString -Force

# STIG: Disable Anonymized Data Collection
New-ItemProperty -Path $chromePolicies -Name "MetricsReportingEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Google Cast
New-ItemProperty -Path $chromePolicies -Name "CastEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Autoplay
New-ItemProperty -Path $chromePolicies -Name "AutoplayAllowed" -Value 0 -PropertyType DWord -Force

# STIG: Disable Chrome Cleanup
New-ItemProperty -Path $chromePolicies -Name "ChromeCleanupEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Chrome Cleanup Reporting
New-ItemProperty -Path $chromePolicies -Name "ChromeCleanupReportingEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable Safe Browsing Extended Reporting
New-ItemProperty -Path $chromePolicies -Name "SafeBrowsingExtendedReportingEnabled" -Value 0 -PropertyType DWord -Force

# STIG: Disable WebUSB
New-ItemProperty -Path $chromePolicies -Name "WebUsbAllowDevicesForUrls" -Value "" -PropertyType MultiString -Force

# STIG: Disable Collection of WebRTC Event Logs
New-ItemProperty -Path $chromePolicies -Name "WebRtcEventLogCollectionAllowed" -Value 0 -PropertyType DWord -Force

# STIG: Disable Chrome Development Tools
New-ItemProperty -Path $chromePolicies -Name "DeveloperToolsAvailability" -Value 2 -PropertyType DWord -Force

# V-245539: Session-only cookies
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v CookiesSessionOnlyForUrls /t REG_DWORD /d 1 /f
# V-245538: Disable QUIC
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v QuicAllowed /t REG_DWORD /d 0 /f
# V-241787: Disable Web Bluetooth
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultWebBluetoothGuardSetting /t REG_DWORD /d 2 /f
# V-226404: Disable AutoFill import
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v ImportAutofillFormData /t REG_DWORD /d 0 /f
# V-226403: Disable AutoFill addresses
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v AutofillAddressEnabled /t REG_DWORD /d 0 /f
# V-226402: Disable AutoFill credit cards
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v AutofillCreditCardEnabled /t REG_DWORD /d 0 /f
# V-226401: Disable Guest Mode
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v BrowserGuestModeEnabled /t REG_DWORD /d 0 /f
# V-221598: Disable WebRTC logs
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v WebRtcEventLogCollectionAllowed /t REG_DWORD /d 0 /f
# V-221597: Disable anonymized data
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v UrlKeyedAnonymizedDataCollectionEnabled /t REG_DWORD /d 0 /f
# V-221596: Autoplay allowlist
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\AutoplayAllowlist" /v 1 /t REG_SZ /d "https://approved.site" /f
# V-221595: Disable Autoplay
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v AutoplayAllowed /t REG_DWORD /d 0 /f
# V-221594: Disable Google Cast
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v EnableMediaRouter /t REG_DWORD /d 0 /f
# V-221593: Disable Chrome Cleanup reporting
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v ChromeCleanupReportingEnabled /t REG_DWORD /d 0 /f
# V-221592: Disable Chrome Cleanup
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v ChromeCleanupEnabled /t REG_DWORD /d 0 /f
# V-221591: Disable WebUSB
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultWebUsbGuardSetting /t REG_DWORD /d 2 /f
# V-221590: Disable Safe Browsing Extended Reporting
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v SafeBrowsingExtendedReportingEnabled /t REG_DWORD /d 0 /f
# V-221588: Block dangerous downloads
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DownloadRestrictions /t REG_DWORD /d 3 /f
# V-221587: Enable download prompt
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v PromptForDownloadLocation /t REG_DWORD /d 1 /f
# V-221586: Disable history deletion
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v AllowDeletingBrowserHistory /t REG_DWORD /d 0 /f
# V-221581: Enable history saving
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v SavingBrowserHistoryDisabled /t REG_DWORD /d 0 /f
# V-221580: Enable Safe Browsing
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v SafeBrowsingProtectionLevel /t REG_DWORD /d 2 /f
# V-221579: Enable revocation checks
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v EnableOnlineRevocationChecks /t REG_DWORD /d 1 /f
# V-221578: Disable Incognito Mode
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v IncognitoModeAvailability /t REG_DWORD /d 1 /f
# V-221577: Disable password import
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v ImportSavedPasswords /t REG_DWORD /d 0 /f
# V-221576: Disable search suggestions
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v SearchSuggestEnabled /t REG_DWORD /d 0 /f
# V-221575: Disable metrics reporting
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v MetricsReportingEnabled /t REG_DWORD /d 0 /f
# V-221574: Disable network prediction
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v NetworkPredictionEnabled /t REG_DWORD /d 0 /f
# V-221573: Disable cloud print
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v CloudPrintProxyEnabled /t REG_DWORD /d 0 /f
# V-221572: Disable javascript: scheme
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\URLBlocklist" /v 1 /t REG_SZ /d "javascript:*" /f
# V-221571: Disable Google Sync
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v SyncDisabled /t REG_DWORD /d 1 /f
# V-221570: Disable background processing
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v BackgroundModeEnabled /t REG_DWORD /d 0 /f
# V-221567: Disable Password Manager
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v PasswordManagerEnabled /t REG_DWORD /d 0 /f
# V-221566: Enable default search provider
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultSearchProviderEnabled /t REG_DWORD /d 1 /f
# V-221565: Set search provider URL
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultSearchProviderSearchURL /t REG_SZ /d "https://www.google.com/search?q={searchTerms}" /f
# V-221564: Set search provider name
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultSearchProviderName /t REG_SZ /d "Google" /f
# V-221562: Block extensions
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist" /v 1 /t REG_SZ /d "*" /f
# V-221561: Disable pop-ups
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultPopupsSetting /t REG_DWORD /d 2 /f
# V-221559: Disable location tracking
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v DefaultGeolocationSetting /t REG_DWORD /d 2 /f
# V-221558: Disable WebRTC
reg add "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" /v WebRtcEnabled /t REG_DWORD /d 0 /f


# ------------------------------------------------------------
# Enable Chrome "Do Not Track" for existing local profiles
# Chrome stores this as the profile preference: enable_do_not_track = true
# Close Chrome first so it does not overwrite the Preferences file on exit.
# ------------------------------------------------------------
Stop-Process -Name chrome -Force -ErrorAction SilentlyContinue

$chromeUserData = Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data"

if (Test-Path $chromeUserData) {
    $chromeProfiles = Get-ChildItem $chromeUserData -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" }

    foreach ($profile in $chromeProfiles) {
        $preferencesPath = Join-Path $profile.FullName "Preferences"

        if (Test-Path $preferencesPath) {
            try {
                $preferences = Get-Content $preferencesPath -Raw | ConvertFrom-Json

                if ($preferences.PSObject.Properties.Name -contains "enable_do_not_track") {
                    $preferences.enable_do_not_track = $true
                }
                else {
                    $preferences | Add-Member -NotePropertyName "enable_do_not_track" -NotePropertyValue $true
                }

                $json = $preferences | ConvertTo-Json -Depth 100
                $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::WriteAllText($preferencesPath, $json, $utf8NoBom)

                Write-Host "Enabled Do Not Track for Chrome profile: $($profile.Name)"
            }
            catch {
                Write-Warning "Could not update Do Not Track for $($profile.Name): $($_.Exception.Message)"
            }
        }
    }
}
else {
    Write-Warning "Chrome user-data directory was not found. Open Chrome once, close it, then rerun this script to set Do Not Track."
}

Write-Output "Chrome STIG security settings have been applied."








































# ------------------------------------------------------------
# Verification
# ------------------------------------------------------------
Write-Host "`nVerification:"
Write-Host "SafeBrowsingProtectionLevel =" (Get-ItemPropertyValue -Path $chromePolicies -Name "SafeBrowsingProtectionLevel" -ErrorAction SilentlyContinue)

if (Test-Path $chromeUserData) {
    Get-ChildItem $chromeUserData -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" } |
        ForEach-Object {
            $p = Join-Path $_.FullName "Preferences"
            if (Test-Path $p) {
                try {
                    $pref = Get-Content $p -Raw | ConvertFrom-Json
                    Write-Host "$($_.Name) enable_do_not_track =" $pref.enable_do_not_track
                } catch {}
            }
        }
}
