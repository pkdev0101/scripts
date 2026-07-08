$chromePolicyPath = "HKLM:\Software\Policies\Google\Chrome"


if (-not (Test-Path $chromePolicyPath)) {
    New-Item -Path $chromePolicyPath -Force
}

# rohan script configs cook trust

Set-ItemProperty -Path $chromePolicyPath -Name "NetworkPredictionOptions" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "MetricsReportingEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "SearchSuggestEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "PasswordManagerEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "BackgroundModeEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "SyncDisabled" -Value 1

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultJavaScriptSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "CloudPrintProxyEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "IncognitoModeAvailability" -Value 1

Set-ItemProperty -Path $chromePolicyPath -Name "EnableOnlineRevocationChecks" -Value 1

Set-ItemProperty -Path $chromePolicyPath -Name "QuicAllowed" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultCookiesSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "DownloadRestrictions" -Value 3

Set-ItemProperty -Path $chromePolicyPath -Name "SavingBrowserHistoryDisabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "SafeBrowsingEnabled" -Value 1

Set-ItemProperty -Path $chromePolicyPath -Name "PromptForDownloadLocation" -Value 1

Set-ItemProperty -Path $chromePolicyPath -Name "AllowDeletingBrowserHistory" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultGeolocationSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "PasswordManagerEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultSearchProviderEnabled" -Value 1
Set-ItemProperty -Path $chromePolicyPath -Name "DefaultSearchProviderSearchURL" -Value "https://www.yoursearchengine.com/search?q={searchTerms}"
Set-ItemProperty -Path $chromePolicyPath -Name "DefaultSearchProviderName" -Value "Your Organization Search"

Set-ItemProperty -Path $chromePolicyPath -Name "ExtensionInstallAllowlist" -Value @("your-allowed-extension-id")
Set-ItemProperty -Path $chromePolicyPath -Name "ExtensionInstallBlocklist" -Value "*"

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultPopupsSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "WebBluetoothGuardSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "AutoFillAddressEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "AutoFillCreditCardEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "AutoplayWhitelist" -Value @("https://your-allowed-url.com")

Set-ItemProperty -Path $chromePolicyPath -Name "UrlKeyedAnonymizedDataCollectionEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "EnableMediaRouter" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "AutoplayAllowed" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "ChromeCleanupEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "ChromeCleanupReportingEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "SafeBrowsingExtendedReportingEnabled" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "DefaultWebUsbGuardSetting" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "WebRtcEventLogCollectionAllowed" -Value 0

Set-ItemProperty -Path $chromePolicyPath -Name "DeveloperToolsAvailability" -Value 2

Set-ItemProperty -Path $chromePolicyPath -Name "AllowOutdatedPlugins" -Value "0"
Set-ItemProperty -Path $chromePolicyPath -Name "AlwaysAuthorizePlugins" -Value "0"
New-ItemProperty -Path $chromePolicyPath -Name "AllowOutdatedPlugins" -Value "0"
New-ItemProperty -Path $chromePolicyPath -Name "AlwaysAuthorizePlugins" -Value "0"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -Value "off"