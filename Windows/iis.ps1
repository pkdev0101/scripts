#From CIS IIS 10 Benchmarks v1.2.1 and STIGS Microsoft IIS 10 Server and STIGS Microsoft IIS 10 Site
#Not All Settings Guranteed to Work

#Create Pre Script Backup
C:\Windows\System32\inetsrv\appcmd.exe add backup PreScript

#Ask for Info necessary
Write-Host -ForegroundColor Cyan "IIS Info"
$website = Read-Host -Prompt "Enter Web Server Site Name: "
$ftpsite = Read-Host -Prompt "Enter FTP Server Site Name"
$appPool = Read-Host -Prompt "Enter App Pool Name: "

##WEB CONFIG
#1.2 (L1) Ensure 'Host headers' are on all sites (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/site[@name='$website']/bindings/binding[@protocol='http' and @bindingInformation='*:80:']" -name 'bindingInformation' -value '*:80:localhost'
#1.3 (L1) Ensure 'Directory browsing' is set to Disabled (Automated)
Set-WebConfigurationProperty -Filter system.webserver/directorybrowse -PSPath iis:\ -Name Enabled -Value False
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/directoryBrowse" -name "enabled" -value "False"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/directoryBrowsing" -name "enabled" -value "False"
#1.4 (L1) Ensure 'application pool identity' is configured for all application pools (Automated)
# Force EVERY existing IIS application pool to use ApplicationPoolIdentity.
# This changes pools using LocalSystem, LocalService, NetworkService, or SpecificUser.
Get-ChildItem IIS:\AppPools | ForEach-Object {
    $poolName = $_.Name
    Write-Host "Setting application pool '$poolName' identity to ApplicationPoolIdentity..."
    Set-ItemProperty -Path "IIS:\AppPools\$poolName" -Name processModel.identityType -Value ApplicationPoolIdentity
}

# Make ApplicationPoolIdentity the default for application pools as well.
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' `
    -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" `
    -name "identityType" -value "ApplicationPoolIdentity"

# Verify every existing pool after enforcement.
Get-ChildItem IIS:\AppPools | ForEach-Object {
    $poolName = $_.Name
    $identity = (Get-ItemProperty "IIS:\AppPools\$poolName").processModel.identityType
    if ($identity -eq 'ApplicationPoolIdentity') {
        Write-Host -ForegroundColor Green "[PASS] $poolName -> ApplicationPoolIdentity"
    } else {
        Write-Warning "[FAIL] $poolName -> $identity"
    }
}
#1.6 (L1) Ensure 'application pool identity' is configured for anonymous user identity (Automated)
Set-ItemProperty -Path IIS:\AppPools\$appPool -Name passAnonymousToken -Value True
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults" -name "passAnonymousToken" -value "True"
#2.1 (L1) Ensure 'global authorization rule' is set to restrict access (Manual)
Remove-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/authorization" -name "." -AtElement @{users='*';roles='';verbs=''}
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/authorization" -name "." -value @{accessType='Allow';roles='Administrators'}
Remove-WebConfigurationProperty  -pspath 'MACHINE/WEBROOT/APPHOST/Inventory Management'  -filter "system.webServer/security/authorization" -name "."
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST/Inventory Management'  -filter "system.webServer/security/authorization" -name "." -value @{accessType='Allow';roles='Administrators'}
#Skip 2.2 because set later according to README
#2.3 (L1) Ensure 'forms authentication' require SSL (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter 'system.web/authentication/forms' -name 'requireSSL' -value 'True'
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms" -name "requireSSL" -value "True"
#2.4 (L2) Ensure 'forms authentication' is set to use cookies (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter 'system.web/authentication/forms' -name 'cookieless' -value 'UseCookies'
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms" -name "cookieless" -value "UseCookies"
#2.5 (L1) Ensure 'cookie protection mode' is configured for forms authentication (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter 'system.web/authentication/forms' -name 'protection' -value 'All'
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms" -name "protection" -value "All"
#2.6 (L1) Ensure transport layer security for 'basic authentication' is configured (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter 'system.webServer/security/access' -name 'sslFlags' -value 'Ssl'
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/security/access" -name "sslFlags" -value "Ssl"
#2.7 (L1) Ensure 'passwordFormat' is not set to clear (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter 'system.web/authentication/forms/credentials' -name 'passwordFormat' -value 'SHA512'
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms/credentials" -name "passwordFormat" -value "SHA512"
#2.8 (L2) Ensure 'credentials' are not stored in configuration files (Automated)
Remove-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter 'system.web/authentication/forms/credentials' -name '.'
Remove-WebConfigurationProperty  -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms/credentials" -name "."
#3.2 (L2) Ensure 'debug' is turned off (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.web/compilation" -name "debug" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/compilation" -name "debug" -value "False"
#3.3 (L2) Ensure custom error messages are not off (Automated) - if no points switch to detailed errors locally
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.web/customErrors" -name "mode" -value "On"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/customErrors" -name "mode" -value "On"
#3.4 (L1) Ensure IIS HTTP detailed errors are hidden from displaying remotely (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/httpErrors" -name "errorMode" -value "Custom"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpErrors" -name "errorMode" -value "Custom"
#3.5 (L2) Ensure ASP.NET stack tracing is not enabled (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.web/trace" -name "enabled" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/trace" -name "enabled" -value "False"
#3.6 (L2) Ensure 'httpcookie' mode is configured for session state (Automated)
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.web/sessionState" -name "mode" -value "StateServer"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/sessionState" -name "mode" -value "StateServer"
#3.9 (L1) Ensure 'MachineKey validation method - .Net 4.5' is configured (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT' -filter "system.web/machineKey" -name "validation" -value "HMACSHA512"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/machineKey" -name "validation" -value "HMACSHA512"
#3.10 (L1) Ensure global .NET trust level is configured (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT' -filter "system.web/trust" -name "level" -value "Minimal"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/trust" -name "level" -value "Minimal"
#3.11 (L2) Ensure X-Powered-By Header is removed (Manual)
Remove-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webserver/httpProtocol/customHeaders" -name "." -AtElement @{name='X-Powered-By'}
Remove-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webserver/httpProtocol/customHeaders" -name "." -AtElement @{name='X-Powered-By'}
#3.12 (L2) Ensure Server Header is removed (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering" -name "removeServerHeader" -value "True"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/security/requestFiltering" -name "removeServerHeader" -value "True"
#4.1 (L2) Ensure 'maxAllowedContentLength' is configured (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxAllowedContentLength" -value 30000000
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxAllowedContentLength" -value 30000000
#4.2 (L2) Ensure 'maxURL request filter' is configured (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxUrl" -value 4096
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxUrl" -value 4096
#4.3 (L2) Ensure 'MaxQueryString request filter' is configured (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxQueryString" -value 2048
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/security/requestFiltering/requestLimits" -name "maxQueryString" -value 2048
#4.4 (L2) Ensure non-ASCII characters in URLs are not allowed (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering" -name "allowHighBitCharacters" -value "False"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/security/requestFiltering" -name "allowHighBitCharacters" -value "False"
#4.5 (L1) Ensure Double-Encoded requests will be rejected (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering" -name "allowDoubleEscaping" -value "False"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/security/requestFiltering" -name "allowDoubleEscaping" -value "False"
##LEAVE OFF HERE - PICKUP LATER
#4.6 (L1) Ensure 'HTTP Trace Method' is disabled (Manual)
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering/verbs" -name "." -value @{verb='TRACE';allowed='False'}
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/security/requestFiltering/verbs/add[@verb='TRACE']" -name "allowed" -value "False"
#4.7 (L1) Ensure Unlisted File Extensions are not allowed (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/requestFiltering/fileExtensions" -name "allowUnlisted" -value "False"
#4.8 (L1) Ensure Handler is not granted Write and Script/Execute (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/handlers" -name "accessPolicy" -value "Read,Script"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.webServer/handlers" -name "accessPolicy" -value "Read,Script"
#4.9 (L1) Ensure 'notListedIsapisAllowed' is set to false (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/isapiCgiRestriction" -name "notListedIsapisAllowed" -value "False"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/security/isapiCgiRestriction" -name "notListedIsapisAllowed" -value "False"
#4.10 (L1) Ensure 'notListedCgisAllowed' is set to false (Automated)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/isapiCgiRestriction" -name "notListedCgisAllowed" -value "False"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website" -filter "system.webServer/security/isapiCgiRestriction" -name "notListedCgisAllowed" -value "False"
#4.11 (L1) Ensure 'Dynamic IP Address Restrictions' is enabled (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -name "enabled" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -name "maxConcurrentRequests" -value 1
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -name "enabled" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -name "maxConcurrentRequests" -value 1
#5.1 (L1) Ensure Default IIS web log location is moved (Automated) - Commented for convenience 
#Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/logFile" -name "directory" -value <new log location>
#7.1 (L2) Ensure HSTS Header is set (Manual)
C:\Windows\System32\inetsrv\appcmd.exe set config -section:system.webServer/httpProtocol /+"customHeaders.[name='StrictTransport-Security',value='max-age=480; preload']"
#7.2 (L1) Ensure SSLv2 is Disabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -Force | Out-Null
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
#7.3 (L1) Ensure SSLv3 is Disabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -Force | Out-Null
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
#7.4 (L1) Ensure TLS 1.0 is Disabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Force | Out-Null
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client' -name 'DisabledByDefault' -value '1' -PropertyType 'DWord' -Force | Out-Null
#7.5 (L1) Ensure TLS 1.1 is Disabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -Force | Out-Null 
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -Force | Out-Null 
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -Name 'Enabled' -Value '0' -PropertyType 'DWord' -Force | Out-Null 
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -Name 'Enabled' -Value '0' -PropertyType 'DWord' -Force | Out-Null 
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -Name 'DisabledByDefault' -Value '1' -PropertyType 'DWord' -Force | Out-Null 
New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client' -Name 'DisabledByDefault' -Value '1' -PropertyType 'DWord' -Force | Out-Null
#7.6 (L1) Ensure TLS 1.2 is Enabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server' -name 'Enabled' -value '1' -PropertyType 'DWord' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server' -name 'DisabledByDefault' -value '0' -PropertyType 'DWord' -Force | Out-Null
#7.7 (L1) Ensure NULL Cipher Suites is Disabled (Automated)
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\NULL' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\NULL' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
#7.8 (L1) Ensure DES Cipher Suites is Disabled (Automated)
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('DES 56/56')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\DES 56/56' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
#7.9 (L1) Ensure RC4 Cipher Suites is Disabled (Automated)
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('RC4 40/128')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 40/128' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('RC4 56/128')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 56/128' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('RC4 64/128')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 64/128' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('RC4 128/128')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
#7.10 (L1) Ensure AES 128/128 Cipher Suite is Disabled (Automated)
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('AES 128/128')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\AES 128/128' -name 'Enabled' -value '0' -PropertyType 'DWord' -Force | Out-Null
#7.11 (L1) Ensure AES 256/256 Cipher Suite is Enabled (Automated)
(Get-Item 'HKLM:\').OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers', $true).CreateSubKey('AES 256/256')
New-ItemProperty -path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\AES 256/256' -name 'Enabled' -value '1' -PropertyType 'DWord' -Force | Out-Null
#7.12 (L2) Ensure TLS Cipher Suite ordering is Configured (Automated)
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Force | Out-Null
New-ItemProperty -path 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -name 'Functions' -value 'TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256' -PropertyType 'MultiString' -Force | Out-Null

#STIGS & Misc
#These settings are mainly derived from STIGS. A few are from pass PRs and TRs and from common sense.
#STIGS links: https://stigviewer.com/stig/microsoft_iis_10.0_server/ https://stigviewer.com/stig/microsoft_iis_10.0_site/ 

#More Rapid Fail Protection
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "identityType" -value "ApplicationPoolIdentity"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "pingingEnabled" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "logonType" -value "LogonBatch"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "logEventOnProcessModel" -value "IdleTimeout"
# Specifies the number of minutes before a failure count for a process is reset
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/failure" -name "rapidFailProtection" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/add[@name='$website']/failure" -name "rapidFailProtectionInterval" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/add[@name='.NET v4.5 Classic']/failure" -name "rapidFailProtectionInterval" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/add[@name='.NET v4.5']/failure" -name "rapidFailProtectionInterval" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/failure" -name "rapidFailProtectionMaxCrashes" -value 5
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/failure" -name "rapidFailProtectionInterval" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "maxProcesses" -value 1
#Set timeouts
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/sessionState" -name "timeout" -value "00:05:00"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/sessionState" -name "timeout" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "idleTimeout" -value "00:05:00"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -name "idleTimeoutAction" -value "Terminate"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/authentication/forms" -name "timeout" -value "00:05:00"
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/authentication/forms" -name "timeout" -value "00:05:00"
#Enables and Configure Logging
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log/centralBinaryLogFile" -name "enabled" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log/centralW3CLogFile" -name "period" -value "Hourly"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/httpLogging" -name "dontLog" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log/centralBinaryLogFile" -name "period" -value "Hourly"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log/centralW3CLogFile" -name "enabled" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log/centralW3CLogFile" -name "logExtFileFlags" -value "Date,Time,ClientIP,UserName,UserAgent,Referer"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpLogging" -name "selectiveLogging" -value "LogAll"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/httpLogging" -name "selectiveLogging" -value "LogAll"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpLogging" -name "dontLog" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/sites/siteDefaults/logFile" -name "logFormat" -value "W3C"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/sites/siteDefaults/logFile" -name "enabled" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/sites/siteDefaults/logFile" -name "logTargetW3C" -value "File,ETW"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/log" -name "centralLogFileMode" -value "CentralW3C"
#Ensure IIS W3C site logging is enabled and rolls over hourly
#Apply to site defaults so newly created sites inherit the setting.
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/logFile" -name "enabled" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/logFile" -name "logFormat" -value "W3C"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/logFile" -name "period" -value "Hourly"

#Apply hourly W3C logging to EVERY existing IIS website.
Get-Website | ForEach-Object {
    $siteName = $_.Name
    Write-Host "Setting IIS logging for '$siteName' to W3C / Hourly..."
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.applicationHost/sites/site/logFile" -name "enabled" -value "True"
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.applicationHost/sites/site/logFile" -name "logFormat" -value "W3C"
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.applicationHost/sites/site/logFile" -name "period" -value "Hourly"
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.webServer/httpLogging" -name "dontLog" -value "False"
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.webServer/httpLogging" -name "selectiveLogging" -value "LogAll"
}

#Verify site logging configuration
Get-Website | ForEach-Object {
    $siteName = $_.Name
    $log = Get-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$siteName" -filter "system.applicationHost/sites/site/logFile" -name "."
    if ($log.enabled -eq $true -and $log.logFormat -eq "W3C" -and $log.period -eq "Hourly") {
        Write-Host -ForegroundColor Green "[PASS] $siteName -> IIS W3C logging enabled; rollover Hourly"
    } else {
        Write-Warning "[CHECK] $siteName -> enabled=$($log.enabled), format=$($log.logFormat), period=$($log.period)"
    }
}

#Disable Bypassing of Login Page
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/security/authorization" -name "bypassLoginPages" -value "False"
#Disable Basic Authentication
#Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location '$website' -filter "system.webServer/security/authentication/basicAuthentication" -name "enabled" -value "False"
#Disable/Enable Anonymous Authentication
$AnonAuth = Read-Host -Prompt "Enable Anonymous Authentication? [y/n]"
if ($AnonAuth -eq "y" -or $confirm -eq "yes") {
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/security/authentication/anonymousAuthentication" -name "enabled" -value "True"
} else {
    Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/security/authentication/anonymousAuthentication" -name "enabled" -value "False"
}
#Disable Windows Authentication
#Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location '$website' -filter "system.webServer/security/authentication/windowsAuthentication" -name "enabled" -value "True"
#Disable ASP.NET Impersonation
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/identity" -name "impersonate" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/identity" -name "impersonate" -value "False"
#Set Request Limit and recycling
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/recycling" -name "logEventOnRecycle" -value "Time,Requests,Schedule,Memory,IsapiUnhealthy,OnDemand,ConfigChange,PrivateMemory"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/recycling/periodicRestart" -name "requests" -value 7
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.applicationHost/applicationPools/applicationPoolDefaults/recycling/periodicRestart" -name "time" -value "03:00:00"
#Generate unique session identifiers
Set-WebConfigurationProperty -pspath "MACHINE/WEBROOT/APPHOST/$website"  -filter "system.web/sessionState" -name "mode" -value "InProc"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT'  -filter "system.web/sessionState" -name "mode" -value "InProc"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/asp/session" -name "keepSessionIdSecure" -value "True"
#Session ID isn't sent to clients
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/asp/session" -name "keepSessionIdSecure" -value "True"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$website" -filter "system.webServer/asp/session" -name "keepSessionIdSecure" -value "True"

#X-Content-Type-Options Header Added
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpProtocol/customHeaders" -name "." -value @{name='X-Content-Type-Options';value='nosniff'}
#Content-Security-Policy Header
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpProtocol/customHeaders" -name "." -value @{name='Content-Security-Policy';value='default-src ''self'' 127.0.0.1; script-src ''unsafe-inline'';'}
#X-Frame Options
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpProtocol/customHeaders" -name "." -value @{name='X-Frame-Options';value='DENY'}
#X-XSS-Protection
Add-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST'  -filter "system.webServer/httpProtocol/customHeaders" -name "." -value @{name='X-XSS-Protection';value='0'}

##FTP CONFIG
#6.1 (L1) Ensure FTP requests are encrypted (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -name "controlChannelPolicy" -value "SslRequire"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -name "dataChannelPolicy" -value "SslRequire"
#6.2 (L1) Ensure FTP Logon attempt restrictions is enabled (Manual)
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter "system.ftpServer/security/authentication/denyByFailure" -name "enabled" -value "True"

#Common Sense
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/ipSecurity" -name "enableReverseDns" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/ipSecurity" -name "allowUnlisted" -value "False"

#Request Filtering
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/requestFiltering" -name "allowHighBitCharacters" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/requestFiltering/fileExtensions" -name "allowUnlisted" -value "False"
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/requestFiltering/requestLimits" -name "maxAllowedContentLength" -value 0
Set-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -location "$ftpsite" -filter "system.ftpServer/security/requestFiltering/requestLimits" -name "maxUrl" -value 4096

#Make Backup in case smth happens
C:\Windows\System32\inetsrv\appcmd.exe add backup PostScript

Write-Host -ForegroundColor Green "Installing and Removing Features"
#1.7 (L1) Ensure' WebDav' feature is disabled (Automated)
Uninstall-WindowsFeature Web-DAV-Publishing
#Install Good Features
Install-WindowsFeature -Name Web-Http-Logging
Install-WindowsFeature Web-Request-Filtering
