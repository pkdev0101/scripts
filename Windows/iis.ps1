# iis_safe_baseline.ps1
# General IIS hardening baseline
# Run PowerShell as Administrator

# This script avoids app-specific authentication/authorization changes.
# It focuses on common IIS security scoring items and safe defaults.

#Requires -RunAsAdministrator

Import-Module WebAdministration -ErrorAction Stop

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"

function Write-Section {
    param([string]$Text)
    Write-Host "`n=== $Text ===" -ForegroundColor Cyan
}

function Set-WebConfigSafe {
    param(
        [Parameter(Mandatory=$true)][string]$PSPath,
        [Parameter(Mandatory=$true)][string]$Filter,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]$Value,
        [string]$Location = $null
    )

    try {
        if ($Location) {
            Set-WebConfigurationProperty -PSPath $PSPath -Location $Location -Filter $Filter -Name $Name -Value $Value -ErrorAction Stop
        } else {
            Set-WebConfigurationProperty -PSPath $PSPath -Filter $Filter -Name $Name -Value $Value -ErrorAction Stop
        }
        Write-Host "Set $Filter/$Name = $Value" -ForegroundColor Green
    } catch {
        Write-Host "Could not set $Filter/$Name -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Remove-IISHeader {
    param([Parameter(Mandatory=$true)][string]$Name)

    try {
        Remove-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -AtElement @{name=$Name} `
            -ErrorAction SilentlyContinue
    } catch {}
}

function Set-IISHeader {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Value
    )

    Remove-IISHeader -Name $Name

    try {
        Add-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -Value @{name=$Name; value=$Value} `
            -ErrorAction Stop

        Write-Host "Set header $Name: $Value" -ForegroundColor Green
    } catch {
        Write-Host "Could not set header $Name -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Section "Creating IIS backup"
try {
    & $appcmd add backup "PreSafeIISHardening_$(Get-Date -Format yyyyMMdd_HHmmss)" | Out-Host
} catch {
    Write-Host "Could not create IIS backup -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Section "Installing useful IIS features if available"
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    try { Install-WindowsFeature Web-Http-Logging -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Install-WindowsFeature Web-Request-Filtering -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Install-WindowsFeature Web-IP-Security -ErrorAction SilentlyContinue | Out-Null } catch {}

    # Disable WebDAV if installed.
    try {
        $webdav = Get-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue
        if ($webdav -and $webdav.Installed) {
            Uninstall-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue | Out-Null
            Write-Host "Uninstalled WebDAV Publishing feature." -ForegroundColor Green
        } else {
            Write-Host "WebDAV Publishing feature is not installed." -ForegroundColor Green
        }
    } catch {
        Write-Host "Could not check/uninstall WebDAV feature -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "Get-WindowsFeature not available. Skipping feature install/uninstall checks." -ForegroundColor Yellow
}

Write-Section "Disabling WebDAV module and handler"
try {
    & $appcmd set config /section:system.webServer/modules /-"[name='WebDAVModule']" /commit:apphost 2>$null | Out-Null
    & $appcmd set config /section:system.webServer/handlers /-"[name='WebDAV']" /commit:apphost 2>$null | Out-Null
    Write-Host "Removed WebDAV module/handler if present." -ForegroundColor Green
} catch {
    Write-Host "Could not remove WebDAV module/handler -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Section "Disabling directory browsing"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/directoryBrowse" -Name "enabled" -Value $false

foreach ($site in Get-Website) {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/directoryBrowse" -Name "enabled" -Value $false
}

Write-Section "Disabling detailed IIS error pages"
# IIS Manager > Error Pages > Edit Feature Settings > Custom error pages.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpErrors" -Name "errorMode" -Value "Custom"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpErrors" -Name "existingResponse" -Value "Replace"

foreach ($site in Get-Website) {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/httpErrors" -Name "errorMode" -Value "Custom"
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/httpErrors" -Name "existingResponse" -Value "Replace"
}

Write-Section "Enabling IIS logging for all requests"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "enabled" -Value $true
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "logFormat" -Value "W3C"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "period" -Value "Daily"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "logTargetW3C" -Value "File,ETW"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/logFile" -Name "logExtFileFlags" -Value "Date,Time,ClientIP,UserName,ServerIP,Method,UriStem,UriQuery,HttpStatus,Win32Status,BytesSent,BytesRecv,TimeTaken,ServerPort,UserAgent,Referer,Host,HttpSubStatus"

Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpLogging" -Name "dontLog" -Value $false
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpLogging" -Name "selectiveLogging" -Value "LogAll"

foreach ($site in Get-Website) {
    try {
        Set-ItemProperty "IIS:\Sites\$($site.Name)" -Name logFile.enabled -Value $true -ErrorAction Stop
        Write-Host "Enabled logging for site: $($site.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Could not enable site logging for $($site.Name) -- $($_.Exception.Message)" -ForegroundColor Yellow
    }

    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/httpLogging" -Name "dontLog" -Value $false
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/httpLogging" -Name "selectiveLogging" -Value "LogAll"
}

Write-Section "Configuring request filtering"
# IIS Manager > Request Filtering > Edit Feature Settings > uncheck Allow double escaping.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering" -Name "allowDoubleEscaping" -Value $false
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering" -Name "allowHighBitCharacters" -Value $false

# Hide IIS Server header if this setting exists on the OS.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering" -Name "removeServerHeader" -Value $true

# Request size/URL limits.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering/requestLimits" -Name "maxAllowedContentLength" -Value 30000000
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering/requestLimits" -Name "maxUrl" -Value 4096
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering/requestLimits" -Name "maxQueryString" -Value 2048

# Disable HTTP TRACE.
try {
    & $appcmd set config /section:system.webServer/security/requestFiltering /-"verbs.[verb='TRACE']" /commit:apphost 2>$null | Out-Null
    & $appcmd set config /section:system.webServer/security/requestFiltering /+"verbs.[verb='TRACE',allowed='False']" /commit:apphost | Out-Null
    Write-Host "Disabled TRACE method." -ForegroundColor Green
} catch {
    Write-Host "Could not disable TRACE -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Section "Configuring file extension allowlist"
# Blocks unlisted file extensions after allowing common web app extensions.
# If a site gets 404.7, add the needed extension to this list and rerun.
$AllowedExtensions = @(
    "",
    ".aspx",
    ".ashx",
    ".asmx",
    ".axd",
    ".svc",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".json",
    ".xml",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".svg",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map"
)

$DeniedExtensions = @(
    ".config",
    ".cs",
    ".vb",
    ".csproj",
    ".vbproj",
    ".sln",
    ".suo",
    ".user",
    ".sql",
    ".bak",
    ".old",
    ".zip",
    ".7z",
    ".rar",
    ".log",
    ".ini",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".pdb"
)

foreach ($ext in $AllowedExtensions) {
    try {
        & $appcmd set config /section:system.webServer/security/requestFiltering /-"fileExtensions.[fileExtension='$ext']" /commit:apphost 2>$null | Out-Null
        & $appcmd set config /section:system.webServer/security/requestFiltering /+"fileExtensions.[fileExtension='$ext',allowed='True']" /commit:apphost 2>$null | Out-Null
        Write-Host "Allowed extension: '$ext'" -ForegroundColor Green
    } catch {
        Write-Host "Could not allow extension '$ext' -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

foreach ($ext in $DeniedExtensions) {
    try {
        & $appcmd set config /section:system.webServer/security/requestFiltering /-"fileExtensions.[fileExtension='$ext']" /commit:apphost 2>$null | Out-Null
        & $appcmd set config /section:system.webServer/security/requestFiltering /+"fileExtensions.[fileExtension='$ext',allowed='False']" /commit:apphost 2>$null | Out-Null
        Write-Host "Denied extension: '$ext'" -ForegroundColor Green
    } catch {
        Write-Host "Could not deny extension '$ext' -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering/fileExtensions" -Name "allowUnlisted" -Value $false

Write-Section "Setting handler access policy"
# Prevent handlers from having Write/Execute together.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/handlers" -Name "accessPolicy" -Value "Read,Script"

Write-Section "Disabling unlisted ISAPI/CGI execution"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/isapiCgiRestriction" -Name "notListedIsapisAllowed" -Value $false
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/isapiCgiRestriction" -Name "notListedCgisAllowed" -Value $false

Write-Section "Configuring clickjacking and security headers"
Remove-IISHeader -Name "X-Powered-By"
Set-IISHeader -Name "X-Frame-Options" -Value "DENY"
Set-IISHeader -Name "X-Content-Type-Options" -Value "nosniff"
Set-IISHeader -Name "Referrer-Policy" -Value "no-referrer"

Write-Section "Limiting simultaneous requests"
# General IIS total concurrent request limit.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/serverRuntime" -Name "appConcurrentRequestLimit" -Value 10

# Per-client concurrent request limit if Dynamic IP Restrictions is installed.
try {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -Name "enabled" -Value $true
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests" -Name "maxConcurrentRequests" -Value 10
} catch {
    Write-Host "Dynamic IP concurrent request setting not available. Skipping." -ForegroundColor Yellow
}

Write-Section "Applying ASP.NET safer defaults"
# These are ASP.NET settings, not app-specific authorization changes.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT" -Filter "system.web/compilation" -Name "debug" -Value $false
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT" -Filter "system.web/trace" -Name "enabled" -Value $false
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT" -Filter "system.web/customErrors" -Name "mode" -Value "On"

foreach ($site in Get-Website) {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.web/compilation" -Name "debug" -Value $false
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.web/trace" -Name "enabled" -Value $false
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.web/customErrors" -Name "mode" -Value "On"
}


Write-Section "Enabling IIS Anonymous Authentication"
# IIS Manager > Authentication > Anonymous Authentication > Enable.
# This is common for public web apps, but verify the README before keeping it.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" -Value $true

foreach ($site in Get-Website) {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" -Value $true
}

Write-Section "Requiring IIS SSL and 128-bit encryption"
# IIS Manager > SSL Settings > Require SSL + Require 128-bit SSL.
# IMPORTANT: configure an HTTPS binding/certificate first or the site may not load over HTTP.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/access" -Name "sslFlags" -Value "Ssl,Ssl128"

foreach ($site in Get-Website) {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $site.Name -Filter "system.webServer/security/access" -Name "sslFlags" -Value "Ssl,Ssl128"
}

Write-Section "Applying FTP security baseline"
# These settings apply only if FTP features/configuration are present.
# If no FTP site exists, site-specific FTP settings are skipped instead of failing.

# FTP logon attempt restrictions: deny IP addresses after repeated failed logons.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.ftpServer/security/authentication/denyByFailure" -Name "enabled" -Value $true
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.ftpServer/security/authentication/denyByFailure" -Name "maxFailure" -Value 4
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.ftpServer/security/authentication/denyByFailure" -Name "entryExpiration" -Value "00:30:00"

# FTP site defaults: required SSL, 128-bit encryption, and logging for any future FTP sites.
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "controlChannelPolicy" -Value "SslRequire"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "dataChannelPolicy" -Value "SslRequire"
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "ssl128" -Value $true
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/logFile" -Name "enabled" -Value $true
Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/logFile" -Name "logFormat" -Value "W3C"

# Find existing FTP sites by checking for FTP bindings.
$ftpSites = @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue | Where-Object {
    ($_.Bindings.Collection | Where-Object { $_.protocol -eq "ftp" })
})

if (-not $ftpSites -or $ftpSites.Count -eq 0) {
    Write-Host "No FTP sites found. Skipping FTP site-specific settings." -ForegroundColor Yellow
} else {
    foreach ($ftpSite in $ftpSites) {
        $ftpSiteName = $ftpSite.Name
        Write-Host "Configuring FTP site: $ftpSiteName" -ForegroundColor Cyan

        # IIS Manager > FTP Authentication > Anonymous Authentication > Enable.
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/security/authentication/anonymousAuthentication" -Name "enabled" -Value $true

        # IIS Manager > FTP SSL Settings > Require SSL + Require 128-bit SSL.
        # IMPORTANT: the FTP site must have an SSL certificate selected or FTPS logins may fail.
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/security/ssl" -Name "controlChannelPolicy" -Value "SslRequire"
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/security/ssl" -Name "dataChannelPolicy" -Value "SslRequire"
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/security/ssl" -Name "ssl128" -Value $true

        # IIS Manager > FTP Logging > Enable logging.
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/logFile" -Name "enabled" -Value $true
        Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Location $ftpSiteName -Filter "system.ftpServer/logFile" -Name "logFormat" -Value "W3C"
    }
}

Write-Section "Checking C:\inetpub permissions"
# Fixes common scoring item: users should not have write/full-control access to C:\inetpub.
# This does not delete website files. It replaces broad user grants with read/execute only.
$InetpubPaths = @("C:\inetpub", "C:\inetpub\wwwroot")

foreach ($Path in $InetpubPaths) {
    if (Test-Path $Path) {
        try {
            icacls $Path /remove:g Everyone 2>$null | Out-Null
            icacls $Path /remove:g "Everyone" 2>$null | Out-Null
            icacls $Path /grant:r "Users:(OI)(CI)(RX)" 2>$null | Out-Null
            icacls $Path /grant:r "Authenticated Users:(OI)(CI)(RX)" 2>$null | Out-Null
            icacls $Path /inheritance:e 2>$null | Out-Null
            Write-Host "Checked/fixed permissions on $Path." -ForegroundColor Green
        } catch {
            Write-Host "Could not fix $Path permissions -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "$Path not found." -ForegroundColor Yellow
    }
}

Write-Section "Setting app pool identity defaults"
try {
    Set-WebConfigSafe -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" -Name "identityType" -Value "ApplicationPoolIdentity"

    foreach ($pool in Get-ChildItem IIS:\AppPools) {
        try {
            Set-ItemProperty "IIS:\AppPools\$($pool.Name)" -Name processModel.identityType -Value "ApplicationPoolIdentity" -ErrorAction Stop
            Write-Host "Set app pool identity for $($pool.Name)" -ForegroundColor Green
        } catch {
            Write-Host "Could not set app pool identity for $($pool.Name) -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
} catch {
    Write-Host "Could not configure app pool identity defaults -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Section "Checking IIS system directory permissions"
$InetSrvPath = "C:\Windows\System32\inetsrv"

if (Test-Path $InetSrvPath) {
    try {
        # Removes explicit Everyone grants. This targets the scoring issue without rewriting the whole ACL.
        icacls $InetSrvPath /remove:g Everyone 2>$null | Out-Null
        icacls $InetSrvPath /inheritance:e 2>$null | Out-Null
        Write-Host "Checked/fixed permissions on $InetSrvPath." -ForegroundColor Green
    } catch {
        Write-Host "Could not fix $InetSrvPath permissions -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "$InetSrvPath not found." -ForegroundColor Yellow
}

Write-Section "Final verification"
Write-Host "Directory browsing:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/directoryBrowse" -Name "enabled" | Select-Object Value

Write-Host "`nHTTP errors:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpErrors" -Name "errorMode" | Select-Object Value

Write-Host "`nRequest filtering:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering" -Name "allowDoubleEscaping" | Select-Object Value
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/requestFiltering/fileExtensions" -Name "allowUnlisted" | Select-Object Value

Write-Host "`nHTTP logging:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpLogging" -Name "dontLog" | Select-Object Value
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpLogging" -Name "selectiveLogging" | Select-Object Value

Write-Host "`nSecurity headers:" -ForegroundColor Cyan
Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpProtocol/customHeaders/add" | Select-Object name, value


Write-Host "`nAnonymous authentication:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/authentication/anonymousAuthentication" -Name "enabled" | Select-Object Value

Write-Host "`nSSL flags:" -ForegroundColor Cyan
Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/access" -Name "sslFlags" | Select-Object Value

Write-Host "`nFTP verification:" -ForegroundColor Cyan
try {
    Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.ftpServer/security/authentication/denyByFailure" -Name "enabled" | Select-Object Value
    Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.ftpServer/security/authentication/denyByFailure" -Name "maxFailure" | Select-Object Value
    Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "controlChannelPolicy" | Select-Object Value
    Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "dataChannelPolicy" | Select-Object Value
    Get-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.applicationHost/sites/siteDefaults/ftpServer/security/ssl" -Name "ssl128" | Select-Object Value
    $ftpSitesVerify = @(Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue | Where-Object { ($_.Bindings.Collection | Where-Object { $_.protocol -eq "ftp" }) })
    if ($ftpSitesVerify.Count -gt 0) {
        $ftpSitesVerify | Select-Object Name, Bindings
    } else {
        Write-Host "No FTP sites found." -ForegroundColor Yellow
    }
} catch {
    Write-Host "FTP verification skipped -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Section "Creating post-hardening IIS backup"
try {
    & $appcmd add backup "PostSafeIISHardening_$(Get-Date -Format yyyyMMdd_HHmmss)" | Out-Host
} catch {
    Write-Host "Could not create post-hardening backup -- $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`nIIS hardening complete. Test each website in a browser." -ForegroundColor Green
Write-Host "If a site returns 404.7, add the needed extension to `$AllowedExtensions and rerun." -ForegroundColor Yellow
