# Safe-IIS-Baseline.ps1
# General IIS hardening baseline
# Run as Administrator

Import-Module WebAdministration -ErrorAction Stop

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"

Write-Host "Creating IIS backup..." -ForegroundColor Cyan
& $appcmd add backup "PreSafeIISHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"

# -----------------------------
# Install useful IIS features
# -----------------------------
Write-Host "Installing IIS logging/request filtering if missing..." -ForegroundColor Cyan

if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    Install-WindowsFeature Web-Http-Logging -ErrorAction SilentlyContinue | Out-Null
    Install-WindowsFeature Web-Request-Filtering -ErrorAction SilentlyContinue | Out-Null

    # Disable WebDAV if installed
    $webdav = Get-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue
    if ($webdav -and $webdav.Installed) {
        Uninstall-WindowsFeature Web-DAV-Publishing -ErrorAction SilentlyContinue | Out-Null
        Write-Host "Uninstalled WebDAV Publishing feature." -ForegroundColor Green
    }
}

# Also remove WebDAV module/handler if present
try {
    & $appcmd set config /section:system.webServer/modules /-"[name='WebDAVModule']" /commit:apphost 2>$null
    & $appcmd set config /section:system.webServer/handlers /-"[name='WebDAV']" /commit:apphost 2>$null
    Write-Host "Removed WebDAV module/handler if present." -ForegroundColor Green
} catch {}

# -----------------------------
# Directory browsing disabled
# -----------------------------
Write-Host "Disabling directory browsing..." -ForegroundColor Cyan

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/directoryBrowse" `
    -Name "enabled" `
    -Value $false

foreach ($site in Get-Website) {
    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Location $site.Name `
        -Filter "system.webServer/directoryBrowse" `
        -Name "enabled" `
        -Value $false `
        -ErrorAction SilentlyContinue
}

# -----------------------------
# IIS logs all requests
# -----------------------------
Write-Host "Enabling IIS W3C logging for all requests..." -ForegroundColor Cyan

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "enabled" `
    -Value $true

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "logFormat" `
    -Value "W3C"

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "period" `
    -Value "Daily"

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/httpLogging" `
    -Name "dontLog" `
    -Value $false

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/httpLogging" `
    -Name "selectiveLogging" `
    -Value "LogAll"

foreach ($site in Get-Website) {
    Set-ItemProperty "IIS:\Sites\$($site.Name)" -Name logFile.enabled -Value $true -ErrorAction SilentlyContinue
}

# -----------------------------
# Request filtering baseline
# -----------------------------
Write-Host "Configuring request filtering..." -ForegroundColor Cyan

# Reject double-encoded URLs
Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering" `
    -Name "allowDoubleEscaping" `
    -Value $false

# Block high-bit/non-ASCII URL characters
Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering" `
    -Name "allowHighBitCharacters" `
    -Value $false

# Hide IIS Server header if supported
try {
    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/security/requestFiltering" `
        -Name "removeServerHeader" `
        -Value $true
} catch {}

# Request size limits
Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxAllowedContentLength" `
    -Value 30000000

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxUrl" `
    -Value 4096

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxQueryString" `
    -Value 2048

# Disable HTTP TRACE
try {
    & $appcmd set config /section:system.webServer/security/requestFiltering /-"verbs.[verb='TRACE']" /commit:apphost 2>$null
    & $appcmd set config /section:system.webServer/security/requestFiltering /+"verbs.[verb='TRACE',allowed='False']" /commit:apphost
    Write-Host "Disabled TRACE method." -ForegroundColor Green
} catch {}

# -----------------------------
# File extension allowlist
# -----------------------------
Write-Host "Configuring file extension allowlist..." -ForegroundColor Cyan

# Edit this list if the image has special app needs.
# Empty string allows extensionless URLs like /login or /home.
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
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".pdb"
)

foreach ($ext in $AllowedExtensions) {
    try {
        & $appcmd set config /section:system.webServer/security/requestFiltering /-"fileExtensions.[fileExtension='$ext']" /commit:apphost 2>$null
        & $appcmd set config /section:system.webServer/security/requestFiltering /+"fileExtensions.[fileExtension='$ext',allowed='True']" /commit:apphost
    } catch {
        Write-Host "Could not allow extension '$ext': $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

foreach ($ext in $DeniedExtensions) {
    try {
        & $appcmd set config /section:system.webServer/security/requestFiltering /-"fileExtensions.[fileExtension='$ext']" /commit:apphost 2>$null
        & $appcmd set config /section:system.webServer/security/requestFiltering /+"fileExtensions.[fileExtension='$ext',allowed='False']" /commit:apphost
    } catch {
        Write-Host "Could not deny extension '$ext': $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# After allowlist is ready, block unlisted extensions.
Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/security/requestFiltering/fileExtensions" `
    -Name "allowUnlisted" `
    -Value $false

# -----------------------------
# Handler permissions
# -----------------------------
Write-Host "Setting handler access policy to Read,Script..." -ForegroundColor Cyan

Set-WebConfigurationProperty `
    -PSPath "MACHINE/WEBROOT/APPHOST" `
    -Filter "system.webServer/handlers" `
    -Name "accessPolicy" `
    -Value "Read,Script"

# -----------------------------
# ISAPI/CGI restrictions
# -----------------------------
Write-Host "Disabling unlisted ISAPI/CGI execution..." -ForegroundColor Cyan

try {
    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/security/isapiCgiRestriction" `
        -Name "notListedIsapisAllowed" `
        -Value $false

    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/security/isapiCgiRestriction" `
        -Name "notListedCgisAllowed" `
        -Value $false
} catch {}

# -----------------------------
# Security headers
# -----------------------------
Write-Host "Adding safe security headers..." -ForegroundColor Cyan

function Set-IISHeader {
    param(
        [string]$Name,
        [string]$Value
    )

    try {
        Remove-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -AtElement @{name=$Name} `
            -ErrorAction SilentlyContinue

        Add-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -Value @{name=$Name; value=$Value} `
            -ErrorAction SilentlyContinue
    } catch {}
}

# Remove X-Powered-By
try {
    Remove-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpProtocol/customHeaders" `
        -Name "." `
        -AtElement @{name="X-Powered-By"} `
        -ErrorAction SilentlyContinue
} catch {}

Set-IISHeader -Name "X-Content-Type-Options" -Value "nosniff"
Set-IISHeader -Name "X-Frame-Options" -Value "SAMEORIGIN"
Set-IISHeader -Name "Referrer-Policy" -Value "no-referrer"

# -----------------------------
# ASP.NET safer defaults
# -----------------------------
Write-Host "Applying ASP.NET safer defaults..." -ForegroundColor Cyan

try {
    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT" `
        -Filter "system.web/compilation" `
        -Name "debug" `
        -Value $false

    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT" `
        -Filter "system.web/trace" `
        -Name "enabled" `
        -Value $false

    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT" `
        -Filter "system.web/customErrors" `
        -Name "mode" `
        -Value "On"
} catch {}

# -----------------------------
# App pool identity defaults
# -----------------------------
Write-Host "Setting app pool identity defaults..." -ForegroundColor Cyan

try {
    Set-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.applicationHost/applicationPools/applicationPoolDefaults/processModel" `
        -Name "identityType" `
        -Value "ApplicationPoolIdentity"

    foreach ($pool in Get-ChildItem IIS:\AppPools) {
        Set-ItemProperty "IIS:\AppPools\$($pool.Name)" -Name processModel.identityType -Value "ApplicationPoolIdentity" -ErrorAction SilentlyContinue
    }
} catch {}

# -----------------------------
# Final backup/check
# -----------------------------
Write-Host "Creating post-hardening IIS backup..." -ForegroundColor Cyan
& $appcmd add backup "PostSafeIISHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"

Write-Host "`nDone. Now test every website in a browser." -ForegroundColor Green
Write-Host "If a site gives 404.7, it likely needs another allowed file extension." -ForegroundColor Yellow
