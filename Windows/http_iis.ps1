#Requires -RunAsAdministrator

<#
=============================================================
 IIS HTTP HARDENING
 Compatible with IIS 7 / 7.5 / 8 / 8.5 / 10
=============================================================

- Detects IIS version
- Creates IIS configuration backups
- Hardens HTTP/HTTPS websites
- Does NOT configure IIS FTP sites
- Removes IIS FTP Server role/feature when enabled below
- Skips unsupported settings
- Removes WebDAV
- Disables directory browsing
- Uses Custom IIS error pages
- Sets IIS log rollover to Hourly
- Blocks unlisted file-name extensions
- Forces Anonymous Authentication to use IUSR
- Requires SSL on ASP.NET cookies
- Disables ASP.NET session-state compression
- Blocks double-encoded URLs
- Blocks HTTP TRACE
- Enables full HTTP logging
- Configures security headers
- Enables ApplicationPoolIdentity
- Enables Rapid-Fail Protection
- Limits concurrent requests per client to 10 when supported
- Audits/removes dangerous permissions from:
      C:\inetpub
      C:\inetpub\wwwroot
      C:\Windows\System32\inetsrv
- Audits unexpected IIS modules
- Does not blindly delete application-specific modules

IMPORTANT:
Always check the competition README before changing
application-specific authentication, modules, or permissions.
#>

$ErrorActionPreference = "Continue"


# ============================================================
# OPTIONS
# ============================================================

# Common public website configuration.
$EnableAnonymousAuthentication = $true

# Set TRUE only when Windows Authentication is required.
$EnableWindowsAuthentication = $false

# Only used when Windows Authentication is enabled.
$RequireExtendedProtection = $true

# Require SSL only on sites that already have HTTPS bindings.
$RequireSSLWhenHTTPSExists = $true

# FALSE is safer.
# Change only if README explicitly says to remove extra modules.
$RemoveUnexpectedModules = $false

# FALSE is safer.
# Removing all extension rules can break legitimate web apps.
$ClearFileExtensionRules = $false

# Screenshot/scoring requirement:
# Block file-name extensions unless explicitly allowed.
# WARNING: this can break an application that depends on extensions
# not already present in Request Filtering's allowed list.
$BlockUnlistedFileExtensions = $true

# Screenshot/scoring requirement:
# Remove IIS FTP Server. Set FALSE if the competition README
# explicitly requires FTP to be hosted by IIS.
$RemoveIISFTPServer = $true


# ============================================================
# OUTPUT FUNCTIONS
# ============================================================

function Section {

    param(
        [Parameter(Mandatory=$true)]
        [string]$Text
    )

    Write-Host ""
    Write-Host "==================================================" `
        -ForegroundColor Cyan

    Write-Host $Text `
        -ForegroundColor Cyan

    Write-Host "==================================================" `
        -ForegroundColor Cyan
}


function OK {

    param([string]$Text)

    Write-Host "[OK]   $Text" `
        -ForegroundColor Green
}


function WARN {

    param([string]$Text)

    Write-Host "[WARN] $Text" `
        -ForegroundColor Yellow
}


function SKIP {

    param([string]$Text)

    Write-Host "[SKIP] $Text" `
        -ForegroundColor DarkYellow
}


# ============================================================
# DETECT IIS
# ============================================================

Section "Detecting IIS"

$IISReg = "HKLM:\SOFTWARE\Microsoft\InetStp"

if (-not (Test-Path $IISReg)) {

    Write-Host "IIS is not installed." `
        -ForegroundColor Red

    exit 1
}


$IIS = Get-ItemProperty $IISReg

$Version = "$($IIS.MajorVersion).$($IIS.MinorVersion)"

OK "IIS version: $Version"


if ([int]$IIS.MajorVersion -lt 7) {

    Write-Host `
        "IIS versions below IIS 7 are not supported." `
        -ForegroundColor Red

    exit 1
}


# ============================================================
# LOAD IIS POWERSHELL MODULE
# ============================================================

Section "Loading IIS PowerShell"

try {

    Import-Module WebAdministration `
        -ErrorAction Stop

    OK "WebAdministration loaded"

}
catch {

    Write-Host `
        "WebAdministration unavailable." `
        -ForegroundColor Red

    Write-Host `
        "Install IIS Management Scripts and Tools."

    exit 1
}


$appcmd = "$env:SystemRoot\System32\inetsrv\appcmd.exe"


if (-not (Test-Path $appcmd)) {

    Write-Host `
        "appcmd.exe could not be found." `
        -ForegroundColor Red

    exit 1
}


# ============================================================
# HELPER FUNCTIONS
# ============================================================

function Test-IISSection {

    param(

        [Parameter(Mandatory=$true)]
        [string]$Filter,

        [string]$PSPath = "MACHINE/WEBROOT/APPHOST"
    )


    try {

        Get-WebConfiguration `
            -PSPath $PSPath `
            -Filter $Filter `
            -ErrorAction Stop |
            Out-Null

        return $true

    }
    catch {

        return $false
    }
}


function Set-IISSafe {

    param(

        [Parameter(Mandatory=$true)]
        [string]$Filter,

        [Parameter(Mandatory=$true)]
        [string]$Name,

        [Parameter(Mandatory=$true)]
        $Value,

        [string]$Location,

        [string]$PSPath = "MACHINE/WEBROOT/APPHOST"
    )


    if (-not (
        Test-IISSection `
            -Filter $Filter `
            -PSPath $PSPath
    )) {

        SKIP "$Filter unavailable"

        return
    }


    try {

        if ($Location) {

            Set-WebConfigurationProperty `
                -PSPath $PSPath `
                -Location $Location `
                -Filter $Filter `
                -Name $Name `
                -Value $Value `
                -ErrorAction Stop

        }
        else {

            Set-WebConfigurationProperty `
                -PSPath $PSPath `
                -Filter $Filter `
                -Name $Name `
                -Value $Value `
                -ErrorAction Stop
        }


        OK "$Filter -> $Name = $Value"

    }
    catch {

        SKIP "$Filter/$Name -> $($_.Exception.Message)"
    }
}


# ============================================================
# BACKUP
# ============================================================

Section "Creating IIS Backup"

$Backup = `
    "PreHTTPHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"


try {

    & $appcmd add backup $Backup |
        Out-Host

    OK "Backup created: $Backup"

}
catch {

    WARN "Could not create IIS backup"
}


# ============================================================
# DETECT HTTP SITES
# ============================================================

Section "Detecting HTTP Sites"

$Sites = @(
    Get-Website `
        -ErrorAction SilentlyContinue
)


if ($Sites.Count -gt 0) {

    $Sites |
        Select-Object `
            Name,
            State,
            PhysicalPath,
            Bindings |
        Format-Table -AutoSize

}
else {

    WARN "No IIS websites detected"
}


# ============================================================
# DIRECTORY BROWSING
# ============================================================

Section "Directory Browsing"

Set-IISSafe `
    -Filter "system.webServer/directoryBrowse" `
    -Name "enabled" `
    -Value $false


foreach ($Site in $Sites) {

    Set-IISSafe `
        -Filter "system.webServer/directoryBrowse" `
        -Name "enabled" `
        -Value $false `
        -Location $Site.Name
}


# ============================================================
# ERROR PAGES
#
# Exact setting:
#
# IIS Manager
# -> Error Pages
# -> Edit Feature Settings
# -> Custom Error Pages
#
# ============================================================

Section "Error Pages"

Set-IISSafe `
    -Filter "system.webServer/httpErrors" `
    -Name "errorMode" `
    -Value "Custom"


Set-IISSafe `
    -Filter "system.webServer/httpErrors" `
    -Name "existingResponse" `
    -Value "Replace"


foreach ($Site in $Sites) {

    Set-IISSafe `
        -Filter "system.webServer/httpErrors" `
        -Name "errorMode" `
        -Value "Custom" `
        -Location $Site.Name


    Set-IISSafe `
        -Filter "system.webServer/httpErrors" `
        -Name "existingResponse" `
        -Value "Replace" `
        -Location $Site.Name
}


# ============================================================
# ASP.NET SETTINGS
# ============================================================

Section "ASP.NET Security"


# Disable debugging.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/compilation" `
    -Name "debug" `
    -Value $false


# Disable ASP.NET tracing.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/trace" `
    -Name "enabled" `
    -Value $false


# Hide detailed ASP.NET errors remotely.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/customErrors" `
    -Name "mode" `
    -Value "RemoteOnly"


# Session timeout = 5 minutes.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/sessionState" `
    -Name "timeout" `
    -Value "00:05:00"


# Use cookies for Forms Authentication.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/authentication/forms" `
    -Name "cookieless" `
    -Value "UseCookies"


# Protect Forms Authentication ticket.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/authentication/forms" `
    -Name "protection" `
    -Value "All"


# Require SSL for Forms Authentication cookies.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/authentication/forms" `
    -Name "requireSSL" `
    -Value $true


# Do not use SHA1.
# SHA512 is stronger.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/authentication/forms/credentials" `
    -Name "passwordFormat" `
    -Value "SHA512"


# HTTP-only cookies.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/httpCookies" `
    -Name "httpOnlyCookies" `
    -Value $true


# Require SSL for ASP.NET cookies.
# Screenshot/scoring requirement: requiresSSL="true".

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/httpCookies" `
    -Name "requireSSL" `
    -Value $true


# Disable ASP.NET session-state compression.
# Screenshot/scoring requirement: compressionEnabled="false".

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/sessionState" `
    -Name "compressionEnabled" `
    -Value $false


# ASP.NET Retail Mode.

Set-IISSafe `
    -PSPath "MACHINE/WEBROOT" `
    -Filter "system.web/deployment" `
    -Name "retail" `
    -Value $true


# ============================================================
# APPLICATION POOLS
# ============================================================

Section "Application Pools"

$Pools = @(
    Get-ChildItem IIS:\AppPools `
        -ErrorAction SilentlyContinue
)


foreach ($Pool in $Pools) {

    try {

        Set-ItemProperty `
            "IIS:\AppPools\$($Pool.Name)" `
            -Name processModel.identityType `
            -Value ApplicationPoolIdentity `
            -ErrorAction Stop


        OK "$($Pool.Name): ApplicationPoolIdentity"

    }
    catch {

        WARN "Could not change identity for $($Pool.Name)"
    }


    try {

        Set-ItemProperty `
            "IIS:\AppPools\$($Pool.Name)" `
            -Name failure.rapidFailProtection `
            -Value $true `
            -ErrorAction Stop


        OK "$($Pool.Name): Rapid-Fail Protection enabled"

    }
    catch {

        SKIP `
            "$($Pool.Name): Rapid-Fail Protection unavailable"
    }
}


# ============================================================
# REMOVE WEBDAV
# ============================================================

Section "Removing WebDAV"


# Remove IIS WebDAV module.

try {

    & $appcmd set config `
        /section:system.webServer/modules `
        /-"[name='WebDAVModule']" `
        /commit:apphost `
        2>$null |
        Out-Null


    OK "WebDAVModule removed if present"

}
catch {}


# Remove WebDAV handler.

try {

    & $appcmd set config `
        /section:system.webServer/handlers `
        /-"[name='WebDAV']" `
        /commit:apphost `
        2>$null |
        Out-Null


    OK "WebDAV handler removed if present"

}
catch {}


# Remove Windows Server WebDAV feature.

if (
    Get-Command `
        Get-WindowsFeature `
        -ErrorAction SilentlyContinue
) {

    try {

        $Feature = Get-WindowsFeature `
            Web-DAV-Publishing `
            -ErrorAction SilentlyContinue


        if (
            $Feature -and
            $Feature.Installed
        ) {

            Uninstall-WindowsFeature `
                Web-DAV-Publishing `
                -ErrorAction SilentlyContinue |
                Out-Null


            OK "WebDAV Publishing feature removed"

        }
        else {

            OK "WebDAV Publishing feature is not installed"
        }

    }
    catch {

        WARN "Could not check/remove WebDAV feature"
    }
}


# ============================================================
# REMOVE IIS FTP SERVER
#
# Screenshot/scoring requirement:
# FTP over IIS is uninstalled.
#
# This does NOT touch third-party FTP servers.
# ============================================================

Section "Removing IIS FTP Server"

if ($RemoveIISFTPServer) {

    $FTPFeatureHandled = $false


    # Windows Server feature path.

    if (
        Get-Command `
            Get-WindowsFeature `
            -ErrorAction SilentlyContinue
    ) {

        try {

            $FTPFeature = Get-WindowsFeature `
                Web-Ftp-Server `
                -ErrorAction SilentlyContinue


            if (
                $FTPFeature -and
                $FTPFeature.Installed
            ) {

                Uninstall-WindowsFeature `
                    Web-Ftp-Server `
                    -ErrorAction Stop |
                    Out-Null


                OK "IIS FTP Server role service removed"
            }
            else {

                OK "IIS FTP Server role service is not installed"
            }


            $FTPFeatureHandled = $true

        }
        catch {

            WARN "Could not check/remove the IIS FTP Server role service"
        }
    }


    # Windows client / optional-feature path.

    if (
        -not $FTPFeatureHandled -and
        (
            Get-Command `
                Get-WindowsOptionalFeature `
                -ErrorAction SilentlyContinue
        )
    ) {

        $FTPOptionalFeatures = @(

            "IIS-FTPServer",
            "IIS-FTPSvc",
            "IIS-FTPExtensibility"
        )


        foreach ($FeatureName in $FTPOptionalFeatures) {

            try {

                $Feature = Get-WindowsOptionalFeature `
                    -Online `
                    -FeatureName $FeatureName `
                    -ErrorAction SilentlyContinue


                if (
                    $Feature -and
                    $Feature.State -eq "Enabled"
                ) {

                    Disable-WindowsOptionalFeature `
                        -Online `
                        -FeatureName $FeatureName `
                        -NoRestart `
                        -ErrorAction Stop |
                        Out-Null


                    OK "$FeatureName disabled"
                }
            }
            catch {

                SKIP "$FeatureName unavailable or could not be disabled"
            }
        }
    }

}
else {

    SKIP "IIS FTP Server removal disabled by option"
}


# ============================================================
# HTTP LOGGING
# ============================================================

Section "HTTP Logging"


# Enable IIS logging.

Set-IISSafe `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "enabled" `
    -Value $true


Set-IISSafe `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "logFormat" `
    -Value "W3C"


# Roll IIS log files every hour.
# Screenshot/scoring requirement: Log File Rollover -> Hourly.

Set-IISSafe `
    -Filter "system.applicationHost/sites/siteDefaults/logFile" `
    -Name "period" `
    -Value "Hourly"


foreach ($Site in $Sites) {

    try {

        Set-ItemProperty `
            "IIS:\Sites\$($Site.Name)" `
            -Name logFile.period `
            -Value "Hourly" `
            -ErrorAction Stop


        OK "$($Site.Name): log rollover = Hourly"

    }
    catch {

        SKIP "$($Site.Name): hourly log rollover unavailable"
    }
}


# Log requests.

Set-IISSafe `
    -Filter "system.webServer/httpLogging" `
    -Name "dontLog" `
    -Value $false


# Log everything.

Set-IISSafe `
    -Filter "system.webServer/httpLogging" `
    -Name "selectiveLogging" `
    -Value "LogAll"


foreach ($Site in $Sites) {

    Set-IISSafe `
        -Filter "system.webServer/httpLogging" `
        -Name "dontLog" `
        -Value $false `
        -Location $Site.Name


    Set-IISSafe `
        -Filter "system.webServer/httpLogging" `
        -Name "selectiveLogging" `
        -Value "LogAll" `
        -Location $Site.Name
}


# ============================================================
# AUTHENTICATION
# ============================================================

Section "HTTP Authentication"

foreach ($Site in $Sites) {

    Set-IISSafe `
        -Filter "system.webServer/security/authentication/anonymousAuthentication" `
        -Name "enabled" `
        -Value $EnableAnonymousAuthentication `
        -Location $Site.Name


    if ($EnableAnonymousAuthentication) {

        # Use the built-in low-privilege IIS anonymous identity,
        # not a named/privileged local account.

        Set-IISSafe `
            -Filter "system.webServer/security/authentication/anonymousAuthentication" `
            -Name "userName" `
            -Value "IUSR" `
            -Location $Site.Name
    }


    Set-IISSafe `
        -Filter "system.webServer/security/authentication/windowsAuthentication" `
        -Name "enabled" `
        -Value $EnableWindowsAuthentication `
        -Location $Site.Name


    # Extended Protection only applies to Windows Authentication.

    if (
        $EnableWindowsAuthentication -and
        $RequireExtendedProtection
    ) {

        try {

            Set-WebConfigurationProperty `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Location $Site.Name `
                -Filter "system.webServer/security/authentication/windowsAuthentication" `
                -Name "extendedProtection.tokenChecking" `
                -Value "Require" `
                -ErrorAction Stop


            OK `
                "$($Site.Name): Extended Protection required"

        }
        catch {

            SKIP `
                "$($Site.Name): Extended Protection unavailable"
        }
    }
}


# ============================================================
# REQUEST FILTERING
# ============================================================

Section "Request Filtering"


# Reject double-encoded URLs.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering" `
    -Name "allowDoubleEscaping" `
    -Value $false


# Reject high-bit URL characters.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering" `
    -Name "allowHighBitCharacters" `
    -Value $false


# Maximum request size.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxAllowedContentLength" `
    -Value 30000000


# Maximum URL length.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxUrl" `
    -Value 4096


# Maximum query-string length.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering/requestLimits" `
    -Name "maxQueryString" `
    -Value 2048


# Remove Server header where supported.

Set-IISSafe `
    -Filter "system.webServer/security/requestFiltering" `
    -Name "removeServerHeader" `
    -Value $true


# Block unlisted file-name extensions.
# IIS Manager:
# Request Filtering -> Edit Feature Settings ->
# uncheck "Allow unlisted file name extensions".

if ($BlockUnlistedFileExtensions) {

    Set-IISSafe `
        -Filter "system.webServer/security/requestFiltering/fileExtensions" `
        -Name "allowUnlisted" `
        -Value $false


    foreach ($Site in $Sites) {

        Set-IISSafe `
            -Filter "system.webServer/security/requestFiltering/fileExtensions" `
            -Name "allowUnlisted" `
            -Value $false `
            -Location $Site.Name
    }

}
else {

    SKIP "Blocking of unlisted file-name extensions disabled by option"
}


# ============================================================
# OPTIONAL REQUEST FILTERING EXTENSION CLEANUP
# ============================================================

Section "Request Filtering Extension Rules"

if ($ClearFileExtensionRules) {

    try {

        Clear-WebConfiguration `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/security/requestFiltering/fileExtensions" `
            -ErrorAction Stop


        OK "Request Filtering extension rules cleared"

    }
    catch {

        WARN "Could not clear Request Filtering extensions"
    }

}
else {

    SKIP `
        "Extension rules preserved to avoid breaking applications"
}


# ============================================================
# DISABLE HTTP TRACE
# ============================================================

Section "Disable TRACE"

try {

    # Remove existing TRACE entry first.

    & $appcmd set config `
        /section:system.webServer/security/requestFiltering `
        /-"verbs.[verb='TRACE']" `
        /commit:apphost `
        2>$null |
        Out-Null


    # Add explicit deny rule.

    & $appcmd set config `
        /section:system.webServer/security/requestFiltering `
        /+"verbs.[verb='TRACE',allowed='False']" `
        /commit:apphost `
        2>$null |
        Out-Null


    OK "HTTP TRACE blocked"

}
catch {

    WARN "Could not configure HTTP TRACE"
}


# ============================================================
# CGI / ISAPI / HANDLER SECURITY
# ============================================================

Section "Handlers / CGI / ISAPI"


Set-IISSafe `
    -Filter "system.webServer/handlers" `
    -Name "accessPolicy" `
    -Value "Read,Script"


Set-IISSafe `
    -Filter "system.webServer/security/isapiCgiRestriction" `
    -Name "notListedIsapisAllowed" `
    -Value $false


Set-IISSafe `
    -Filter "system.webServer/security/isapiCgiRestriction" `
    -Name "notListedCgisAllowed" `
    -Value $false


# ============================================================
# LIMIT CONCURRENT REQUESTS PER CLIENT
#
# Scoring requirement:
#
# IIS limits simultaneous requests per client to 10.
#
# Uses Dynamic IP Restrictions when installed.
# ============================================================

Section "Limit Concurrent Requests Per Client"

$DynamicIPFilter = `
    "system.webServer/security/dynamicIpSecurity/denyByConcurrentRequests"


if (Test-IISSection $DynamicIPFilter) {

    Set-IISSafe `
        -Filter $DynamicIPFilter `
        -Name "enabled" `
        -Value $true


    Set-IISSafe `
        -Filter $DynamicIPFilter `
        -Name "maxConcurrentRequests" `
        -Value 10


    foreach ($Site in $Sites) {

        Set-IISSafe `
            -Filter $DynamicIPFilter `
            -Name "enabled" `
            -Value $true `
            -Location $Site.Name


        Set-IISSafe `
            -Filter $DynamicIPFilter `
            -Name "maxConcurrentRequests" `
            -Value 10 `
            -Location $Site.Name
    }


    OK "Concurrent requests per client limited to 10"

}
else {

    SKIP `
        "Dynamic IP Restrictions feature is not installed"

    Write-Host `
        "Install IIS Dynamic IP Restrictions if the scoring item requires this setting." `
        -ForegroundColor Yellow
}


# ============================================================
# SECURITY HEADERS
# ============================================================

Section "Security Headers"


function Set-Header {

    param(

        [Parameter(Mandatory=$true)]
        [string]$Name,

        [Parameter(Mandatory=$true)]
        [string]$Value
    )


    # Remove existing duplicate.

    try {

        Remove-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -AtElement @{name=$Name} `
            -ErrorAction SilentlyContinue

    }
    catch {}


    # Add replacement.

    try {

        Add-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Filter "system.webServer/httpProtocol/customHeaders" `
            -Name "." `
            -Value @{
                name  = $Name
                value = $Value
            } `
            -ErrorAction Stop


        OK "$Name = $Value"

    }
    catch {

        WARN "Could not set $Name"
    }
}


# Remove X-Powered-By.

try {

    Remove-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpProtocol/customHeaders" `
        -Name "." `
        -AtElement @{name="X-Powered-By"} `
        -ErrorAction SilentlyContinue

}
catch {}


# Prevent MIME sniffing.

Set-Header `
    "X-Content-Type-Options" `
    "nosniff"


# Prevent clickjacking.

Set-Header `
    "X-Frame-Options" `
    "DENY"


# Kept for compatibility with competition scoring.
# Modern browsers largely ignore this header.

Set-Header `
    "X-XSS-Protection" `
    "1; mode=block"


Set-Header `
    "Referrer-Policy" `
    "no-referrer"


# ============================================================
# HSTS
#
# Only add HSTS if at least one HTTPS site exists.
# HSTS should not be used on an HTTP-only server.
# ============================================================

Section "HSTS"

$AnyHTTPS = $false

foreach ($Site in $Sites) {

    $HasHTTPS = @(
        $Site.Bindings.Collection |
        Where-Object {
            $_.protocol -eq "https"
        }
    ).Count -gt 0


    if ($HasHTTPS) {

        $AnyHTTPS = $true
    }
}


if ($AnyHTTPS) {

    Set-Header `
        "Strict-Transport-Security" `
        "max-age=480;includeSubDomains; preload"

}
else {

    SKIP `
        "No HTTPS bindings detected; HSTS was not added"
}


# ============================================================
# SELF-SIGNED CERTIFICATE
#
# Creates the checklist certificate if it does not already exist.
# This does NOT automatically replace existing HTTPS bindings.
# ============================================================

Section "Self-Signed Certificate"

try {

    $ExistingCert = @(
        Get-ChildItem Cert:\LocalMachine\WebHosting `
            -ErrorAction SilentlyContinue |
        Where-Object {
            $_.FriendlyName -eq "localhostssl"
        }
    ) | Select-Object -First 1


    if ($ExistingCert) {

        OK "localhostssl certificate already exists in Web Hosting store"
    }
    else {

        $NewCert = New-SelfSignedCertificate `
            -DnsName "localhost" `
            -CertStoreLocation "Cert:\LocalMachine\WebHosting" `
            -FriendlyName "localhostssl" `
            -ErrorAction Stop


        OK "Created localhostssl certificate in Web Hosting store"
    }
}
catch {

    WARN "Could not create localhostssl certificate: $($_.Exception.Message)"
}


# ============================================================
# HTTPS / SSL
# ============================================================

Section "HTTPS / SSL"

foreach ($Site in $Sites) {

    $HasHTTPS = @(
        $Site.Bindings.Collection |
        Where-Object {
            $_.protocol -eq "https"
        }
    ).Count -gt 0


    if (
        $HasHTTPS -and
        $RequireSSLWhenHTTPSExists
    ) {

        Set-IISSafe `
            -Filter "system.webServer/security/access" `
            -Name "sslFlags" `
            -Value "Ssl" `
            -Location $Site.Name


        OK "$($Site.Name): SSL required"

    }
    else {

        SKIP `
            "$($Site.Name): no HTTPS binding; SSL not forced"
    }
}


# ============================================================
# MODULE AUDIT
# ============================================================

Section "Module Audit"

$AllowedModules = @(

    "AnonymousAuthenticationModule",
    "CustomErrorModule",
    "DefaultDocumentModule",
    "DirectoryListingModule",
    "FileCacheModule",
    "HttpLoggingModule",
    "HttpCacheModule",
    "ProtocolSupportModule",
    "RequestFilteringModule",
    "StaticFileModule",
    "StaticCompressionModule",
    "TokenCacheModule",
    "UriCacheModule"
)


try {

    $Modules = Get-WebConfiguration `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/globalModules/add" `
        -ErrorAction Stop


    foreach ($Module in $Modules) {

        $Name = [string]$Module.name


        if (
            $Name -and
            $AllowedModules -notcontains $Name
        ) {

            WARN "Additional IIS module: $Name"


            if ($RemoveUnexpectedModules) {

                try {

                    & $appcmd set config `
                        /section:system.webServer/modules `
                        /-"[name='$Name']" `
                        /commit:apphost `
                        2>$null |
                        Out-Null


                    OK "Removed $Name"

                }
                catch {

                    WARN "Could not remove $Name"
                }
            }
        }
    }

}
catch {

    SKIP "Could not enumerate IIS modules"
}


# ============================================================
# WEB ROOT PERMISSIONS
# ============================================================

Section "Web Root Permissions"

$WebRootPaths = @(

    "C:\inetpub",
    "C:\inetpub\wwwroot"
)


foreach ($Path in $WebRootPaths) {

    if (-not (Test-Path $Path)) {

        SKIP "$Path does not exist"

        continue
    }


    try {

        # Remove explicit Everyone grants.
        # Do NOT recursively flatten all permissions.

        icacls "$Path" `
            /remove:g Everyone `
            2>$null |
            Out-Null


        # Enable normal inheritance.

        icacls "$Path" `
            /inheritance:e `
            2>$null |
            Out-Null


        OK "Removed explicit Everyone grants from $Path"

    }
    catch {

        WARN "Could not modify permissions on $Path"
    }


    Write-Host ""
    Write-Host "Current ACL for ${Path}:" `
        -ForegroundColor Cyan


    icacls "$Path"
}


# ============================================================
# INETPUB ACL VERIFICATION
#
# The screenshot says inetpub must have the "correct permissions"
# but does not provide the exact FQ3 ACL. Therefore this script
# removes the obvious Everyone grant above and audits for broad
# Write/Modify permissions without inventing an application-specific ACL.
# ============================================================

Section "Verifying Inetpub ACLs"

foreach ($Path in $WebRootPaths) {

    if (-not (Test-Path $Path)) {

        continue
    }


    try {

        $ACL = Get-Acl `
            -LiteralPath $Path


        $BroadWritable = @(
            $ACL.Access |
            Where-Object {

                $_.AccessControlType -eq "Allow" -and

                (
                    $_.IdentityReference.Value -eq "Everyone" -or
                    $_.IdentityReference.Value -eq "BUILTIN\Users" -or
                    $_.IdentityReference.Value -eq `
                        "NT AUTHORITY\Authenticated Users"
                ) -and

                (
                    $_.FileSystemRights.ToString() -match `
                        "FullControl|Modify|Write|ChangePermissions|TakeOwnership"
                )
            }
        )


        if ($BroadWritable.Count -eq 0) {

            OK "$Path has no obvious broad Write/Modify ACL"
        }
        else {

            WARN "$Path still has broad writable permissions:"

            $BroadWritable |
                Format-Table `
                    IdentityReference,
                    FileSystemRights,
                    IsInherited `
                    -AutoSize
        }

    }
    catch {

        WARN "Could not verify ACL for $Path"
    }
}


# ============================================================
# IIS SYSTEM DIRECTORY PERMISSIONS
#
# Requirement:
#
# C:\Windows\System32\inetsrv must not be world writable.
#
# Removes explicit grants for broad low-privileged groups.
# It DOES NOT use /reset recursively because that could destroy
# legitimate Windows/TrustedInstaller ACLs.
# ============================================================

Section "IIS System Directory Permissions"

$InetSrvPath = `
    "$env:SystemRoot\System32\inetsrv"


if (Test-Path $InetSrvPath) {

    Write-Host ""
    Write-Host "Permissions BEFORE:" `
        -ForegroundColor Cyan

    icacls "$InetSrvPath"


    $RiskyPrincipals = @(

        "Everyone",
        "BUILTIN\Users",
        "NT AUTHORITY\Authenticated Users"
    )


    foreach ($Principal in $RiskyPrincipals) {

        try {

            icacls "$InetSrvPath" `
                /remove:g "$Principal" `
                2>$null |
                Out-Null


            OK `
                "Removed explicit grant for $Principal if present"

        }
        catch {

            WARN `
                "Could not process $Principal on $InetSrvPath"
        }
    }


    Write-Host ""
    Write-Host "Permissions AFTER:" `
        -ForegroundColor Cyan

    icacls "$InetSrvPath"


    OK `
        "Checked IIS system directory for broad writable permissions"

}
else {

    SKIP "$InetSrvPath does not exist"
}


# ============================================================
# IIS SYSTEM DIRECTORY ACL VERIFICATION
# ============================================================

Section "Verifying IIS System Directory ACL"

if (Test-Path $InetSrvPath) {

    try {

        $ACL = Get-Acl `
            -LiteralPath $InetSrvPath


        $Dangerous = @(
            $ACL.Access |
            Where-Object {

                $_.AccessControlType -eq "Allow" -and

                (
                    $_.IdentityReference.Value -eq "Everyone" -or
                    $_.IdentityReference.Value -eq "BUILTIN\Users" -or
                    $_.IdentityReference.Value -eq `
                        "NT AUTHORITY\Authenticated Users"
                ) -and

                (
                    $_.FileSystemRights.ToString() -match `
                        "FullControl|Modify|Write|ChangePermissions|TakeOwnership"
                )
            }
        )


        if ($Dangerous.Count -eq 0) {

            OK `
                "No obvious broad writable ACL remains on inetsrv"

        }
        else {

            WARN `
                "Potentially dangerous IIS system-directory ACLs remain:"


            $Dangerous |
                Format-Table `
                    IdentityReference,
                    FileSystemRights,
                    IsInherited `
                    -AutoSize
        }

    }
    catch {

        WARN "Could not verify inetsrv ACL"
    }
}


# ============================================================
# VERIFICATION
# ============================================================

Section "Final Verification"


Write-Host ""
Write-Host "IIS Version:" `
    -ForegroundColor Cyan

Write-Host $Version


# ------------------------------------------------------------
# Directory Browsing
# ------------------------------------------------------------

Write-Host ""
Write-Host "Directory Browsing:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/directoryBrowse" `
        -Name "enabled" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Error Pages
# ------------------------------------------------------------

Write-Host ""
Write-Host "Error Mode:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpErrors" `
        -Name "errorMode" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Logging
# ------------------------------------------------------------

Write-Host ""
Write-Host "HTTP Logging:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpLogging" `
        -Name "dontLog" |
        Select-Object Value


    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpLogging" `
        -Name "selectiveLogging" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Request Filtering
# ------------------------------------------------------------

Write-Host ""
Write-Host "Double Escaping:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/security/requestFiltering" `
        -Name "allowDoubleEscaping" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Concurrent Requests
# ------------------------------------------------------------

Write-Host ""
Write-Host "Concurrent Request Protection:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter $DynamicIPFilter `
        -Name "enabled" |
        Select-Object Value


    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter $DynamicIPFilter `
        -Name "maxConcurrentRequests" |
        Select-Object Value

}
catch {

    Write-Host `
        "Dynamic IP Restrictions unavailable." `
        -ForegroundColor Yellow
}


# ------------------------------------------------------------
# Hourly Logging
# ------------------------------------------------------------

Write-Host ""
Write-Host "Log Rollover:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.applicationHost/sites/siteDefaults/logFile" `
        -Name "period" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Anonymous Authentication Identity
# ------------------------------------------------------------

Write-Host ""
Write-Host "Anonymous Authentication Identities:" `
    -ForegroundColor Cyan

foreach ($Site in $Sites) {

    try {

        $AnonEnabled = (
            Get-WebConfigurationProperty `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Location $Site.Name `
                -Filter "system.webServer/security/authentication/anonymousAuthentication" `
                -Name "enabled"
        ).Value


        $AnonUser = (
            Get-WebConfigurationProperty `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Location $Site.Name `
                -Filter "system.webServer/security/authentication/anonymousAuthentication" `
                -Name "userName"
        ).Value


        [PSCustomObject]@{
            Site     = $Site.Name
            Enabled  = $AnonEnabled
            UserName = $AnonUser
        }

    }
    catch {}
}


# ------------------------------------------------------------
# Request Filtering File Extensions
# ------------------------------------------------------------

Write-Host ""
Write-Host "Allow Unlisted File Extensions:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/security/requestFiltering/fileExtensions" `
        -Name "allowUnlisted" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# ASP.NET Cookie / Session Security
# ------------------------------------------------------------

Write-Host ""
Write-Host "ASP.NET Cookie / Session Security:" `
    -ForegroundColor Cyan

try {

    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT" `
        -Filter "system.web/httpCookies" `
        -Name "requireSSL" |
        Select-Object Value


    Get-WebConfigurationProperty `
        -PSPath "MACHINE/WEBROOT" `
        -Filter "system.web/sessionState" `
        -Name "compressionEnabled" |
        Select-Object Value

}
catch {}


# ------------------------------------------------------------
# Headers
# ------------------------------------------------------------

Write-Host ""
Write-Host "HTTP Security Headers:" `
    -ForegroundColor Cyan

try {

    Get-WebConfiguration `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.webServer/httpProtocol/customHeaders/add" |
        Select-Object `
            name,
            value

}
catch {}


# ------------------------------------------------------------
# Application Pools
# ------------------------------------------------------------

Write-Host ""
Write-Host "Application Pools:" `
    -ForegroundColor Cyan

Get-ChildItem IIS:\AppPools `
    -ErrorAction SilentlyContinue |
    Select-Object `
        Name,
        State


# ------------------------------------------------------------
# Websites
# ------------------------------------------------------------

Write-Host ""
Write-Host "Websites:" `
    -ForegroundColor Cyan

Get-Website `
    -ErrorAction SilentlyContinue |
    Select-Object `
        Name,
        State,
        PhysicalPath,
        Bindings


# ============================================================
# POST-HARDENING BACKUP
# ============================================================

Section "Post-Hardening Backup"

$PostBackup = `
    "PostHTTPHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"


try {

    & $appcmd add backup $PostBackup |
        Out-Host


    OK "Created $PostBackup"

}
catch {

    WARN "Could not create post-hardening backup"
}


# ============================================================
# DONE
# ============================================================

Write-Host ""
Write-Host "==================================================" `
    -ForegroundColor Green

Write-Host " HTTP IIS HARDENING COMPLETE" `
    -ForegroundColor Green

Write-Host "==================================================" `
    -ForegroundColor Green


Write-Host ""
Write-Host "VERIFY:" `
    -ForegroundColor Yellow

Write-Host "1. WebDAV is removed."
Write-Host "2. IIS FTP Server is removed unless disabled by option."
Write-Host "3. Directory Browsing = False."
Write-Host "4. Error Mode = Custom."
Write-Host "5. IIS log rollover = Hourly."
Write-Host "6. Anonymous Authentication uses IUSR."
Write-Host "7. Request Filtering allowUnlisted = False."
Write-Host "8. Maximum URL length = 4096."
Write-Host "9. ASP.NET httpCookies requireSSL = True."
Write-Host "10. ASP.NET sessionState compressionEnabled = False."
Write-Host "11. ASP.NET deployment retail = True."
Write-Host "12. Application pools use ApplicationPoolIdentity."
Write-Host "13. allowDoubleEscaping = False."
Write-Host "14. X-Frame-Options = DENY."
Write-Host "15. dontLog = False and selectiveLogging = LogAll."
Write-Host "16. Concurrent Requests = 10 if Dynamic IP Restrictions exists."
Write-Host "17. C:\inetpub paths have no obvious broad Write/Modify permissions."
Write-Host "18. C:\Windows\System32\inetsrv has no broad Write/Modify permissions."
Write-Host "19. HSTS = max-age=480;includeSubDomains; preload when HTTPS exists."
Write-Host "20. localhostssl certificate exists in LocalMachine\WebHosting."
Write-Host "21. Test every HTTP/HTTPS website."


Write-Host ""
Write-Host "Pre-hardening backup:  $Backup"
Write-Host "Post-hardening backup: $PostBackup"
