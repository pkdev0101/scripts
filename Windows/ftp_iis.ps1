#Requires -RunAsAdministrator

<#
=============================================================
 IIS FTP / FTPS HARDENING
 Compatible with IIS 7.5+ FTP service / IIS 8 / 8.5 / 10
=============================================================

- Detects IIS FTP
- Detects every FTP site automatically
- Creates IIS backup
- Enables FTP logging
- Enables brute-force protection where supported
- Configures request filtering
- Audits FTP authorization
- Audits FTP root NTFS permissions
- Can require FTPS when a certificate is configured
- Does NOT blindly remove FTP write access
#>

$ErrorActionPreference = "Continue"


# ============================================================
# OPTIONS
# ============================================================

# Disable Anonymous unless README specifically requires it
$EnableFTPAnonymous = $false

# Common IIS FTP authentication
$EnableFTPBasic = $true

# Require FTPS only when the FTP site has a certificate
$RequireFTPSWhenCertificateExists = $true

# Failed attempts before blocking
$MaxFailedLogons = 4

# Blocking duration
$FailureExpiration = "00:30:00"


# ============================================================
# OUTPUT
# ============================================================

function Section {
    param([string]$Text)

    Write-Host "`n==================================================" -ForegroundColor Cyan
    Write-Host $Text -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
}

function OK {
    param([string]$Text)
    Write-Host "[OK] $Text" -ForegroundColor Green
}

function WARN {
    param([string]$Text)
    Write-Host "[WARN] $Text" -ForegroundColor Yellow
}

function SKIP {
    param([string]$Text)
    Write-Host "[SKIP] $Text" -ForegroundColor DarkYellow
}


# ============================================================
# DETECT IIS
# ============================================================

Section "Detecting IIS"

$IISReg = "HKLM:\SOFTWARE\Microsoft\InetStp"

if (-not (Test-Path $IISReg)) {
    Write-Host "IIS not installed." -ForegroundColor Red
    exit 1
}

$IIS = Get-ItemProperty $IISReg

$Version = "$($IIS.MajorVersion).$($IIS.MinorVersion)"

OK "IIS $Version"


# ============================================================
# LOAD MODULE
# ============================================================

try {
    Import-Module WebAdministration -ErrorAction Stop
    OK "WebAdministration loaded"
}
catch {
    Write-Host "WebAdministration unavailable." -ForegroundColor Red
    exit 1
}

$appcmd = "$env:SystemRoot\System32\inetsrv\appcmd.exe"


# ============================================================
# HELPER
# ============================================================

function Test-IISSection {
    param(
        [string]$Filter,
        [string]$Location
    )

    try {

        if ($Location) {
            Get-WebConfiguration `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Location $Location `
                -Filter $Filter `
                -ErrorAction Stop | Out-Null
        }
        else {
            Get-WebConfiguration `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Filter $Filter `
                -ErrorAction Stop | Out-Null
        }

        return $true
    }
    catch {
        return $false
    }
}


function Set-FTPSafe {

    param(
        [string]$Filter,
        [string]$Name,
        $Value,
        [string]$Location
    )

    try {

        if ($Location) {

            Set-WebConfigurationProperty `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Location $Location `
                -Filter $Filter `
                -Name $Name `
                -Value $Value `
                -ErrorAction Stop
        }
        else {

            Set-WebConfigurationProperty `
                -PSPath "MACHINE/WEBROOT/APPHOST" `
                -Filter $Filter `
                -Name $Name `
                -Value $Value `
                -ErrorAction Stop
        }

        OK "$Filter -> $Name = $Value"

    }
    catch {

        SKIP "$Filter/$Name unavailable"
    }
}


# ============================================================
# CHECK FTP INSTALLATION
# ============================================================

Section "Detecting IIS FTP"

if (-not (Test-IISSection "system.ftpServer/security/authentication")) {

    Write-Host "IIS FTP Server does not appear to be installed." `
        -ForegroundColor Red

    exit 1
}


# ============================================================
# BACKUP
# ============================================================

Section "Creating IIS Backup"

$Backup = "PreFTPHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"

try {
    & $appcmd add backup $Backup | Out-Host
    OK "Created $Backup"
}
catch {
    WARN "Could not create IIS backup"
}


# ============================================================
# DISCOVER FTP SITES
# ============================================================

Section "Detecting FTP Sites"

$FTPSites = @(
    Get-ChildItem IIS:\Sites `
        -ErrorAction SilentlyContinue |
    Where-Object {

        $_.Bindings.Collection |
        Where-Object {
            $_.protocol -eq "ftp"
        }
    }
)


if ($FTPSites.Count -eq 0) {

    Write-Host "No IIS FTP sites found." -ForegroundColor Red
    exit 1
}


foreach ($Site in $FTPSites) {

    Write-Host ""
    Write-Host "FTP Site: $($Site.Name)" -ForegroundColor Cyan
    Write-Host "Path:     $($Site.PhysicalPath)"

    $Site.Bindings.Collection |
        Format-Table protocol, bindingInformation -AutoSize
}


# ============================================================
# FAILED LOGON PROTECTION
# ============================================================

Section "FTP Failed Logon Protection"

Set-FTPSafe `
    -Filter "system.ftpServer/security/authentication/denyByFailure" `
    -Name "enabled" `
    -Value $true

Set-FTPSafe `
    -Filter "system.ftpServer/security/authentication/denyByFailure" `
    -Name "maxFailure" `
    -Value $MaxFailedLogons

Set-FTPSafe `
    -Filter "system.ftpServer/security/authentication/denyByFailure" `
    -Name "entryExpiration" `
    -Value $FailureExpiration


# ============================================================
# AUTHENTICATION
# ============================================================

Section "FTP Authentication"

foreach ($FTP in $FTPSites) {

    Set-FTPSafe `
        -Filter "system.ftpServer/security/authentication/anonymousAuthentication" `
        -Name "enabled" `
        -Value $EnableFTPAnonymous `
        -Location $FTP.Name


    Set-FTPSafe `
        -Filter "system.ftpServer/security/authentication/basicAuthentication" `
        -Name "enabled" `
        -Value $EnableFTPBasic `
        -Location $FTP.Name
}


# ============================================================
# FTP LOGGING
# ============================================================

Section "FTP Logging"

foreach ($FTP in $FTPSites) {

    Set-FTPSafe `
        -Filter "system.ftpServer/logFile" `
        -Name "enabled" `
        -Value $true `
        -Location $FTP.Name


    Set-FTPSafe `
        -Filter "system.ftpServer/logFile" `
        -Name "logFormat" `
        -Value "W3C" `
        -Location $FTP.Name
}


# ============================================================
# FTP REQUEST FILTERING
# ============================================================

Section "FTP Request Filtering"

foreach ($FTP in $FTPSites) {

    Set-FTPSafe `
        -Filter "system.ftpServer/security/requestFiltering" `
        -Name "allowHighBitCharacters" `
        -Value $false `
        -Location $FTP.Name


    Set-FTPSafe `
        -Filter "system.ftpServer/security/requestFiltering/requestLimits" `
        -Name "maxUrl" `
        -Value 4096 `
        -Location $FTP.Name
}


# ============================================================
# REVERSE DNS
# ============================================================

Section "FTP IP Security"

foreach ($FTP in $FTPSites) {

    Set-FTPSafe `
        -Filter "system.ftpServer/security/ipSecurity" `
        -Name "enableReverseDns" `
        -Value $false `
        -Location $FTP.Name
}


# ============================================================
# FTP SSL / FTPS
# ============================================================

Section "FTP SSL"

foreach ($FTP in $FTPSites) {

    try {

        $SSL = Get-WebConfiguration `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Location $FTP.Name `
            -Filter "system.ftpServer/security/ssl" `
            -ErrorAction Stop


        $Hash = [string]$SSL.serverCertHash


        if (
            $RequireFTPSWhenCertificateExists -and
            -not [string]::IsNullOrWhiteSpace($Hash)
        ) {

            Set-FTPSafe `
                -Filter "system.ftpServer/security/ssl" `
                -Name "controlChannelPolicy" `
                -Value "SslRequire" `
                -Location $FTP.Name


            Set-FTPSafe `
                -Filter "system.ftpServer/security/ssl" `
                -Name "dataChannelPolicy" `
                -Value "SslRequire" `
                -Location $FTP.Name


            try {
                Set-FTPSafe `
                    -Filter "system.ftpServer/security/ssl" `
                    -Name "ssl128" `
                    -Value $true `
                    -Location $FTP.Name
            }
            catch {}


            OK "$($FTP.Name): FTPS required"

        }
        else {

            WARN "$($FTP.Name): no FTP certificate detected"

            Write-Host `
                "SSL was NOT forced so the FTP site is not accidentally broken." `
                -ForegroundColor Yellow
        }

    }
    catch {

        SKIP "$($FTP.Name): FTP SSL configuration unavailable"
    }
}


# ============================================================
# FTP AUTHORIZATION RULE AUDIT
# ============================================================

Section "FTP Authorization Rules"

foreach ($FTP in $FTPSites) {

    Write-Host ""
    Write-Host "$($FTP.Name):" -ForegroundColor Cyan

    try {

        Get-WebConfiguration `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Location $FTP.Name `
            -Filter "system.ftpServer/security/authorization/add" |
            Select-Object accessType, users, roles, permissions |
            Format-Table -AutoSize
    }
    catch {

        WARN "Could not read authorization rules for $($FTP.Name)"
    }
}


# ============================================================
# FTP ROOT ACL AUDIT
# ============================================================

Section "FTP Root Permissions"

foreach ($FTP in $FTPSites) {

    $Path = [Environment]::ExpandEnvironmentVariables(
        [string]$FTP.PhysicalPath
    )


    Write-Host ""
    Write-Host "$($FTP.Name)" -ForegroundColor Cyan
    Write-Host "Root: $Path"


    if (-not (Test-Path $Path)) {

        WARN "FTP root does not exist"

        continue
    }


    # Remove obvious broad Everyone Full/Modify explicit grants.
    # Does NOT recursively overwrite FTP-user permissions.

    try {

        icacls "$Path" /remove:g Everyone 2>$null | Out-Null

        OK "Removed explicit Everyone grants if present"

    }
    catch {}


    icacls "$Path"


    Write-Host ""
    Write-Host `
        "Review FTP users/groups before removing Write/Modify." `
        -ForegroundColor Yellow
}


# ============================================================
# PASSIVE PORT INFORMATION
# ============================================================

Section "FTP Firewall / Passive Ports"

try {

    $Firewall = Get-WebConfiguration `
        -PSPath "MACHINE/WEBROOT/APPHOST" `
        -Filter "system.ftpServer/firewallSupport"


    Write-Host "Current IIS FTP firewall configuration:"
    $Firewall | Format-List

}
catch {

    SKIP "FTP firewall support configuration unavailable"
}


Write-Host ""
Write-Host `
    "If passive FTP is required, configure a passive port range and matching Windows Firewall rules according to the competition README." `
    -ForegroundColor Yellow


# ============================================================
# VERIFY FTP SERVICE
# ============================================================

Section "FTP Service"

$FTPService = Get-Service FTPSVC `
    -ErrorAction SilentlyContinue


if ($FTPService) {

    Write-Host "Service: $($FTPService.Name)"
    Write-Host "State:   $($FTPService.Status)"
    Write-Host "Startup: $($FTPService.StartType)"

}
else {

    WARN "FTPSVC service not found"
}


# ============================================================
# POST BACKUP
# ============================================================

Section "Post-Hardening Backup"

$PostBackup = "PostFTPHardening_$(Get-Date -Format yyyyMMdd_HHmmss)"

try {

    & $appcmd add backup $PostBackup |
        Out-Host

    OK "Created $PostBackup"

}
catch {}


# ============================================================
# VERIFICATION
# ============================================================

Section "FTP Verification"

foreach ($FTP in $FTPSites) {

    Write-Host ""
    Write-Host "===== $($FTP.Name) =====" `
        -ForegroundColor Cyan


    try {

        Get-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Location $FTP.Name `
            -Filter "system.ftpServer/security/authentication/anonymousAuthentication" `
            -Name "enabled" |
            Select-Object Value

    }
    catch {}


    try {

        Get-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Location $FTP.Name `
            -Filter "system.ftpServer/security/authentication/basicAuthentication" `
            -Name "enabled" |
            Select-Object Value

    }
    catch {}


    try {

        Get-WebConfigurationProperty `
            -PSPath "MACHINE/WEBROOT/APPHOST" `
            -Location $FTP.Name `
            -Filter "system.ftpServer/security/ssl" `
            -Name "controlChannelPolicy" |
            Select-Object Value

    }
    catch {}
}


Write-Host ""
Write-Host "FTP IIS HARDENING COMPLETE" `
    -ForegroundColor Green

Write-Host ""
Write-Host "TEST:" `
    -ForegroundColor Yellow

Write-Host "1. FTP login"
Write-Host "2. Directory listing"
Write-Host "3. Download"
Write-Host "4. Upload if required"
Write-Host "5. FTPS connection if SSL is required"
Write-Host "6. FTP authorization rules"
Write-Host "7. FTP user NTFS permissions"
