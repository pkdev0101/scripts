#Requires -RunAsAdministrator

<#
.SYNOPSIS
Comprehensive PHP Security Hardening for Windows

.DESCRIPTION
Hardens PHP installations on Windows, including XAMPP:
- Discovers php.ini files
- Creates backups
- Applies PHP security settings
- Disables dangerous PHP functions
- Hardens php.ini permissions
- Configures secure logging
- Audits C:\xampp\htdocs for suspicious PHP/webshell code
- Does NOT automatically delete suspicious PHP files
#>

param(
    [switch]$Verbose = $false,
    [switch]$BackupOnly = $false,
    [string]$ReportPath = "C:\PHP-Hardening"
)

$VerbosePreference = if ($Verbose) { "Continue" } else { "SilentlyContinue" }

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-ErrorMessage {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Write-Info {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Yellow
}

function Write-VerboseMessage {
    param([string]$Message)

    if ($Verbose) {
        Write-Host "[v] $Message" -ForegroundColor Gray
    }
}

###############################################################################
# ADMIN CHECK
###############################################################################

if (-not (
    [Security.Principal.WindowsPrincipal]
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    Write-ErrorMessage "This script must be run as Administrator"
    exit 1
}

###############################################################################
# REPORT DIRECTORY
###############################################################################

if (-not (Test-Path $ReportPath)) {
    New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
}

$BackupDir = "$ReportPath\php-backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"

Write-Section "PHP SECURITY HARDENING FOR WINDOWS"

###############################################################################
# 1. DISCOVER PHP.INI FILES
###############################################################################

Write-Section "1. DISCOVERING PHP INSTALLATIONS"

$phpIniFiles = @()

# CLI PHP
if (Get-Command php.exe -ErrorAction SilentlyContinue) {

    try {

        $output = php.exe -i 2>$null |
            Select-String "Loaded Configuration File"

        if ($output) {

            $phpIni = ($output -split "=>")[1].Trim()

            if ($phpIni -and (Test-Path $phpIni)) {
                $phpIniFiles += $phpIni
                Write-Success "Found php.ini: $phpIni"
            }
        }
    }
    catch {}
}

# Common locations
$commonPaths = @(
    "C:\PHP\php.ini",
    "C:\PHP7\php.ini",
    "C:\PHP8\php.ini",
    "C:\Program Files\PHP\php.ini",
    "C:\Program Files (x86)\PHP\php.ini",
    "C:\xampp\php\php.ini",
    "C:\wamp\php\php.ini"
)

foreach ($path in $commonPaths) {

    if (Test-Path $path) {

        $resolved = (Resolve-Path $path).Path

        if ($phpIniFiles -notcontains $resolved) {
            $phpIniFiles += $resolved
            Write-Success "Found php.ini: $resolved"
        }
    }
}

# Registry
$regPaths = @(
    "HKLM:\SOFTWARE\PHP",
    "HKLM:\SOFTWARE\Wow6432Node\PHP"
)

foreach ($regPath in $regPaths) {

    if (-not (Test-Path $regPath)) {
        continue
    }

    Get-ChildItem $regPath -ErrorAction SilentlyContinue |
        ForEach-Object {

            $installDir = (
                Get-ItemProperty $_.PSPath `
                    -Name InstallDir `
                    -ErrorAction SilentlyContinue
            ).InstallDir

            if ($installDir) {

                $ini = Join-Path $installDir "php.ini"

                if (
                    (Test-Path $ini) -and
                    $phpIniFiles -notcontains $ini
                ) {
                    $phpIniFiles += $ini
                }
            }
        }
}

$phpIniFiles = @($phpIniFiles | Select-Object -Unique)

if ($phpIniFiles.Count -eq 0) {
    Write-ErrorMessage "No php.ini files found"
    exit 1
}

Write-Success "Found $($phpIniFiles.Count) php.ini file(s)"

###############################################################################
# 2. BACKUPS
###############################################################################

Write-Section "2. BACKING UP PHP CONFIGURATION"

New-Item `
    -ItemType Directory `
    -Path $BackupDir `
    -Force | Out-Null

foreach ($phpIni in $phpIniFiles) {

    $safeName = ($phpIni -replace '[:\\]', '_')

    $backupFile = Join-Path `
        $BackupDir `
        $safeName

    Copy-Item `
        $phpIni `
        $backupFile `
        -Force

    Write-Success "Backup: $backupFile"
}

if ($BackupOnly) {
    Write-Success "Backup complete"
    exit
}

###############################################################################
# 3. PHP SECURITY SETTINGS
###############################################################################

Write-Section "3. APPLYING PHP HARDENING PARAMETERS"

$phpParams = @{

    # Core
    "engine"                  = "On"
    "short_open_tag"          = "Off"
    "expose_php"              = "Off"
    "enable_dl"               = "Off"

    # Dangerous functions
    "disable_functions"       = "exec,passthru,shell_exec,system,proc_open,popen,show_source"

    # Errors
    "display_errors"          = "Off"
    "display_startup_errors"  = "Off"
    "log_errors"              = "On"
    "html_errors"             = "Off"

    # Remote access
    "allow_url_fopen"         = "Off"
    "allow_url_include"       = "Off"

    # Uploads
    "file_uploads"            = "On"
    "upload_max_filesize"     = "2M"
    "post_max_size"           = "2M"

    # Sessions
    "session.use_cookies"       = "On"
    "session.use_only_cookies"  = "On"
    "session.cookie_httponly"   = "On"
    "session.cookie_secure"     = "On"
    "session.cookie_samesite"   = "Strict"
    "session.use_strict_mode"   = "1"

    # Database
    "mysqli.allow_persistent" = "Off"

    # Timeouts
    "default_socket_timeout"  = "60"
}

function Set-PHPSetting {

    param(
        [string]$File,
        [string]$Name,
        [string]$Value
    )

    $content = Get-Content $File

    $pattern = "^\s*;?\s*" +
        [regex]::Escape($Name) +
        "\s*=.*$"

    if ($content -match $pattern) {

        $content = $content -replace `
            $pattern,
            "$Name=$Value"
    }
    else {

        $content += "$Name=$Value"
    }

    Set-Content `
        -Path $File `
        -Value $content `
        -Encoding UTF8
}

foreach ($phpIni in $phpIniFiles) {

    Write-Info "Hardening: $phpIni"

    foreach ($setting in $phpParams.GetEnumerator()) {

        Set-PHPSetting `
            -File $phpIni `
            -Name $setting.Key `
            -Value $setting.Value
    }

    Write-Success "Hardened: $phpIni"
}

###############################################################################
# 4. HARDEN PHP.INI ACLs
#
# Specifically prevents Everyone/Users from having write/full-control access.
###############################################################################

Write-Section "4. HARDENING PHP.INI PERMISSIONS"

foreach ($phpIni in $phpIniFiles) {

    try {

        # Remove inherited permissions.
        & icacls.exe $phpIni /inheritance:r | Out-Null

        # Remove broad groups explicitly.
        & icacls.exe $phpIni /remove:g "Everyone" | Out-Null
        & icacls.exe $phpIni /remove:g "Users" | Out-Null

        # SYSTEM and Administrators retain full control.
        & icacls.exe $phpIni `
            /grant:r `
            "SYSTEM:F" `
            "Administrators:F" | Out-Null

        Write-Success "Secured permissions: $phpIni"
    }
    catch {

        Write-ErrorMessage "Could not secure: $phpIni"
    }
}

###############################################################################
# 5. SECURE PHP LOGGING
###############################################################################

Write-Section "5. CONFIGURING PHP LOGGING"

$logDir = "C:\PHP-Logs"

if (-not (Test-Path $logDir)) {

    New-Item `
        -ItemType Directory `
        -Path $logDir `
        -Force | Out-Null
}

& icacls.exe $logDir /inheritance:r | Out-Null
& icacls.exe $logDir /grant:r `
    "SYSTEM:(OI)(CI)F" `
    "Administrators:(OI)(CI)F" | Out-Null

foreach ($phpIni in $phpIniFiles) {

    Set-PHPSetting `
        -File $phpIni `
        -Name "error_log" `
        -Value "$logDir\php_error.log"
}

Write-Success "PHP logging configured"

###############################################################################
# 6. XAMPP PHP / WEBSHELL AUDIT
###############################################################################

Write-Section "6. AUDITING XAMPP PHP FILES"

$WebRoot = "C:\xampp\htdocs"

$WebshellResults = @()

if (Test-Path $WebRoot) {

    Write-Info "Scanning $WebRoot"

    # Indicators worth manually reviewing.
    # A match does NOT automatically mean the file is malicious.
    $webshellPatterns = @(
        '\bsystem\s*\(',
        '\bshell_exec\s*\(',
        '\bpassthru\s*\(',
        '\bexec\s*\(',
        '\bpopen\s*\(',
        '\bproc_open\s*\(',
        '\beval\s*\(',
        '\bassert\s*\(',
        '\bbase64_decode\s*\(',
        '\bgzinflate\s*\(',
        '\bstr_rot13\s*\(',
        '\$_REQUEST\s*\[',
        '\$_GET\s*\[[^]]*(cmd|exec|shell)',
        '\$_POST\s*\[[^]]*(cmd|exec|shell)'
    )

    $phpFiles = @(
        Get-ChildItem `
            $WebRoot `
            -Recurse `
            -File `
            -Filter "*.php" `
            -ErrorAction SilentlyContinue
    )

    Write-Info "PHP files found: $($phpFiles.Count)"

    foreach ($file in $phpFiles) {

        foreach ($pattern in $webshellPatterns) {

            $matches = Select-String `
                -Path $file.FullName `
                -Pattern $pattern `
                -AllMatches `
                -ErrorAction SilentlyContinue

            foreach ($match in $matches) {

                $WebshellResults += [PSCustomObject]@{
                    File    = $file.FullName
                    Line    = $match.LineNumber
                    Pattern = $pattern
                    Code    = $match.Line.Trim()
                }
            }
        }
    }

    $WebshellResults = @(
        $WebshellResults |
            Sort-Object File, Line, Pattern -Unique
    )

    if ($WebshellResults.Count -gt 0) {

        Write-Host ""
        Write-Host "[!] SUSPICIOUS PHP CODE FOUND" -ForegroundColor Red
        Write-Host ""

        $WebshellResults |
            Format-Table File, Line, Pattern, Code `
                -AutoSize `
                -Wrap

        $WebshellReport = Join-Path `
            $ReportPath `
            "Webshell-Audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"

        $WebshellResults |
            Export-Csv `
                $WebshellReport `
                -NoTypeInformation

        Write-Info "Webshell report saved:"
        Write-Host "    $WebshellReport"
        Write-Host ""
        Write-Info "Review matches manually. No files were deleted."
    }
    else {

        Write-Success "No suspicious PHP patterns detected."
    }

    ###########################################################################
    # Recently modified PHP files
    ###########################################################################

    Write-Info "20 most recently modified PHP files:"

    $phpFiles |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 20 FullName, LastWriteTime |
        Format-Table -AutoSize

}
else {

    Write-Info "XAMPP webroot not found. Skipping webshell audit."
}

###############################################################################
# 7. VERIFY IMPORTANT PHP SETTINGS
###############################################################################

Write-Section "7. VERIFYING SETTINGS"

$verifySettings = @(
    "expose_php",
    "display_errors",
    "log_errors",
    "allow_url_fopen",
    "allow_url_include",
    "disable_functions",
    "session.use_only_cookies",
    "session.cookie_httponly",
    "session.cookie_secure",
    "session.cookie_samesite"
)

foreach ($phpIni in $phpIniFiles) {

    Write-Host ""
    Write-Info $phpIni

    foreach ($setting in $verifySettings) {

        Get-Content $phpIni |
            Select-String `
                -Pattern "^\s*$([regex]::Escape($setting))\s*="
    }
}

###############################################################################
# 8. REPORT
###############################################################################

Write-Section "8. GENERATING REPORT"

$reportFile = Join-Path `
    $ReportPath `
    "PHP-Hardening-Report-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"

$report = @()

$report += "PHP SECURITY HARDENING REPORT"
$report += "Generated: $(Get-Date)"
$report += ""
$report += "PHP.ini files hardened: $($phpIniFiles.Count)"
$report += "Backup: $BackupDir"
$report += ""
$report += "Security:"
$report += "  expose_php=Off"
$report += "  display_errors=Off"
$report += "  allow_url_fopen=Off"
$report += "  allow_url_include=Off"
$report += "  dangerous functions disabled"
$report += "  php.ini ACLs hardened"
$report += "  PHP logging enabled"
$report += ""
$report += "XAMPP webshell findings: $($WebshellResults.Count)"

if ($WebshellResults.Count -gt 0) {

    $report += ""
    $report += "Suspicious PHP files:"

    $WebshellResults |
        Select-Object -ExpandProperty File -Unique |
        ForEach-Object {

            $report += "  $_"
        }
}

$report |
    Out-File `
        $reportFile `
        -Encoding UTF8

Write-Success "Report saved:"
Write-Host "    $reportFile"

###############################################################################
# SUMMARY
###############################################################################

Write-Section "PHP HARDENING COMPLETE"

Write-Success "PHP hardening complete"
Write-Info "php.ini files hardened: $($phpIniFiles.Count)"
Write-Info "Webshell indicators: $($WebshellResults.Count)"
Write-Info "Backup: $BackupDir"
Write-Info "Report: $reportFile"

Write-Host ""
Write-Host "IMPORTANT:" -ForegroundColor Yellow
Write-Host "Review webshell findings manually before removing PHP files."
Write-Host ""

if (Test-Path "C:\xampp\xampp-control.exe") {

    Write-Host "XAMPP detected."
    Write-Host "Restart Apache from the XAMPP Control Panel for php.ini changes to apply."
}
else {

    Write-Host "Restart the web server/PHP service for the changes to apply."
}
