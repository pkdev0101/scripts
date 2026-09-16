<#
.SYNOPSIS
    Apache / XAMPP Safe Hardening and Audit Script

.DESCRIPTION
    - Detects common Apache/XAMPP installations
    - Finds httpd.exe and httpd.conf
    - Backs up the complete Apache conf directory
    - Audits important Apache settings and enabled modules
    - Does NOT replace httpd.conf
    - Preserves existing:
        * DocumentRoot
        * Listen ports
        * VirtualHosts
        * PHP configuration
        * SSL configuration
        * Proxy configuration
    - Optionally applies image-specific security requirements
    - Runs Apache syntax validation
    - Restores the backup automatically if validation fails
    - Restarts Apache only after successful validation

.NOTES
    Run from an elevated PowerShell window.

    IMPORTANT:
    Read the image README/instructions before using
    -ApplyImageRequirements.

.EXAMPLE
    # Audit only -- safest first run
    .\apache-hardening.ps1

.EXAMPLE
    # Apply this image's four requirements
    .\apache-hardening.ps1 -ApplyImageRequirements

.EXAMPLE
    # Apply requirements but do not restart Apache
    .\apache-hardening.ps1 -ApplyImageRequirements -NoRestart
#>

[CmdletBinding()]
param(
    [switch]$ApplyImageRequirements,
    [switch]$NoRestart
)

$ErrorActionPreference = "Stop"

# ============================================================
# LOGGING
# ============================================================

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Cyan
}

function Write-Good {
    param([string]$Message)
    Write-Host "[PASS] $Message" -ForegroundColor Green
}

function Write-WarnMsg {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Bad {
    param([string]$Message)
    Write-Host "[FAIL] $Message" -ForegroundColor Red
}

function Write-Section {
    param([string]$Title)

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor DarkCyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor DarkCyan
}

# ============================================================
# ADMIN CHECK
# ============================================================

Write-Section "PRIVILEGE CHECK"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()

$principal = New-Object Security.Principal.WindowsPrincipal($identity)

$isAdmin = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $isAdmin) {
    Write-Bad "This script should be run as Administrator."
    exit 1
}

Write-Good "Running with administrative privileges."

# ============================================================
# APACHE DISCOVERY
# ============================================================

Write-Section "DETECTING APACHE / XAMPP"

$possibleHttpd = @(
    "C:\xampp\apache\bin\httpd.exe",
    "C:\Apache24\bin\httpd.exe",
    "C:\Apache2\bin\httpd.exe",
    "C:\Program Files\Apache Software Foundation\Apache2.4\bin\httpd.exe",
    "C:\Program Files (x86)\Apache Software Foundation\Apache2.4\bin\httpd.exe"
)

$HttpdExe = $null

foreach ($candidate in $possibleHttpd) {
    if (Test-Path $candidate) {
        $HttpdExe = $candidate
        break
    }
}

# Try PATH if common locations failed.
if (-not $HttpdExe) {

    $cmd = Get-Command httpd.exe -ErrorAction SilentlyContinue

    if ($cmd) {
        $HttpdExe = $cmd.Source
    }
}

# Limited fallback search.
if (-not $HttpdExe) {

    Write-WarnMsg "Apache was not found in common locations."
    Write-Info "Performing limited search..."

    $roots = @(
        "C:\xampp",
        "C:\Apache24",
        "C:\Apache2",
        "C:\Program Files",
        "C:\Program Files (x86)"
    )

    foreach ($root in $roots) {

        if (-not (Test-Path $root)) {
            continue
        }

        $result = Get-ChildItem `
            -Path $root `
            -Filter httpd.exe `
            -File `
            -Recurse `
            -ErrorAction SilentlyContinue |
            Select-Object -First 1

        if ($result) {
            $HttpdExe = $result.FullName
            break
        }
    }
}

if (-not $HttpdExe) {
    Write-Bad "Could not locate httpd.exe."
    exit 1
}

Write-Good "Apache executable found:"
Write-Host "       $HttpdExe"

# ============================================================
# DETERMINE APACHE ROOT
# ============================================================

$BinDirectory = Split-Path $HttpdExe -Parent
$ApacheRoot   = Split-Path $BinDirectory -Parent

$ConfDirectory = Join-Path $ApacheRoot "conf"
$HttpdConf     = Join-Path $ConfDirectory "httpd.conf"

if (-not (Test-Path $HttpdConf)) {
    Write-Bad "Expected configuration file not found:"
    Write-Host "       $HttpdConf"
    exit 1
}

Write-Good "Apache root:"
Write-Host "       $ApacheRoot"

Write-Good "Main configuration:"
Write-Host "       $HttpdConf"

# ============================================================
# APACHE VERSION
# ============================================================

Write-Section "APACHE VERSION"

try {
    & $HttpdExe -v
}
catch {
    Write-WarnMsg "Could not retrieve Apache version."
}

# ============================================================
# BACKUP
# ============================================================

Write-Section "BACKUP"

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"

$BackupRoot = Join-Path $ApacheRoot "hardening-backups"
$BackupPath = Join-Path $BackupRoot "apache-conf-$timestamp"

New-Item `
    -ItemType Directory `
    -Path $BackupPath `
    -Force |
    Out-Null

Copy-Item `
    -Path "$ConfDirectory\*" `
    -Destination $BackupPath `
    -Recurse `
    -Force

Write-Good "Complete Apache configuration backed up."
Write-Host "       $BackupPath"

# ============================================================
# GET ALL APACHE CONFIG FILES
# ============================================================

Write-Section "CONFIGURATION INVENTORY"

$ConfigFiles = @(
    Get-ChildItem `
        -Path $ConfDirectory `
        -File `
        -Recurse `
        -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Extension -in @(".conf", ".cnf") -or
        $_.Name -eq "httpd.conf"
    }
)

Write-Info "Configuration files discovered: $($ConfigFiles.Count)"

foreach ($file in $ConfigFiles) {
    Write-Host "       $($file.FullName)"
}

# ============================================================
# HELPER: SEARCH ACTIVE DIRECTIVES
# ============================================================

function Find-ApacheSetting {

    param(
        [Parameter(Mandatory)]
        [string]$Pattern
    )

    foreach ($file in $ConfigFiles) {

        $lineNumber = 0

        foreach ($line in Get-Content $file.FullName) {

            $lineNumber++

            $trimmed = $line.Trim()

            # Ignore comments and blank lines.
            if (
                $trimmed -eq "" -or
                $trimmed.StartsWith("#")
            ) {
                continue
            }

            if ($trimmed -match $Pattern) {

                [PSCustomObject]@{
                    File = $file.FullName
                    Line = $lineNumber
                    Text = $trimmed
                }
            }
        }
    }
}

# ============================================================
# IMPORTANT EXISTING CONFIGURATION
# ============================================================

Write-Section "IMPORTANT EXISTING SETTINGS"

$importantPatterns = @(
    '^\s*ServerRoot\b',
    '^\s*DocumentRoot\b',
    '^\s*Listen\b',
    '^\s*ServerName\b',
    '^\s*<VirtualHost\b',
    '^\s*Include\b',
    '^\s*IncludeOptional\b'
)

foreach ($pattern in $importantPatterns) {

    $matches = Find-ApacheSetting $pattern

    foreach ($match in $matches) {
        Write-Host "$($match.File):$($match.Line)"
        Write-Host "    $($match.Text)"
    }
}

Write-Info "These settings are being inspected only; the script does not replace them."

# ============================================================
# MODULE INVENTORY
# ============================================================

Write-Section "ENABLED MODULES"

$enabledModules = Find-ApacheSetting '^\s*LoadModule\s+'

if ($enabledModules) {

    foreach ($module in $enabledModules) {
        Write-Host "       $($module.Text)"
    }

}
else {
    Write-WarnMsg "No active LoadModule directives were detected."
}

# ============================================================
# SPECIFIC SECURITY AUDIT
# ============================================================

Write-Section "SECURITY REQUIREMENT AUDIT"

function Show-DirectiveStatus {

    param(
        [string]$Name,
        [string]$Pattern,
        [string]$Expected
    )

    $matches = @(Find-ApacheSetting $Pattern)

    if ($matches.Count -eq 0) {

        Write-WarnMsg "$Name: no active directive found."

        return
    }

    foreach ($match in $matches) {

        if ($match.Text -match $Expected) {

            Write-Good "$Name -> $($match.Text)"

        }
        else {

            Write-WarnMsg "$Name -> $($match.Text)"
        }

        Write-Host "       $($match.File):$($match.Line)"
    }
}

Show-DirectiveStatus `
    -Name "ServerSignature" `
    -Pattern '^\s*ServerSignature\b' `
    -Expected '^\s*ServerSignature\s+Off\s*$'

Show-DirectiveStatus `
    -Name "ServerTokens" `
    -Pattern '^\s*ServerTokens\b' `
    -Expected '^\s*ServerTokens\s+Prod\s*$'

Show-DirectiveStatus `
    -Name "FileETag" `
    -Pattern '^\s*FileETag\b' `
    -Expected '^\s*FileETag\s+None\s*$'

# ============================================================
# WEBDAV AUDIT
# ============================================================

Write-Host ""
Write-Info "Checking WebDAV modules..."

$DavModules = @(
    Find-ApacheSetting '^\s*LoadModule\s+dav_module\b'
    Find-ApacheSetting '^\s*LoadModule\s+dav_fs_module\b'
    Find-ApacheSetting '^\s*LoadModule\s+dav_lock_module\b'
)

if ($DavModules.Count -eq 0) {

    Write-Good "No active WebDAV LoadModule directives detected."

}
else {

    Write-WarnMsg "Active WebDAV modules detected:"

    foreach ($dav in $DavModules) {
        Write-Host "       $($dav.Text)"
        Write-Host "       $($dav.File):$($dav.Line)"
    }
}

# ============================================================
# ALLOWOVERRIDE AUDIT
# ============================================================

Write-Host ""
Write-Info "Checking AllowOverride directives..."

$OverrideSettings = @(
    Find-ApacheSetting '^\s*AllowOverride\b'
)

if ($OverrideSettings.Count -eq 0) {

    Write-WarnMsg "No explicit AllowOverride directives detected."

}
else {

    foreach ($setting in $OverrideSettings) {

        if ($setting.Text -match '^\s*AllowOverride\s+None\s*$') {

            Write-Good "$($setting.Text)"

        }
        else {

            Write-WarnMsg "$($setting.Text)"
        }

        Write-Host "       $($setting.File):$($setting.Line)"
    }
}

# ============================================================
# AUDIT ONLY MODE
# ============================================================

if (-not $ApplyImageRequirements) {

    Write-Section "AUDIT COMPLETE"

    Write-Good "No Apache configuration changes were made."

    Write-Host ""
    Write-Host "Review the image README/scoring requirements."
    Write-Host ""
    Write-Host "If THIS image explicitly requires:"
    Write-Host ""
    Write-Host "  ServerSignature Off"
    Write-Host "  ServerTokens Prod"
    Write-Host "  WebDAV disabled"
    Write-Host "  FileETag None"
    Write-Host "  AllowOverride None"
    Write-Host ""
    Write-Host "run:"
    Write-Host ""
    Write-Host "  .\apache-hardening.ps1 -ApplyImageRequirements"
    Write-Host ""

    exit 0
}

# ============================================================
# IMAGE-SPECIFIC PROFILE
#
# Only reached when -ApplyImageRequirements is supplied.
# ============================================================

Write-Section "APPLYING IMAGE-SPECIFIC REQUIREMENTS"

Write-WarnMsg "Applying the explicit Apache requirements for this image."

# ============================================================
# SAFE TEXT FILE WRITER
# ============================================================

function Set-ConfigContent {

    param(
        [string]$Path,
        [string[]]$Content
    )

    # Apache configuration is safe as UTF-8 without BOM.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    [System.IO.File]::WriteAllLines(
        $Path,
        $Content,
        $utf8NoBom
    )
}

# ============================================================
# DISABLE WEBDAV LOADMODULE DIRECTIVES
# ============================================================

foreach ($file in $ConfigFiles) {

    $content = @(Get-Content $file.FullName)

    $changed = $false

    for ($i = 0; $i -lt $content.Count; $i++) {

        if (
            $content[$i] -match '^\s*LoadModule\s+(dav_module|dav_fs_module|dav_lock_module)\b'
        ) {

            $content[$i] = "# HARDENED: " + $content[$i]

            $changed = $true
        }
    }

    if ($changed) {

        Set-ConfigContent `
            -Path $file.FullName `
            -Content $content

        Write-Good "Disabled active WebDAV module(s) in:"
        Write-Host "       $($file.FullName)"
    }
}

# ============================================================
# DISABLE ACTIVE WEBDAV CONFIG INCLUDE
# ============================================================

foreach ($file in $ConfigFiles) {

    $content = @(Get-Content $file.FullName)

    $changed = $false

    for ($i = 0; $i -lt $content.Count; $i++) {

        if (
            $content[$i] -match '^\s*Include(Optional)?\s+.*httpd-dav\.conf'
        ) {

            $content[$i] = "# HARDENED: " + $content[$i]

            $changed = $true
        }
    }

    if ($changed) {

        Set-ConfigContent `
            -Path $file.FullName `
            -Content $content

        Write-Good "Disabled WebDAV configuration include in:"
        Write-Host "       $($file.FullName)"
    }
}

# ============================================================
# SET ALL ACTIVE ALLOWOVERRIDE DIRECTIVES TO NONE
# ============================================================

foreach ($file in $ConfigFiles) {

    $content = @(Get-Content $file.FullName)

    $changed = $false

    for ($i = 0; $i -lt $content.Count; $i++) {

        if (
            $content[$i] -match '^(\s*)AllowOverride\s+'
        ) {

            $indent = $Matches[1]

            if (
                $content[$i] -notmatch '^\s*AllowOverride\s+None\s*$'
            ) {

                $content[$i] = "${indent}AllowOverride None"

                $changed = $true
            }
        }
    }

    if ($changed) {

        Set-ConfigContent `
            -Path $file.FullName `
            -Content $content

        Write-Good "Hardened AllowOverride directives in:"
        Write-Host "       $($file.FullName)"
    }
}

# ============================================================
# FINAL SECURITY OVERRIDE FILE
#
# Rather than rewriting unrelated settings, place the global
# directives in a small dedicated configuration file.
# ============================================================

$SecurityConf = Join-Path $ConfDirectory "hardening-security.conf"

$SecuritySettings = @(
    "# ============================================================"
    "# Apache security settings"
    "# Generated by apache-hardening.ps1"
    "# ============================================================"
    ""
    "ServerSignature Off"
    "ServerTokens Prod"
    "FileETag None"
    ""
)

Set-ConfigContent `
    -Path $SecurityConf `
    -Content $SecuritySettings

Write-Good "Created security configuration:"
Write-Host "       $SecurityConf"

# ============================================================
# ENSURE SECURITY FILE IS LOADED LAST
# ============================================================

$mainContent = @(Get-Content $HttpdConf)

$includePattern = '^\s*Include(Optional)?\s+["'']?conf/hardening-security\.conf'

$alreadyIncluded = $false

foreach ($line in $mainContent) {

    if (
        $line.TrimStart() -notlike "#*" -and
        $line -match $includePattern
    ) {

        $alreadyIncluded = $true
        break
    }
}

if (-not $alreadyIncluded) {

    $mainContent += ""
    $mainContent += "# Security hardening - intentionally loaded last"
    $mainContent += 'Include "conf/hardening-security.conf"'

    Set-ConfigContent `
        -Path $HttpdConf `
        -Content $mainContent

    Write-Good "Added hardening configuration include to httpd.conf."
}
else {

    Write-Good "Hardening configuration is already included."
}

# ============================================================
# SYNTAX TEST
# ============================================================

Write-Section "APACHE CONFIGURATION TEST"

$testOutput = @(
    & $HttpdExe -t 2>&1
)

$testExitCode = $LASTEXITCODE

foreach ($line in $testOutput) {
    Write-Host $line
}

if ($testExitCode -ne 0) {

    Write-Bad "Apache configuration validation FAILED."

    Write-WarnMsg "Restoring configuration backup..."

    # Remove current config contents.
    Get-ChildItem `
        -Path $ConfDirectory `
        -Force |
        Remove-Item `
            -Recurse `
            -Force

    # Restore original config.
    Copy-Item `
        -Path "$BackupPath\*" `
        -Destination $ConfDirectory `
        -Recurse `
        -Force

    Write-Good "Original Apache configuration restored."

    Write-Info "Testing restored configuration..."

    & $HttpdExe -t

    exit 1
}

Write-Good "Apache configuration syntax is valid."

# ============================================================
# FINAL REQUIREMENT VERIFICATION
# ============================================================

Write-Section "FINAL REQUIREMENT CHECK"

# Refresh configuration list.
$ConfigFiles = @(
    Get-ChildItem `
        -Path $ConfDirectory `
        -File `
        -Recurse `
        -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Extension -in @(".conf", ".cnf") -or
        $_.Name -eq "httpd.conf"
    }
)

$serverSignature = @(
    Find-ApacheSetting '^\s*ServerSignature\s+Off\s*$'
)

$serverTokens = @(
    Find-ApacheSetting '^\s*ServerTokens\s+Prod\s*$'
)

$fileETag = @(
    Find-ApacheSetting '^\s*FileETag\s+None\s*$'
)

$davActive = @(
    Find-ApacheSetting '^\s*LoadModule\s+(dav_module|dav_fs_module|dav_lock_module)\b'
)

$badOverrides = @(
    Find-ApacheSetting '^\s*AllowOverride\s+(?!None\s*$)'
)

if ($serverSignature.Count -gt 0) {
    Write-Good "ServerSignature Off"
}
else {
    Write-Bad "ServerSignature Off not detected"
}

if ($serverTokens.Count -gt 0) {
    Write-Good "ServerTokens Prod"
}
else {
    Write-Bad "ServerTokens Prod not detected"
}

if ($fileETag.Count -gt 0) {
    Write-Good "FileETag None"
}
else {
    Write-Bad "FileETag None not detected"
}

if ($davActive.Count -eq 0) {
    Write-Good "WebDAV modules disabled"
}
else {
    Write-Bad "Active WebDAV module still detected"
}

if ($badOverrides.Count -eq 0) {
    Write-Good "All detected AllowOverride directives are None"
}
else {

    Write-Bad "Non-None AllowOverride directives remain:"

    foreach ($setting in $badOverrides) {
        Write-Host "       $($setting.File):$($setting.Line)"
        Write-Host "       $($setting.Text)"
    }
}

# ============================================================
# RESTART APACHE
# ============================================================

if ($NoRestart) {

    Write-WarnMsg "Skipping Apache restart because -NoRestart was specified."

}
else {

    Write-Section "RESTARTING APACHE"

    # First look for Apache services using the actual executable.
    $apacheServices = @(
        Get-CimInstance Win32_Service |
        Where-Object {
            $_.PathName -and
            $_.PathName -like "*httpd.exe*"
        }
    )

    if ($apacheServices.Count -gt 0) {

        foreach ($service in $apacheServices) {

            Write-Info "Restarting service: $($service.Name)"

            try {

                Restart-Service `
                    -Name $service.Name `
                    -Force `
                    -ErrorAction Stop

                Write-Good "Restarted $($service.Name)"
            }
            catch {

                Write-WarnMsg "Could not restart $($service.Name): $($_.Exception.Message)"
            }
        }

    }
    else {

        Write-WarnMsg "Apache does not appear to be installed as a Windows service."

        # XAMPP frequently launches Apache directly instead.
        $runningHttpd = @(
            Get-Process httpd -ErrorAction SilentlyContinue
        )

        if ($runningHttpd.Count -gt 0) {

            Write-WarnMsg "httpd.exe is running outside a detected Windows service."
            Write-WarnMsg "Configuration is valid, but restart Apache through the XAMPP Control Panel."

        }
        else {

            Write-Info "Apache is not currently running."
        }
    }
}

# ============================================================
# SUMMARY
# ============================================================

Write-Section "COMPLETE"

Write-Good "Apache hardening workflow completed."

Write-Host ""
Write-Host "Apache:"
Write-Host "  $ApacheRoot"
Write-Host ""
Write-Host "Main config:"
Write-Host "  $HttpdConf"
Write-Host ""
Write-Host "Backup:"
Write-Host "  $BackupPath"
Write-Host ""
Write-Host "Hardening config:"
Write-Host "  $SecurityConf"
Write-Host ""
Write-Host "The script preserved the existing DocumentRoot,"
Write-Host "Listen ports, virtual hosts, PHP, SSL, and proxy"
Write-Host "configuration except where an explicit image requirement"
Write-Host "required a targeted change."
Write-Host ""
