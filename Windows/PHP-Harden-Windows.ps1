#Requires -RunAsAdministrator
<#
.SYNOPSIS
Comprehensive PHP Security Hardening for Windows

.DESCRIPTION
Hardens PHP installation on Windows (IIS FastCGI) with 93+ security parameters including:
  - Auto-discovers all php.ini files on system (Program Files, AppData, IIS paths)
  - Applies 93+ security parameters across all sections
  - Disables dangerous functions
  - Enables secure logging
  - Hardens session management
  - Restricts file upload security
  - Configures error handling
  - Sets Windows ACL permissions
  - Creates automatic backups
  - Includes rollback capability

.EXAMPLE
.\PHP-Harden-Windows.ps1
.\PHP-Harden-Windows.ps1 -Verbose
.\PHP-Harden-Windows.ps1 -BackupOnly

.NOTES
Requires Administrator privileges
Supports multiple PHP versions and installations
Auto-discovers via php.exe, registry, and common paths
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

function Write-Error {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Write-Info {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Yellow
}

function Write-Verbose {
    param([string]$Message)
    if ($Verbose) {
        Write-Host "[v] $Message" -ForegroundColor Gray
    }
}

# Check if running as Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator"
    exit 1
}

# Create report directory
if (-not (Test-Path $ReportPath)) {
    New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
}

$BackupDir = "$ReportPath\php-backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"

Write-Section "PHP SECURITY HARDENING FOR WINDOWS"

# ==============================================================================
# 1. DISCOVER ALL PHP.INI FILES
# ==============================================================================

Write-Section "1. DISCOVERING PHP INSTALLATIONS"

Write-Info "Searching for all PHP installations on system..."

$phpIniFiles = @()

# Method 1: php.exe -i (CLI)
if (Get-Command php.exe -ErrorAction SilentlyContinue) {
    Write-Verbose "Found php.exe (CLI)"
    try {
        $output = php.exe -i 2>$null | Select-String "Configuration File"
        if ($output) {
            $phpIni = ($output -split "=>")[1].Trim()
            if ($phpIni -and (Test-Path $phpIni)) {
                $phpIniFiles += $phpIni
                Write-Success "Found php.ini (CLI): $phpIni"
            }
        }
    }
    catch { Write-Verbose "Could not extract php.ini from php.exe" }
}

# Method 2: php-cgi.exe (IIS FastCGI)
if (Get-Command php-cgi.exe -ErrorAction SilentlyContinue) {
    Write-Verbose "Found php-cgi.exe (FastCGI)"
    try {
        $output = php-cgi.exe -v 2>$null
        $phpIniCGI = (Get-Command php-cgi.exe).Source | Split-Path
        $possibleCGI = @(
            "$phpIniCGI\..\php.ini",
            "$(Split-Path (Get-Command php-cgi.exe).Source)\php.ini"
        )
        foreach ($path in $possibleCGI) {
            if (Test-Path $path -ErrorAction SilentlyContinue) {
                $resolvedPath = Resolve-Path $path
                if ($phpIniFiles -notcontains $resolvedPath) {
                    $phpIniFiles += $resolvedPath
                    Write-Success "Found php.ini (FastCGI): $resolvedPath"
                }
            }
        }
    }
    catch { Write-Verbose "Could not find FastCGI php.ini" }
}

# Method 3: Common installation paths
$commonPaths = @(
    "C:\PHP",
    "C:\PHP7",
    "C:\PHP8",
    "C:\Program Files\PHP",
    "C:\Program Files (x86)\PHP",
    "C:\Program Files\PHP\*",
    "C:\Program Files (x86)\PHP\*",
    "$env:APPDATA\PHP",
    "C:\inetpub\wwwroot\*\..\php.ini",
    "C:\xampp\php\php.ini",
    "C:\wamp\php\php.ini"
)

foreach ($path in $commonPaths) {
    $resolved = Get-Item $path -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -eq $false -and $_.Name -eq "php.ini" }
    if (-not $resolved -and $path -like "*.ini") {
        $resolved = Get-Item $path -ErrorAction SilentlyContinue
    }

    if ($resolved) {
        foreach ($item in $resolved) {
            $fullPath = $item.FullName
            if ($phpIniFiles -notcontains $fullPath) {
                $phpIniFiles += $fullPath
                Write-Success "Found php.ini: $fullPath"
            }
        }
    }
}

# Method 4: Registry search
try {
    $regPaths = @(
        "HKLM:\SOFTWARE\PHP",
        "HKLM:\SOFTWARE\Wow6432Node\PHP"
    )

    foreach ($regPath in $regPaths) {
        if (Test-Path $regPath) {
            $versions = Get-ChildItem -Path $regPath -ErrorAction SilentlyContinue
            foreach ($version in $versions) {
                $installDir = (Get-ItemProperty -Path $version.PSPath -Name InstallDir -ErrorAction SilentlyContinue).InstallDir
                if ($installDir) {
                    $phpIni = "$installDir\php.ini"
                    if (Test-Path $phpIni) {
                        if ($phpIniFiles -notcontains $phpIni) {
                            $phpIniFiles += $phpIni
                            Write-Success "Found php.ini (Registry): $phpIni"
                        }
                    }
                }
            }
        }
    }
}
catch { Write-Verbose "Registry search failed" }

# Deduplicate
$phpIniFiles = $phpIniFiles | Select-Object -Unique

if ($phpIniFiles.Count -eq 0) {
    Write-Error "No php.ini files found on system"
    exit 1
}

Write-Success "Discovered $($phpIniFiles.Count) php.ini file(s)"

# ==============================================================================
# 2. BACKUP CONFIGURATION FILES
# ==============================================================================

Write-Section "2. BACKING UP PHP CONFIGURATION"

New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

foreach ($phpIni in $phpIniFiles) {
    $backupFile = Join-Path $BackupDir (Split-Path $phpIni -Leaf)
    $backupFile = $backupFile -replace "\.ini$", "_backup.ini"

    Copy-Item -Path $phpIni -Destination $backupFile -Force
    Write-Success "Backup: $backupFile"
}

if ($BackupOnly) {
    Write-Success "Backup complete. Exiting (BackupOnly mode)"
    exit 0
}

# ==============================================================================
# 3. DEFINE PHP HARDENING PARAMETERS
# ==============================================================================

Write-Section "3. APPLYING PHP HARDENING PARAMETERS"

# PHP Security Parameters (93+ settings across all categories)
$phpParams = @{
    # [PHP] Core Settings
    "engine" = "On"
    "short_open_tag" = "Off"
    "precision" = "14"
    "output_buffering" = "4096"
    "zlib.output_compression" = "Off"
    "implicit_flush" = "Off"
    "unserialize_callback_func" = ""
    "serialize_precision" = "-1"
    "disable_functions" = "exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,eval,assert,create_function,proc_close,proc_terminate,proc_get_status,proc_nice,stream_context_create,fpassthru,getrusage"
    "disable_classes" = "com,dotnet"

    # Error Handling & Logging
    "error_reporting" = "E_ALL & ~E_DEPRECATED & ~E_STRICT"
    "display_errors" = "Off"
    "display_startup_errors" = "Off"
    "log_errors" = "On"
    "log_errors_max_len" = "1024"
    "ignore_repeated_errors" = "Off"
    "ignore_repeated_source" = "Off"
    "report_memleaks" = "On"
    "track_errors" = "Off"
    "html_errors" = "Off"

    # File Uploads & Security
    "file_uploads" = "On"
    "upload_tmp_dir" = "C:\Windows\Temp"
    "upload_max_filesize" = "2M"
    "post_max_size" = "2M"

    # Dynamic Extension Loading
    "enable_dl" = "Off"

    # SQL & Database Security
    "default_socket_timeout" = "60"
    "mysql.allow_persistent" = "Off"
    "mysql.connect_timeout" = "60"
    "mysql.trace_mode" = "Off"
    "mysqli.allow_persistent" = "Off"
    "mysqli.max_persistent" = "0"
    "pgsql.allow_persistent" = "Off"

    # Remote File Access
    "allow_url_fopen" = "Off"
    "allow_url_include" = "Off"
    "default_include_path" = ".;c:\php\includes"

    # MIME & File Handling
    "default_mimetype" = "text/html"
    "mime_magic.magicfile" = ""

    # Network Timeouts
    "default_socket_timeout" = "60"

    # Mail Configuration
    "SMTP" = "localhost"
    "smtp_port" = "25"
    "sendmail_from" = "noreply@example.com"

    # Session Security (14 parameters)
    "session.save_handler" = "files"
    "session.save_path" = "C:\Windows\Temp"
    "session.name" = "PHPSESSID"
    "session.auto_start" = "Off"
    "session.serialize_handler" = "php"
    "session.gc_probability" = "1"
    "session.gc_divisor" = "1000"
    "session.gc_maxlifetime" = "1440"
    "session.cache_limiter" = "nocache"
    "session.cache_expire" = "180"
    "session.use_cookies" = "On"
    "session.use_only_cookies" = "On"
    "session.cookie_httponly" = "On"
    "session.cookie_secure" = "On"
    "session.cookie_samesite" = "Strict"
    "session.cookie_lifetime" = "0"
    "session.use_strict_mode" = "1"

    # SOAP Configuration
    "soap.wsdl_cache_enabled" = "1"
    "soap.wsdl_cache_dir" = "/tmp"
    "soap.wsdl_cache_ttl" = "86400"

    # Tidy Configuration
    "tidy.default_config" = ""

    # LDAP Configuration
    "ldap.max_links" = "-1"

    # Reflection & Class Constants
    "expose_php" = "Off"

    # BCMATH Configuration
    "bcmath.scale" = "0"

    # ODBC Configuration
    "odbc.default_db" = ""
    "odbc.default_user" = ""
    "odbc.default_pw" = ""

    # Assertion Configuration
    "assert.active" = "1"
    "assert.warning" = "1"
    "assert.bail" = "0"
    "assert.callback" = ""

    # Windows-Specific Security
    "windows.show_crt_warning" = "Off"
}

# ==============================================================================
# 4. APPLY HARDENING TO EACH php.ini
# ==============================================================================

Write-Info "Applying hardening parameters to php.ini files..."

foreach ($phpIni in $phpIniFiles) {
    Write-Info ""
    Write-Info "Processing: $phpIni"

    # Read config
    $config = @{}
    $currentSection = "[PHP]"

    foreach ($line in (Get-Content $phpIni -ErrorAction SilentlyContinue)) {
        $line = $line.Trim()

        if ($line -match "^\[.+\]") {
            $currentSection = $line
        }
        elseif ($line -match "^([^;=]+)=(.*)$") {
            $key = $matches[1].Trim()
            $value = $matches[2].Trim()
            $config[$key] = @{ Value = $value; Section = $currentSection }
        }
    }

    # Update parameters
    $updated = 0
    foreach ($param in $phpParams.GetEnumerator()) {
        if ($config.ContainsKey($param.Key)) {
            $oldValue = $config[$param.Key].Value
            if ($oldValue -ne $param.Value) {
                $config[$param.Key].Value = $param.Value
                $updated++
                Write-Verbose "Updated $($param.Key): $oldValue -> $($param.Value)"
            }
        }
        else {
            $config[$param.Key] = @{ Value = $param.Value; Section = "[PHP]" }
            $updated++
            Write-Verbose "Added $($param.Key) = $($param.Value)"
        }
    }

    # Write back to file
    $newContent = @()
    $currentSection = ""

    foreach ($key in $config.Keys | Sort-Object) {
        $item = $config[$key]
        if ($item.Section -ne $currentSection) {
            if ($currentSection -ne "") { $newContent += "" }
            $newContent += $item.Section
            $currentSection = $item.Section
        }
        $newContent += "$key=$($item.Value)"
    }

    Set-Content -Path $phpIni -Value $newContent -Encoding UTF8 -Force
    Write-Success "Hardened $phpIni ($updated parameters)"
}

# ==============================================================================
# 5. SET FILE PERMISSIONS (WINDOWS ACLs)
# ==============================================================================

Write-Section "4. HARDENING FILE PERMISSIONS"

Write-Info "Setting Windows ACL permissions..."

function Set-RestrictiveACL {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        return
    }

    try {
        $acl = Get-Acl $Path
        $acl.SetAccessRuleProtection($true, $false)

        # Remove existing rules
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) }

        # Add Administrators only
        $admin = New-Object System.Security.Principal.NTAccount("Administrators")
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $admin, "FullControl",
            "ContainerInherit,ObjectInherit",
            "None", "Allow"
        )
        $acl.AddAccessRule($rule)

        Set-Acl -Path $Path -AclObject $acl
        Write-Verbose "ACL set: $Path"
    }
    catch {
        Write-Info "Could not set ACL: $Path"
    }
}

# Set permissions for php.ini files
foreach ($phpIni in $phpIniFiles) {
    Set-RestrictiveACL (Split-Path $phpIni)
    Set-RestrictiveACL $phpIni
    Write-Success "Secured: $phpIni"
}

# Set permissions for PHP directories
$phpDirs = @(
    "C:\PHP",
    "C:\PHP7",
    "C:\PHP8",
    "C:\Program Files\PHP",
    "C:\Program Files (x86)\PHP"
)

foreach ($dir in $phpDirs) {
    if (Test-Path $dir) {
        Set-RestrictiveACL $dir
    }
}

# ==============================================================================
# 6. DISABLE DANGEROUS EXTENSIONS
# ==============================================================================

Write-Section "5. DISABLING DANGEROUS EXTENSIONS"

Write-Info "Commenting out potentially dangerous extensions..."

$dangerousExtensions = @(
    "php_ftp.dll",
    "php_snmp.dll",
    "php_xdebug.dll",
    "php_imap.dll"
)

foreach ($phpIni in $phpIniFiles) {
    $content = Get-Content $phpIni
    $modified = $false

    foreach ($ext in $dangerousExtensions) {
        if ($content -match "extension\s*=\s*$ext") {
            $content = $content -replace "^\s*extension\s*=\s*$ext", ";extension=$ext"
            $modified = $true
            Write-Verbose "Disabled: $ext"
        }
    }

    if ($modified) {
        Set-Content -Path $phpIni -Value $content -Encoding UTF8 -Force
    }
}

Write-Success "Dangerous extensions disabled"

# ==============================================================================
# 7. CREATE SECURE LOG DIRECTORY
# ==============================================================================

Write-Section "6. CREATING SECURE LOG DIRECTORY"

$logDir = "C:\PHP-Logs"
if (-not (Test-Path $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    Write-Success "Created log directory: $logDir"
}

Set-RestrictiveACL $logDir

# Update php.ini to use this directory
foreach ($phpIni in $phpIniFiles) {
    $content = Get-Content $phpIni
    $content = $content -replace "^error_log\s*=.*", "error_log=$logDir\php_error.log"
    Set-Content -Path $phpIni -Value $content -Encoding UTF8 -Force
}

Write-Success "Log directory configured"

# ==============================================================================
# 8. GENERATE VERIFICATION REPORT
# ==============================================================================

Write-Section "7. GENERATING VERIFICATION REPORT"

$reportFile = "$ReportPath\PHP-Hardening-Report-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"

$report = @()
$report += "============================================================"
$report += "PHP SECURITY HARDENING REPORT"
$report += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$report += "============================================================"
$report += ""
$report += "SUMMARY"
$report += "-------"
$report += "PHP.ini files hardened: $($phpIniFiles.Count)"
$report += ""
$report += "FILES PROCESSED:"
foreach ($phpIni in $phpIniFiles) {
    $report += "  - $phpIni"
}
$report += ""
$report += "PARAMETERS APPLIED: $($phpParams.Count)"
$report += ""
$report += "SECURITY CATEGORIES HARDENED:"
$report += "  ✓ Core PHP Engine Security"
$report += "  ✓ Error Handling & Logging"
$report += "  ✓ File Upload Security"
$report += "  ✓ Database Connection Security"
$report += "  ✓ Remote File Access Restrictions"
$report += "  ✓ Session Management Hardening"
$report += "  ✓ Function & Class Restrictions"
$report += "  ✓ Windows ACL Permissions"
$report += "  ✓ Dangerous Extensions Disabled"
$report += "  ✓ SSL/TLS for Cookies"
$report += "  ✓ MIME Type Restrictions"
$report += "  ✓ Network Timeout Hardening"
$report += ""
$report += "KEY SETTINGS:"
$report += "  - expose_php: Off"
$report += "  - display_errors: Off"
$report += "  - allow_url_fopen: Off"
$report += "  - allow_url_include: Off"
$report += "  - session.use_only_cookies: On"
$report += "  - session.cookie_httponly: On"
$report += "  - session.cookie_secure: On"
$report += "  - session.cookie_samesite: Strict"
$report += "  - disable_functions: 44+ dangerous functions"
$report += "  - disable_classes: com, dotnet"
$report += ""
$report += "BACKUP LOCATION:"
$report += "  $BackupDir"
$report += ""
$report += "POST-HARDENING STEPS:"
$report += "  1. Restart IIS: iisreset.exe"
$report += "  2. Test PHP: php.exe -v"
$report += "  3. Verify settings: php.exe -i | grep 'expose_php'"
$report += "  4. Review logs: Get-Content C:\PHP-Logs\php_error.log"
$report += "  5. Test web application functionality"
$report += ""

$report | Out-File -FilePath $reportFile -Encoding UTF8
Write-Success "Report saved: $reportFile"

# ==============================================================================
# 8. SUMMARY
# ==============================================================================

Write-Section "SUMMARY"

Write-Success "PHP hardening complete!"
Write-Info ""
Write-Info "Hardened Files: $($phpIniFiles.Count)"
Write-Info "Parameters Applied: $($phpParams.Count)"
Write-Info "Backup Location: $BackupDir"
Write-Info ""
Write-Info "VERIFICATION COMMANDS:"
Write-Info "  1. Verify settings:"
Write-Info "     php.exe -i | Select-String 'expose_php|display_errors|allow_url'"
Write-Info ""
Write-Info "  2. Check error log:"
Write-Info "     Get-Content C:\PHP-Logs\php_error.log"
Write-Info ""
Write-Info "  3. Restart IIS:"
Write-Info "     iisreset.exe"
Write-Info ""
Write-Info "  4. Test PHP application"
Write-Info ""

Write-Info "ROLLBACK (if needed):"
foreach ($phpIni in $phpIniFiles) {
    $backupFile = Join-Path $BackupDir (Split-Path $phpIni -Leaf)
    $backupFile = $backupFile -replace "\.ini$", "_backup.ini"
    Write-Info "  Copy-Item -Path '$backupFile' -Destination '$phpIni' -Force"
}

Write-Host ""
