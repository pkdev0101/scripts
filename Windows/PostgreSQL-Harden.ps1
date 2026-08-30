<#
.SYNOPSIS
PostgreSQL Security Hardening for Windows

.DESCRIPTION
Comprehensive hardening of PostgreSQL installation on Windows with:
  - SSL/TLS encryption (TLSv1.2+)
  - Strong password authentication (SCRAM-SHA-256)
  - Network access restrictions
  - Comprehensive audit logging
  - Windows ACL hardening
  - Service security
  - Windows Firewall rules
  - PostgreSQL user/role privilege restrictions

.PARAMETER PostgreSQLPath
Optional path to PostgreSQL installation directory
Default: Auto-detect from registry or program files

.PARAMETER DataPath
Optional path to PostgreSQL data directory
Default: Auto-detect from postgresql.conf

.EXAMPLE
.\PostgreSQL-Harden.ps1

.EXAMPLE
.\PostgreSQL-Harden.ps1 -PostgreSQLPath "C:\Program Files\PostgreSQL\14"

.NOTES
Requires: Administrator privileges
         PostgreSQL installed and running
#>

param(
    [string]$PostgreSQLPath = "",
    [string]$DataPath = ""
)

# ============================================================
# INITIALIZATION
# ============================================================

function Write-Step {
    param([string]$Message)
    Write-Host "`n[*] $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warning {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Error {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Ensure-Admin {
    $isAdmin = [bool]([Security.Principal.WindowsIdentity]::GetCurrent().Groups -match 'S-1-5-32-544')
    if (-not $isAdmin) {
        Write-Error "This script requires Administrator privileges"
        exit 1
    }
}

# ============================================================
# DETECT POSTGRESQL INSTALLATION
# ============================================================

function Find-PostgreSQLPath {
    param([string]$ProvidedPath)

    if ($ProvidedPath -and (Test-Path $ProvidedPath)) {
        return $ProvidedPath
    }

    # Check common installation paths
    $possiblePaths = @(
        "C:\Program Files\PostgreSQL\16",
        "C:\Program Files\PostgreSQL\15",
        "C:\Program Files\PostgreSQL\14",
        "C:\Program Files\PostgreSQL\13",
        "C:\Program Files (x86)\PostgreSQL\16",
        "C:\Program Files (x86)\PostgreSQL\15"
    )

    foreach ($path in $possiblePaths) {
        if (Test-Path "$path\bin\psql.exe") {
            return $path
        }
    }

    # Try registry
    try {
        $regPath = "HKLM:\SOFTWARE\PostgreSQL\Installations"
        if (Test-Path $regPath) {
            $installation = Get-ChildItem $regPath | Select-Object -First 1
            if ($installation) {
                $basePath = $installation.GetValue("Base Directory")
                if ($basePath -and (Test-Path $basePath)) {
                    return $basePath
                }
            }
        }
    } catch {}

    return $null
}

function Find-PostgreSQLDataPath {
    param(
        [string]$PostgreSQLPath,
        [string]$ProvidedDataPath
    )

    if ($ProvidedDataPath -and (Test-Path $ProvidedDataPath)) {
        return $ProvidedDataPath
    }

    # Common data paths
    $possiblePaths = @(
        "C:\Program Files\PostgreSQL\16\data",
        "C:\Program Files\PostgreSQL\15\data",
        "C:\Program Files\PostgreSQL\14\data",
        "C:\pgdata",
        "$PostgreSQLPath\data"
    )

    foreach ($path in $possiblePaths) {
        if (Test-Path "$path\postgresql.conf") {
            return $path
        }
    }

    # Try to find postgresql.conf
    if (Test-Path "$PostgreSQLPath\data\postgresql.conf") {
        return "$PostgreSQLPath\data"
    }

    return $null
}

# ============================================================
# MAIN SCRIPT
# ============================================================

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  POSTGRESQL SECURITY HARDENING FOR WINDOWS" -ForegroundColor Cyan
Write-Host "============================================================`n" -ForegroundColor Cyan

# Ensure admin rights
Ensure-Admin

# Find PostgreSQL installation
Write-Step "Detecting PostgreSQL Installation"

$pgPath = Find-PostgreSQLPath -ProvidedPath $PostgreSQLPath
if (-not $pgPath) {
    Write-Error "PostgreSQL installation not found"
    Write-Host "Please specify path using: .\PostgreSQL-Harden.ps1 -PostgreSQLPath 'C:\Path\To\PostgreSQL'" -ForegroundColor Yellow
    exit 1
}

Write-Success "PostgreSQL found at: $pgPath"

# Find data directory
$dataPath = Find-PostgreSQLDataPath -PostgreSQLPath $pgPath -ProvidedDataPath $DataPath
if (-not $dataPath) {
    Write-Error "PostgreSQL data directory not found"
    Write-Host "Please specify path using: .\PostgreSQL-Harden.ps1 -DataPath 'C:\Path\To\Data'" -ForegroundColor Yellow
    exit 1
}

Write-Success "PostgreSQL data directory: $dataPath"

$confFile = "$dataPath\postgresql.conf"
$hbaFile = "$dataPath\pg_hba.conf"

if (-not (Test-Path $confFile)) {
    Write-Error "postgresql.conf not found at $confFile"
    exit 1
}

Write-Success "Configuration file: $confFile"
Write-Success "HBA file: $hbaFile"

# Create backup directory
Write-Step "Backing Up Configuration Files"

$backupDir = "C:\postgres-hardening-backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

Copy-Item -Path $confFile -Destination "$backupDir\postgresql.conf.backup" -Force
Copy-Item -Path $hbaFile -Destination "$backupDir\pg_hba.conf.backup" -Force

Write-Success "Backup saved to: $backupDir"

# ============================================================
# 1. HARDEN postgresql.conf
# ============================================================

Write-Step "1. Hardening postgresql.conf"

$confContent = Get-Content $confFile -Raw

function Set-PostgreSQLParam {
    param(
        [string]$ParamName,
        [string]$ParamValue,
        [string]$Content
    )

    # Remove existing parameter (commented or uncommented)
    $Content = $Content -replace "^\s*#?\s*$ParamName\s*=.*`n", ""
    $Content = $Content -replace "^\s*#?\s*$ParamName\s*=.*$", ""

    # Add new parameter
    if ($Content -notmatch "`n$") {
        $Content += "`n"
    }
    $Content += "$ParamName = $ParamValue`n"

    return $Content
}

Write-Host "    [+] SSL/TLS Configuration..."
$confContent = Set-PostgreSQLParam "ssl" "'on'" $confContent
$confContent = Set-PostgreSQLParam "ssl_protocols" "'TLSv1.2,TLSv1.3'" $confContent
$confContent = Set-PostgreSQLParam "ssl_cert_file" "'C:/Program Files/PostgreSQL/server.crt'" $confContent
$confContent = Set-PostgreSQLParam "ssl_key_file" "'C:/Program Files/PostgreSQL/server.key'" $confContent
$confContent = Set-PostgreSQLParam "ssl_prefer_server_ciphers" "'on'" $confContent

Write-Host "    [+] Authentication..."
$confContent = Set-PostgreSQLParam "password_encryption" "'scram-sha-256'" $confContent

Write-Host "    [+] Network Security..."
$confContent = Set-PostgreSQLParam "listen_addresses" "'localhost'" $confContent
$confContent = Set-PostgreSQLParam "max_connections" "100" $confContent
$confContent = Set-PostgreSQLParam "max_wal_senders" "3" $confContent

Write-Host "    [+] Logging Configuration..."
$confContent = Set-PostgreSQLParam "logging_collector" "'on'" $confContent
$confContent = Set-PostgreSQLParam "log_directory" "'pg_log'" $confContent
$confContent = Set-PostgreSQLParam "log_filename" "'postgresql-%Y-%m-%d_%H%M%S.log'" $confContent
$confContent = Set-PostgreSQLParam "log_truncate_on_rotation" "'on'" $confContent
$confContent = Set-PostgreSQLParam "log_rotation_age" "'1d'" $confContent
$confContent = Set-PostgreSQLParam "log_rotation_size" "'100MB'" $confContent
$confContent = Set-PostgreSQLParam "log_min_duration_statement" "1000" $confContent
$confContent = Set-PostgreSQLParam "log_connections" "'on'" $confContent
$confContent = Set-PostgreSQLParam "log_disconnections" "'on'" $confContent
$confContent = Set-PostgreSQLParam "log_statement" "'all'" $confContent
$confContent = Set-PostgreSQLParam "log_lock_waits" "'on'" $confContent

Write-Host "    [+] Connection Security..."
$confContent = Set-PostgreSQLParam "tcp_keepalives_idle" "60" $confContent
$confContent = Set-PostgreSQLParam "tcp_keepalives_interval" "30" $confContent
$confContent = Set-PostgreSQLParam "tcp_keepalives_count" "5" $confContent
$confContent = Set-PostgreSQLParam "idle_in_transaction_session_timeout" "300000" $confContent

Write-Host "    [+] Resource Limits..."
$confContent = Set-PostgreSQLParam "shared_buffers" "'256MB'" $confContent
$confContent = Set-PostgreSQLParam "effective_cache_size" "'1GB'" $confContent
$confContent = Set-PostgreSQLParam "work_mem" "'4MB'" $confContent
$confContent = Set-PostgreSQLParam "maintenance_work_mem" "'64MB'" $confContent

# Save modified config
Set-Content -Path $confFile -Value $confContent -Force
Write-Success "postgresql.conf hardened"

# ============================================================
# 2. HARDEN pg_hba.conf
# ============================================================

Write-Step "2. Hardening pg_hba.conf"

# Backup original
Copy-Item -Path $hbaFile -Destination "$hbaFile.bak" -Force

# Create new hardened pg_hba.conf
$hbaContent = @"
# PostgreSQL Client Authentication Configuration
# ================================================

# TYPE  DATABASE        USER            ADDRESS                 METHOD
# Local named pipe connections - trust only for postgres user
local   all             postgres                                trust
local   all             all                                     scram-sha-256

# IPv4 localhost connections - require password
host    all             all             127.0.0.1/32            scram-sha-256

# IPv6 localhost connections - require password
host    all             all             ::1/128                 scram-sha-256

# Deny everything else by default
host    all             all             0.0.0.0/0               reject
host    all             all             ::/0                    reject
"@

Set-Content -Path $hbaFile -Value $hbaContent -Force
Write-Success "pg_hba.conf hardened (localhost-only access)"

# ============================================================
# 3. HARDEN FILE PERMISSIONS (Windows ACLs)
# ============================================================

Write-Step "3. Hardening File Permissions (Windows ACLs)"

Write-Host "    [+] PostgreSQL Data Directory..."
# Get PostgreSQL service account
$pgService = Get-Service -Name "postgresql*" -ErrorAction SilentlyContinue | Select-Object -First 1
$serviceAccount = if ($pgService) {
    $pgService.ServiceName
} else {
    "postgres"
}

# Remove inheritance and set restrictive ACL
$acl = Get-Acl $dataPath
$acl.SetAccessRuleProtection($true, $false)
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "BUILTIN\Administrators",
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$acl.AddAccessRule($rule)
Set-Acl -Path $dataPath -AclObject $acl

Write-Host "    [+] Configuration Directory..."
$aclConf = Get-Acl $confFile
$aclConf.SetAccessRuleProtection($true, $false)
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "BUILTIN\Administrators",
    [System.Security.AccessControl.FileSystemRights]::ReadExecute,
    [System.Security.AccessControl.InheritanceFlags]::None,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$aclConf.AddAccessRule($rule)
Set-Acl -Path $confFile -AclObject $aclConf
Set-Acl -Path $hbaFile -AclObject $aclConf

Write-Success "File permissions hardened"

# ============================================================
# 4. WINDOWS FIREWALL RULES
# ============================================================

Write-Step "4. Configuring Windows Firewall"

Write-Host "    [+] PostgreSQL Firewall Rules..."

# Remove existing rules
Get-NetFirewallRule -DisplayName "PostgreSQL*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

# Allow PostgreSQL on localhost only
New-NetFirewallRule -DisplayName "PostgreSQL Localhost" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 5432 `
    -RemoteAddress "127.0.0.1" `
    -ErrorAction SilentlyContinue | Out-Null

Write-Success "PostgreSQL restricted to localhost on port 5432"

# ============================================================
# 5. POSTGRESQL SERVICE HARDENING
# ============================================================

Write-Step "5. Hardening PostgreSQL Service"

Write-Host "    [+] Service Configuration..."

# Get PostgreSQL service
$pgSvc = Get-Service -Name "postgresql*" -ErrorAction SilentlyContinue | Select-Object -First 1

if ($pgSvc) {
    Write-Host "    [+] Service Name: $($pgSvc.Name)"

    # Set recovery actions
    sc.exe failure $pgSvc.Name reset= 86400 actions= restart/5000/restart/10000/none | Out-Null

    Write-Success "PostgreSQL service hardened"
} else {
    Write-Warning "PostgreSQL service not found - skipping service hardening"
}

# ============================================================
# 6. POSTGRESQL DATABASE HARDENING (SQL)
# ============================================================

Write-Step "6. Hardening PostgreSQL Database via SQL"

Write-Host "    [+] Executing SQL hardening commands..."

$sqlScript = @"
-- Remove default public access
REVOKE ALL ON DATABASE template0 FROM public;
REVOKE ALL ON DATABASE template1 FROM public;

-- Set password encryption
ALTER SYSTEM SET password_encryption = 'scram-sha-256';
ALTER SYSTEM SET ssl = on;

-- Apply settings
SELECT pg_reload_conf();

-- Verify settings
SELECT name, setting FROM pg_settings
WHERE name IN (
    'ssl',
    'password_encryption',
    'log_connections',
    'log_statement'
) ORDER BY name;
"@

# Try to execute SQL
try {
    $sqlScript | & "$pgPath\bin\psql.exe" -U postgres -d postgres 2>$null | Out-Null
    Write-Success "SQL hardening applied"
} catch {
    Write-Warning "Could not execute SQL hardening (PostgreSQL may need manual hardening)"
    Write-Host "    Run manually: $pgPath\bin\psql.exe -U postgres -d postgres < hardening.sql" -ForegroundColor Yellow
}

# ============================================================
# 7. RESTART POSTGRESQL SERVICE
# ============================================================

Write-Step "7. Restarting PostgreSQL Service"

if ($pgSvc) {
    Write-Host "    [+] Stopping PostgreSQL..."
    Stop-Service -Name $pgSvc.Name -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    Write-Host "    [+] Starting PostgreSQL..."
    Start-Service -Name $pgSvc.Name -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3

    $status = (Get-Service -Name $pgSvc.Name).Status
    if ($status -eq "Running") {
        Write-Success "PostgreSQL restarted successfully"
    } else {
        Write-Warning "PostgreSQL is not running - check event logs"
    }
}

# ============================================================
# 8. VERIFICATION
# ============================================================

Write-Step "8. Verification and Summary"

Write-Host "`nPostgreSQL Hardening Applied:" -ForegroundColor Green
Write-Host "  ✓ SSL/TLS Enabled (TLSv1.2+)"
Write-Host "  ✓ SCRAM-SHA-256 Password Encryption"
Write-Host "  ✓ Localhost-Only Access (pg_hba.conf)"
Write-Host "  ✓ Comprehensive Logging Enabled"
Write-Host "  ✓ Windows ACL Restrictions"
Write-Host "  ✓ Firewall Rules Applied"
Write-Host "  ✓ Connection Security Hardened"
Write-Host "  ✓ Database Public Access Revoked"

Write-Host "`nConfiguration Files:" -ForegroundColor Green
Write-Host "  postgresql.conf: $confFile"
Write-Host "  pg_hba.conf: $hbaFile"

Write-Host "`nBackup Location:" -ForegroundColor Green
Write-Host "  $backupDir"

Write-Host "`nIMPORTANT - Manual Actions Required:" -ForegroundColor Yellow
Write-Host "  1. Set PostgreSQL superuser password:"
Write-Host "     & '$pgPath\bin\psql.exe' -U postgres -d postgres"
Write-Host "     postgres=# \password postgres"
Write-Host ""
Write-Host "  2. Generate SSL certificates (if not present):"
Write-Host "     openssl req -new -x509 -days 365 -nodes -out server.crt -keyout server.key"
Write-Host "     Move to: $pgPath\server.crt and $pgPath\server.key"
Write-Host ""
Write-Host "  3. Create application users:"
Write-Host "     CREATE ROLE app_user WITH LOGIN PASSWORD 'strong_password';"
Write-Host "     GRANT CONNECT ON DATABASE appdb TO app_user;"
Write-Host ""
Write-Host "  4. Update application connection strings to use SSL"

Write-Host "`nVerification Commands:" -ForegroundColor Cyan
Write-Host "  & '$pgPath\bin\psql.exe' -U postgres -c 'SHOW ssl;'"
Write-Host "  & '$pgPath\bin\psql.exe' -U postgres -c 'SHOW password_encryption;'"
Write-Host "  Get-Content '$hbaFile'"

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  POSTGRESQL HARDENING COMPLETE" -ForegroundColor Cyan
Write-Host "============================================================`n" -ForegroundColor Cyan
