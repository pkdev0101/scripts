# FileZilla-Secure.ps1
# Run PowerShell as Administrator
# Purpose: Secure FileZilla Server / FTPS for CyberPatriot-style hardening

Write-Host "Starting FileZilla Server hardening..." -ForegroundColor Cyan

# -----------------------------
# Admin check
# -----------------------------
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")

if (-not $IsAdmin) {
    Write-Host "ERROR: Run PowerShell as Administrator." -ForegroundColor Red
    exit
}

# -----------------------------
# Variables
# -----------------------------
$BackupRoot = "C:\CP_Backups\FileZilla_$(Get-Date -Format yyyyMMdd_HHmmss)"
$CertDir = "C:\CP_Backups\FileZilla_Cert"
$CertCrt = Join-Path $CertDir "filezilla-ftps.crt"
$CertKey = Join-Path $CertDir "filezilla-ftps.key"

New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

# -----------------------------
# Find FileZilla services
# -----------------------------
$FzServices = Get-Service | Where-Object {
    $_.Name -like "*filezilla*" -or $_.DisplayName -like "*filezilla*"
}

Write-Host "`nFileZilla services found:" -ForegroundColor Cyan
$FzServices | Select-Object Name, DisplayName, Status, StartType | Format-Table -AutoSize

# -----------------------------
# Find FileZilla config folders
# -----------------------------
$PossibleConfigDirs = @(
    "$env:ProgramData\filezilla-server",
    "$env:ProgramData\FileZilla Server",
    "$env:SystemRoot\System32\config\systemprofile\AppData\Local\filezilla-server",
    "$env:SystemRoot\System32\config\systemprofile\AppData\Roaming\FileZilla Server",
    "$env:LOCALAPPDATA\filezilla-server",
    "$env:APPDATA\FileZilla Server"
)

$ConfigDirs = $PossibleConfigDirs | Where-Object { Test-Path $_ } | Select-Object -Unique

Write-Host "`nConfig folders found:" -ForegroundColor Cyan
$ConfigDirs | ForEach-Object { Write-Host $_ -ForegroundColor Yellow }

# -----------------------------
# Backup configs
# -----------------------------
foreach ($dir in $ConfigDirs) {
    try {
        $safe = ($dir -replace "[:\\]", "_")
        Copy-Item -Path $dir -Destination (Join-Path $BackupRoot $safe) -Recurse -Force
        Write-Host "Backed up: $dir" -ForegroundColor Green
    } catch {
        Write-Host "Backup failed for $dir -- $($_.Exception.Message)" -ForegroundColor Red
    }
}

# -----------------------------
# Stop Microsoft FTP service
# -----------------------------
$MSFTP = Get-Service -Name FTPSVC -ErrorAction SilentlyContinue
if ($MSFTP) {
    Stop-Service FTPSVC -Force -ErrorAction SilentlyContinue
    Set-Service FTPSVC -StartupType Disabled
    Write-Host "Stopped and disabled Microsoft FTP Service." -ForegroundColor Green
}

# -----------------------------
# Generate self-signed FTPS cert if OpenSSL exists
# -----------------------------
$OpenSSL = Get-Command openssl.exe -ErrorAction SilentlyContinue

if ($OpenSSL) {
    if (!(Test-Path $CertCrt) -or !(Test-Path $CertKey)) {
        & openssl.exe req -x509 -nodes -newkey rsa:2048 `
            -keyout $CertKey `
            -out $CertCrt `
            -sha256 `
            -days 3650 `
            -subj "/CN=$env:COMPUTERNAME"

        Write-Host "Created self-signed FTPS certificate:" -ForegroundColor Green
        Write-Host $CertCrt
        Write-Host $CertKey
    }
} else {
    Write-Host "OpenSSL not found. Create the self-signed X.509 cert in FileZilla Admin UI manually." -ForegroundColor Yellow
}

# -----------------------------
# Windows Firewall basics for FTPS
# -----------------------------
New-NetFirewallRule `
    -DisplayName "CP Allow FileZilla FTPS TCP 21" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 21 `
    -Profile Any `
    -ErrorAction SilentlyContinue | Out-Null

# FileZilla docs recommend disabling stateful FTP filtering for passive mode problems.
netsh advfirewall set global statefulftp disable | Out-Null

Write-Host "Firewall rule added for TCP 21 and stateful FTP disabled." -ForegroundColor Green

# -----------------------------
# Remove/flag anonymous users from XML configs - best effort
# -----------------------------
$XmlFiles = foreach ($dir in $ConfigDirs) {
    Get-ChildItem -Path $dir -Recurse -Include *.xml -ErrorAction SilentlyContinue
}

foreach ($file in $XmlFiles) {
    try {
        $content = Get-Content $file.FullName -Raw

        if ($content -match "anonymous") {
            Write-Host "WARNING: Found possible anonymous user/config in:" -ForegroundColor Yellow
            Write-Host $file.FullName -ForegroundColor Yellow
            Write-Host "Open FileZilla Admin UI and delete/disable anonymous users." -ForegroundColor Yellow
        }

        if ($content -match "guest|test|password") {
            Write-Host "Check possible risky account/config in: $($file.FullName)" -ForegroundColor Yellow
        }
    } catch {}
}

# -----------------------------
# Try to reload or restart FileZilla service
# -----------------------------
foreach ($svc in $FzServices) {
    try {
        sc.exe control $svc.Name paramchange | Out-Null
        Restart-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
        Write-Host "Reloaded/restarted FileZilla service: $($svc.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Could not reload/restart $($svc.Name): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# -----------------------------
# Final reminder checklist
# -----------------------------
Write-Host "`nMANUAL VERIFY IN FILEZILLA SERVER ADMIN UI:" -ForegroundColor Cyan
Write-Host "1. Server listeners: 0.0.0.0:21 = Require explicit FTP over TLS"
Write-Host "2. Server listeners: :::21 = Require explicit FTP over TLS"
Write-Host "3. Autoban: 10 tries, within 3600 sec, ban 10800 sec"
Write-Host "4. Timeouts: Login timeout 60 sec, Activity timeout 60 sec"
Write-Host "5. Performance: Threads = 4, custom TCP buffers unchecked"
Write-Host "6. FTP/FTPS security: Minimum TLS version = TLS 1.3"
Write-Host "7. TLS certificate: use the self-signed X.509 cert"
Write-Host "8. Passive mode: do not use custom port range; use default host for local connections checked"
Write-Host "9. Administrators group: no mount points unless README requires"
Write-Host "10. Users group: no mount points unless README requires"
Write-Host "11. Delete anonymous user"
Write-Host "12. Delete users not listed in README"
Write-Host "13. Valid users enabled; authentication uses system credentials"
Write-Host "14. Logging: verbose, to file, max 5 files, rotate at 100 MiB"
Write-Host "15. Updates: check once a week, stable versions only"

Write-Host "`nBackup saved to: $BackupRoot" -ForegroundColor Green
Write-Host "FileZilla hardening script complete." -ForegroundColor Green
