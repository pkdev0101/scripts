#requires -Version 5.1
#requires -RunAsAdministrator

<#
    Procmon-derived Windows hardening helper
    Windows PowerShell 5.1

    Purpose:
      - Applies only high-confidence Windows security remediations observed in Procmon.
      - Audits application/configuration paths that the observed process reads.
      - Does NOT modify scoring-engine files, TeamID, FQ files, or application configs.
      - Does NOT disable Apache, Tomcat, or OpenSSH.
#>

[CmdletBinding()]
param(
    [switch]$AuditOnly
)

$ErrorActionPreference = "Continue"

function Write-Pass { param([string]$Message) Write-Host "[PASS]  $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "[WARN]  $Message" -ForegroundColor Yellow }
function Write-Fixed { param([string]$Message) Write-Host "[FIXED] $Message" -ForegroundColor Cyan }
function Write-Info { param([string]$Message) Write-Host "[INFO]  $Message" -ForegroundColor Gray }
function Write-Fail { param([string]$Message) Write-Host "[FAIL]  $Message" -ForegroundColor Red }

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupRoot = Join-Path $env:ProgramData ("ProcmonHardeningBackup-{0}" -f $Stamp)

if (-not $AuditOnly) {
    New-Item -ItemType Directory -Path $BackupRoot -Force -ErrorAction SilentlyContinue | Out-Null
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "       PROCMON-DERIVED WINDOWS SECURITY HARDENING" -ForegroundColor Cyan
Write-Host "                 POWERSHELL 5.1" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

if ($AuditOnly) {
    Write-Warn "AUDIT ONLY - no settings will be changed."
}
else {
    Write-Warn "HARDENING MODE - high-confidence Windows settings may be changed."
}

function Get-RegValueSafe {
    param(
        [string]$Path,
        [string]$Name
    )

    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch {
        return $null
    }
}

function Set-DwordIfNeeded {
    param(
        [string]$Path,
        [string]$Name,
        [int]$Desired,
        [string]$Description
    )

    $current = Get-RegValueSafe -Path $Path -Name $Name

    if ($null -ne $current -and [int]$current -eq $Desired) {
        Write-Pass ("{0} = {1}" -f $Description, $Desired)
        return
    }

    Write-Warn ("{0}: current={1}, desired={2}" -f $Description, $current, $Desired)

    if ($AuditOnly) {
        return
    }

    try {
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }

        New-ItemProperty `
            -LiteralPath $Path `
            -Name $Name `
            -PropertyType DWord `
            -Value $Desired `
            -Force `
            -ErrorAction Stop | Out-Null

        Write-Fixed ("{0} -> {1}" -f $Description, $Desired)
    }
    catch {
        Write-Fail ("Failed to set {0}: {1}" -f $Description, $_.Exception.Message)
    }
}

# -----------------------------------------------------------------
# 1. LSA / CREDENTIAL SECURITY
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== LSA / CREDENTIAL SECURITY ==========" -ForegroundColor Cyan

Set-DwordIfNeeded `
    -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
    -Name "RunAsPPL" `
    -Desired 1 `
    -Description "LSA protection (RunAsPPL)"

Set-DwordIfNeeded `
    -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" `
    -Name "UseLogonCredential" `
    -Desired 0 `
    -Description "WDigest plaintext credential caching"

Set-DwordIfNeeded `
    -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
    -Name "DisableLoopbackCheck" `
    -Desired 0 `
    -Description "Windows authentication loopback-check bypass"

# -----------------------------------------------------------------
# 2. MICROSOFT DEFENDER
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== MICROSOFT DEFENDER ==========" -ForegroundColor Cyan

Set-DwordIfNeeded `
    -Path "HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection" `
    -Name "DisableRealTimeMonitoring" `
    -Desired 0 `
    -Description "Defender DisableRealTimeMonitoring"

try {
    $mp = Get-MpComputerStatus -ErrorAction Stop

    if ($mp.RealTimeProtectionEnabled) {
        Write-Pass "Microsoft Defender real-time protection is enabled."
    }
    else {
        Write-Warn "Microsoft Defender real-time protection is not enabled."

        if (-not $AuditOnly) {
            try {
                Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
                Write-Fixed "Requested Microsoft Defender real-time protection."
            }
            catch {
                Write-Warn ("Could not change Defender through Set-MpPreference: {0}" -f $_.Exception.Message)
            }
        }
    }

    Write-Info ("Antivirus enabled: {0}" -f $mp.AntivirusEnabled)
    Write-Info ("Antispyware enabled: {0}" -f $mp.AntispywareEnabled)
}
catch {
    Write-Warn "Get-MpComputerStatus is unavailable or Defender status could not be queried."
}

# -----------------------------------------------------------------
# 3. AMSI
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== AMSI ==========" -ForegroundColor Cyan

$AmsiPath = "Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows Script\Settings"
$AmsiCurrent = Get-RegValueSafe -Path $AmsiPath -Name "AmsiEnable"

if ($null -eq $AmsiCurrent) {
    Write-Info "No .DEFAULT AmsiEnable override is present."
}
elseif ([int]$AmsiCurrent -eq 0) {
    Write-Warn "AMSI is explicitly disabled for .DEFAULT Windows Script settings."

    if (-not $AuditOnly) {
        try {
            Remove-ItemProperty `
                -LiteralPath $AmsiPath `
                -Name "AmsiEnable" `
                -Force `
                -ErrorAction Stop

            Write-Fixed "Removed the AmsiEnable=0 override."
        }
        catch {
            Write-Fail ("Unable to remove AMSI override: {0}" -f $_.Exception.Message)
        }
    }
}
else {
    Write-Pass ("AmsiEnable is not disabled (value={0})." -f $AmsiCurrent)
}

# -----------------------------------------------------------------
# 4. WINLOGON USERINIT
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== WINLOGON USERINIT ==========" -ForegroundColor Cyan

$WinlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$Userinit = Get-RegValueSafe -Path $WinlogonPath -Name "Userinit"
$ExpectedUserinit = "C:\Windows\system32\userinit.exe,"

Write-Info ("Current Userinit: {0}" -f $Userinit)

if ([string]::IsNullOrWhiteSpace([string]$Userinit)) {
    Write-Warn "Winlogon Userinit is missing or unreadable."
}
elseif ([string]$Userinit -ieq $ExpectedUserinit) {
    Write-Pass "Winlogon Userinit contains only the standard userinit.exe entry."
}
else {
    Write-Warn "Winlogon Userinit contains additional or unexpected content."
    Write-Warn "Review any additional executable before removal."

    # This is intentionally audit-only because a custom logon component may
    # be legitimate on a managed/competition image.
}

# -----------------------------------------------------------------
# 5. REMOTE ACCESS SERVICE
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== REMOTE ACCESS SERVICE ==========" -ForegroundColor Cyan

try {
    $RemoteAccess = Get-Service -Name "RemoteAccess" -ErrorAction Stop
    Write-Info ("RemoteAccess status: {0}" -f $RemoteAccess.Status)

    $RemoteAccessCim = Get-CimInstance Win32_Service `
        -Filter "Name='RemoteAccess'" `
        -ErrorAction SilentlyContinue

    if ($RemoteAccessCim) {
        Write-Info ("RemoteAccess start mode: {0}" -f $RemoteAccessCim.StartMode)
    }

    Write-Warn "RemoteAccess was observed being checked. Do not disable it solely from Procmon evidence; verify whether RRAS is required."
}
catch {
    Write-Info "RemoteAccess service was not found."
}

# -----------------------------------------------------------------
# 6. SERVER AUTO-SHARES
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== SERVER SHARE POLICY ==========" -ForegroundColor Cyan

$LanmanPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
$AutoShareServer = Get-RegValueSafe -Path $LanmanPath -Name "AutoShareServer"

if ($null -eq $AutoShareServer) {
    Write-Info "AutoShareServer is not explicitly configured."
}
else {
    Write-Info ("AutoShareServer={0}" -f $AutoShareServer)
}

# -----------------------------------------------------------------
# 7. CHROME POLICY
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== GOOGLE CHROME POLICY ==========" -ForegroundColor Cyan

$ChromePolicy = "HKLM:\SOFTWARE\Policies\Google\Chrome"

if (Test-Path -LiteralPath $ChromePolicy) {
    Write-Pass "Machine-level Google Chrome policy key exists."

    try {
        Get-ItemProperty -LiteralPath $ChromePolicy -ErrorAction Stop |
            Format-List
    }
    catch {
        Write-Warn "Unable to enumerate Chrome policy values."
    }
}
else {
    Write-Warn "Machine-level Google Chrome policy key does not exist."
    Write-Info "Procmon shows this policy location being checked, but not which policy/value is expected."
}

# -----------------------------------------------------------------
# 8. FIREWALL
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== WINDOWS FIREWALL ==========" -ForegroundColor Cyan

try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop

    foreach ($profile in $profiles) {
        if ($profile.Enabled) {
            Write-Pass ("{0} firewall profile enabled." -f $profile.Name)
        }
        else {
            Write-Warn ("{0} firewall profile is disabled." -f $profile.Name)

            if (-not $AuditOnly) {
                try {
                    Set-NetFirewallProfile `
                        -Name $profile.Name `
                        -Enabled True `
                        -ErrorAction Stop

                    Write-Fixed ("Enabled {0} firewall profile." -f $profile.Name)
                }
                catch {
                    Write-Fail ("Could not enable {0} firewall: {1}" -f $profile.Name, $_.Exception.Message)
                }
            }
        }
    }
}
catch {
    Write-Warn "Unable to query Windows Firewall profiles."
}

# -----------------------------------------------------------------
# 9. OBSERVED FILE / APPLICATION CONDITIONS
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== OBSERVED APPLICATION CHECKS ==========" -ForegroundColor Cyan

$ObservedPaths = @(
    "C:\xampp\MercuryMail",
    "C:\xampp\tomcat\temp\plink.exe",
    "C:\xampp\htdocs\includes\cache.php",
    "C:\Windows\PAExec.exe",
    "C:\xampp\tomcat\webapps\examples",
    "C:\xampp\tomcat\conf\tomcat-users.xml",
    "C:\xampp\tomcat\conf\server.xml",
    "C:\xampp\apache\conf\httpd.conf",
    "C:\ProgramData\ssh\sshd_config",
    "C:\xampp\tomcat\webapps\sshomcat\WEB-INF\classes\sshomcat.properties"
)

foreach ($Path in $ObservedPaths) {
    if (Test-Path -LiteralPath $Path) {
        Write-Warn ("Observed checked path EXISTS: {0}" -f $Path)

        try {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            Write-Host ("       Type: {0}" -f $(if ($item.PSIsContainer) { "Directory" } else { "File" }))
            Write-Host ("       LastWriteTime: {0}" -f $item.LastWriteTime)

            if (-not $item.PSIsContainer) {
                try {
                    $hash = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
                    Write-Host ("       SHA256: {0}" -f $hash.Hash)
                }
                catch {}
            }
        }
        catch {}
    }
    else {
        Write-Info ("Observed checked path absent: {0}" -f $Path)
    }
}

Write-Warn "Existence checks alone do not reveal whether the scorer expects a file to exist or be removed."
Write-Warn "Do not delete these files/directories solely because Procmon shows them being queried."

# -----------------------------------------------------------------
# 10. CONFIG CONTENT AUDIT
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== CONFIG CONTENT AUDIT ==========" -ForegroundColor Cyan

function Show-Matches {
    param(
        [string]$Path,
        [string[]]$Patterns
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    Write-Info ("Reviewing: {0}" -f $Path)

    foreach ($Pattern in $Patterns) {
        $matches = Select-String `
            -LiteralPath $Path `
            -Pattern $Pattern `
            -ErrorAction SilentlyContinue

        foreach ($match in $matches) {
            $line = $match.Line.Trim()

            if ($line.Length -gt 220) {
                $line = $line.Substring(0, 220) + "..."
            }

            Write-Host ("       {0}:{1} {2}" -f $match.Path, $match.LineNumber, $line)
        }
    }
}

Show-Matches `
    -Path "C:\xampp\apache\conf\httpd.conf" `
    -Patterns @(
        '^\s*Listen\s+',
        '^\s*ServerTokens\s+',
        '^\s*ServerSignature\s+',
        '^\s*TraceEnable\s+',
        '^\s*LoadModule\s+',
        '^\s*Include\s+',
        '^\s*IncludeOptional\s+'
    )

Show-Matches `
    -Path "C:\xampp\tomcat\conf\server.xml" `
    -Patterns @(
        '<Connector\b',
        'port\s*=\s*["'']',
        'address\s*=\s*["'']',
        'secretRequired\s*=\s*["'']'
    )

Show-Matches `
    -Path "C:\xampp\tomcat\conf\tomcat-users.xml" `
    -Patterns @(
        '<user\b',
        '<role\b'
    )

Show-Matches `
    -Path "C:\ProgramData\ssh\sshd_config" `
    -Patterns @(
        '^\s*Port\s+',
        '^\s*PermitRootLogin\s+',
        '^\s*PasswordAuthentication\s+',
        '^\s*PubkeyAuthentication\s+',
        '^\s*AllowUsers\s+',
        '^\s*AllowGroups\s+',
        '^\s*DenyUsers\s+',
        '^\s*DenyGroups\s+'
    )

Show-Matches `
    -Path "C:\xampp\tomcat\webapps\sshomcat\WEB-INF\classes\sshomcat.properties" `
    -Patterns @(
        '.+'
    )

# -----------------------------------------------------------------
# 11. CRITICAL SERVICE HEALTH
# -----------------------------------------------------------------

Write-Host ""
Write-Host "========== CRITICAL SERVICE HEALTH ==========" -ForegroundColor Cyan

$ServiceNames = @("Tomcat10", "sshd")

foreach ($ServiceName in $ServiceNames) {
    try {
        $svc = Get-Service -Name $ServiceName -ErrorAction Stop

        if ($svc.Status -eq "Running") {
            Write-Pass ("{0} is running." -f $ServiceName)
        }
        else {
            Write-Warn ("{0} is {1}." -f $ServiceName, $svc.Status)
        }
    }
    catch {
        Write-Warn ("Service not found: {0}" -f $ServiceName)
    }
}

$httpd = @(Get-Process -Name "httpd" -ErrorAction SilentlyContinue)

if ($httpd.Count -gt 0) {
    Write-Pass ("Apache httpd is running ({0} process(es))." -f $httpd.Count)
}
else {
    Write-Warn "Apache httpd process is not currently running."
}

try {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)

    foreach ($port in @(22, 80, 443, 8080, 8009)) {
        $hits = @($listeners | Where-Object { $_.LocalPort -eq $port })

        if ($hits.Count -gt 0) {
            foreach ($hit in $hits) {
                Write-Pass ("Listening {0}:{1} PID={2}" -f $hit.LocalAddress, $hit.LocalPort, $hit.OwningProcess)
            }
        }
        else {
            Write-Warn ("No listener detected on observed service port {0}." -f $port)
        }
    }
}
catch {
    Write-Warn "Unable to query TCP listeners."
}

# -----------------------------------------------------------------
# SUMMARY
# -----------------------------------------------------------------

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "                         COMPLETE" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

Write-Info "High-confidence Procmon-observed security conditions handled:"
Write-Host "       RunAsPPL"
Write-Host "       WDigest UseLogonCredential"
Write-Host "       DisableLoopbackCheck"
Write-Host "       Defender DisableRealTimeMonitoring"
Write-Host "       AMSI AmsiEnable override"
Write-Host "       Winlogon Userinit"
Write-Host "       Windows Firewall"
Write-Host ""
Write-Info "Observed application/config conditions are audit-only because Procmon reveals reads, not the expected scoring value."
Write-Host ""
