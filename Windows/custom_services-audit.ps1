#Requires -RunAsAdministrator
<#
Custom / Unknown Service Auditor
Windows Server 2022

AUDIT ONLY - makes no system changes.

Shows:
- Running services
- Service account
- Executable path
- PID
- Startup type
- Listening ports
- Service dependencies
- Binary/config permissions
- Everyone/Users writable paths
- Nearby config files
- Firewall rules
- Recent files
- Scheduled tasks referencing the application
#>

param(
    [string]$ServiceName = "",
    [switch]$All
)

function Section($x) {
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host $x -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Info($x) { Write-Host "[*] $x" -ForegroundColor Cyan }
function Good($x) { Write-Host "[+] $x" -ForegroundColor Green }
function Warn($x) { Write-Host "[!] $x" -ForegroundColor Yellow }
function Bad($x)  { Write-Host "[-] $x" -ForegroundColor Red }

# ============================================================
# ADMIN CHECK
# ============================================================

$admin = (
    [Security.Principal.WindowsPrincipal]
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $admin) {
    Bad "Run this script as Administrator."
    exit 1
}

Section "CUSTOM SERVICE AUDITOR"

# ============================================================
# LIST SERVICES IF NONE SPECIFIED
# ============================================================

if (-not $ServiceName) {

    Section "RUNNING NON-MICROSOFT SERVICES"

    $services = Get-CimInstance Win32_Service |
        Where-Object { $_.State -eq "Running" } |
        Sort-Object Name

    $results = foreach ($svc in $services) {

        $exe = ""

        if ($svc.PathName) {
            if ($svc.PathName -match '^"([^"]+)"') {
                $exe = $matches[1]
            }
            elseif ($svc.PathName -match '^([^\s]+\.exe)') {
                $exe = $matches[1]
            }
        }

        [PSCustomObject]@{
            Name        = $svc.Name
            DisplayName = $svc.DisplayName
            PID         = $svc.ProcessId
            Account     = $svc.StartName
            StartMode   = $svc.StartMode
            Executable  = $exe
        }
    }

    $results | Format-Table -AutoSize -Wrap

    Write-Host ""
    Info "Run again with:"
    Write-Host '  .\Custom-Service-Audit.ps1 -ServiceName "SERVICE_NAME"'
    Write-Host ""

    exit
}

# ============================================================
# FIND SERVICE
# ============================================================

$svc = Get-CimInstance Win32_Service |
    Where-Object {
        $_.Name -eq $ServiceName -or
        $_.DisplayName -eq $ServiceName
    } |
    Select-Object -First 1

if (-not $svc) {
    Bad "Service not found: $ServiceName"
    exit 1
}

Good "Found service: $($svc.Name)"

# ============================================================
# BASIC INFORMATION
# ============================================================

Section "SERVICE INFORMATION"

[PSCustomObject]@{
    Name        = $svc.Name
    DisplayName = $svc.DisplayName
    State       = $svc.State
    StartMode   = $svc.StartMode
    Account     = $svc.StartName
    PID         = $svc.ProcessId
    Path        = $svc.PathName
} | Format-List

if ($svc.StartName -match "LocalSystem") {
    Warn "Service runs as LocalSystem."
}

if ($svc.StartMode -eq "Auto") {
    Info "Service starts automatically."
}

# ============================================================
# GET EXECUTABLE
# ============================================================

Section "EXECUTABLE"

$exe = $null

if ($svc.PathName -match '^"([^"]+)"') {
    $exe = $matches[1]
}
elseif ($svc.PathName -match '^([^\s]+\.exe)') {
    $exe = $matches[1]
}

if ($exe -and (Test-Path $exe)) {

    Good "Executable: $exe"

    $item = Get-Item $exe

    Write-Host ""
    Write-Host "Size:          $($item.Length)"
    Write-Host "Created:       $($item.CreationTime)"
    Write-Host "Modified:      $($item.LastWriteTime)"
    Write-Host "Version:       $($item.VersionInfo.FileVersion)"
    Write-Host "Company:       $($item.VersionInfo.CompanyName)"
    Write-Host "Description:   $($item.VersionInfo.FileDescription)"

    try {

        $hash = Get-FileHash $exe -Algorithm SHA256

        Write-Host "SHA256:        $($hash.Hash)"

    } catch {}

}
else {
    Warn "Could not resolve executable."
}

# ============================================================
# DIGITAL SIGNATURE
# ============================================================

Section "DIGITAL SIGNATURE"

if ($exe -and (Test-Path $exe)) {

    $sig = Get-AuthenticodeSignature $exe

    Write-Host "Status: $($sig.Status)"

    if ($sig.SignerCertificate) {
        Write-Host "Signer: $($sig.SignerCertificate.Subject)"
    }

    if ($sig.Status -eq "Valid") {
        Good "Executable has a valid signature."
    }
    else {
        Warn "Executable is not validly signed. Investigate if unexpected."
    }
}

# ============================================================
# LISTENING PORTS
# ============================================================

Section "LISTENING PORTS"

$ports = @()

if ($svc.ProcessId -gt 0) {

    $ports = @(
        Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Where-Object {
                $_.OwningProcess -eq $svc.ProcessId
            }
    )

    if ($ports.Count -gt 0) {

        $ports |
            Select-Object LocalAddress, LocalPort, OwningProcess |
            Format-Table -AutoSize

        foreach ($p in $ports) {

            if (
                $p.LocalAddress -eq "0.0.0.0" -or
                $p.LocalAddress -eq "::"
            ) {
                Warn "Port $($p.LocalPort) listens on all interfaces."
            }
        }
    }
    else {
        Info "No TCP listening ports found for this PID."
    }

    $udp = @(
        Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
            Where-Object {
                $_.OwningProcess -eq $svc.ProcessId
            }
    )

    if ($udp.Count -gt 0) {

        Write-Host ""
        Info "UDP endpoints:"

        $udp |
            Select-Object LocalAddress, LocalPort, OwningProcess |
            Format-Table -AutoSize
    }
}

# ============================================================
# ACTIVE CONNECTIONS
# ============================================================

Section "ACTIVE CONNECTIONS"

if ($svc.ProcessId -gt 0) {

    $connections = @(
        Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Where-Object {
                $_.OwningProcess -eq $svc.ProcessId -and
                $_.State -eq "Established"
            }
    )

    if ($connections.Count -gt 0) {

        $connections |
            Select-Object `
                LocalAddress,
                LocalPort,
                RemoteAddress,
                RemotePort,
                State |
            Format-Table -AutoSize
    }
    else {
        Info "No established TCP connections."
    }
}

# ============================================================
# DEPENDENCIES
# ============================================================

Section "SERVICE DEPENDENCIES"

try {

    $normalService = Get-Service $svc.Name

    if ($normalService.ServicesDependedOn.Count -gt 0) {

        Info "This service depends on:"

        $normalService.ServicesDependedOn |
            Select-Object Name, DisplayName, Status |
            Format-Table -AutoSize
    }
    else {
        Info "No service dependencies."
    }

    if ($normalService.DependentServices.Count -gt 0) {

        Info "Services depending on this service:"

        $normalService.DependentServices |
            Select-Object Name, DisplayName, Status |
            Format-Table -AutoSize
    }

} catch {
    Warn "Could not enumerate dependencies."
}

# ============================================================
# EXECUTABLE ACL AUDIT
# ============================================================

Section "EXECUTABLE PERMISSIONS"

if ($exe -and (Test-Path $exe)) {

    $acl = Get-Acl $exe

    $acl.Access |
        Select-Object `
            IdentityReference,
            FileSystemRights,
            AccessControlType,
            IsInherited |
        Format-Table -AutoSize

    foreach ($rule in $acl.Access) {

        $identity = $rule.IdentityReference.Value
        $rights = $rule.FileSystemRights.ToString()

        if (
            $identity -match "Everyone|BUILTIN\\Users|Authenticated Users" -and
            $rights -match "Write|Modify|FullControl"
        ) {
            Bad "Executable may be writable by: $identity ($rights)"
        }
    }
}

# ============================================================
# APPLICATION DIRECTORY
# ============================================================

Section "APPLICATION DIRECTORY"

$appDir = $null

if ($exe) {
    $appDir = Split-Path $exe -Parent
}

if ($appDir -and (Test-Path $appDir)) {

    Good "Application directory: $appDir"

    try {

        $acl = Get-Acl $appDir

        foreach ($rule in $acl.Access) {

            $identity = $rule.IdentityReference.Value
            $rights = $rule.FileSystemRights.ToString()

            if (
                $identity -match "Everyone|BUILTIN\\Users|Authenticated Users" -and
                $rights -match "Write|Modify|FullControl"
            ) {
                Bad "Application directory writable by $identity : $rights"
            }
        }

    } catch {
        Warn "Could not inspect application directory permissions."
    }
}

# ============================================================
# CONFIG FILE DISCOVERY
# ============================================================

Section "POSSIBLE CONFIGURATION FILES"

$configExtensions = @(
    "*.conf",
    "*.config",
    "*.ini",
    "*.json",
    "*.xml",
    "*.yaml",
    "*.yml",
    "*.properties",
    "*.toml",
    "*.env"
)

$configFiles = @()

if ($appDir -and (Test-Path $appDir)) {

    foreach ($pattern in $configExtensions) {

        $configFiles += Get-ChildItem `
            $appDir `
            -Filter $pattern `
            -File `
            -Recurse `
            -ErrorAction SilentlyContinue
    }

    $configFiles = @(
        $configFiles |
            Sort-Object FullName -Unique
    )

    if ($configFiles.Count -gt 0) {

        $configFiles |
            Select-Object FullName, LastWriteTime |
            Format-Table -AutoSize
    }
    else {
        Info "No obvious configuration files found."
    }
}

# ============================================================
# CONFIG FILE PERMISSIONS
# ============================================================

Section "CONFIG FILE PERMISSION AUDIT"

foreach ($file in $configFiles) {

    try {

        $acl = Get-Acl $file.FullName

        foreach ($rule in $acl.Access) {

            $identity = $rule.IdentityReference.Value
            $rights = $rule.FileSystemRights.ToString()

            if (
                $identity -match "Everyone|BUILTIN\\Users|Authenticated Users" -and
                $rights -match "Write|Modify|FullControl"
            ) {

                Warn "$($file.FullName)"
                Bad "Writable by $identity : $rights"
            }
        }

    } catch {}
}

# ============================================================
# FIREWALL RULES
# ============================================================

Section "RELATED FIREWALL RULES"

$firewallFound = $false

if ($exe) {

    $rules = Get-NetFirewallRule `
        -Enabled True `
        -ErrorAction SilentlyContinue

    foreach ($rule in $rules) {

        $app = $rule |
            Get-NetFirewallApplicationFilter `
            -ErrorAction SilentlyContinue

        if (
            $app.Program -and
            $app.Program -ne "Any" -and
            $app.Program -ieq $exe
        ) {

            $firewallFound = $true

            $port = $rule |
                Get-NetFirewallPortFilter `
                -ErrorAction SilentlyContinue

            [PSCustomObject]@{
                Name      = $rule.DisplayName
                Direction = $rule.Direction
                Action    = $rule.Action
                Protocol  = $port.Protocol
                LocalPort = $port.LocalPort
                Program   = $app.Program
            } | Format-List
        }
    }
}

if (-not $firewallFound) {
    Info "No executable-specific firewall rules found."
}

# ============================================================
# FIREWALL RULES FOR LISTENING PORTS
# ============================================================

Section "PORT FIREWALL CHECK"

foreach ($p in $ports) {

    Info "Checking TCP/$($p.LocalPort)"

    $matches = @(
        Get-NetFirewallRule `
            -Enabled True `
            -Direction Inbound `
            -ErrorAction SilentlyContinue |
        Where-Object {

            $filter = $_ |
                Get-NetFirewallPortFilter `
                -ErrorAction SilentlyContinue

            $filter.Protocol -eq "TCP" -and
            (
                $filter.LocalPort -eq "$($p.LocalPort)" -or
                $filter.LocalPort -eq "Any"
            )
        }
    )

    if ($matches.Count -gt 0) {

        $matches |
            Select-Object DisplayName, Action, Profile |
            Format-Table -AutoSize
    }
    else {
        Warn "No obvious inbound firewall rule found for TCP/$($p.LocalPort)"
    }
}

# ============================================================
# SCHEDULED TASKS REFERENCING APP
# ============================================================

Section "RELATED SCHEDULED TASKS"

$taskHits = @()

if ($appDir) {

    foreach ($task in Get-ScheduledTask -ErrorAction SilentlyContinue) {

        foreach ($action in $task.Actions) {

            if (
                $action.Execute -and
                (
                    $action.Execute -like "$appDir*" -or
                    $action.Arguments -like "*$appDir*"
                )
            ) {

                $taskHits += [PSCustomObject]@{
                    Task    = $task.TaskName
                    Path    = $task.TaskPath
                    Execute = $action.Execute
                    Args    = $action.Arguments
                }
            }
        }
    }
}

if ($taskHits.Count -gt 0) {
    $taskHits | Format-Table -AutoSize -Wrap
}
else {
    Info "No related scheduled tasks found."
}

# ============================================================
# RECENT APPLICATION FILES
# ============================================================

Section "RECENT APPLICATION FILES"

if ($appDir -and (Test-Path $appDir)) {

    Get-ChildItem `
        $appDir `
        -File `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 20 `
            FullName,
            Length,
            LastWriteTime |
        Format-Table -AutoSize
}

# ============================================================
# PROCESS INFORMATION
# ============================================================

Section "PROCESS INFORMATION"

if ($svc.ProcessId -gt 0) {

    $process = Get-CimInstance Win32_Process `
        -Filter "ProcessId=$($svc.ProcessId)" `
        -ErrorAction SilentlyContinue

    if ($process) {

        Write-Host "PID:          $($process.ProcessId)"
        Write-Host "Parent PID:   $($process.ParentProcessId)"
        Write-Host "Executable:   $($process.ExecutablePath)"
        Write-Host "Command Line: $($process.CommandLine)"
    }
}

# ============================================================
# QUICK SECURITY SUMMARY
# ============================================================

Section "QUICK SECURITY SUMMARY"

Write-Host "Service:       $($svc.Name)"
Write-Host "State:         $($svc.State)"
Write-Host "Startup:       $($svc.StartMode)"
Write-Host "Account:       $($svc.StartName)"
Write-Host "PID:           $($svc.ProcessId)"
Write-Host "Executable:    $exe"

if ($ports.Count -gt 0) {

    Write-Host "Ports:         $(
        ($ports | Select-Object -ExpandProperty LocalPort -Unique) -join ', '
    )"
}
else {
    Write-Host "Ports:         None detected"
}

Write-Host "Configs found: $($configFiles.Count)"

Write-Host ""
Good "Audit complete."
Write-Host ""
Write-Host "No configuration, service, firewall, ACL, or file changes were made."
Write-Host ""
