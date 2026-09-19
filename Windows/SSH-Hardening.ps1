#requires -RunAsAdministrator
<#
.SYNOPSIS
    Windows OpenSSH Server hardening script.

.DESCRIPTION
    Hardens Microsoft's Windows OpenSSH Server while attempting to preserve
    existing SSH access.

    Main actions:
      - Detects OpenSSH Server and sshd service
      - Backs up C:\ProgramData\ssh
      - Hardens sshd_config
      - Forces SSH to TCP/22
      - Disables password and keyboard-interactive authentication
      - Enables public-key authentication
      - Disables forwarding/tunneling
      - Disables empty passwords
      - Sets authentication/session limits
      - Enables VERBOSE OpenSSH logging
      - Hardens ACLs on OpenSSH server configuration and host keys
      - Hardens administrators_authorized_keys when present
      - Audits user .ssh directories and authorized_keys
      - Configures Windows Defender Firewall
      - Validates configuration with sshd.exe -t
      - Restores backup if validation/restart fails
      - Prints an end-of-run audit

IMPORTANT:
    Keep your current administrative/SSH session open until you have
    successfully tested a SECOND SSH connection.

    This script DOES NOT delete or regenerate existing user SSH keys.
#>

[CmdletBinding()]
param(
    [int]$SSHPort = 22,

    # Use this only if you deliberately want password authentication.
    [switch]$AllowPasswordAuthentication,

    # Skip user-profile SSH ACL normalization.
    [switch]$SkipUserSSHHardening
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

###############################################################################
# Configuration
###############################################################################

$SSHDirectory = Join-Path $env:ProgramData "ssh"
$SSHDConfig   = Join-Path $SSHDirectory "sshd_config"
$AdminKeys    = Join-Path $SSHDirectory "administrators_authorized_keys"

$BeginMarker = "# BEGIN MANAGED WINDOWS OPENSSH HARDENING"
$EndMarker   = "# END MANAGED WINDOWS OPENSSH HARDENING"

$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupRoot = Join-Path $env:ProgramData "OpenSSH-Hardening-Backups"
$BackupDir  = Join-Path $BackupRoot "ssh-$Timestamp"

###############################################################################
# Logging helpers
###############################################################################

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Cyan
}

function Write-OK {
    param([string]$Message)
    Write-Host "[ OK ] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[FAIL] $Message" -ForegroundColor Red
}

function Write-Section {
    param([string]$Message)

    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    Write-Host $Message -ForegroundColor White
    Write-Host ("=" * 78) -ForegroundColor DarkGray
}

###############################################################################
# Administrator check
###############################################################################

function Test-IsAdministrator {
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Identity)

    return $Principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

if (-not (Test-IsAdministrator)) {
    Write-Fail "This script must be run from an Administrator PowerShell."
    exit 1
}

###############################################################################
# Locate OpenSSH
###############################################################################

Write-Section "OpenSSH detection"

$SSHDPaths = @(
    "$env:WINDIR\System32\OpenSSH\sshd.exe",
    "$env:ProgramFiles\OpenSSH\sshd.exe"
)

$SSHDExe = $null

foreach ($Path in $SSHDPaths) {
    if (Test-Path $Path) {
        $SSHDExe = $Path
        break
    }
}

if (-not $SSHDExe) {
    $Command = Get-Command sshd.exe -ErrorAction SilentlyContinue

    if ($Command) {
        $SSHDExe = $Command.Source
    }
}

if (-not $SSHDExe) {
    Write-Fail "sshd.exe was not found."
    Write-Host ""
    Write-Host "Check OpenSSH Server installation with:"
    Write-Host "  Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'"
    exit 1
}

Write-OK "sshd.exe: $SSHDExe"

$SSHExe = Join-Path (Split-Path $SSHDExe) "ssh.exe"

if (Test-Path $SSHExe) {
    try {
        $VersionOutput = & $SSHExe -V 2>&1
        Write-Info "OpenSSH version: $VersionOutput"
    }
    catch {
        Write-Warn "Unable to retrieve OpenSSH version."
    }
}

###############################################################################
# Verify sshd service
###############################################################################

$SSHDService = Get-Service -Name "sshd" -ErrorAction SilentlyContinue

if (-not $SSHDService) {
    Write-Fail "The Windows sshd service was not found."
    Write-Host ""
    Write-Host "OpenSSH Server may not be installed."
    exit 1
}

Write-OK "sshd service found."
Write-Info "Current state: $($SSHDService.Status)"
Write-Info "Start type: $($SSHDService.StartType)"

###############################################################################
# Verify configuration directory
###############################################################################

if (-not (Test-Path $SSHDirectory)) {
    Write-Fail "OpenSSH configuration directory not found:"
    Write-Host "  $SSHDirectory"
    exit 1
}

if (-not (Test-Path $SSHDConfig)) {
    Write-Fail "sshd_config was not found:"
    Write-Host "  $SSHDConfig"
    exit 1
}

###############################################################################
# Backup
###############################################################################

Write-Section "Creating backup"

New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

Copy-Item `
    -Path "$SSHDirectory\*" `
    -Destination $BackupDir `
    -Recurse `
    -Force

Write-OK "Backup created:"
Write-Host "  $BackupDir"

###############################################################################
# Rollback
###############################################################################

function Restore-SSHBackup {

    Write-Warn "Restoring OpenSSH configuration from backup..."

    try {
        Get-ChildItem $SSHDirectory -Force |
            Remove-Item -Recurse -Force

        Copy-Item `
            -Path "$BackupDir\*" `
            -Destination $SSHDirectory `
            -Recurse `
            -Force

        Write-OK "Backup restored."
    }
    catch {
        Write-Fail "Automatic rollback failed!"
        Write-Fail $_.Exception.Message
        Write-Host ""
        Write-Host "Backup location:"
        Write-Host "  $BackupDir"
    }
}

###############################################################################
# Read sshd_config
###############################################################################

Write-Section "Building hardened sshd_config"

$OriginalConfig = Get-Content $SSHDConfig -Raw

###############################################################################
# Remove previous managed block
###############################################################################

$EscapedBegin = [regex]::Escape($BeginMarker)
$EscapedEnd   = [regex]::Escape($EndMarker)

$ManagedRegex = "(?ms)^\s*$EscapedBegin.*?^\s*$EscapedEnd\s*\r?\n?"

$BaseConfig = [regex]::Replace(
    $OriginalConfig,
    $ManagedRegex,
    ""
)

###############################################################################
# Remove directives that our managed block controls
#
# OpenSSH generally uses the first obtained value for many settings, so leaving
# conflicting global settings before the managed block can defeat hardening.
###############################################################################

$ManagedDirectives = @(
    "Port",
    "PermitRootLogin",
    "PubkeyAuthentication",
    "PasswordAuthentication",
    "KbdInteractiveAuthentication",
    "ChallengeResponseAuthentication",
    "PermitEmptyPasswords",
    "PermitUserEnvironment",
    "StrictModes",
    "IgnoreRhosts",
    "HostbasedAuthentication",
    "LoginGraceTime",
    "MaxAuthTries",
    "MaxSessions",
    "MaxStartups",
    "ClientAliveInterval",
    "ClientAliveCountMax",
    "AllowAgentForwarding",
    "AllowTcpForwarding",
    "GatewayPorts",
    "X11Forwarding",
    "PermitTunnel",
    "Compression",
    "LogLevel"
)

foreach ($Directive in $ManagedDirectives) {

    $Pattern = "(?im)^[ \t]*" +
        [regex]::Escape($Directive) +
        "[ \t]+[^#\r\n]*(?:[ \t]*#.*)?\r?\n?"

    $BaseConfig = [regex]::Replace(
        $BaseConfig,
        $Pattern,
        ""
    )
}

###############################################################################
# Authentication mode
###############################################################################

if ($AllowPasswordAuthentication) {
    $PasswordSetting = "yes"
    Write-Warn "Password authentication has been explicitly ENABLED."
}
else {
    $PasswordSetting = "no"
}

###############################################################################
# Managed hardening block
###############################################################################

$ManagedBlock = @"
$BeginMarker

###############################################################################
# Network
###############################################################################

Port $SSHPort

###############################################################################
# Authentication
###############################################################################

PubkeyAuthentication yes
PasswordAuthentication $PasswordSetting
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
PermitUserEnvironment no
StrictModes yes

###############################################################################
# Legacy trust mechanisms
###############################################################################

IgnoreRhosts yes
HostbasedAuthentication no

###############################################################################
# Authentication/session limits
###############################################################################

LoginGraceTime 60
MaxAuthTries 4
MaxSessions 4
MaxStartups 10:30:60

###############################################################################
# Idle connections
###############################################################################

ClientAliveInterval 600
ClientAliveCountMax 1

###############################################################################
# Forwarding / tunneling
###############################################################################

AllowAgentForwarding no
AllowTcpForwarding no
GatewayPorts no
X11Forwarding no
PermitTunnel no

###############################################################################
# Other security settings
###############################################################################

Compression no
LogLevel VERBOSE

$EndMarker

"@

###############################################################################
# Put managed block FIRST
###############################################################################

$NewConfig = $ManagedBlock + "`r`n" + $BaseConfig.TrimStart()

###############################################################################
# Write temporary config first
###############################################################################

$TempConfig = Join-Path $env:TEMP "sshd_config.hardened.$PID"

Set-Content `
    -Path $TempConfig `
    -Value $NewConfig `
    -Encoding ascii

Write-OK "Hardened temporary configuration generated."

###############################################################################
# Validate TEMPORARY configuration
###############################################################################

Write-Section "Validating proposed configuration"

$ValidationOutput = & $SSHDExe -t -f $TempConfig 2>&1
$ValidationExit = $LASTEXITCODE

if ($ValidationExit -ne 0) {

    Write-Fail "The proposed sshd configuration is invalid."

    if ($ValidationOutput) {
        Write-Host ""
        $ValidationOutput | ForEach-Object {
            Write-Host "  $_"
        }
    }

    Remove-Item $TempConfig -Force -ErrorAction SilentlyContinue

    Write-Warn "No changes were made to the active sshd_config."
    exit 1
}

Write-OK "Proposed configuration passed sshd.exe -t."

###############################################################################
# Install validated config
###############################################################################

Copy-Item `
    -Path $TempConfig `
    -Destination $SSHDConfig `
    -Force

Remove-Item $TempConfig -Force -ErrorAction SilentlyContinue

Write-OK "Installed hardened sshd_config."

###############################################################################
# ACL helper
###############################################################################

function Invoke-Icacls {
    param(
        [Parameter(Mandatory)]
        [string[]]$Arguments
    )

    & icacls.exe @Arguments | Out-Null

    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed: icacls $($Arguments -join ' ')"
    }
}

###############################################################################
# Harden ProgramData\ssh
###############################################################################

Write-Section "Hardening OpenSSH server ACLs"

try {

    # Protect sshd_config from normal users.
    Invoke-Icacls @(
        $SSHDConfig,
        "/inheritance:r"
    )

    Invoke-Icacls @(
        $SSHDConfig,
        "/grant:r",
        "*S-1-5-18:F",
        "*S-1-5-32-544:F"
    )

    Write-OK "Hardened sshd_config ACL."

}
catch {
    Write-Warn "Could not fully normalize sshd_config ACL:"
    Write-Warn $_.Exception.Message
}

###############################################################################
# Host private keys
###############################################################################

$HostPrivateKeys = Get-ChildItem `
    -Path $SSHDirectory `
    -File `
    -Filter "ssh_host_*_key" `
    -ErrorAction SilentlyContinue |
    Where-Object {
        $_.Name -notlike "*.pub"
    }

foreach ($Key in $HostPrivateKeys) {

    try {

        Invoke-Icacls @(
            $Key.FullName,
            "/inheritance:r"
        )

        Invoke-Icacls @(
            $Key.FullName,
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F"
        )

        Write-OK "Secured host private key: $($Key.Name)"

    }
    catch {
        Write-Warn "Could not secure $($Key.Name): $($_.Exception.Message)"
    }
}

###############################################################################
# Host public keys
###############################################################################

$HostPublicKeys = Get-ChildItem `
    -Path $SSHDirectory `
    -File `
    -Filter "ssh_host_*_key.pub" `
    -ErrorAction SilentlyContinue

foreach ($Key in $HostPublicKeys) {

    try {

        Invoke-Icacls @(
            $Key.FullName,
            "/inheritance:r"
        )

        Invoke-Icacls @(
            $Key.FullName,
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
            "*S-1-5-32-545:R"
        )

        Write-OK "Secured host public key: $($Key.Name)"

    }
    catch {
        Write-Warn "Could not secure $($Key.Name): $($_.Exception.Message)"
    }
}

###############################################################################
# administrators_authorized_keys
###############################################################################

if (Test-Path $AdminKeys) {

    Write-Info "Found administrators_authorized_keys."

    try {

        Invoke-Icacls @(
            $AdminKeys,
            "/inheritance:r"
        )

        Invoke-Icacls @(
            $AdminKeys,
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F"
        )

        Write-OK "Hardened administrators_authorized_keys."

    }
    catch {
        Write-Warn "Could not fully secure administrators_authorized_keys:"
        Write-Warn $_.Exception.Message
    }
}
else {
    Write-Info "administrators_authorized_keys does not currently exist."
}

###############################################################################
# Harden user SSH directories
###############################################################################

if (-not $SkipUserSSHHardening) {

    Write-Section "Auditing user SSH directories"

    $UserProfiles = Get-CimInstance Win32_UserProfile |
        Where-Object {
            -not $_.Special -and
            $_.LocalPath -and
            (Test-Path $_.LocalPath)
        }

    foreach ($Profile in $UserProfiles) {

        $ProfilePath = $Profile.LocalPath
        $SSHPath = Join-Path $ProfilePath ".ssh"

        if (-not (Test-Path $SSHPath)) {
            continue
        }

        $SID = $Profile.SID

        if (-not $SID) {
            Write-Warn "Unable to determine SID for $ProfilePath"
            continue
        }

        Write-Info "Securing: $SSHPath"

        try {

            Invoke-Icacls @(
                $SSHPath,
                "/inheritance:r"
            )

            Invoke-Icacls @(
                $SSHPath,
                "/grant:r",
                "*$SID:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F"
            )

            $SensitiveFiles = @(
                "authorized_keys",
                "authorized_keys2",
                "config"
            )

            foreach ($Name in $SensitiveFiles) {

                $File = Join-Path $SSHPath $Name

                if (-not (Test-Path $File)) {
                    continue
                }

                Invoke-Icacls @(
                    $File,
                    "/inheritance:r"
                )

                Invoke-Icacls @(
                    $File,
                    "/grant:r",
                    "*$SID:F",
                    "*S-1-5-18:F",
                    "*S-1-5-32-544:F"
                )

                Write-OK "Secured: $File"
            }

            # Private keys commonly use id_* names.
            Get-ChildItem `
                -Path $SSHPath `
                -File `
                -Filter "id_*" `
                -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.Name -notlike "*.pub"
                } |
                ForEach-Object {

                    try {

                        Invoke-Icacls @(
                            $_.FullName,
                            "/inheritance:r"
                        )

                        Invoke-Icacls @(
                            $_.FullName,
                            "/grant:r",
                            "*$SID:F",
                            "*S-1-5-18:F",
                            "*S-1-5-32-544:F"
                        )

                        Write-OK "Secured private key: $($_.FullName)"

                    }
                    catch {
                        Write-Warn "Could not secure $($_.FullName)"
                    }
                }

        }
        catch {
            Write-Warn "Unable to completely secure $SSHPath"
            Write-Warn $_.Exception.Message
        }
    }
}

###############################################################################
# Configure sshd service
###############################################################################

Write-Section "Hardening sshd service"

try {

    Set-Service `
        -Name "sshd" `
        -StartupType Automatic

    Write-OK "sshd startup type set to Automatic."

}
catch {
    Write-Warn "Unable to change sshd startup type."
}

###############################################################################
# Windows Defender Firewall
###############################################################################

Write-Section "Configuring Windows Defender Firewall"

$FirewallRuleName = "OpenSSH Server (sshd) - Hardened TCP $SSHPort"

try {

    # Disable Microsoft's default OpenSSH rule when it would create a duplicate
    # unrestricted inbound rule. We replace it with our explicit rule.
    Get-NetFirewallRule `
        -Name "OpenSSH-Server-In-TCP" `
        -ErrorAction SilentlyContinue |
        Disable-NetFirewallRule `
        -ErrorAction SilentlyContinue

    $ExistingRule = Get-NetFirewallRule `
        -DisplayName $FirewallRuleName `
        -ErrorAction SilentlyContinue

    if ($ExistingRule) {

        $ExistingRule |
            Remove-NetFirewallRule

        Write-Info "Removed previous hardened SSH firewall rule."
    }

    New-NetFirewallRule `
        -DisplayName $FirewallRuleName `
        -Description "Inbound Windows OpenSSH Server access." `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $SSHPort `
        -Profile Any | Out-Null

    Write-OK "Inbound TCP/$SSHPort firewall rule configured."

}
catch {

    Write-Warn "Unable to completely configure Windows Defender Firewall."
    Write-Warn $_.Exception.Message
}

###############################################################################
# Validate ACTIVE configuration
###############################################################################

Write-Section "Validating active OpenSSH configuration"

$ValidationOutput = & $SSHDExe -t -f $SSHDConfig 2>&1
$ValidationExit = $LASTEXITCODE

if ($ValidationExit -ne 0) {

    Write-Fail "Active OpenSSH configuration failed validation."

    if ($ValidationOutput) {
        $ValidationOutput | ForEach-Object {
            Write-Host "  $_"
        }
    }

    Restore-SSHBackup

    Write-Fail "Configuration was rolled back."
    exit 1
}

Write-OK "Active configuration syntax is valid."

###############################################################################
# Restart sshd
###############################################################################

Write-Section "Restarting OpenSSH Server"

try {

    Restart-Service `
        -Name "sshd" `
        -Force `
        -ErrorAction Stop

    Start-Sleep -Seconds 2

    $SSHDService = Get-Service -Name "sshd"

    if ($SSHDService.Status -ne "Running") {
        throw "sshd service did not return to Running state."
    }

    Write-OK "sshd restarted successfully."

}
catch {

    Write-Fail "sshd restart failed."
    Write-Fail $_.Exception.Message

    Restore-SSHBackup

    Write-Info "Attempting to start sshd using restored configuration..."

    try {

        Start-Service "sshd"

        Start-Sleep -Seconds 2

        if ((Get-Service sshd).Status -eq "Running") {
            Write-OK "sshd recovered using the backup."
        }
        else {
            Write-Fail "sshd is still not running."
        }

    }
    catch {
        Write-Fail "Could not restart sshd after rollback."
    }

    exit 1
}

###############################################################################
# Verify TCP listener
###############################################################################

Write-Section "Checking SSH listener"

Start-Sleep -Seconds 1

$Listeners = Get-NetTCPConnection `
    -State Listen `
    -LocalPort $SSHPort `
    -ErrorAction SilentlyContinue

if ($Listeners) {

    Write-OK "TCP/$SSHPort is listening."

    $Listeners |
        Select-Object LocalAddress, LocalPort, OwningProcess |
        Format-Table -AutoSize
}
else {

    Write-Warn "No TCP/$SSHPort listener was detected."

    Write-Host "Check:"
    Write-Host "  Get-Service sshd"
    Write-Host "  Get-NetTCPConnection -State Listen -LocalPort $SSHPort"
}

###############################################################################
# Effective configuration
###############################################################################

Write-Section "Effective OpenSSH settings"

try {

    $EffectiveConfig = & $SSHDExe -T -f $SSHDConfig 2>&1

    $ImportantSettings = @(
        "port",
        "pubkeyauthentication",
        "passwordauthentication",
        "kbdinteractiveauthentication",
        "permitemptypasswords",
        "permituserenvironment",
        "strictmodes",
        "ignorerhosts",
        "hostbasedauthentication",
        "logingracetime",
        "maxauthtries",
        "maxsessions",
        "maxstartups",
        "clientaliveinterval",
        "clientalivecountmax",
        "allowagentforwarding",
        "allowtcpforwarding",
        "gatewayports",
        "x11forwarding",
        "permitunnel",
        "compression",
        "loglevel"
    )

    foreach ($Setting in $ImportantSettings) {

        $EffectiveConfig |
            Where-Object {
                $_ -match "^$Setting\s"
            }
    }

}
catch {

    Write-Warn "Could not retrieve effective configuration."
}

###############################################################################
# Firewall audit
###############################################################################

Write-Section "Firewall status"

try {

    Get-NetFirewallRule `
        -DisplayName $FirewallRuleName `
        -ErrorAction SilentlyContinue |
        Get-NetFirewallPortFilter |
        Select-Object Protocol, LocalPort, RemotePort |
        Format-Table -AutoSize

}
catch {

    Write-Warn "Could not retrieve firewall rule details."
}

###############################################################################
# Service audit
###############################################################################

Write-Section "Service status"

Get-Service sshd |
    Select-Object Name, Status, StartType |
    Format-Table -AutoSize

###############################################################################
# Configuration audit
###############################################################################

Write-Section "OpenSSH file locations"

Write-Host "sshd executable:"
Write-Host "  $SSHDExe"

Write-Host ""
Write-Host "Configuration:"
Write-Host "  $SSHDConfig"

Write-Host ""
Write-Host "Backup:"
Write-Host "  $BackupDir"

if (Test-Path $AdminKeys) {
    Write-Host ""
    Write-Host "Administrator authorized keys:"
    Write-Host "  $AdminKeys"
}

###############################################################################
# Completion
###############################################################################

Write-Section "Hardening complete"

Write-OK "Windows OpenSSH hardening completed."
Write-Host ""
Write-Host "SSH port:               $SSHPort"
Write-Host "Password authentication: $PasswordSetting"
Write-Host "Public-key auth:         enabled"
Write-Host "TCP forwarding:          disabled"
Write-Host "Agent forwarding:        disabled"
Write-Host "X11 forwarding:          disabled"
Write-Host "SSH logging:             VERBOSE"
Write-Host ""
Write-Host "Backup:"
Write-Host "  $BackupDir"
Write-Host ""
Write-Warn "KEEP YOUR CURRENT SESSION OPEN."
Write-Warn "Test a second SSH connection before logging out."
Write-Host ""
Write-Host "Useful verification commands:"
Write-Host ""
Write-Host "  & '$SSHDExe' -t -f '$SSHDConfig'"
Write-Host "  & '$SSHDExe' -T -f '$SSHDConfig'"
Write-Host "  Get-Service sshd"
Write-Host "  Get-NetTCPConnection -State Listen -LocalPort $SSHPort"
Write-Host "  Get-NetFirewallRule -DisplayName '$FirewallRuleName'"
Write-Host ""
