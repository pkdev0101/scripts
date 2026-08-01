# RDS.ps1
# Comprehensive Remote Desktop enablement + hardening.
#
# Scope note: this configures Remote Desktop (RDP admin access - "mstsc" to the
# server itself, backed by the TermService/Remote Desktop Services components
# that ship in every Windows Server install). It does NOT deploy a multi-user
# RDS session-host farm (Session Host/Connection Broker/Gateway/Licensing/Web
# Access roles with CALs) - that's a materially different, much larger task.
# If your competition image actually needs a full RDS deployment, say so and
# it can be scripted separately.
#
# services.ps1 already has a basic RDP on/off prompt (fDenyTSConnections + NLA
# + firewall). This script supersedes that for hosts where RDP is required:
# run this afterward (or instead of that block) to apply the full hardening
# layer - session limits, redirection lockdown, encryption/auth strength,
# Restricted Admin posture, and (optionally) source-IP-scoped firewall access.
#
# Run PowerShell as Administrator.

$ErrorActionPreference = "Continue"
$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path

# ===========================================================================
# CONFIGURE BEFORE RUNNING
# ===========================================================================

# Accounts allowed to RDP in, beyond existing Administrators (who can already
# connect). Leave empty to skip local-group changes entirely.
$AuthorizedRemoteDesktopUsers = @(
    # "DOMAIN\jsmith"
    # "LocalUserName"
)

# Restrict inbound RDP (TCP/3389) to specific source IPs/subnets. Leave empty
# for no source restriction (any host that can route to this server can reach
# the RDP port, subject to NLA/credentials still being required).
$AllowedRDPSources = @(
    # "10.0.0.0/24"
    # "192.168.1.10"
)

Write-Host "=== Enabling and hardening Remote Desktop ===" -ForegroundColor Cyan

# ===========================================================================
# 1. Enable Remote Desktop
# ===========================================================================
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f

Set-Service -Name "TermService" -StartupType Automatic -ErrorAction SilentlyContinue
Set-Service -Name "SessionEnv" -StartupType Manual -ErrorAction SilentlyContinue
Set-Service -Name "UmRdpService" -StartupType Manual -ErrorAction SilentlyContinue
Start-Service -Name "TermService" -ErrorAction SilentlyContinue

# ===========================================================================
# 2. Authentication and encryption strength
# ===========================================================================
$rdpTcp = "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"

reg add $rdpTcp /v UserAuthentication /t REG_DWORD /d 1 /f      # Require Network Level Authentication
reg add $rdpTcp /v SecurityLayer /t REG_DWORD /d 2 /f            # Require SSL/TLS (not RDP-native security)
reg add $rdpTcp /v MinEncryptionLevel /t REG_DWORD /d 3 /f       # High (client-to-server both directions)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v EncryptionLevel /t REG_DWORD /d 3 /f  # 3=High via GPO path (use 4=FIPS only if every client supports it)
reg add $rdpTcp /v AuthenticationLevel /t REG_DWORD /d 1 /f      # Server authenticates via cert; drop connection if cert can't be validated

# Restricted Admin mode lets an admin RDP in using only an NTLM hash (no
# plaintext credential exchange). That protects the *connecting* admin's
# password from a compromised target, but it's also a documented lateral-
# movement technique (pass-the-hash over RDP) if an attacker already holds a
# hash. Disabling it forces full credential auth on every RDP session -
# the more conservative default for a defended host. Flip DisableRestrictedAdmin
# to 0 only if you specifically need Restricted Admin for jump-host use.
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v DisableRestrictedAdmin /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v DisableRestrictedAdminOutboundCreds /t REG_DWORD /d 1 /f

# ===========================================================================
# 3. Session limits (idle/disconnect/total time, single session per user)
# ===========================================================================
reg add $rdpTcp /v MaxIdleTime /t REG_DWORD /d 900000 /f          # 15 min idle -> disconnect
reg add $rdpTcp /v MaxDisconnectionTime /t REG_DWORD /d 60000 /f  # 1 min disconnected -> log off
reg add $rdpTcp /v MaxConnectionTime /t REG_DWORD /d 0 /f         # 0 = no forced max session length; set e.g. 43200000 (12h) if your README wants one
reg add $rdpTcp /v fResetBroken /t REG_DWORD /d 1 /f              # End session (don't leave it running) on a broken/timed-out connection
reg add $rdpTcp /v fSingleSessionPerUser /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fDisableAutoReconnect /t REG_DWORD /d 1 /f

# ===========================================================================
# 4. Device/resource redirection lockdown
# ===========================================================================
reg add $rdpTcp /v fDisableClip /t REG_DWORD /d 1 /f       # Clipboard redirection
reg add $rdpTcp /v fDisableCcm /t REG_DWORD /d 1 /f        # COM port redirection
reg add $rdpTcp /v fDisableCdm /t REG_DWORD /d 1 /f        # Drive redirection
reg add $rdpTcp /v fDisableLPT /t REG_DWORD /d 1 /f        # LPT port redirection
reg add $rdpTcp /v fDisablePNPRedir /t REG_DWORD /d 1 /f   # Plug and Play device redirection
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fDisableAudioCapture /t REG_DWORD /d 1 /f  # Microphone (audio input) redirection
# Printer redirection is handled by fDisablePNPRedir above plus the Point-and-
# Print driver-install restrictions (separate hardening item - see notes).

# ===========================================================================
# 5. Credential/logon behavior
# ===========================================================================
reg add $rdpTcp /v fPromptForPassword /t REG_DWORD /d 1 /f  # Always prompt for password on connect, even if cached
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v DisablePasswordSaving /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation" /v DisablePasswordSaving /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v fEncryptRPCTraffic /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v DeleteTempDirsOnExit /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v PerSessionTempDir /t REG_DWORD /d 1 /f

# ===========================================================================
# 6. Firewall
# ===========================================================================
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue

if ($AllowedRDPSources.Count -gt 0) {
    Write-Host "Restricting inbound RDP to configured source addresses..." -ForegroundColor Yellow
    Get-NetFirewallRule -DisplayGroup "Remote Desktop" -Direction Inbound -ErrorAction SilentlyContinue |
        Set-NetFirewallRule -RemoteAddress $AllowedRDPSources -ErrorAction SilentlyContinue
}
else {
    Write-Host "No AllowedRDPSources configured - RDP firewall rule left unrestricted by source address." -ForegroundColor Yellow
}

# ===========================================================================
# 6b. User Rights Assignment - who can actually log on via RDP
# ===========================================================================
# Group membership (section 7 below) alone doesn't restrict RDP logon: the
# SeRemoteInteractiveLogonRight/SeDenyRemoteInteractiveLogonRight privileges
# live in the SAM/LSA policy database (same place password complexity and
# reversible-encryption policy live - see Windows-Hardening-Additions.ps1) and
# are what Windows actually checks at logon time. This explicitly locks RDP
# logon rights to Administrators + Remote Desktop Users, and explicitly denies
# Guests, replacing whatever the image shipped with (which may have included
# broader groups like "Everyone" or "Users" as an injected vulnerability).
# Well-known SIDs are used so this is locale-independent.
$rdpRightsInfPath = "$env:TEMP\rdp_user_rights.inf"
@"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
"@ | Out-File -FilePath $rdpRightsInfPath -Encoding unicode
secedit /configure /db "$env:TEMP\secedit.sdb" /cfg $rdpRightsInfPath /areas USER_RIGHTS

# ===========================================================================
# 7. Remote Desktop Users group membership
# ===========================================================================
if ($AuthorizedRemoteDesktopUsers.Count -gt 0) {
    foreach ($account in $AuthorizedRemoteDesktopUsers) {
        try {
            Add-LocalGroupMember -Group "Remote Desktop Users" -Member $account -ErrorAction Stop
            Write-Host "Added to Remote Desktop Users: $account" -ForegroundColor Green
        }
        catch {
            Write-Warning "Could not add $account to Remote Desktop Users: $($_.Exception.Message)"
        }
    }
}

Write-Host "`n--- Current Remote Desktop Users group membership (review against your README) ---" -ForegroundColor Cyan
Get-LocalGroupMember -Group "Remote Desktop Users" -ErrorAction SilentlyContinue | Format-Table Name, ObjectClass -AutoSize

# ===========================================================================
# 8. Verification
# ===========================================================================
Write-Host "`n--- Verification ---" -ForegroundColor Cyan

$rdpTcpPSPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
$rdpDenied = Get-ItemPropertyValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction SilentlyContinue
$nlaEnabled = Get-ItemPropertyValue -Path $rdpTcpPSPath -Name "UserAuthentication" -ErrorAction SilentlyContinue

Write-Host "fDenyTSConnections : $rdpDenied (0 = RDP enabled)"
Write-Host "UserAuthentication : $nlaEnabled (1 = NLA required)"

Get-Service -Name TermService, SessionEnv, UmRdpService -ErrorAction SilentlyContinue |
    Format-Table Name, Status, StartType -AutoSize

$listener = Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue
if ($listener) {
    Write-Host "RDP is listening on TCP 3389." -ForegroundColor Green
}
else {
    Write-Warning "TCP 3389 is not listening yet - a restart of TermService (or the host) may be required."
}

Write-Host "`nRemote Desktop hardening complete." -ForegroundColor Green
