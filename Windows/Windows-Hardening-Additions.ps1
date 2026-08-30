# Windows-Hardening-Additions.ps1
# Companion to Windows-Hardening.ps1. Covers gaps not addressed there:
#   1. Windows Firewall
#   2. Disable/minimize high-risk services
#   3. Local account / password policy hygiene
#   5. SMBv1 removal at the feature level
#   6. Expanded Microsoft Defender Attack Surface Reduction (ASR) rules
#   7. Credential theft / lateral-movement hardening
# Run elevated (Administrator). Review the "REVIEW BEFORE RUNNING" callouts before executing
# on a host that needs RDP, WMI, or Xbox/media features for legitimate use.

# ============================================================
# 1. Windows Firewall
# ============================================================

netsh advfirewall set allprofiles state on
netsh advfirewall set domainprofile firewallpolicy blockinbound,allowoutbound
netsh advfirewall set privateprofile firewallpolicy blockinbound,allowoutbound
netsh advfirewall set publicprofile firewallpolicy blockinbound,allowoutbound

netsh advfirewall set allprofiles logging droppedconnections enable
netsh advfirewall set allprofiles logging allowedconnections enable
netsh advfirewall set allprofiles logging maxfilesize 16384

# Safe to disable on most hardened hosts that aren't acting as file/print servers.
netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=no
netsh advfirewall firewall set rule group="Network Discovery" new enable=no
netsh advfirewall firewall set rule group="Remote Assistance" new enable=no

# REVIEW BEFORE RUNNING: RDP is denied by service policy already (Windows-Hardening.ps1 sets
# fDenyTSConnections=1). This blocks it at the firewall too, for defense in depth. Comment out
# if this host needs RDP for admin access.
netsh advfirewall firewall set rule group="Remote Desktop" new enable=no

# REVIEW BEFORE RUNNING: WMI and Remote Service/Event Log Management are commonly required by
# monitoring/config-management tooling (SCCM, monitoring agents, PsExec-based admin tools). Left
# disabled here for a locked-down baseline; uncomment only if nothing in the environment needs them.
# netsh advfirewall firewall set rule group="Windows Management Instrumentation (WMI)" new enable=no
# netsh advfirewall firewall set rule group="Remote Service Management" new enable=no
# netsh advfirewall firewall set rule group="Remote Event Log Management" new enable=no

# ============================================================
# 2. Disable / minimize high-risk or unnecessary services
# ============================================================

# REVIEW BEFORE RUNNING: this list assumes a hardened server/workstation without gaming, fax,
# or legacy file-sharing needs. Trim it if any of these are legitimately in use.
$servicesToDisable = @(
    "RemoteRegistry",   # remote registry access - classic lateral-movement/recon target
    "Spooler",          # Print Spooler - PrintNightmare and related CVEs
    "Fax",
    "TlntSvr",          # legacy Telnet server
    "tcpsvcs",          # Simple TCP/IP Services - legacy Echo/Discard/Chargen, DoS/amplification vector
    "SNMP",
    "Browser",          # Computer Browser - legacy NetBIOS browsing
    "RemoteAccess",     # Routing and Remote Access (RRAS), unless this host is a VPN/router
    "SharedAccess",     # Internet Connection Sharing
    "WMPNetworkSvc",    # Windows Media Player Network Sharing
    "MapsBroker",
    "lfsvc",            # Geolocation Service
    "XblAuthManager",
    "XblGameSave",
    "XboxNetApiSvc",
    "NetTcpPortSharing",# Net.Tcp Port Sharing Service - not needed outside WCF/net.tcp hosting
    "InstallService",   # Microsoft Store Install Service - not needed outside Store app installs
    "SSDPSRV",          # SSDP Discovery - UPnP device discovery, abusable for recon/lateral movement
    "upnphost"          # UPnP Device Host - depends on SSDPSRV, same UPnP recon/lateral-movement risk
)

foreach ($svc in $servicesToDisable) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
    }
}

# Windows Event Log, Cryptographic Services, and the Base Filtering Engine are sometimes shipped
# stopped/disabled as an injected vulnerability - re-enable and start them. A disabled EventLog
# blinds every auditpol setting configured elsewhere in this script; a disabled CryptSvc breaks
# certificate/signature validation for other apps and services; a disabled BFE breaks Windows
# Firewall entirely (the `netsh advfirewall ... state on` calls above depend on it running).
foreach ($svc in @("EventLog", "CryptSvc", "BFE")) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Set-Service -Name $svc -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name $svc -ErrorAction SilentlyContinue
    }
}

# Windows Defender Advanced Threat Protection Service (Sense) - re-enable and start it if it's
# merely stopped/disabled. NOTE: if it's actually missing from services.msc (service registry key
# deleted, not just disabled), this Get-Service check silently skips it - that requires re-creating
# the service registration (e.g. `sc.exe create Sense binPath= ...` with the correct path/deps for
# this build, or a Windows Defender platform repair/reinstall) which isn't safe to hardcode here.
if (Get-Service -Name "Sense" -ErrorAction SilentlyContinue) {
    Set-Service -Name "Sense" -StartupType Automatic -ErrorAction SilentlyContinue
    Start-Service -Name "Sense" -ErrorAction SilentlyContinue
}

# Data Execution Prevention policy (OptIn/OptOut/AlwaysOn/AlwaysOff) is boot configuration data,
# not a registry setting - only bcdedit can set it. AlwaysOn covers "all programs and services".
bcdedit /set "{current}" nx AlwaysOn | Out-Null

# Whether a test-signed kernel driver is allowed to load is boot configuration data, not something
# the "Code signing for device drivers" GPO (BehaviorOnFailedVerify, set in Windows-Hardening.ps1)
# controls - that policy only governs new driver installs. This is what blocks already-present
# test-signed drivers from loading at boot.
bcdedit /set testsigning off | Out-Null

# Disable NetBIOS over TCP/IP on all adapters - mitigates NBT-NS poisoning (Responder-style attacks),
# complements the LLMNR disable (EnableMulticast=0) already set in Windows-Hardening.ps1.
Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "TcpipNetbiosOptions IS NOT NULL" |
    ForEach-Object {
        Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = 2 } | Out-Null
    }

# ============================================================
# 3. Local account / password policy hygiene
# ============================================================

# The registry keys that used to live in Windows-Hardening.ps1 for password policy
# (MinPasswordAge/MaxPasswordAge/PasswordComplexity/etc.) were no-ops: local account and
# password policy live in the SAM/LSA database, not the registry. `net accounts` is the
# real mechanism for a non-domain-joined host.
net accounts /minpwlen:14 /maxpwage:90 /minpwage:30 /uniquepw:24 /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30

# `net accounts` has no switch for password complexity or reversible encryption - both flags
# only live in the local security policy database and have to go through secedit. (The
# StorePasswordsReversibleEncryption line that used to be in Windows-Hardening.ps1 was under a
# fabricated registry path and was a silent no-op, same as the old PasswordComplexity attempt.)
$pwComplexityInfPath = "$env:TEMP\pwcomplexity.inf"
@"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
PasswordComplexity = 1
ClearTextPassword = 0
"@ | Out-File -FilePath $pwComplexityInfPath -Encoding unicode
secedit /configure /db "$env:TEMP\secedit.sdb" /cfg $pwComplexityInfPath /areas SECURITYPOLICY

# Disable the built-in Guest account.
net user Guest /active:no

# REVIEW BEFORE RUNNING: renames the built-in Administrator account to reduce automated/scripted
# brute-force targeting of the well-known name. Only succeeds if the account is still named
# "Administrator". Pick your own name below before running.
# wmic useraccount where "name='Administrator'" rename "SecAdmin01"

# Informational only - review local admin group membership, no changes made.
Get-LocalGroupMember -Group "Administrators"

# ============================================================
# 5. Remove SMBv1 at the feature level (not just the registry flag)
# ============================================================

Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force -ErrorAction SilentlyContinue

# ============================================================
# 6. Expand Microsoft Defender Attack Surface Reduction (ASR) rules
# ============================================================

# Windows-Hardening.ps1 only enables 3 of Microsoft's ~18 published ASR rules. Full set below
# (GUIDs verified against Microsoft Learn's ASR rules reference, July 2026).
# Webshell creation (a8f5898e-1dc8-49a9-9878-85004b8a61e6) is deliberately excluded: Microsoft's
# own guidance is to leave it "Not Configured" outside Exchange servers.
$asrRules = [ordered]@{
    "56a863a9-875e-4185-98a7-b882c64b5ce5" = "Block abuse of exploited vulnerable signed drivers"
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" = "Block credential stealing from LSASS"
    "e6db77e5-3df2-4cf1-b95a-636979351e5b" = "Block persistence through WMI event subscription"
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c" = "Block Adobe Reader from creating child processes"
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a" = "Block all Office applications from creating child processes"
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550" = "Block executable content from email client and webmail"
    "01443614-cd74-433a-b99e-2ecdc07bfc25" = "Block executable files unless they meet prevalence/age/trusted-list criteria"
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc" = "Block execution of potentially obfuscated scripts"
    "d3e037e1-3eb8-44c8-a917-57927947596d" = "Block JavaScript/VBScript from launching downloaded executable content"
    "3b576869-a4ec-4529-8536-b80a7769e899" = "Block Office applications from creating executable content"
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84" = "Block Office applications from injecting code into other processes"
    "26190899-1602-49e8-8b27-eb1d0a1ce869" = "Block Office communication apps from creating child processes"
    "d1e49aac-8f56-4280-b9ba-993a6d77406c" = "Block process creations originating from PSExec and WMI commands"
    "33ddedf1-c6e0-47cb-833e-de6133960387" = "Block rebooting machine in Safe Mode"
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4" = "Block untrusted/unsigned processes that run from USB"
    "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb" = "Block use of copied or impersonated system tools"
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b" = "Block Win32 API calls from Office macros"
    "c1db55ab-c21a-4637-bb3f-a12568109d35" = "Use advanced protection against ransomware"
}

# Deployed in AuditMode, not Enabled: several of these rules (Office child-process/child-content/
# code-injection blocks, PSExec/WMI process-creation block, executable-prevalence block,
# untrusted-USB-process block) are known to false-positive on legitimate macros, admin tooling,
# and in-house executables. Audit mode logs what *would* have been blocked (Event Viewer:
# Microsoft-Windows-Windows Defender/Operational, Event ID 1122) without breaking anything, so you
# can review hits and flip confirmed-safe rules to Enabled below once the host has burned in.
foreach ($guid in $asrRules.Keys) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions AuditMode -ErrorAction SilentlyContinue
}

# Once you've reviewed audit-mode hits (Event ID 1121 for actual blocks-would-have-happened, 1122
# for audit-only detections) and confirmed no false positives for this host's workload, flip
# specific rules to enforced like this:
#   Add-MpPreference -AttackSurfaceReductionRules_Ids "<guid>" -AttackSurfaceReductionRules_Actions Enabled

# Defender preferences with no reliable registry/GPO backing - these only take effect through the
# Set-MpPreference cmdlet. Reinforces DisableRealtimeMonitoring=0 (already set via policy registry
# in Windows-Hardening.ps1) at the preference layer too, since local overrides get read here first.
Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
Set-MpPreference -DisableEmailScanning $false -ErrorAction SilentlyContinue
Set-MpPreference -DisableScanningArchiveFiles $false -ErrorAction SilentlyContinue
Set-MpPreference -HighThreatDefaultAction Quarantine -ErrorAction SilentlyContinue
Set-MpPreference -SevereThreatDefaultAction Quarantine -ErrorAction SilentlyContinue
Set-MpPreference -EnableControlledFolderAccess Enabled -ErrorAction SilentlyContinue
Set-MpPreference -ExclusionExtension @() -ErrorAction SilentlyContinue
Set-MpPreference -ExclusionPath @() -ErrorAction SilentlyContinue
Set-MpPreference -ExclusionProcess @() -ErrorAction SilentlyContinue
Set-MpPreference -ExclusionIPAddress @() -ErrorAction SilentlyContinue
Set-MpPreference -ScanNetworkFiles $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableScanningMappedNetworkDrivesForFullScan $false -ErrorAction SilentlyContinue
Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction SilentlyContinue
Set-MpPreference -CheckForSignaturesBeforeRunningScan $true -ErrorAction SilentlyContinue
Set-MpPreference -DisableScriptScanning $false -ErrorAction SilentlyContinue
Set-MpPreference -DisableIOAVProtection $false -ErrorAction SilentlyContinue
Set-MpPreference -PUAProtection 1 -ErrorAction SilentlyContinue

# Firewall unicast-response and logging block. AllowUnicastResponseToMulticast reinforces the
# DisableUnicastResponsesToMulticastBroadcast registry values already set per-profile in
# Windows-Hardening.ps1. LogIgnored has no netsh equivalent (netsh only covers allowed/dropped),
# so it can only be set through this cmdlet.
foreach ($fwProfile in @("Domain", "Private", "Public")) {
    Set-NetFirewallProfile -Name $fwProfile -AllowUnicastResponseToMulticast False `
        -LogAllowed True -LogBlocked True -LogIgnored True -ErrorAction SilentlyContinue
}

# ============================================================
# 7. Credential theft / lateral-movement hardening
# ============================================================

# Remove the PowerShell v2 engine - no AMSI or ScriptBlock logging support, a known EDR/logging bypass.
Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -NoRestart -ErrorAction SilentlyContinue
Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart -ErrorAction SilentlyContinue

# Reinforced here for a self-contained section (also set in Windows-Hardening.ps1): keep LSA
# running as a protected process and stop WDigest from caching plaintext-recoverable credentials.
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential /t REG_DWORD /d 0 /f

# REVIEW BEFORE RUNNING - ADVANCED / HIGH BLAST-RADIUS: denies the local Administrators group
# (SID S-1-5-32-544) the "Access this computer from the network" right, which blunts pass-the-hash
# and lateral movement via cached local admin credentials. This can lock out RDP/PsExec/WinRM admin
# access for every local admin account on this host unless you have a separate, dedicated remote-
# admin account (or domain admin group) excluded from this restriction. Test on a non-production
# host first; adjust the SID list before enabling.
#
# $infPath = "$env:TEMP\denynetworklogon.inf"
# @"
# [Unicode]
# Unicode=yes
# [Version]
# signature="`$CHICAGO`$"
# Revision=1
# [Privilege Rights]
# SeDenyNetworkLogonRight = *S-1-5-32-544
# "@ | Out-File -FilePath $infPath -Encoding unicode
# secedit /configure /db "$env:TEMP\secedit.sdb" /cfg $infPath /areas USER_RIGHTS

# Application whitelisting (AppLocker/WDAC) is the next logical step for lateral-movement/
# execution-prevention hardening, but a safe default-rule policy needs to be built and tested
# against this host's actual software inventory - not something to blind-apply here. Recommend
# building it separately with `New-AppLockerPolicy` (or WDAC) once installed software is known.
