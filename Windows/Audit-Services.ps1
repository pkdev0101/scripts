# Audit-Services.ps1
# Read-only recon of Windows services. Makes no changes - reports every installed service's
# current StartType/Status/binary path (ServiceConf's targets and the CCSClient exemption) and
# compares each against the expected baseline used by services.ps1, without executing that
# script (services.ps1 resets SDDLs, changes live service state, and prompts interactively -
# none of that is safe to run just to audit).
#
# Companion to services.ps1: run this first to see what's actually running before applying
# changes, and again afterward to confirm the configuration took and nothing unexpected showed up.
#
# CyberPatriot-specific handling:
#   - Windows Firewall, Defender, and other core security services are treated as mandatory
#     (Automatic + Running) regardless of what services.ps1's baseline table says for them -
#     see $mandatorySecurityServices below.
#   - CCSClient (the scoring engine's client service) is NEVER evaluated, flagged, or suggested
#     for change here. It's reported in its own section, status-only, with no verdict - this
#     script must never be a reason someone stops/disables/reconfigures it.
#
# Run PowerShell as Administrator for complete visibility into service binary paths.

$ErrorActionPreference = "Continue"
$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path

# ===========================================================================
# Expected baseline - mirrors the $services table in services.ps1 verbatim.
# Duplicated (not dot-sourced) deliberately: sourcing services.ps1 would execute its SDDL reset,
# live service changes, and interactive prompts, which defeats the point of a read-only audit.
# If you edit the baseline in services.ps1, mirror the change here too.
# ===========================================================================
$expectedServices = @(
    @{Name="ActiveX Installer"; StartupType="Manual"; Status="n/a"},
    @{Name="Adaptive Brightness"; StartupType="Manual"; Status="n/a"},
    @{Name="Application Experience"; StartupType="Manual"; Status="Running"},
    @{Name="Application Host Helper Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Application Identity"; StartupType="Manual"; Status="Running"},
    @{Name="Application Layer Gateway Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Application Management"; StartupType="Manual"; Status="n/a"},
    @{Name="AppX Deployment Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Background Intelligent Transfer Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Background Tasks Infrastructure Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Base Filtering Engine"; StartupType="Automatic"; Status="Running"},
    @{Name="Bitlocker Drive Encryption Service"; StartupType="Manual"; Status="Stopped"},
    @{Name="Block Level Backup Engine Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Bluetooth Support Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Brand Cache"; StartupType="Manual"; Status="n/a"},
    @{Name="Certificate Propagation"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Client License Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="CNG Key Isolation"; StartupType="Manual"; Status="n/a"},
    @{Name="COM+ Event System"; StartupType="Automatic"; Status="Running"},
    @{Name="COM+ System Application"; StartupType="Manual"; Status="Running"},
    @{Name="Computer Browser"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Connected Devices Platform Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Connected User Experiences and Telemetry"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Core Messaging"; StartupType="Automatic"; Status="Running"},
    @{Name="Credential Manager"; StartupType="Manual"; Status="n/a"},
    @{Name="Cryptographic Services"; StartupType="Automatic"; Status="Running"},
    @{Name="Data Sharing Service"; StartupType="Manual"; Status="n/a"},
    @{Name="DCOM Server Process Launcher"; StartupType="Automatic"; Status="Running"},
    @{Name="Device Association Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Delivery Optimization"; StartupType="Automatic"; Status="Running"},
    @{Name="Desktop Window Manager Session Manager"; StartupType="Automatic"; Status="Running"},
    @{Name="Device Setup Manager"; StartupType="Automatic"; Status="Running"},
    @{Name="DFS Namespace"; StartupType="Disabled"; Status="Stopped"},
    @{Name="DFS Replication"; StartupType="Disabled"; Status="Stopped"},
    @{Name="DFS Management Tools"; StartupType="Disabled"; Status="Stopped"},
    @{Name="DHCP Client"; StartupType="Automatic"; Status="Running"},
    @{Name="Diagnostic Policy Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Diagnostic Service Host"; StartupType="Manual"; Status="Running"},
    @{Name="Diagnostic System Host"; StartupType="Manual"; Status="Running"},
    @{Name="Disk Defragmenter"; StartupType="Manual"; Status="n/a"},
    @{Name="Distributed Link Tracking Client"; StartupType="Manual"; Status="n/a"},
    @{Name="Distributed Transaction Coordinator"; StartupType="Manual"; Status="Running"},
    @{Name="dmwappushvc"; StartupType="Disabled"; Status="Stopped"},
    @{Name="DNS Client"; StartupType="Automatic"; Status="Running"},
    @{Name="Downloaded Maps Manager"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Encrypting File System (EFS)"; StartupType="Manual"; Status="n/a"},
    @{Name="Extensible Authentication Protocol"; StartupType="Manual"; Status="n/a"},
    @{Name="Fax"; StartupType="Disabled"; Status="Stopped"},
    @{Name="File History Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Function Discovery Provider Host"; StartupType="Manual"; Status="n/a"},
    @{Name="Function Discovery Resource Publication"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Geolocation Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Group Policy Client"; StartupType="Automatic"; Status="Running"},
    @{Name="Health Key and Certificate Management"; StartupType="Manual"; Status="n/a"},
    @{Name="HomeGroup Listener"; StartupType="Disabled"; Status="Stopped"},
    @{Name="HomeGroup Provider"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Human Interface Device Access"; StartupType="Manual"; Status="n/a"},
    @{Name="IKE and AuthIP IPsec Keying Modules"; StartupType="Manual"; Status="n/a"},
    @{Name="Interactive Services Detection"; StartupType="Manual"; Status="n/a"},
    @{Name="Internet Connection Sharing (ICS)"; StartupType="Disabled"; Status="Stopped"},
    @{Name="IP Helper"; StartupType="Disabled"; Status="Stopped"},
    @{Name="IPsec Policy Agent"; StartupType="Manual"; Status="Stopped"},
    @{Name="KDC Proxy Server Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="KtmRm for Distributed Transaction Coordinator"; StartupType="Manual"; Status="n/a"},
    @{Name="Link-Layer Topology Discovery Mapper"; StartupType="Manual"; Status="n/a"},
    @{Name="LPD Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Local Session Manager"; StartupType="Automatic"; Status="Running"},
    @{Name="Media Center Extender Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Microsoft .NET Framework NGEN"; StartupType="Manual"; Status="n/a"},
    @{Name="Microsoft Account Sign-in Assistant"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Microsoft FTP Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Microsoft iSCSI Initiator Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Microsoft Software Shadow Copy Provider"; StartupType="Manual"; Status="n/a"},
    @{Name="Microsoft Store Install Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Multimedia Class Scheduler"; StartupType="Automatic"; Status="n/a"},
    @{Name="Net.Tcp Port Sharing Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Network Access Protection Agent"; StartupType="Manual"; Status="Stopped"},
    @{Name="Network Connections"; StartupType="Manual"; Status="Running"},
    @{Name="Network List Service"; StartupType="Manual"; Status="Running"},
    @{Name="Network Location Awareness"; StartupType="Automatic"; Status="Running"},
    @{Name="Network Store Interface Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Offline Files"; StartupType="Disabled"; Status="Stopped"},
    @{Name="OpenSSH Authentication Agent"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Parental Controls"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Performance Counter DLL Host"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Peer Name Resolution Protocol"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Peer Networking Grouping"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Peer Networking Identity Manager"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Performance Logs & Alerts"; StartupType="Manual"; Status="n/a"},
    @{Name="Phone Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Plug and Play"; StartupType="Disabled"; Status="Stopped"},
    @{Name="PnP-X IP Bus Enumerator (IPBusEnum)"; StartupType="Disabled"; Status="Stopped"},
    @{Name="PNRP Machine Name Publication Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Portable Device Enumerator Service"; StartupType="Manual"; Status="Running"},
    @{Name="Power"; StartupType="Automatic"; Status="Running"},
    @{Name="Print Spooler"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Printer Extensions and Notifications"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Problem Reports Control Panel Support"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Program Compatibility Assistant Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Protected Storage"; StartupType="Automatic"; Status="Running"},
    @{Name="Quality Windows Audio Video Experience"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Remote Access Auto Connection Manager"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Remote Procedure Call (RPC)"; StartupType="Automatic"; Status="Running"},
    @{Name="Remote Procedure Call (RPC) Locator"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Remote Registry"; StartupType="Disabled"; Status="Stopped"},
    @{Name="RIP Listener"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Routing and Remote Access"; StartupType="Disabled"; Status="Stopped"},
    @{Name="RPC Endpoint Mapper"; StartupType="Automatic"; Status="Running"},
    @{Name="Smart Card"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Smart Card Removal Policy"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Smart Card Device Enumeration Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Secondary Logon"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Secure Socket Tunneling Protocol Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Security Accounts Manager"; StartupType="Automatic"; Status="Running"},
    @{Name="Security Center"; StartupType="Automatic"; Status="Running"},
    @{Name="Server"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Shell Hardware Detection"; StartupType="Automatic"; Status="Running"},
    @{Name="Simple TCP/IP Services"; StartupType="Disabled"; Status="Stopped"},
    @{Name="SNMP Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="SNMP Trap"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Software Protection"; StartupType="Automatic"; Status="Running"},
    @{Name="Special Administration Console Helper"; StartupType="Disabled"; Status="Stopped"},
    @{Name="SPP Notification Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Spot Verifier"; StartupType="Automatic"; Status="Running"},
    @{Name="Storage Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Superfetch"; StartupType="Automatic"; Status="Running"},
    @{Name="System Event Notification Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Tablet PC Input Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Task Scheduler"; StartupType="Automatic"; Status="Running"},
    @{Name="Telephony"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Telnet"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Themes"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Threading Ordering Server"; StartupType="Manual"; Status="n/a"},
    @{Name="TP AutoConnect Service"; StartupType="Manual"; Status="n/a"},
    @{Name="TP VC Gateway Service"; StartupType="Manual"; Status="n/a"},
    @{Name="TPM Base Services"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Update Orchestrator Service"; StartupType="Automatic"; Status="Running"},
    @{Name="UPnP Device Host"; StartupType="Disabled"; Status="Stopped"},
    @{Name="User Access Logging Service"; StartupType="Automatic"; Status="Running"},
    @{Name="User Profile Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Virtual Disk"; StartupType="Manual"; Status="n/a"},
    @{Name="VMware Snapshot Provider"; StartupType="Manual"; Status="n/a"},
    @{Name="VMware Tools"; StartupType="Automatic"; Status="Running"},
    @{Name="Volume Shadow Copy"; StartupType="Manual"; Status="n/a"},
    @{Name="WebClient"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Audio"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Audio Endpoint Builder"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Backup"; StartupType="Manual"; Status="n/a"},
    @{Name="Windows Biometric Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Camera Frame Server"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Color System"; StartupType="Manual"; Status="n/a"},
    @{Name="Windows Connect Now - Config Registrar"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Defender"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Defender Antivrus Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Defender Advanced Threat Protection Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Windows Defender Network Inspection Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Defender Firewall"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Error Reporting Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Event Collector"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Event Log"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Font Cache Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Image Acquisition (WIA)"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Installer"; StartupType="Manual"; Status="n/a"},
    @{Name="Windows Management Instrumentation"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Mobile Hotspot Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Media Center Receiver Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Media Center Scheduler Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Media Player Network Sharing Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Windows Modules Installer"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Presentation Foundation Font Cache 3.0.0.0"; StartupType="Manual"; Status="n/a"},
    @{Name="Windows Push Notifications System Service"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Remote Management (WS-Management)"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Search"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Time"; StartupType="Automatic"; Status="Running"},
    @{Name="Windows Update"; StartupType="Automatic"; Status="Running"},
    @{Name="WinHTTP Web Proxy Auto-Discovery Service"; StartupType="Manual"; Status="n/a"},
    @{Name="Wired AutoConfig"; StartupType="Manual"; Status="n/a"},
    @{Name="WWAN AutoConfig"; StartupType="Manual"; Status="Running"},
    @{Name="Xbox Accessory Management Service"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Xbox Game Monitoring"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Xbox Live Auth Manager"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Xbox Live Game Save"; StartupType="Disabled"; Status="Stopped"},
    @{Name="Xbox Live Networking Service"; StartupType="Disabled"; Status="Stopped"}
)

# ===========================================================================
# Mandatory security services - per instruction, these always require
# Automatic + Running regardless of what the baseline table above says.
# Matched by DisplayName; some entries cover multiple real-world spellings
# so a Windows-version difference (or the "Antivrus" typo in the baseline
# above) doesn't cause a false "missing" result.
# ===========================================================================
$mandatorySecurityServices = @(
    "Windows Defender Firewall"
    "Base Filtering Engine"
    "Windows Defender"
    "Windows Defender Antivirus Service"
    "Windows Defender Antivrus Service"
    "Windows Defender Network Inspection Service"
    "Windows Defender Advanced Threat Protection Service"
    "Security Center"
    "Windows Security Service"
    "Cryptographic Services"
    "Windows Event Log"
)

# Service whose state this script must never judge or suggest changing - the
# scoring engine's own client. Matched against both Name and DisplayName.
$excludedFromAudit = @("CCSClient")

# ===========================================================================
# Build a case-insensitive lookup of the expected baseline by DisplayName
# ===========================================================================
$expectedByName = @{}
foreach ($entry in $expectedServices) {
    $expectedByName[$entry.Name.ToLowerInvariant()] = $entry
}

# ===========================================================================
# Known-service allowlist (same file services.ps1 uses for its malicious-
# service scan) - read only, used here purely as an extra signal for
# services that aren't in the expected-config table above.
# ===========================================================================
$baselineNamesFile = Join-Path $scriptDirectory "Assets\ServicesNames.txt"
$knownServiceNames = if (Test-Path $baselineNamesFile) { Get-Content $baselineNamesFile } else { $null }

$findings = @()
function Add-Finding {
    param([string]$Severity, [string]$ServiceName, [string]$Issue)
    $script:findings += [PSCustomObject]@{ Severity = $Severity; Service = $ServiceName; Issue = $Issue }
}

# ===========================================================================
# Gather current state: Get-Service for Status/StartType, Win32_Service for
# the launch command (binary path + arguments) - the "commands" ask.
# ===========================================================================
Write-Host "=== Current Service State (sorted by StartType) ===" -ForegroundColor Cyan
$cimServices = Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue
$cimByName = @{}
foreach ($c in $cimServices) { $cimByName[$c.Name] = $c }

$allServices = Get-Service
$report = foreach ($svc in $allServices) {
    $cim = $cimByName[$svc.Name]
    [PSCustomObject]@{
        DisplayName = $svc.DisplayName
        Name        = $svc.Name
        StartType   = $svc.StartType
        Status      = $svc.Status
        Command     = if ($cim) { $cim.PathName } else { "" }
    }
}
# Sort everything by StartType (secondary: DisplayName, so each StartType group
# is still alphabetical). Applied once here so the console table, the CCSClient
# section, the comparison loop, and the exported CSV all share the same order.
$report = $report | Sort-Object StartType, DisplayName
$report | Format-Table DisplayName, Name, StartType, Status, Command -AutoSize -Wrap

# ===========================================================================
# CCSClient - report only, no verdict, never flagged
# ===========================================================================
Write-Host "`n=== Scoring Engine Service (excluded from audit judgments) ===" -ForegroundColor Magenta
$scoringSvc = $report | Where-Object { $_.Name -in $excludedFromAudit -or $_.DisplayName -in $excludedFromAudit }
if ($scoringSvc) {
    $scoringSvc | Format-Table DisplayName, Name, StartType, Status, Command -AutoSize -Wrap
    Write-Host "CCSClient is intentionally excluded from all comparisons/findings below - do not act on its state from this report." -ForegroundColor Magenta
}
else {
    Write-Host "CCSClient not found on this host." -ForegroundColor DarkGray
}

# ===========================================================================
# Compare each non-excluded service against the expected baseline
# ===========================================================================
foreach ($svc in $report) {
    if ($svc.Name -in $excludedFromAudit -or $svc.DisplayName -in $excludedFromAudit) {
        continue
    }

    $isMandatorySecurity = $svc.DisplayName -in $mandatorySecurityServices
    $expected = $expectedByName[$svc.DisplayName.ToLowerInvariant()]

    if ($isMandatorySecurity) {
        if ($svc.StartType -ne "Automatic") {
            Add-Finding "CRITICAL" $svc.DisplayName "Mandatory security service is not set to Automatic startup (currently $($svc.StartType))"
        }
        if ($svc.Status -ne "Running") {
            Add-Finding "CRITICAL" $svc.DisplayName "Mandatory security service is not Running (currently $($svc.Status))"
        }
        continue
    }

    if (-not $expected) {
        $inKnownList = $knownServiceNames -and ($svc.DisplayName -in $knownServiceNames)
        if ($knownServiceNames -and -not $inKnownList) {
            Add-Finding "HIGH" $svc.DisplayName "Not in services.ps1's expected-config table AND not in the known-services allowlist (Assets\ServicesNames.txt) - unrecognized service, review its binary path"
        }
        else {
            Add-Finding "LOW" $svc.DisplayName "Not in services.ps1's expected-config table (no target StartType/Status defined for it)"
        }
        continue
    }

    if ($svc.StartType -ne $expected.StartupType) {
        Add-Finding "MEDIUM" $svc.DisplayName "StartType is '$($svc.StartType)', expected '$($expected.StartupType)'"
    }

    if ($expected.Status -ne "n/a") {
        if ($svc.Status -ne $expected.Status) {
            $severity = if ($expected.Status -eq "Stopped") { "HIGH" } else { "MEDIUM" }
            Add-Finding $severity $svc.DisplayName "Status is '$($svc.Status)', expected '$($expected.Status)'"
        }
    }
}

# ===========================================================================
# Findings summary
# ===========================================================================
Write-Host "`n=== Findings ===" -ForegroundColor Cyan
if ($findings.Count -eq 0) {
    Write-Host "No issues flagged." -ForegroundColor Green
}
else {
    $severityOrder = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3 }
    $findings |
        Sort-Object { $severityOrder[$_.Severity] } |
        Format-Table Severity, Service, Issue -AutoSize -Wrap
}

$logPath = Join-Path $scriptDirectory ("ServiceAudit_{0}.csv" -f (Get-Date -Format "yyyyMMdd_HHmmss"))
$report | Export-Csv -Path (Join-Path $scriptDirectory ("ServiceState_{0}.csv" -f (Get-Date -Format "yyyyMMdd_HHmmss"))) -NoTypeInformation
$findings | Export-Csv -Path $logPath -NoTypeInformation
Write-Host "`nFindings exported to $logPath" -ForegroundColor Green
