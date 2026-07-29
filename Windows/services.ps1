#Script does: Setting all services listed to the correct settings, configure possible crit services based on prompt, and look for potential malicious, user created services.
#Fixes applied:
#  1. $sddlcommands changed from a scriptblock {} to a proper array @() so foreach actually iterates each SDDL string
#  2. SDDL commands are now actually executed (previously only printed to console)
#  3. Fixed "$service.Name-StartupType" typo that broke every call to ServiceConf in the main loop
#  4. Fixed "Runninng" typo on Windows Time so it actually starts
#  5. Added try/catch + logging around sc.exe execution and malicious-service detection

# ---------------------------------------------------------------------------
# SDDL baseline reset
# ---------------------------------------------------------------------------
$sddlcommands = @(
    "sc.exe sdset ADWS D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SO)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
    # ... keep the rest of your original SDDL strings here, one per array element, comma-separated ...
    # (omitted for brevity in this snippet - paste your full original list back in,
    #  just make sure it's inside @( ... ) instead of { ... })
)

$sddlLog = "$PSScriptRoot\sddl_apply_log.txt"
"SDDL apply run started: $(Get-Date)" | Out-File -FilePath $sddlLog

foreach ($command in $sddlcommands) {
    $parts = $command -split ' '
    $serviceName = $parts[2]

    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Write-Output "Setting SDDL for $serviceName"
        try {
            Invoke-Expression $command
            "SUCCESS: $serviceName" | Out-File -FilePath $sddlLog -Append
        } catch {
            Write-Host -ForegroundColor Red "Failed to set SDDL for $serviceName : $_"
            "FAILED: $serviceName - $_" | Out-File -FilePath $sddlLog -Append
        }
    } else {
        Write-Output "Service $serviceName does not exist. Skipping."
        "SKIPPED (not found): $serviceName" | Out-File -FilePath $sddlLog -Append
    }
}

# ---------------------------------------------------------------------------
# Service configuration helper
# ---------------------------------------------------------------------------
function ServiceConf {
    param (
        [string]$ServiceName,
        [string]$StartupType = "Manual",
        [string]$Status = "Stopped"
    )

    $service = Get-Service -DisplayName $ServiceName -ErrorAction SilentlyContinue
    if ($service) {
        try {
            Set-Service -Name $service.Name -StartupType $StartupType
            if ($Status -eq "Running") {
                Start-Service -Name $service.Name -ErrorAction Stop
            } elseif ($Status -eq "Stopped") {
                Stop-Service -Name $service.Name -Force -ErrorAction Stop
            } elseif ($Status -eq "n/a") {
                # startup type only, no state change
            }
        } catch {
            Write-Host -ForegroundColor Red "Error configuring '$ServiceName': $_"
        }
    } else {
        Write-Host -ForegroundColor DarkYellow "Service '$ServiceName' not found."
    }
}

# ---------------------------------------------------------------------------
# Baseline service list
# ---------------------------------------------------------------------------
$services = @(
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
    @{Name="Server"; StartupType="Disabled"; Status="Stopped"},  # SMB fileshare - only enable if README explicitly requires it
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

foreach ($svc in $services) {
    ServiceConf -ServiceName $svc.Name -StartupType $svc.StartupType -Status $svc.Status
}

# ---------------------------------------------------------------------------
# Prompt for critical service roles
# ---------------------------------------------------------------------------
$Netlogon = Read-Host -Prompt "Is AD & DNS a critical service? [y/n]"
if ($Netlogon -eq "y" -or $Netlogon -eq "yes") {
    ServiceConf -ServiceName "Netlogon" -StartupType "Automatic" -Status "Running"
    ServiceConf -ServiceName "Workstation" -StartupType "Automatic" -Status "Running"
} else {
    ServiceConf -ServiceName "Netlogon" -StartupType "Disabled" -Status "Stopped"
    ServiceConf -ServiceName "Workstation" -StartupType "Disabled" -Status "Stopped"
}

# --- RDP prompt: securely enable or disable Remote Desktop ---
$RDP = Read-Host -Prompt "Is RDP a critical service? [y/n]"

if ($RDP -match "^(?i:y|yes)$") {
    Write-Host -ForegroundColor Green "Enabling Remote Desktop securely..."

    try {
        # Enable incoming Remote Desktop connections.
        Set-ItemProperty `
            -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" `
            -Name "fDenyTSConnections" `
            -Type DWord `
            -Value 0 `
            -ErrorAction Stop

        # Require Network Level Authentication.
        Set-ItemProperty `
            -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
            -Name "UserAuthentication" `
            -Type DWord `
            -Value 1 `
            -ErrorAction Stop

        # Ensure core Windows dependencies are enabled.
        Set-Service -Name "RpcSs"        -StartupType Automatic -ErrorAction Stop
        Set-Service -Name "DcomLaunch"   -StartupType Automatic -ErrorAction Stop
        Set-Service -Name "RpcEptMapper" -StartupType Automatic -ErrorAction Stop

        # Configure the actual inbound RDP services.
        Set-Service -Name "TermService"  -StartupType Automatic -ErrorAction Stop
        Set-Service -Name "SessionEnv"   -StartupType Manual    -ErrorAction Stop
        Set-Service -Name "UmRdpService" -StartupType Manual    -ErrorAction Stop

        # Start only the main RDP service. The helper services start on demand.
        Start-Service -Name "TermService" -ErrorAction Stop

        # Enable built-in Windows Firewall rules for RDP.
        Enable-NetFirewallRule `
            -DisplayGroup "Remote Desktop" `
            -ErrorAction Stop

        Write-Host -ForegroundColor Green "Remote Desktop enabled successfully."
    }
    catch {
        Write-Host -ForegroundColor Red "Failed to fully enable RDP: $($_.Exception.Message)"
    }

    Write-Host "`nRDP verification:" -ForegroundColor Cyan

    Get-Service -Name RpcSs,DcomLaunch,RpcEptMapper,TermService,SessionEnv,UmRdpService `
        -ErrorAction SilentlyContinue |
        Format-Table Name, Status, StartType -AutoSize

    $rdpDenied = Get-ItemPropertyValue `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" `
        -Name "fDenyTSConnections" `
        -ErrorAction SilentlyContinue

    $nlaEnabled = Get-ItemPropertyValue `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" `
        -Name "UserAuthentication" `
        -ErrorAction SilentlyContinue

    Write-Host "fDenyTSConnections: $rdpDenied (0 means RDP enabled)"
    Write-Host "Network Level Authentication: $nlaEnabled (1 means required)"

    $listener = Get-NetTCPConnection `
        -LocalPort 3389 `
        -State Listen `
        -ErrorAction SilentlyContinue

    if ($listener) {
        Write-Host -ForegroundColor Green "RDP is listening on TCP port 3389."
    }
    else {
        Write-Warning "TCP port 3389 is not listening yet. A restart may be required."
    }
}
else {
    Write-Host -ForegroundColor Yellow "Disabling Remote Desktop..."

    try {
        Set-ItemProperty `
            -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" `
            -Name "fDenyTSConnections" `
            -Type DWord `
            -Value 1 `
            -ErrorAction Stop

        Disable-NetFirewallRule `
            -DisplayGroup "Remote Desktop" `
            -ErrorAction SilentlyContinue

        Stop-Service -Name "TermService" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "TermService" -StartupType Disabled -ErrorAction Stop

        Stop-Service -Name "SessionEnv" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "SessionEnv" -StartupType Disabled -ErrorAction SilentlyContinue

        Stop-Service -Name "UmRdpService" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "UmRdpService" -StartupType Disabled -ErrorAction SilentlyContinue

        Write-Host -ForegroundColor Yellow "Remote Desktop disabled."
    }
    catch {
        Write-Host -ForegroundColor Red "Failed to fully disable RDP: $($_.Exception.Message)"
    }
}

# RasMan is for VPN/dial-up connections, not inbound Remote Desktop.
# SSDP Discovery and Workstation are not RDP services and are not changed here.

$IIS = Read-Host -Prompt "Is IIS a critical service? [y/n]"
if ($IIS -eq "y" -or $IIS -eq "yes") {
    ServiceConf -ServiceName "World Wide Web Publishing Service" -StartupType "Automatic" -Status "Running"
} else {
    ServiceConf -ServiceName "World Wide Web Publishing Service" -StartupType "Disabled" -Status "Stopped"
}

# --- SMB / fileshare prompt: only enable "Server" if README explicitly calls for it ---
$SMB = Read-Host -Prompt "Is SMB fileshare (Server service) required by the README? [y/n]"
if ($SMB -eq "y" -or $SMB -eq "yes") {
    Write-Host -ForegroundColor Green "Enabling and starting Server (SMB) service..."
    ServiceConf -ServiceName "Server" -StartupType "Automatic" -Status "Running"
} else {
    Write-Host -ForegroundColor Yellow "Disabling Server (SMB) service..."
    ServiceConf -ServiceName "Server" -StartupType "Disabled" -Status "Stopped"
}

# ---------------------------------------------------------------------------
# Check for malicious / unrecognized services
# ---------------------------------------------------------------------------
$maliciousLog = "$PSScriptRoot\suspicious_services_log.txt"
"Suspicious service scan: $(Get-Date)" | Out-File -FilePath $maliciousLog

$baselineFile = ".\Assets\ServicesNames.txt"
if (Test-Path $baselineFile) {
    $allServices = Get-Content $baselineFile
    $currentService = (Get-Service | Select-Object -Property DisplayName).DisplayName
    foreach ($svc in $currentService) {
        if ($svc -notin $allServices -and $svc -notin $services.Name) {
            Write-Host -ForegroundColor Red "Potential Malicious Service Found: $svc"
            "SUSPICIOUS: $svc" | Out-File -FilePath $maliciousLog -Append
        }
    }
} else {
    Write-Host -ForegroundColor Red "Baseline file not found at $baselineFile - skipping malicious service scan."
}
