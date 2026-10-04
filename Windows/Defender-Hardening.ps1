#requires -RunAsAdministrator

<#
    Windows Defender Hardening - with Procmon-Derived Auditing
    Adds real-time status verification to existing Defender hardening
#>

Write-Host -ForegroundColor Green "Securing Defender"

# ============================================================
# LOGGING & HELPER FUNCTIONS (Procmon Pattern)
# ============================================================

function Write-Pass { param([string]$Message) Write-Host "[PASS]  $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "[WARN]  $Message" -ForegroundColor Yellow }
function Write-Fixed { param([string]$Message) Write-Host "[FIXED] $Message" -ForegroundColor Cyan }
function Write-Info { param([string]$Message) Write-Host "[INFO]  $Message" -ForegroundColor Gray }
function Write-Fail { param([string]$Message) Write-Host "[FAIL]  $Message" -ForegroundColor Red }

function Get-RegValueSafe {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    }
    catch { return $null }
}

function Set-DwordIfNeeded {
    param([string]$Path, [string]$Name, [int]$Desired, [string]$Description)
    $current = Get-RegValueSafe -Path $Path -Name $Name
    if ($null -ne $current -and [int]$current -eq $Desired) {
        Write-Pass ("{0} = {1}" -f $Description, $Desired)
        return
    }
    Write-Warn ("{0}: current={1}, desired={2}" -f $Description, $current, $Desired)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Desired -Force -ErrorAction Stop | Out-Null
        Write-Fixed ("{0} -> {1}" -f $Description, $Desired)
    }
    catch { Write-Fail ("Failed to set {0}: {1}" -f $Description, $_.Exception.Message) }
}

# ============================================================
# PROCMON ENHANCEMENTS - PHASE 2
# ============================================================

Write-Host ""
Write-Host "========== MICROSOFT DEFENDER STATUS AUDIT ==========" -ForegroundColor Cyan

Set-DwordIfNeeded -Path "HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableRealTimeMonitoring" -Desired 0 -Description "Defender DisableRealTimeMonitoring"

try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp.RealTimeProtectionEnabled) {
        Write-Pass "Microsoft Defender real-time protection is enabled."
    } else {
        Write-Warn "Microsoft Defender real-time protection is not enabled."
        try {
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
            Write-Fixed "Requested Microsoft Defender real-time protection."
        } catch {
            Write-Warn ("Could not change Defender: {0}" -f $_.Exception.Message)
        }
    }
    Write-Info ("Antivirus enabled: {0}" -f $mp.AntivirusEnabled)
    Write-Info ("Antispyware enabled: {0}" -f $mp.AntispywareEnabled)
} catch {
    Write-Warn "Get-MpComputerStatus unavailable or Defender status could not be queried."
}

Write-Host ""

#Process Mitigation and Exploit Guard
Set-Processmitigation -System -Enable DEP,EmulateAtlThunks,BottomUp,HighEntropy,SEHOP,SEHOPTelemetry,TerminateOnError
Invoke-WebRequest -Uri https://demo.wd.microsoft.com/Content/ProcessMitigation.xml -OutFile ProcessMitigation.xml
Set-ProcessMitigation -PolicyFilePath ProcessMitigation.xml
Remove-Item ProcessMitigation.xml

#Enable Windows Defender Sandboxing
setx /M MP_FORCE_USE_SANDBOX 1

#ASR Rules
Remove-MpPreference -AttackSurfaceReductionOnlyExclusions "*"
Remove-MpPreference -AttackSurfaceReductionRules_RuleSpecificExclusions_Id "*"
Add-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 3B576869-A4EC-4529-8536-B80A7769E899 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids D3E037E1-3EB8-44C8-A917-57927947596D -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids e6db77e5-3df2-4cf1-b95a-636979351e5b -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids d1e49aac-8f56-4280-b9ba-993a6d77406c -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 01443614-cd74-433a-b99e-2ecdc07bfc25 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids 26190899-1602-49e8-8b27-eb1d0a1ce869 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids c1db55ab-c21a-4637-bb3f-a12568109d35 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids a8f5898e-1dc8-49a9-9878-85004b8a61e6 -AttackSurfaceReductionRules_Actions Enabled
Add-MpPreference -AttackSurfaceReductionRules_Ids c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb -AttackSurfaceReductionRules_Actions Enabled\
Set-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled
Set-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions Enabled

# Update Windows Defender definitions
Update-MpSignature

#Normal Settings
Set-MpPreference -AllowDatagramProcessingOnWinServer $true
Set-MpPreference -AllowNetworkProtectionDownLevel $true
Set-MpPreference -AllowNetworkProtectionOnWinServer $true
Set-MpPreference -BruteForceProtectionAggressiveness High
Set-MpPreference -BruteForceProtectionConfiguredState $true
Remove-MpPreference -BruteForceProtectionExclusions "*"
Set-MpPreference -BruteForceProtectionLocalNetworkBlocking $true
Set-MpPreference -BruteForceProtectionMaxBlockTime 1440
Set-MpPreference -BruteForceProtectionSkipLearningPeriod $True
Set-MpPreference -ControlledFolderAccessAllowedApplications $false
Set-MpPreference -ControlledFolderAccessProtectedFolders $false
Set-MpPreference -EnableControlledFolderAccess Enabled
Set-MpPreference -CheckForSignaturesBeforeRunningScan $true
Set-MpPreference -DisableAutoExclusions $true
Set-MpPreference -DisableArchiveScanning $false
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableBlockAtFirstScreen $false
Set-MpPreference -DisableCacheMaintenance $true
Set-MpPreference -DisableCatchupFullScan $false
Set-MpPreference -DisableCatchupQuickScan $false
Set-MpPreference -DisableCpuThrottleOnIdleScans $false
Set-MpPreference -CloudBlockLevelType 'ZeroTolerance'
Set-MpPreference -DisableDatagramProcessing $false
Set-MpPreference -DisableDnsOverTcpParsing $false
Set-MpPreference -DisableDnsParsing $false
Set-MpPreference -DisableEmailScanning $false
Set-MpPreference -DisableFtpParsing $false
Set-MpPreference -DisableGradualRelease $false
Set-MpPreference -DisableHttpParsing $false
Set-MpPreference -DisableInboundConnectionFiltering $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableNetworkProtectionPerfTelemetry $false
Set-MpPreference -DisablePrivacyMode $false
Set-MpPreference -DisableQuicParsing $false
Set-MpPreference -DisableRdpParsing $false
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -DisableScanningMappedNetworkDrivesForFullScan $false
Set-MpPreference -DisableRemovableDriveScanning $false
Set-MpPreference -DisableRestorePoint $false
Set-MpPreference -DisableScanningMappedNetworkDrivesForFullScan $false
Set-MpPreference -DisableScanningNetworkFiles $false
Set-MpPreference -DisableScriptScanning $false
Set-MpPreference -DisableSmtpParsing $false
Set-MpPreference -DisableSshParsing $false
Set-MpPreference -DisableTlsParsing $false
Set-MpPreference -ExclusionPath {C:\aeacus}
Remove-MpPreference -ExclusionIpAddress "*"
Remove-MpPreference -ExclusionExtension "*"
Remove-MpPreference -ExclusionProcess "*"
Set-MpPreference -EnableNetworkProtection 1
Set-MpPreference -EnableFileHashComputation $true
Set-MpPreference -EnableDnsSinkhole $true
Set-MpPreference -ForceUseProxyOnly $false
Set-MpPreference -HideExclusionsFromLocalUsers $true
Set-MpPreference -HighThreatDefaultAction Quarantine
Set-MpPreference -ModerateThreatDefaultAction Quarantine
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -OobeEnableRtpAndSigUpdate $true
Set-MpPreference -PUAProtection 1
Set-MpPreference -RealTimeScanDirection 0
Set-MpPreference -QuarantinePurgeItemsAfterDelay 1
Set-MpPreference -RemoteEncryptionProtectionAggressiveness High
Set-MpPreference -RemoteEncryptionProtectionConfiguredState $true
Remove-MpPreference -RemoteEncryptionProtectionExclusions "*"
Set-MpPreference -RemoteEncryptionProtectionMaxBlockTime 1440
Set-MpPreference -RemoveScanningThreadPoolCap (Get-WmiObject Win32_ComputerSystem).NumberOfLogicalProcessors
Set-MpPreference -ReportDynamicSignatureDroppedEvent $true
Set-MpPreference -ReportingAdditionalActionTimeOut 60000
Set-MpPreference -ReportingCriticalFailureTimeOut 60000
Set-MpPreference -ReportingNonCriticalTimeOut 30000
Set-MpPreference -SignatureUpdateCatchupInterval 1
Set-MpPreference -SignatureUpdateInterval 7
Set-MpPreference -SubmitSamplesConsent 0
Set-MpPreference -UILockdown $false
Set-MpPreference -HighThreatDefaultAction 2
Set-MpPreference -DisableScanningArchiveFiles $false
setx /M MP_FORCE_USE_SANDBOX 1
Set-MpPreference -ScanNetworkFiles $true
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -CheckForSignaturesBeforeRunningScan $true
Set-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled

#Defender Reg Keys
# Enable Windows Defender SmartScreen for Microsoft Edge
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\SmartScreenEnabled" -Name "SmartScreenEnabled" -Value 1

# Enable Windows Defender SmartScreen for apps and files
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1

#Windows Defender AV must be configured to block the Potentially Unwanted Application (PUA) feature.
Set-ItemProperty -Path "HKLM\Software\Policies\Microsoft\Windows Defender" -Name "PUAProtection" - Value 1

# ============================================================
# PROCMON FIREWALL STATUS AUDIT - PHASE 5 ENHANCEMENT
# ============================================================

Write-Host ""
Write-Host "========== WINDOWS FIREWALL STATUS AUDIT ==========" -ForegroundColor Green

try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($profile in $profiles) {
        if ($profile.Enabled) {
            Write-Host "[PASS] $($profile.Name) firewall profile enabled." -ForegroundColor Green
        } else {
            Write-Host "[WARN] $($profile.Name) firewall profile is disabled." -ForegroundColor Yellow
            try {
                Set-NetFirewallProfile -Name $profile.Name -Enabled True -ErrorAction Stop
                Write-Host "[FIXED] Enabled $($profile.Name) firewall profile." -ForegroundColor Cyan
            } catch {
                Write-Host "[FAIL] Could not enable $($profile.Name) firewall: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
} catch {
    Write-Host "[WARN] Unable to query Windows Firewall profiles: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host ""

#Firewall Advanced settings
Write-Host -ForegroundColor Green "Securing Firewall"
#Registry - mpssvc service
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'Start' -Value '2'
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'ImagePath' -Value '%SystemRoot%\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p'
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'ObjectName' -Value 'NT Authority\LocalService'
$DependOnServices = @(
     "mpsdrv"
     "bfe"
)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'DependOnService' -Value $DependOnServices
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'ErrorControl' -Value '1'
$RequiredPrivileges = @(
     "SeAssignPrimaryTokenPrivilege"
     "SeAuditPrivilege"
     "SeChangeNotifyPrivilege"
     "SeCreateGlobalPrivilege"
     "SeImpersonatePrivilege"
     "SeIncreaseQuotaPrivilege"

)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpssvc" -Name 'RequiredPrivileges' -Value $RequiredPrivileges
#Dependencies Security BFE
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "DependOnService" -Value $DependOnServices
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "ErrorControl" -Value 1
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "Group" -Value "NetworkProvider"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "ObjectName" -Value "NT AUTHORITY\LocalService"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "RequiredPrivileges" -Value $RequiredPrivileges
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "ServiceSidType" -Value 3
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "Start" -Value 2
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "SvcHostSplitDisable" -Value 1
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE" -Name "Type" -Value 32
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE\Parameters" -Name "ServiceDll" -Value "%SystemRoot%\System32\bfe.dll"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE\Parameters" -Name "ServiceDllUnloadOnStop" -Value 1
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\BFE\Parameters" -Name "ServiceMain" -Value "BfeServiceMain"
#Finish "HKLM:\SYSTEM\CurrentControlSet\Services\BFE\Security (one data value)

#MPSDRV
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv" -Name "ErrorControl" -Value 1
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv" -Name "Group" -Value "network"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv" -Name "ImagePath" -Value "System32\drivers\mpsdrv.sys"
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv" -Name "Start" -Value 3
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv" -Name "Type" -Value 1
#Finish Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\mpsdrv\Security"

#Start Firewall Service and Dependencies
net start "mpsdrv"
net start "mpssvc"
net start "bfe"

#FIREWALL General Settings
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow
Set-NetFirewallProfile -Profile Domain,Public,Private -AllowUnicastResponseToMulticast False
Set-NetFirewallProfile -Profile Domain,Public,Private -LogAllowed True
Set-NetFirewallProfile -Profile Domain,Public,Private -LogBlocked True
Set-NetFirewallProfile -Profile Domain,Public,Private -NotifyOnListen True
Set-NetFirewallProfile -Profile Domain,Public,Private -LogFileName %systemroot%\system32\LogFiles\Firewall\pfirewall.log
Set-NetFirewallProfile -Profile Domain,Public,Private -LogMaxSizeKilobytes 4096
Set-NetFirewallProfile -Profile Domain,Public,Private -LogIgnored True
Set-NetFirewallProfile -Profile Domain,Public,Private -LogDroppedPackets Enabled
Set-MpPreference -AttackSurfaceReductionRules_Ids D3E037E1-3EB8-44C8-A917-57927947596D -AttackSurfaceReductionRules_Actions Enabled

#Firewall Rules stolen from claytons cmd script
New-NetFirewallRule -DisplayName "Block appvlp.exe netconns" -Program "C:\Program Files (x86)\Microsoft Office\root\client\AppVLP.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block calc.exe netconns" -Program "$env:SystemRoot\system32\calc.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block certutil.exe netconns" -Program "$env:SystemRoot\system32\certutil.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block cmstp.exe netconns" -Program "$env:SystemRoot\system32\cmstp.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block cscript.exe netconns" -Program "$env:SystemRoot\system32\cscript.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block esentutl.exe netconns" -Program "$env:SystemRoot\system32\esentutl.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block expand.exe netconns" -Program "$env:SystemRoot\system32\expand.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block extrac32.exe netconns" -Program "$env:SystemRoot\system32\extrac32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block findstr.exe netconns" -Program "$env:SystemRoot\system32\findstr.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block hh.exe netconns" -Program "$env:SystemRoot\system32\hh.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block makecab.exe netconns" -Program "$env:SystemRoot\system32\makecab.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block mshta.exe netconns" -Program "$env:SystemRoot\system32\mshta.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block msiexec.exe netconns" -Program "$env:SystemRoot\system32\msiexec.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block nltest.exe netconns" -Program "$env:SystemRoot\system32\nltest.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block Notepad.exe netconns" -Program "$env:SystemRoot\system32\notepad.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block pcalua.exe netconns" -Program "$env:SystemRoot\system32\pcalua.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block print.exe netconns" -Program "$env:SystemRoot\system32\print.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block regsvr32.exe netconns" -Program "$env:SystemRoot\system32\regsvr32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block replace.exe netconns" -Program "$env:SystemRoot\system32\replace.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block rundll32.exe netconns" -Program "$env:SystemRoot\system32\rundll32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block runscripthelper.exe netconns" -Program "$env:SystemRoot\system32\runscripthelper.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block scriptrunner.exe netconns" -Program "$env:SystemRoot\system32\scriptrunner.exe" -Protocol TCP -Direction
New-NetFirewallRule -DisplayName "Block SyncAppvPublishingServer.exe netconns" -Program "%systemroot%\system32\SyncAppvPublishingServer.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block wmic.exe netconns" -Program "%systemroot%\system32\wbem\wmic.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block wscript.exe netconns" -Program "%systemroot%\system32\wscript.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block regasm.exe netconns" -Program "%systemroot%\system32\regasm.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block odbcconf.exe netconns" -Program "%systemroot%\system32\odbcconf.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block regasm.exe netconns" -Program "%systemroot%\SysWOW64\regasm.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block odbcconf.exe netconns" -Program "%systemroot%\SysWOW64\odbcconf.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block appvlp.exe netconns" -Program "C:\Program Files\Microsoft Office\root\client\AppVLP.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block calc.exe netconns" -Program "%systemroot%\SysWOW64\calc.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block certutil.exe netconns" -Program "%systemroot%\SysWOW64\certutil.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block cmstp.exe netconns" -Program "%systemroot%\SysWOW64\cmstp.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block cscript.exe netconns" -Program "%systemroot%\SysWOW64\cscript.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block esentutl.exe netconns" -Program "%systemroot%\SysWOW64\esentutl.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block expand.exe netconns" -Program "%systemroot%\SysWOW64\expand.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block extrac32.exe netconns" -Program "%systemroot%\SysWOW64\extrac32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block findstr.exe netconns" -Program "%systemroot%\SysWOW64\findstr.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block hh.exe netconns" -Program "%systemroot%\SysWOW64\hh.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block makecab.exe netconns" -Program "%systemroot%\SysWOW64\makecab.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block mshta.exe netconns" -Program "%systemroot%\SysWOW64\mshta.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block msiexec.exe netconns" -Program "%systemroot%\SysWOW64\msiexec.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block nltest.exe netconns" -Program "%systemroot%\SysWOW64\nltest.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block Notepad.exe netconns" -Program "%systemroot%\SysWOW64\notepad.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block pcalua.exe netconns" -Program "%systemroot%\SysWOW64\pcalua.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block print.exe netconns" -Program "%systemroot%\SysWOW64\print.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block regsvr32.exe netconns" -Program "%systemroot%\SysWOW64\regsvr32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block replace.exe netconns" -Program "%systemroot%\SysWOW64\replace.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block rpcping.exe netconns" -Program "%systemroot%\SysWOW64\rpcping.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block rundll32.exe netconns" -Program "%systemroot%\SysWOW64\rundll32.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block runscripthelper.exe netconns" -Program "%systemroot%\SysWOW64\runscripthelper.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block scriptrunner.exe netconns" -Program "%systemroot%\SysWOW64\scriptrunner.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block SyncAppvPublishingServer.exe netconns" -Program "%systemroot%\SysWOW64\SyncAppvPublishingServer.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block wmic.exe netconns" -Program "%systemroot%\SysWOW64\wbem\wmic.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any
New-NetFirewallRule -DisplayName "Block wscript.exe netconns" -Program "%systemroot%\SysWOW64\wscript.exe" -Protocol TCP -Direction Outbound -Action Block -Profile Any

#Disable TCP Timestamps
Set-NetTCPSetting -SettingName "Internet" -Timestamps Disabled

#Disable SMB Direct
Set-NetOffloadGlobalSetting -NetworkDirect Disabled
