# smb.ps1
# Run PowerShell as Administrator

Write-Host "Applying SMB hardening..." -ForegroundColor Cyan

# Helper: only run SMB settings that exist on this Windows version.
function Set-SmbServerOptionSafe {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]$Value
    )

    $cmd = Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue
    if (-not $cmd) {
        Write-Host "Set-SmbServerConfiguration not available. Skipping server setting $Name." -ForegroundColor Yellow
        return
    }

    if ($cmd.Parameters.ContainsKey($Name)) {
        try {
            $params = @{
                $Name = $Value
                Force = $true
            }
            Set-SmbServerConfiguration @params
            Write-Host "Set SMB server $Name = $Value" -ForegroundColor Green
        } catch {
            Write-Host "Failed to set SMB server $Name -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "SMB server setting $Name is not supported on this Windows version. Skipping." -ForegroundColor Yellow
    }
}

function Set-SmbClientOptionSafe {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]$Value
    )

    $cmd = Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue
    if (-not $cmd) {
        Write-Host "Set-SmbClientConfiguration not available. Skipping client setting $Name." -ForegroundColor Yellow
        return
    }

    if ($cmd.Parameters.ContainsKey($Name)) {
        try {
            $params = @{
                $Name = $Value
                Force = $true
            }
            Set-SmbClientConfiguration @params
            Write-Host "Set SMB client $Name = $Value" -ForegroundColor Green
        } catch {
            Write-Host "Failed to set SMB client $Name -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "SMB client setting $Name is not supported on this Windows version. Skipping." -ForegroundColor Yellow
    }
}

# Server basic hardening
Set-SmbServerOptionSafe -Name "ServerHidden" -Value $true
Set-SmbServerOptionSafe -Name "AnnounceServer" -Value $false

# Disable SMBv1, keep SMBv2/v3 enabled
Set-SmbServerOptionSafe -Name "EnableSMB1Protocol" -Value $false
Set-SmbServerOptionSafe -Name "EnableSMB2Protocol" -Value $true

# Configure SMB dialect minimum/maximum
# Requires Windows Server 2025 or Windows 11 24H2+.
# Safer baseline: allow SMB 3.0.0 through SMB 3.1.1.
# Strictest option: change both values to SMB311.
$MinSmbDialect = "SMB300"
$MaxSmbDialect = "SMB311"

Set-SmbServerOptionSafe -Name "Smb2DialectMin" -Value $MinSmbDialect
Set-SmbServerOptionSafe -Name "Smb2DialectMax" -Value $MaxSmbDialect
Set-SmbClientOptionSafe -Name "Smb2DialectMin" -Value $MinSmbDialect
Set-SmbClientOptionSafe -Name "Smb2DialectMax" -Value $MaxSmbDialect

# Require SMB signing and encryption
Set-SmbServerOptionSafe -Name "RequireSecuritySignature" -Value $true
Set-SmbServerOptionSafe -Name "EnableSecuritySignature" -Value $true
Set-SmbServerOptionSafe -Name "EncryptData" -Value $true
Set-SmbServerOptionSafe -Name "RejectUnencryptedAccess" -Value $true

# Turn off default admin shares
Set-SmbServerOptionSafe -Name "AutoShareServer" -Value $false
Set-SmbServerOptionSafe -Name "AutoShareWorkstation" -Value $false

# Set SMB encryption ciphers
Set-SmbServerOptionSafe -Name "EncryptionCiphers" -Value "AES_128_GCM,AES_256_GCM,AES_128_CCM,AES_256_CCM"

# Disable SMB over QUIC on server if supported
Set-SmbServerOptionSafe -Name "EnableSMBQUIC" -Value $false

# Other server hardening
Set-SmbServerOptionSafe -Name "EnableDownlevelTimewarp" -Value $false
Set-SmbServerOptionSafe -Name "EnableAuthenticateUserSharing" -Value $false
Set-SmbServerOptionSafe -Name "AutoDisconnectTimeout" -Value 15
Set-SmbServerOptionSafe -Name "KeepAliveTime" -Value 2
Set-SmbServerOptionSafe -Name "MaxChannelPerSession" -Value 32
Set-SmbServerOptionSafe -Name "MaxMpxCount" -Value 2048
Set-SmbServerOptionSafe -Name "MaxSessionPerConnection" -Value 32
Set-SmbServerOptionSafe -Name "MaxThreadsPerQueue" -Value 64
Set-SmbServerOptionSafe -Name "MaxWorkItems" -Value 512
Set-SmbServerOptionSafe -Name "OplockBreakWait" -Value 35
Set-SmbServerOptionSafe -Name "EnableLeasing" -Value $true
Set-SmbServerOptionSafe -Name "EnableMultiChannel" -Value $true
Set-SmbServerOptionSafe -Name "EnableStrictNameChecking" -Value $true
Set-SmbServerOptionSafe -Name "DisableSmbEncryptionOnSecureConnection" -Value $false
Set-SmbServerOptionSafe -Name "EnableForcedLogoff" -Value $true
Set-SmbServerOptionSafe -Name "EnableOplocks" -Value $true
Set-SmbServerOptionSafe -Name "ValidateTargetName" -Value $true
Set-SmbServerOptionSafe -Name "ValidateShareScope" -Value $true
Set-SmbServerOptionSafe -Name "ValidateShareScopeNotAliased" -Value $true
Set-SmbServerOptionSafe -Name "SmbServerNameHardeningLevel" -Value 2

# Client hardening
Set-SmbClientOptionSafe -Name "EnableInsecureGuestLogons" -Value $false
Set-SmbClientOptionSafe -Name "EnableSecuritySignature" -Value $true
Set-SmbClientOptionSafe -Name "RequireSecuritySignature" -Value $true
Set-SmbClientOptionSafe -Name "EncryptionCiphers" -Value "AES_128_GCM,AES_256_GCM,AES_128_CCM,AES_256_CCM"
Set-SmbClientOptionSafe -Name "ForceSMBEncryptionOverQuic" -Value $true

# Registry backup lines for scoring checks
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v AllowInsecureGuestAuth /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v RequireSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v EnableSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RequireSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v EnableSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v EncryptData /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RejectUnencryptedAccess /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v SMB1 /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" /v Start /t REG_DWORD /d 4 /f

# Encrypt all existing non-admin SMB shares
$shares = Get-SmbShare | Where-Object {
    $_.Name -notin @("ADMIN$", "C$", "IPC$")
}

foreach ($share in $shares) {
    try {
        Set-SmbShare -Name $share.Name -EncryptData $true -Force
        Write-Host "Enabled encryption on SMB share: $($share.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Failed to enable encryption on share $($share.Name) -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host "SMB hardening complete." -ForegroundColor Green

Write-Host "`nSMB Server Settings:" -ForegroundColor Cyan
$serverConfig = Get-SmbServerConfiguration
$serverProperties = @(
    "EnableSMB1Protocol",
    "EnableSMB2Protocol",
    "Smb2DialectMin",
    "Smb2DialectMax",
    "RequireSecuritySignature",
    "EnableSecuritySignature",
    "EncryptData",
    "RejectUnencryptedAccess",
    "EnableSMBQUIC",
    "ValidateTargetName",
    "ValidateShareScope",
    "SmbServerNameHardeningLevel"
) | Where-Object { $serverConfig.PSObject.Properties.Name -contains $_ }
$serverConfig | Select-Object $serverProperties

Write-Host "`nSMB Client Settings:" -ForegroundColor Cyan
$clientConfig = Get-SmbClientConfiguration
$clientProperties = @(
    "EnableInsecureGuestLogons",
    "EnableSecuritySignature",
    "RequireSecuritySignature",
    "Smb2DialectMin",
    "Smb2DialectMax",
    "EncryptionCiphers"
) | Where-Object { $clientConfig.PSObject.Properties.Name -contains $_ }
$clientConfig | Select-Object $clientProperties

Write-Host "`nSMB Share Encryption Check:" -ForegroundColor Cyan
Get-SmbShare | Select-Object Name, Path, EncryptData, Description

Write-Host "`nSMB registry scoring checks:" -ForegroundColor Cyan
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v AllowInsecureGuestAuth
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v RequireSecuritySignature
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RequireSecuritySignature
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v EncryptData
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RejectUnencryptedAccess
