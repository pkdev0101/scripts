# smb.ps1
# Run PowerShell as Administrator

Write-Host "Applying SMB hardening..." -ForegroundColor Cyan

# Server basic hardening
Set-SmbServerConfiguration -ServerHidden $true -AnnounceServer $false -Force

# Disable SMBv1, keep SMBv2/v3 enabled
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force

# Require SMB signing and encryption
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
Set-SmbServerConfiguration -EnableSecuritySignature $true -Force
Set-SmbServerConfiguration -EncryptData $true -Force
Set-SmbServerConfiguration -RejectUnencryptedAccess $true -Force

# Turn off default admin shares
Set-SmbServerConfiguration -AutoShareServer $false -AutoShareWorkstation $false -Force

# Set SMB encryption ciphers
Set-SmbServerConfiguration -EncryptionCiphers "AES_128_GCM,AES_256_GCM,AES_128_CCM,AES_256_CCM" -Force

# Disable SMB over QUIC on server
Set-SmbServerConfiguration -EnableSMBQUIC $false -Force

# Other server hardening
Set-SmbServerConfiguration -EnableDownlevelTimewarp $false -Force
Set-SmbServerConfiguration -EnableAuthenticateUserSharing $false -Force
Set-SmbServerConfiguration -AutoDisconnectTimeout 15 -Force
Set-SmbServerConfiguration -KeepAliveTime 2 -Force
Set-SmbServerConfiguration -MaxChannelPerSession 32 -Force
Set-SmbServerConfiguration -MaxMpxCount 2048 -Force
Set-SmbServerConfiguration -MaxSessionPerConnection 32 -Force
Set-SmbServerConfiguration -MaxThreadsPerQueue 64 -Force
Set-SmbServerConfiguration -MaxWorkItems 512 -Force
Set-SmbServerConfiguration -OplockBreakWait 35 -Force
Set-SmbServerConfiguration -EnableLeasing $true -Force
Set-SmbServerConfiguration -EnableMultiChannel $true -Force
Set-SmbServerConfiguration -EnableStrictNameChecking $true -Force
Set-SmbServerConfiguration -DisableSmbEncryptionOnSecureConnection $false -Force
Set-SmbServerConfiguration -EnableForcedLogoff $true -Force
Set-SmbServerConfiguration -EnableOplocks $true -Force
Set-SmbServerConfiguration -ValidateTargetName $true -Force
Set-SmbServerConfiguration -ValidateShareScope $true -Force
Set-SmbServerConfiguration -ValidateShareScopeNotAliased $true -Force
Set-SmbServerConfiguration -SmbServerNameHardeningLevel 2 -Force

# Client hardening
Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force
Set-SmbClientConfiguration -EnableSecuritySignature $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
Set-SmbClientConfiguration -EncryptionCiphers "AES_128_GCM,AES_256_GCM,AES_128_CCM,AES_256_CCM" -Force
Set-SmbClientConfiguration -ForceSMBEncryptionOverQuic $true -Force

# Registry backup lines for scoring checks
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v AllowInsecureGuestAuth /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v RequireSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v EnableSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RequireSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v EnableSecuritySignature /t REG_DWORD /d 1 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v SMB1 /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" /v Start /t REG_DWORD /d 4 /f

# Encrypt all existing non-admin SMB shares
$shares = Get-SmbShare | Where-Object {
    $_.Name -notin @("ADMIN$", "C$", "IPC$")
}

foreach ($share in $shares) {
    Set-SmbShare -Name $share.Name -EncryptData $true -Force
}

Write-Host "SMB hardening complete." -ForegroundColor Green

Write-Host "`nSMB Server Settings:" -ForegroundColor Cyan
Get-SmbServerConfiguration | Select-Object `
    EnableSMB1Protocol, `
    EnableSMB2Protocol, `
    RequireSecuritySignature, `
    EnableSecuritySignature, `
    EncryptData, `
    RejectUnencryptedAccess, `
    EnableSMBQUIC, `
    ValidateTargetName, `
    ValidateShareScope, `
    SmbServerNameHardeningLevel

Write-Host "`nSMB Client Settings:" -ForegroundColor Cyan
Get-SmbClientConfiguration | Select-Object `
    EnableInsecureGuestLogons, `
    EnableSecuritySignature, `
    RequireSecuritySignature, `
    EncryptionCiphers

Write-Host "`nSMB registry scoring checks:" -ForegroundColor Cyan
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v AllowInsecureGuestAuth
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" /v RequireSecuritySignature
reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v RequireSecuritySignature
