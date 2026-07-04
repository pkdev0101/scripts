# smb.ps1
# Run as Administrator

Write-Host "Applying SMB hardening settings..." -ForegroundColor Cyan

# Require SMB signing on the server
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force

# Reject unencrypted SMB access
Set-SmbServerConfiguration -RejectUnencryptedAccess $true -Force

# Disable SMBv1
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force

# Keep SMBv2/v3 enabled
Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force

# Optional: reduce risk from session floods
Set-SmbServerConfiguration -MaxSessionPerConnection 4096 -Force

# Disable insecure SMB guest logons on the client
Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force

# Enable SMB encryption on the server
Set-SmbServerConfiguration -EncryptData $true -Force

# Validate share scope
Set-SmbServerConfiguration -ValidateShareScope $true -Force

Write-Host "SMB hardening complete. Current SMB server settings:" -ForegroundColor Green
Get-SmbServerConfiguration | Select-Object `
    RequireSecuritySignature, `
    RejectUnencryptedAccess, `
    EnableSMB1Protocol, `
    EnableSMB2Protocol, `
    EncryptData, `
    ValidateShareScope, `
    MaxSessionPerConnection

Write-Host "Current SMB client settings:" -ForegroundColor Green
Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons
