#SMB Configuration scripting

##Server
$Announcement = Read-Host -Prompt "Is there an announcement comment? Type announcement comment or put n"

if ($Announcement -eq "n") { 
    Write-Host "Okay, no announcement comment"
    Set-SmbServerConfiguration -ServerHidden $true
} else {
    Set-SmbServerConfiguration -AnnounceComment $Announcement 
}
#Disable Annoucing Server
Set-SmbServerConfiguration -AnnounceServer $false
#Disable SMBv1
Set-SmbServerConfiguration -EnableSMB1Protocol $false
#Enable SMBv2
Set-SmbServerConfiguration -EnableSMB2Protocol $true
#Encrypt Sign-in
Set-SmbServerConfiguration -RequireSecuritySignature $true
Set-SmbServerConfiguration -EnableSecuritySignature $true
Set-SmbServerConfiguration -EncryptData $true
#Turn Off Default Shares
Set-SmbServerConfiguration -AutoShareServer $false -AutoShareWorkstation $false -Confirm:$false
#Set Encryption Ciphers
Set-SmbServerConfiguration -EncryptionCiphers "AES_128_GCM, AES_256_GCM, AES_128_CCM, AES_256,CCM" -Confirm:$false
#Enable Encryption Regardless of Secure Connection
Set-SmbClientConfiguration -ForceSMBEncryptionOverQuic $true
#Reject Unencrypted Connection
Set-SmbClientConfiguration -RejectUnencryptedAccess $true
Set-SmbServerConfiguration -RejectUnencryptedAccess $true
#Disable Downlevel Time Warp Support
Set-SmbServerConfiguration -EnableDownlevelTimewarp $false
#Disable Authenticated User Sharing
Set-SmbServerConfiguration -EnableAuthenticateUserSharing $false
#Disable QUIC
Set-SmbServerConfiguration -EnableSMBQUIC $false
#Timeouts & Limits
Set-SmbServerConfiguration -AutoDisconnectTimeout '15'
Set-SmbServerConfiguration -KeepAliveTime '2'
Set-SmbServerConfiguration -MaxChannelPerSession '32'
Set-SmbServerConfiguration -MaxMpxCount '2048'
Set-SmbServerConfiguration -MaxSessionPerConnection '32'
Set-SmbServerConfiguration -MaxThreadsPerQueue '64'
Set-SmbServerConfiguration -MaxWorkItems '512'
Set-SmbServerConfiguration -OplockBreakWait '35'
#Misc Settings
Set-SmbServerConfiguration -UseOpportunisticLocking $true
Set-SmbServerConfiguration -EnableLeasing $true
Set-SmbServerConfiguration -EnableMultiChannel $true
Set-SmbServerConfiguration -EnableStrictNameChecking $true
Set-SmbServerConfiguration -DisableSmbEncryptionOnSecureConnection $false
Set-SmbServerConfiguration -EnableForcedLogoff $true
Set-SmbServerConfiguration -EnableOplocks $true
Set-SmbServerConfiguation -EnableStrictNameChecking $true
#Validate target
Set-SmbServerConfiguration -ValidateTargetName $true
#Validate Share Scope
Set-SmbServerConfiguration -ValidateShareScope $true
#Set Hardening Level
Set-SmbServerConfiguration -SmbServerNameHardeningLevel 2
##Client
#Disable QUIC
Set-SmbClientConfiguration -EnableSMBQUIC $false
#Disable Insecure Guest Logons
Set-SmbClientConfiguration -EnableInsecureGuestLogons $false
#Enable Security Signature
Set-SmbClientConfiguration -EnableSecuritySignature $true
#Set Ciphers
Set-SmbClientCertificateMapping -EncryptionCiphers "AES_128_GCM, AES_128_CCM, AES_256_GCM, AES_256_CCM"

#Get all smb shares and encrypt them
$shares = (Get-SmbShare | Select-Object Name).Name
foreach ($name in $shares) {
    Set-SmbShare –Name "$name" -EncryptData $true
}