Set-SmbServerConfiguration -EnableSMB1Protocol $false

while($true) {
gwmi -class win32_useraccount | ? {$_.name -ne "<main Username>" -and $_.name -ne "scoring_user"} | % {net user $_.name /random > $null}

netsh advfirewall import wf.wfw
netsh advfirewall set allprofiles state on
Start-Service "<crit service name>"
Disable-PSRemoting -Force -WarningAction SilentlyContinue
Set-MpPreference -DisableRealtimeMonitoring $false

sleep 10
}
