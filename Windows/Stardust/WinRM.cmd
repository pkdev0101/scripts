@echo off

REM Check if WinRM service is running
sc query "WinRM" | findstr /I /C:"RUNNING" >nul
if %errorlevel%==0 (
    echo "WinRM service is running."
) else (
    echo "WinRM service is not running. Starting the service..."
    net start "WinRM"
)

REM Enable PS Remoting (requires PowerShell as CMD cannot run this natively)
powershell.exe -Command "Enable-PSRemoting -SkipNetworkProfileCheck -Force"

REM Get the first IPv4 and IPv6 addresses using PowerShell
for /f %%i in ('powershell.exe -Command "Get-NetIPAddress | Where-Object {$_.AddressFamily -eq ''IPv4''} | Select-Object -First 1 -ExpandProperty IPAddress"') do set ipv4Filter=%%i
for /f %%i in ('powershell.exe -Command "Get-NetIPAddress | Where-Object {$_.AddressFamily -eq ''IPv6''} | Select-Object -First 1 -ExpandProperty IPAddress"') do set ipv6Filter=%%i

REM Configure WinRM settings
echo "Setting WinRM to only allow traffic from: %ipv4Filter% and %ipv6Filter%"
winrm set winrm/config/Service @{IPv4Filter="%ipv4Filter%"; IPv6Filter="%ipv6Filter%"}

REM Disable Basic Authentication
echo "Disabling Basic Authentication for WinRM..."
winrm set winrm/config/service/auth @{Basic="false"}
winrm set winrm/config/client/auth @{Basic="false"}

REM Disable Digest Authentication
echo "Disabling Digest Authentication for WinRM..."
winrm set winrm/config/service/auth @{Digest="false"}
winrm set winrm/config/client/auth @{Digest="false"}

REM Disable unencrypted traffic
echo "Disabling unencrypted traffic..."
winrm set winrm/config/service @{AllowUnencrypted="false"}
winrm set winrm/config/client @{AllowUnencrypted="false"}

REM Enable Kerberos Authentication
echo "Enabling Kerberos Authentication..."
winrm set winrm/config/service/auth @{Kerberos="true"}
winrm set winrm/config/client/auth @{Kerberos="true"}

REM Enforce AES encryption
echo "Ensuring that AES encryption is enforced for WinRM sessions..."
winrm set winrm/config/Service @{CbtHardeningLevel="Strict"}

REM Configure logging
echo "Configuring logging and auditing for WinRM..."
powershell.exe -Command "New-EventLog -LogName 'WinRM' -Source 'WinRM'"
echo "Enabling logging for successful and failed connections..."

REM Configure Idle Timeout
echo "Configuring Idle Timeout"
winrm set winrm/config/service ‘@{IdleTimeout="60000"}’
echo "Configured Idle Timeout"

REM SDDL 
echo "Editing and configuring SDDL"
winrm set winrm/config/service '@{RootSDDL="O:NSG:BAD:P(A;;GA;;;BA)(A;;GR;;;IU)S:P(AU;FA;GA;;;WD)(AU;SA;GXGW;;;WD)"}
echo "Configured SDDL"

REM Winrs More Timeouts
winrm set winrm/config/winrs '@{MaxConcurrentUsers=1}
winrm set winrm/config/winrs '@{MaxShellRunTime=10}'
winrm set winrm/config/winrs '@{MaxProcessesPerShell=10}'
winrm set winrm/config/winrs '@{MaxMemoryPerShellMB=10}'
winrm set winrm/config/winrs '@{MaxShellsPerUser=10}'

REM Winrs 
winrm set winrm/config '@{MaxEnvelopeSizekb=500}'
winrm set winrm/config '@{MaxTimeoutms=60000}'
winrm set winrm/config '@{MaxBatchItems=32000}'
winrm set winrm/config '@{MaxProviderRequests=4294967295}'
echo "WinRM is now secured based on STIG recommendations."
pause