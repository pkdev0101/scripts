# dns.ps1
# Run PowerShell as Administrator
# Run on the DNS Server / Domain Controller

Write-Host "Applying DNS hardening..." -ForegroundColor Cyan

# =========================
# ORIGINAL DNS HARDENING
# =========================

# Set the maximum limit for address answers
dnscmd /config /addressanswerlimit 28

# Disable secondary server binding
dnscmd /config /bindsecondaries 0

# Set boot method to secure
dnscmd /config /bootmethod 2

# Enable secure aging state
dnscmd /config /defaultagingstate 1

# Set appropriate values for default no-refresh and refresh intervals
dnscmd /config /defaultnorefreshinterval 0xA8
dnscmd /config /defaultrefreshinterval 0xA8

# Disable automatic reverse zones
dnscmd /config /disableautoreversezones 1

# Disable automatic creation of NS records
dnscmd /config /disablensrecordsautocreation 1

# Set DNS polling interval
dnscmd /config /dspollinginterval 5

# Set tombstone interval
dnscmd /config /dstombstoneinterval 30

# Set EDNS cache timeout
dnscmd /config /ednscachetimeout 3600

# Enable EDNS probes
dnscmd /config /enableednsprobes 1

# Enable DNSSEC
dnscmd /config /enablednssec 1

# Retrieve DNSSEC root trust anchors
echo y | dnscmd /retrieveroottrustanchors

# Disable global names support
dnscmd /config /enableglobalnamessupport 0

# Disable global query block list
dnscmd /config /enableglobalqueryblocklist 0

# Set event log level to minimum
dnscmd /config /eventloglevel 0

# Disable forward delegations
dnscmd /config /forwarddelegations 0

# Set forwarding timeout
dnscmd /config /forwardingtimeout 5

# Set local network priority
dnscmd /config /localnetpriority 1

# Set maximum cache size
dnscmd /config /maxcachesize 1000000

# Set maximum cache TTL
dnscmd /config /maxcachettl 86400

# Set maximum negative cache TTL
dnscmd /config /maxnegativecachettl 3600

# Enable secure responses
dnscmd /config /secureresponses 1

# Disable recursion
dnscmd /config /norecursion 1

# Set recursion retry and timeout values
dnscmd /config /recursionretry 5
dnscmd /config /recursiontimeout 10

# Enable strict file parsing
dnscmd /config /strictfileparsing 1

# Set XFR connect timeout
dnscmd /config /xfrconnecttimeout 30

# =========================
# SIGRED MITIGATION
# =========================

# Fixed typo from 0xFF00s to 0xFF00
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters" -Name "TcpReceivePacketSize" -Value 0xFF00

# =========================
# DNS DIAGNOSTICS / LOGGING
# =========================

# Set Event Log Level
Set-DnsServerDiagnostics -EventLogLevel 5

# Advanced Logging
Set-DnsServerDiagnostics -EnableLoggingForZoneLoadingEvent $true
Set-DnsServerDiagnostics -EnableLoggingForLocalLookupEvent $true
Set-DnsServerDiagnostics -EnableLoggingForPluginDllEvent $true
Set-DnsServerDiagnostics -EnableLoggingForRecursiveLookupEvent $true
Set-DnsServerDiagnostics -EnableLoggingForRemoteServerEvent $true
Set-DnsServerDiagnostics -EnableLoggingForServerStartStopEvent $true
Set-DnsServerDiagnostics -EnableLoggingForTombstoneEvent $true
Set-DnsServerDiagnostics -EnableLoggingForZoneDataWriteEvent $true

# =========================
# DYNAMIC DNS UPDATES SECURED
# =========================

Write-Host "Disabling Dynamic DNS updates on primary zones..." -ForegroundColor Cyan

$primaryZones = Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object {
    $_.ZoneType -eq "Primary" -and
    $_.ZoneName -ne "GlobalNames"
}

foreach ($zone in $primaryZones) {
    try {
        Set-DnsServerPrimaryZone -Name $zone.ZoneName -DynamicUpdate None -ErrorAction Stop
        Write-Host "Disabled dynamic updates on zone: $($zone.ZoneName)" -ForegroundColor Green
    } catch {
        Write-Host "Could not update zone: $($zone.ZoneName) -- $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# =========================
# SYSVOL PERMISSIONS FIX
# =========================

Write-Host "Fixing SYSVOL permissions..." -ForegroundColor Cyan

$sysvolPath = "C:\Windows\SYSVOL"

if (Test-Path $sysvolPath) {
    icacls $sysvolPath /remove:g Everyone /T /C
    icacls $sysvolPath /remove:g Users /T /C
    icacls $sysvolPath /remove:g "BUILTIN\Users" /T /C
    Write-Host "SYSVOL permission cleanup attempted." -ForegroundColor Green
} else {
    Write-Host "SYSVOL path not found: $sysvolPath" -ForegroundColor Yellow
}

# =========================
# GLOBALNAMES ZONE SECURED
# =========================

Write-Host "Securing GlobalNames zone if it exists..." -ForegroundColor Cyan

$globalNamesZone = Get-DnsServerZone -Name "GlobalNames" -ErrorAction SilentlyContinue

if ($globalNamesZone) {
    Set-DnsServerPrimaryZone -Name "GlobalNames" -DynamicUpdate Secure
    Write-Host "GlobalNames zone set to secure dynamic updates." -ForegroundColor Green
} else {
    Write-Host "GlobalNames zone not found, skipping." -ForegroundColor Yellow
}

# =========================
# FINAL CHECKS
# =========================

Write-Host "`nDNS hardening complete." -ForegroundColor Green

Write-Host "`nChecking DNSSEC trust anchors:" -ForegroundColor Cyan
Get-DnsServerTrustAnchor -ErrorAction SilentlyContinue

Write-Host "`nChecking DNS zones and dynamic update settings:" -ForegroundColor Cyan
Get-DnsServerZone | Select-Object ZoneName, ZoneType, DynamicUpdate

Write-Host "`nChecking SYSVOL permissions:" -ForegroundColor Cyan
icacls "C:\Windows\SYSVOL"

Write-Host "`nChecking SIGRed registry mitigation:" -ForegroundColor Cyan
reg query "HKLM\SYSTEM\CurrentControlSet\Services\DNS\Parameters" /v TcpReceivePacketSize

Write-Host "`nDone. Restart DNS service if needed:" -ForegroundColor Cyan
Write-Host "Restart-Service DNS"
