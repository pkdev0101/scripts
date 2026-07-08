#DNS Script - Thanks Adhvay

# Set the maximum limit for address answers
dnscmd /config /addressanswerlimit 28
# Disable secondary server binding
dnscmd /config /bindsecondaries 0
# Set boot method to secure (use 2 or 3 depending on your needs)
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
# Enable DNSSEC and Configure it
dnscmd /config /enablednssec 1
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
#Disables Recursion
dnscmd /config /Norecursion 1
# Set recursion retry and timeout values
dnscmd /config /recursionretry 5
dnscmd /config /recursiontimeout 10
# Enable strict file parsing
dnscmd /config /strictfileparsing 1
# Set XFR connect timeout
dnscmd /config /xfrconnecttimeout 30
# Set registry key for SIGRed mitigation
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters" -Name "TcpReceivePacketSize" -Value 0xFF00s
#Set Event Log Level
Set-DnsServerDiagnostics -EventLogLevel 5
#Advanced Logging
Set-DnsServerDiagnostics -EnableLoggingForZoneLoadingEvent $true
Set-DnsServerDiagnostics -EnableLoggingForLocalLookupEvent $true
Set-DnsServerDiagnostics -EnableLoggingForPluginDllEvent $true
Set-DnsServerDiagnostics -EnableLoggingForRecursiveLookupEvent $true
Set-DnsServerDiagnostics -EnableLoggingForRemoteServerEvent $true
Set-DnsServerDiagnostics -EnableLoggingForServerStartStopEvent $true
Set-DnsServerDiagnostics -EnableLoggingForTombstoneEvent $true
Set-DnsServerDiagnostics -EnableLoggingForZoneDataWriteEvent $true