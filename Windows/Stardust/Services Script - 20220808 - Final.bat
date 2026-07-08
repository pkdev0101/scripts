@ECHO OFF
net start AxInstSV /y
sc config AxInstSV start= demand

net start AppIDSvc /y
sc config AppIDSvc start= demand

net start Appinfo /y
sc config Appinfo start= demand

net stop ALG /y
sc config ALG start= disabled

net stop AppMgmt /y
sc config AppMgmt start= demand

net stop AppXSvc /y
sc config AppXSvc start= disabled

net start BITS /y
sc config BITS start= auto

net start BrokerInfrastructure /y
sc config BrokerInfrastructure start= auto

net start BFE /y
sc config BFE start= auto

net stop BDESVC /y
sc config BDESVC start= demand

net stop wbengine /y
sc config wbengine start= demand

net stop bthserv /y
sc config bthserv start= disabled

net stop PeerDistSvc /y
sc config PeerDistSvc start= demand

net stop CertPropSvc /y
sc config CertPropSvc start= demand

net stop ClipSVC /y
sc config ClipSVC start= demand

net stop KeyIso /y
sc config KeyIso start= demand

net start EventSystem /y
sc config EventSystem start= auto

net start COMSysApp /y
sc config COMSysApp start= demand

net stop CDPSvc /y
sc config CDPSvc start= disabled

net stop DiagTrack /y
sc config DiagTrack start= disabled

net start CoreMessagingRegistrar /y
sc config CoreMessagingRegistrar start= auto

net stop VaultSvc /y
sc config VaultSvc start= demand

net start CryptSvc /y
sc config CryptSvc start= auto

net stop DsSvc /y
sc config DsSvc start= demand

net start DcomLaunch /y
sc config DcomLaunch start= auto

net stop DeviceAssociationService /y
sc config DeviceAssociationService start= disabled

net start DoSvc /y
sc config DoSvc start= auto

net start DsmSvc /y
sc config DsmSvc start= auto

net start Dhcp /y
sc config Dhcp start= auto

net start DPS /y
sc config DPS start= auto

net start WdiServiceHost /y
sc config WdiServiceHost start= auto

net start WdiSystemHost /y
sc config WdiSystemHost start= auto

net start TrkWks /y
sc config TrkWks start= demand

net start MSDTC /y
sc config MSDTC start= demand

net start Dnscache /y
sc config Dnscache start= auto

net stop MapsBroker /y
sc config MapsBroker start= disabled

net stop EFS /y
sc config EFS start= demand

net stop Eaphost /y
sc config Eaphost start= demand

net stop Fax /y
sc config Fax start= demand

net stop fhsvc /y
sc config fhsvc start= disabled

net start fdPHost /y
sc config fdPHost start= demand

net stop FDResPub /y
sc config FDResPub start= disabled

net stop lfsvc /y
sc config lfsvc start= disabled

net start gpsvc /y
sc config gpsvc start= auto

net stop hidserv /y
sc config fdPHost start= demand

net stop IKEEXT /y
sc config IKEEXT start= demand

net stop SharedAccess /y
sc config SharedAccess start= disabled

net stop iphlpsvc /y
sc config iphlpsvc start= disabled

net stop PolicyAgent /y
sc config PolicyAgent start= demand

net stop KtmRm /y
sc config KtmRm start= demand

net stop lltdsvc /y
sc config lltdsvc start= demand

net start LSM /y
sc config LSM start= auto

net start WdNisSvc /y
sc config WdNisSvc start= auto

net start WinDefend /y
sc config WinDefend start= auto

net stop wlidsvc /y
sc config wlidsvc start= disabled

net stop MSiSCSI /y
sc config MSiSCSI start= disabled

net stop swprv /y
sc config swprv start= demand

net stop NetTcpPortSharing /y
sc config NetTcpPortSharing start= disabled

net stop Netlogon /y
sc config Netlogon start= disabled

net start Netman /y
sc config Netman start= demand

net start netprofm /y
sc config netprofm start= demand

net start NlaSvc /y
sc config NlaSvc start= auto

net start nsi /y
sc config nsi start= auto

net stop CscService /y
sc config CscService start= disabled

net stop WpcMonSvc /y
sc config WpcMonSvc start= disabled

net stop PerfHost /y
sc config PerfHost start= disabled

net stop PNRPsvc /y
sc config PNRPsvc start= disabled

net stop p2psvc /y
sc config p2psvc start= disabled

net stop p2pimsvc /y
sc config p2pimsvc start= disabled

net stop pla /y
sc config pla start= demand

net stop PhoneSvc /y
sc config PhoneSvc start= disabled

net stop PlugPlay /y
sc config PlugPlay start= disabled

net stop PNRPAutoReg /y
sc config PNRPAutoReg start= disabled

net start WPDBusEnum /y
sc config WPDBusEnum start= demand

net start Power /y
sc config Power start= auto

net stop Spooler /y
sc config Spooler start= disabled

net stop PrintNotify /y
sc config PrintNotify start= disabled

net stop wercplsupport /y
sc config wercplsupport start= disabled

net start PcaSvc /y
sc config PcaSvc start= auto

net stop QWAVE /y
sc config QWAVE start= disabled

net stop RasAuto /y
sc config RasAuto start= disabled

net stop RasMan /y
sc config RasMan start= disabled

net stop SessionEnv /y
sc config SessionEnv start= disabled

net stop TermService /y
sc config TermService start= disabled

net stop UmRdpService /y
sc config UmRdpService start= disabled

net start RpcSs /y
sc config RpcSs start= auto

net stop RpcLocator /y
sc config RpcLocator start= disabled

net stop RemoteRegistry /y
sc config RemoteRegistry start= disabled

net stop RemoteAccess /y
sc config RemoteAccess start= disabled

net start RpcEptMapper /y
sc config RpcEptMapper start= auto

net stop seclogon /y
sc config seclogon start= disabled

net stop SstpSvc /y
sc config SstpSvc start= disabled

net start SamSs /y
sc config SamSs start= auto

net start wscsvc /y
sc config wscsvc start= auto

net start LanmanServer /y
sc config LanmanServer start= auto

net start ShellHWDetection /y
sc config ShellHWDetection start= auto

net stop SCardSvr /y
sc config SCardSvr start= disabled

net stop SCPolicySvc /y
sc config SCPolicySvc start= disabled

net stop SNMPTRAP /y
sc config SNMPTRAP start= disabled

net start sppsvc /y
sc config sppsvc start= auto

net start svsvc /y
sc config svsvc start= auto

net stop SSDPSRV /y
sc config SSDPSRV start= disabled

net stop StorSvc /y
sc config StorSvc start= demand

net start SENS /y
sc config SENS start= auto

net start Schedule /y
sc config Schedule start= auto

net stop lmhosts /y
sc config lmhosts start= disabled

net stop TapiSrv /y
sc config TapiSrv start= disabled

net start Themes /y
sc config Themes start= auto

net start UsoSvc /y
sc config UsoSvc start= auto

net stop upnphost /y
sc config upnphost start= disabled

net start ProfSvc /y
sc config ProfSvc start= auto

net stop vds /y
sc config vds start= demand

net stop vmvss /y
sc config vmvss start= demand

net start VMTools /y
sc config VMTools start= auto

net stop VSS /y
sc config VSS start= demand

net stop WebClient /y
sc config WebClient start= disabled

net start Audiosrv /y
sc config Audiosrv start= auto

net start AudioEndpointBuilder /y
sc config AudioEndpointBuilder start= auto

net stop SDRSVC /y
sc config SDRSVC start= demand

net stop WbioSrvc /y
sc config WbioSrvc start= disabled

net stop FrameServer /y
sc config FrameServer start= disabled

net stop wcncsvc /y
sc config wcncsvc start= disabled

net start mpssvc /y
sc config mpssvc start= auto

net start WerSvc /y
sc config WerSvc start= auto

net start Wecsvc /y
sc config Wecsvc start= auto

net start EventLog /y
sc config EventLog start= auto

net start FontCache /y
sc config FontCache start= auto

net stop stisvc /y
sc config stisvc start= disabled

net stop msiserver /y
sc config msiserver start= demand

net start Winmgmt /y
sc config Winmgmt start= auto

net stop icssvc /y
sc config icssvc start= disabled

net stop WMPNetworkSvc /y
sc config WMPNetworkSvc start= disabled

net start TrustedInstaller /y
sc config TrustedInstaller start= auto

net stop FontCache3.0.0.0 /y
sc config FontCache3.0.0.0 start= demand

net start WpnService /y
sc config WpnService start= auto

net start WpnUserService_2a11695 /y
sc config WpnUserService_2a11695 start= auto

net stop WinRM /y
sc config WinRM start= auto

net start WSearch /y
sc config WSearch start= auto

net start W32Time /y
sc config W32Time start= demand

net start wuauserv /y
sc config wuauserv start= auto

net stop WinHttpAutoProxySvc /y
sc config WinHttpAutoProxySvc start= demand

net stop dot3svc /y
sc config dot3svc start= demand

net stop wmiApSrv /y
sc config wmiApSrv start= demand

net stop LanmanWorkstation /y
sc config LanmanWorkstation start= auto

net start WwanSvc /y
sc config WwanSvc start= demand

net stop XboxGipSvc /y
sc config XboxGipSvc start= disabled

net stop XblAuthManager /y
sc config XblAuthManager start= disabled

net stop XblGameSave /y
sc config XblGameSave start= disabled

net stop XboxNetApiSvc /y
sc config XboxNetApiSvc start= disabled

net stop SensrSvc /y
sc config SensrSvc start= demand

net start AELookupSvc /y
sc config AELookupSvc start= demand

net start AppHostSvc /y
sc config AppHostSvc start= demand

net stop Browser /y
sc config Browser start= disabled

net start UxSms /y
sc config UxSms start= auto

net stop DFS /y
sc config DFS start= disabled

net stop defragsvc /y
sc config defragsvc start= demand

net stop dmwappushservice /y
sc config dmwappushservice start= disabled

net stop hkmsvc /y
sc config hkmsvc start= demand

net stop HomeGroupListener /y
sc config HomeGroupListener start= disabled

net stop HomeGroupProvider /y
sc config HomeGroupProvider start= disabled

net stop UI0Detect /y
sc config UI0Detect start= demand

net stop kpssvc /y
sc config kpssvc start= demand

net stop LPDSVC /y
sc config LPDSVC start= disabled

net stop Mcx2Svc /y
sc config Mcx2Svc start= disabled

net stop clr_optimization_v4.0.30319_32 /y
sc config clr_optimization_v4.0.30319_32 start= demand

net stop FTPSVC /y
sc config FTPSVC start= disabled

net start MMCSS /y
sc config MMCSS start= auto

net stop napagent /y
sc config napagent start= demand

net stop IPBusEnum /y
sc config IPBusEnum start= disabled

net stop iprip /y
sc config iprip start= disabled

net start ProtectedStorage /y
sc config ProtectedStorage start= auto

net stop simptcp /y
sc config simptcp start= disabled

net stop snmp /y
sc config snmp start= disabled

net stop SMTPSVC /y
sc config SMTPSVC start= disabled

net stop sacsvr /y
sc config sacsvr start= disabled

net stop sppuinotify /y
sc config sppuinotify start= demand

net start SysMain /y
sc config SysMain start= auto

net stop TabletInputService /y
sc config TabletInputService start= disabled

net stop telnet /y
sc config telnet start= disabled

net stop TPAutoConnSvc /y
sc config TPAutoConnSvc start= demand

net stop THREADORDER /y
sc config THREADORDER start= demand

net stop TPVCGateway /y
sc config TPVCGateway start= demand

net stop TBS /y
sc config TBS start= demand

net start ualsvc /y
sc config ualsvc start= auto

net stop idsvc /y
sc config idsvc start= demand

net stop WcsPlugInService /y
sc config WcsPlugInService start= demand

net start WdNisSvc /y
sc config WdNisSvc start= auto

net start wudfsvc /y
sc config wudfsvc start= auto

net stop ehRecvr /y
sc config ehRecvr start= disabled

net stop ehSched /y
sc config ehSched start= disabled

net stop W3SVC /y
sc config W3SVC start= disabled

net start Sense /y
sc config Sense start= auto

pause