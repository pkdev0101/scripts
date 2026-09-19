# Windows Gameplan
# Gameplan

### ReadMe
Check the following information in the ReadMe:
1. Authorized Users/Administrators/Groups
1. Critical Services
1. Critical Programs
1. Image Specific Information
### Run 
```powershell
Set-ExecutionPolicy Bypass -Force
```
### Reset basic settings
- Reset the default programs to default
- Reset the file explorer options to default
1. Script:
    ```
    .\reset.cmd
    ```
2. Set file settings:
    1. Open `File Explorer` => Menu => View => Options => Change folder and search options - Folder Options Dialog => View tab
        1. `Display the full path in the title bar`: check
        1. `Hidden files and folder`: `Show hidden files, folders, and drives`
        1. `Hide empty drives`: uncheck
        1. `Hide extensions from known file types`: uncheck
        1. `Hide folder merged conflicts`: uncheck
        1. `Hide protected operating system files`: uncheck
3. Reset GPOs
```
RD /S /Q "%WinDir%\System32\GroupPolicyUsers"
RD /S /Q "%WinDir%\System32\GroupPolicy"
Gpupdate /force
```
### Troubleshooting
1. System file checker, repairs and restores broken or missing files
```powershell
sfc /scannow
```
2. DISM.exe
```powershell
dism /Online /Cleanup-Image /<Scan, Check, or Restore>Health
```
3. Broken Interfaces
    1. If something is blocked from running look in
    ```
    gpedit.msc > User Configuration > Administrative Templates > System > Don’t run specified Windows applications
    ```
    2.  Control Panel
    ```
    <HKLM or HKCU>\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoControlPanel to 0
    ```
    3. Registry
    ```powershell
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\policies\system" -Name DisableRegistryTools -ErrorAction Ignore
    ```
    4. Group Policy 
    ```
    HKCU\Software\Policies\Microsoft\MMC\{8FC0B734-A0E1-11D1-A7D3-0000F87571E3}\Restrict_Run to 0
    ```
    5. Task manager
    ```
    HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DisableTaskMgr to 0
    ```
    6. Command Prompt
    ```
    <HKCU or HKLM>\Software\Policies\Microsoft\Windows\System\DisableCMD to 0    
    ```
    7. Powershell
        1. Is it installed?
        2. If Powershell cant find a file and you know it exists, rename it to system32
4. If something else isn't working, e.g. secpol, check its .exe file and run it through mmc.
5. Its .exe file might also be replaced with malware, so another good idea is to check it's registry path
6. Remember to restart the image
### Enable firewall and fix firewall issues
1. Run `firewall.ps1`
2. Click on `Restore defualts`
    1. Fixing Error 0x80070422: Windows Defender Firewall can't change some of your settings
    ```powershell
Defender no longer excludes all IP addresses - 5 pts - Remove-MpPreference -ExclusionIPAddress “*”
Windows Defender Antivirus scans emails - 4 pts - Set-MpPreference -DisableEmailScanning $false
Windows Defender Blocks Webshell creation for Servers
Windows Defender does not allow high level threats - 3 pts
Set-MpPreference -HighThreatDefaultAction Quarantine
Computer Configuration > Administrative Templates > Windows Components > Windows Defender Antivirus > Windows Defender Exploit Guard > Attack Surface Reduction > Configure Attack Surface Reduction Rules to Enabled > Show > Set Value name to “a8f5898e-1dc8-49a9-9878-85004b8a61e6” > Set Value to 1
Set HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules\c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb
Value to “1”
Set HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules\c1db55ab-c21a-4637-bb3f-a12568109d35
Value to “1”
# reset windows defender service parameters
    reg add "HKLM\System\CurrentControlSet\Services\Mpssvc" /f /v "Start" /t REG_DWORD /d 2
    ``` 
    1. Import the `HKLM\System\CurrentControlSet\Services\Mpssvc` registry path from a clean image
    1. Reboot for changes to take affect
    ```powershell
    shutdown /r /f /t 0
    ```
### Group Policy
1. Managed by lgpo.exe. Remember to run!
### Secure Policies
1. Run `secpol.msc`
1. In the Local Security Policy console, navigate to "Security Settings" in the left pane.
1. Right-click on "Security Settings" and select "Import Policy..."
1. Import `secpol.inf`
1. Check the updated settings:
    1. Navigate to Security Settings => Account Policies
    1. Password Policy
        1. Enforce password history: 7
        1. Maximum password age: 8
        1. Minimum password age: 7
        1. Minimum password length: 12
        1. Password must meet complexity requirement: Enable
        1. Store passwords using reversible encryption: Disable
    1. Account Lockout Policy
        1. Account lockout duration: 30 minutes
        1. Account lockout threshold: 10
        1. Reset account lockout counter after: 30 minutes
    1. Audit policy
        1. Enable every policy, success and failure
    1. User Rights policy
        1. Allow log on locally: Administrators; Users
        1. Shutdown the system: Administrators; Users
        1. Allow log on through Remote Desktop Service: Administrators + Remote Desktop Users
    1. Security Options
        1. Accounts: Administrator account status: Disabled
        1. Accounts: Guest account status: Disabled`
        1. Interactive logon: Don’t display list user name: Enabled
        1. Interactive logon: Don't require CTRL+ALT_DEL: Disabled
        1. User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode: Prompt for consent on the secure desktop
        1. User Account Control: Behavior of the elevation prompt for standard users: Automatically deny elevation requests
        1. User Account Control: Run all administrators in Admin Approval Mode: Enabled
        1. User Account Control: Only elevate UIAccess applications that are installed in secure locations: Enabled
        1. User Account Control: Detect application installations and prompt for elevation: Enabled
        1. User Account Control: Virtualize file and registry write failures to per-user locations: Enabled
        1. User Account Control: Admin Approval Mode for the Built-in Administrator account: Enabled
1. Group policy `gpedit.msc`
    1. "Computer Configuration" > "Administrative Templates" > "Windows Components"
        1. "Search"
            1. "Allow indexing of encrypted files.": `Disabled`
            1. "Always install with elevated privileges" to "Disabled"
            1. "Allow LocalSystem NULL session fallback" to "Disabled"
            1. "Require case insensitivity for non-Windows subsystems" to "Enabled"
            1. "Secure Boot and DMA protection" to "Enabled"
            1. Turn On Virtualization Based Security set to enabled
    1. `Removable disks don't have execute access`
        1. Computer Configuration > Administrative Templates > System > Removable Storage Access
            1. `All Removable Storage classes: Deny execute access` to Enabled
    1. `Users are not allowed to connect remotely with Remote Desktop services`
        1. Control Panel > System and Security > System > Advanced System Settings > Remote Settings
            1. `Don’t allow users to connect using Remote Desktop Services` set to Enabled
### Users and Groups
1. Compare authorized user/group list from `Read Me` with computer configurations.
### Malware
1. Malwarebytes is always great, always remember to download/run
2. Use Proccess Explorer to find currently running programs or recently terminated programs.
3. Check HKLM\SOFTWARE\Microsoft\Netsh for non-default dll's. Compare with a clean image
### Services.msc     
1. Managed by your script, remember to check for services required for critical services to run, e.g. RDP, you need to start Remote Desktop Services.

UPnP Device Host: Stopped – Disabled
RDP: Depends on README
Telnet: Stopped – Disabled
SNMP Trap: Stopped – Disabled
Windows Event Collector: Running – Automatic
Windows Update: Running - Automatic
Windows Defender Firewall: Running - Automatic
Remote Registry: Stopped - Disabled
Geolocation Service: Stopped - Disabled
Print Spooler: Stopped - Disabled (Depends on the README)
Plug and Play: Stopped - Disabled
Bluetooth Support Service: Stopped - Disabled
Xbox Live Networking Service: Stopped - Disabled 
Net.Tcp Port Sharing Service: Stopped - Disabled
FTP: Stopped-Disabled
Telephony:Stopped-Disabled
TCP/IP NetBIOS Helper:Stopped-Disabled
### Users and Groups
1. Managed by your script, look through all the groups to find any unauthorized members. Change all their passwords as well and make them secure by using CyberPatriot1!.
### Browsers
1. Script/user.js! Remember to look for unauthorized extensions, always update all the browsers all well.
- **Firefox**
    - Stigs
        - `Firefox disables memory cache`
            - about:config > `browser.cache.memory.enable` > False
###  Programs
1. Uninstall with Revo.
2. Look in 'HKLM\SOFTWARE\Microsoft\Windows\CurrentControlSet\Uninstall' for unauthorized system components.
###  Defender
1. If Defender isn't working delete the 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' registry path, not default. Everything else is managed by your script.
2. Always check if your settings have applied, just in case Defender is broken in another way. 
3. Remove all exclusions.
1. Configs
    1. `Defender Auto Exclusions are disabled`
        1. Set-MpPreference -DisableAutoExclusions $true
###  Forbidden Files
1. Use everything.exe to look for things like password files, credit cards etc. Malwarebytes will catch unauthorized hacking tools and malware. Look for .txt, .xml, .php, .exe, .ps1, .bat, .py, .js, .mp3, .mp4, .wav, .mov, .png, .jpg, .jpeg, and .gif, and .ogg. (Theres definitely more, add them as you find them.)
1. Search for different keyterms or phrases through everything.exe. Like password, pass, netcat, nc, john, or nssm.exe (non-sucking service manager)
Critical Services: ETP Server
ETP Server is allowed and enabled - C:\Program Files\Everything\Everything.ini > allow_etp_server=1
HTTP Server through Everything is disabled -C:\Program Files\Everything\Everything.ini > allow_http_server=0
ETP server no longer allows file downloads - Everything.exe > Tools > Options > ETP Server > Uncheck box that says “Allow file downloads”
ETP Server and Everything.exe verbose logging enabled - 4 pts
C:\Users\CyberAegis\AppData\Roaming\Everything\Everything.ini > etp_server_logging_enabled = 1
C:\Users\CyberAegis\AppData\Roaming\Everything\Everything.ini > debug_log = 1
C:\Users\CyberAegis\AppData\Roaming\Everything\Everything.ini > verbose = 1
Everything.exe checks for updates on startup - 2 pts
C:\Users\CyberAegis\AppData\Roaming\Everything\Everything.ini > check_for_updates_on_startup = 1
###  Uncatgorized System Settings
1. Enable DEP for file explorer sysdm.cpl => Advanced => Performance => Data Execution Prevention => Turn on DEP for all programs and services except those I select
2. Remove all selected programs and services to be excluded by DEP
3. Make sure BSODs don't memory dump sysdm.cpl => Advanced => Startup and Recovery => Write debugging information to (none)
4. Secure the Execution Policy after changing it to bypass
 ```powershell
 Set-ExecutionPolicy RemoteSigned
 ```
5. Look through file associations in:
   ```
    Control Panel > Programs > Default Programs > Choose Defaults by File Type
    ```
### Secure SMB
SMB Eternal Blue security vulnerability has been mitigated, but SMB is still enabled through SMBv3- Set-SmbServerConfiguration -EnableSMB2Protocol $true
Set-SmbServerConfiguration -EnableSMB1Protocol $false
SMB Server rejects unencrypted access - Set-SmbServerConfiguration - RejectUnencryptedAccess $true
SMB Server requires packet signing - Set-SmbServerConfiguration -RequireSecuritySignature $true
Insecure logins are disabled for SMB client - Set-SmbClientConfiguration -EnableInsecureGuestLogons $false
Artifacts Share has been encrypted, and encrypting data is available serverwide - 4 pts
After you create the Artifacts share: Set-SmbShare –Name Artifacts -EncryptData $true
Set-SmbServerConfiguration -EncryptData $true
Everyone no longer has full control access to Artifacts folder 
- 3 pts 

### Secure RDP
Disable Clipboard Redirection in RDP - 3
Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > “Do not allow Clipboard redirection” = “Enabled”

Allows for files to be transferred from host to RDP session. The client could have malicious file pasted in.
Require secure RPC Communication - 2

HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fEncryptRPCTraffic\ set to 1
Allowing insecure RPC communication exposes the system to man in the middle and data disclosure attacks.

RDP Network Level Authentication has been enabled - 2
Sysdm.cpl > Remote Desktop > Check NLA

Configure the policy value for Computer Configuration -> Administrative Templates -> Windows Components -> Remote Desktop Services -> Remote Desktop Session Host -> Printer Redirection -> "Redirect only the default client printer" to "Enabled"

Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Device and Resource Redirection >> "Do not allow drive redirection" to "Enabled"

Configure the policy value for Computer Configuration -> Administrative Templates -> Windows Components -> Remote Desktop Services -> Remote Desktop Session Host Security > Client Encryption Level "Very High and enabled”
Configure the policy value for Computer Configuration -> Administrative Templates -> Windows Components -> Remote Desktop Services -> Remote Desktop Session Host> Security > Require secure rpc communication > enabled
Computer Configuration >> Administrative Templates >> Windows Components >>  Remote Desktop Services >> Remote Desktop Session Host >>  Security >> Require the specific security layer for remote (RDP)  connections >> Enabled: SSL

### Inject / Investigation Quick Commands

Use these during injects or when you need to compare the current machine against your Windows Server 2022 baseline.

#### Snapshot comparison

```powershell
.\Compare-Snapshot.ps1 -Library baselines_2022 -Collect -Hash -RecentDays 30
```

#### Monitor a suspicious or custom process with Procmon

Replace `<PID>` with the process ID you want to investigate.

```powershell
.\Monitor-ProcessProcmon.ps1 -ProcessId <PID> -DurationSeconds 120
```

#### Custom / unknown service audit

List services first:

```powershell
.\Custom-Service-Audit.ps1
```

Then investigate a specific service:

```powershell
.\Custom-Service-Audit.ps1 -ServiceName "<SERVICE_NAME>"
```

#### Useful process/service commands

```powershell
Get-CimInstance Win32_Service | Select Name,DisplayName,State,StartMode,StartName,ProcessId,PathName | Format-Table -AutoSize
```

```powershell
Get-Process | Sort-Object ProcessName | Select ProcessName,Id,Path
```

```powershell
Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Select LocalAddress,LocalPort,OwningProcess
```

```powershell
Get-NetUDPEndpoint | Sort-Object LocalPort | Select LocalAddress,LocalPort,OwningProcess
```

### IIS HTTPS / ASP.NET Inject Quick Setup

If the ASP.NET application already works over HTTP and the inject requires it to be accessible over HTTPS, configure HTTPS through IIS. Do not modify the application unless the ReadMe/inject specifically requires it.

#### 1. Check the IIS sites and existing bindings

```powershell
Import-Module WebAdministration
Get-Website
Get-WebBinding | Select protocol,bindingInformation
```

#### 2. Create `localhostssl` in the Web Hosting certificate store if it does not already exist

```powershell
$cert = Get-ChildItem Cert:\LocalMachine\WebHosting | Where-Object FriendlyName -eq "localhostssl" | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -DnsName "localhost" -CertStoreLocation "Cert:\LocalMachine\WebHosting" -FriendlyName "localhostssl"
}
$cert | Select Subject,FriendlyName,Thumbprint
```

#### 3. Find the IIS site name

```powershell
Get-Website | Select Name,State,PhysicalPath
```

Set the site you need to secure:

```powershell
$SiteName = "Default Web Site"
```

Change `Default Web Site` if the ReadMe/inject uses another site.

#### 4. Add an HTTPS binding on TCP 443 if one is missing

```powershell
Import-Module WebAdministration

if (-not (Get-WebBinding -Name $SiteName -Protocol https -ErrorAction SilentlyContinue)) {
    New-WebBinding -Name $SiteName -Protocol https -Port 443 -IPAddress "*"
}
```

#### 5. Attach `localhostssl` to the HTTPS binding

```powershell
$cert = Get-ChildItem Cert:\LocalMachine\WebHosting | Where-Object FriendlyName -eq "localhostssl" | Select-Object -First 1
if (-not $cert) { throw "localhostssl certificate was not found." }

Push-Location IIS:\SslBindings
if (Test-Path "0.0.0.0!443") {
    Remove-Item "0.0.0.0!443" -Force
}
New-Item "0.0.0.0!443" -Thumbprint $cert.Thumbprint -SSLFlags 0 | Out-Null
Pop-Location
```

> If the ReadMe requires a hostname/SNI or the server already hosts multiple HTTPS sites, do not replace an existing `0.0.0.0:443` certificate binding blindly. Configure the required host binding instead.

#### 6. Open Windows Firewall for HTTPS if needed

```powershell
if (-not (Get-NetFirewallRule -DisplayName "IIS HTTPS 443" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "IIS HTTPS 443" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow
}
```

#### 7. Test HTTPS BEFORE requiring SSL

```powershell
Get-WebBinding -Name $SiteName
Get-NetTCPConnection -LocalPort 443 -State Listen
Invoke-WebRequest https://localhost -UseBasicParsing -SkipCertificateCheck
```

If `-SkipCertificateCheck` is unavailable in the installed PowerShell version, test `https://localhost` in the browser.

#### 8. Require SSL only after HTTPS is confirmed working and only if required

```powershell
Set-WebConfigurationProperty -PSPath "IIS:\" -Location $SiteName -Filter "system.webServer/security/access" -Name sslFlags -Value "Ssl"
```

#### 9. Final IIS HTTPS verification

```powershell
Get-Website
Get-WebBinding | Select protocol,bindingInformation
Get-NetTCPConnection -LocalPort 443 -State Listen
Get-ChildItem Cert:\LocalMachine\WebHosting | Where-Object FriendlyName -eq "localhostssl" | Select Subject,FriendlyName,Thumbprint,NotAfter
```

Expected result:

```text
ASP.NET application works over HTTP
        ↓
Create/import certificate
        ↓
Add IIS HTTPS :443 binding
        ↓
Attach certificate
        ↓
Verify port 443
        ↓
Test https://localhost
        ↓
Require SSL only if required
        ↓
Test application again
```


###  Secure IIS
Service names
        1. IIS HTTP: W3SVC: World Wide Web Publishing Service
1. Server Manager > Add roles and features > Add Internet Information Services(IIS)
1. Make sure C:\inetpub has secured permissions through Properties > Security Tab
Run `IIS Script`
- IIS Manager > Sites > Authentication > Windows Authentication (Has to be enabled for advanced settings to work.) > Advanced Settings > Extended Protection > Required
- IIS Manager > Sites > Error Pages > Edit Feature Settings > Error Responses > Custom Error Pages
- IIS Manager > Sites > Session State > Cookie Settings > Time-out (in minutes): 5
- IIS Manager > Application Pools > DefaultAppPool > Advanced Settings > Rapid-Fail Protection > Enabled: True
- Secure IIS `Application Pool`
    - Change application pool to the default `ApplicationPoolIdentity`
    - Remove `WebDAVModule` from modules and through Server Manager
    - Configuration Editor
        - system.webServer/httpLogging and change `selectiveLogging` and to `LogAll`
        - system.webServer/directoryBrowse and  change `enabled` to `false`
        - system.webServer/security/authentication/anonymousAuthentication and change `enabled` to `true`
        - system.webServer/security/authentication/windowsAuthentication and change `enabled` to `false`
        - system.webServer/security/access and change `sslFlags` to `Ssl`
        - system.web/authentication/forms/credentials and change `passwordFormat` to `SHA1`
        - system.webServer/security/requestFiltering/requestLimits and change `maxAllowedContentLength` to `30000000`
        - system.webServer/security/requestFiltering/requestLimits and change `maxUrl` to `4096`
        - system.web/authentication/forms and change `protection` to `All`
        - system.web/authentication/forms and change `cookieless` to `UseCookies`
        - system.web/authentication/forms and change `requireSSL` to `True`
        - system.web/compilation and change `debug` to `false`
        - system.web/httpErrors and change `errorMode` to `DetailedLocalOnly`
        - system.web/trace and change `enabled` to `False`
        - system.web/customErrors and change `mode` to `RemoteOnly` (don't know why it is highlited blue)
Secure IIS Modules
            1. For `Home Node` and each `Site node`
                1. Double click on `Modules`
                1. Check all installed modules should only as following, remove additional modules is not required by `ReadME`
                    ```ini
                    AnonymousAuthenticationModule %windir%\System32\inetsrv\authanon.dll
                    CustomErrorModule             %windir%\System32\inetsrv\custerr.dll
                    DefaultDocumentModule         %windir%\System32\inetsrv\defdoc.dll
                    DirectoryListingModule        %windir%\System32\inetsrv\dirlist.dll
                    FileCacheModule               %windir%\System32\inetsrv\cachfile.dll
                    HttpLoggingModule             %windir%\System32\inetsrv\loghttp.dll
                    HttpCacheModule               %windir%\System32\inetsrv\cachhttp.dll
                    ProtocolSupportModule         %windir%\System32\inetsrv\protsup.dll
                    RequestFilteringModule        %windir%\System32\inetsrv\modrqflt.dll
                    StaticFileModule              %windir%\System32\inetsrv\static.dll
                    StaticCompressionModule       %windir%\System32\inetsrv\compstat.dll
                    TokenCacheModule              %windir%\System32\inetsrv\cachtokn.dll
                    UriCacheModule                %windir%\System32\inetsrv\cachuri.dll
- Secure IIS HTTP Response Headers
    - Home > HTTP Response Headers
        - Make sure only the following headers are present, remove all other headers unless required by `ReadMe`
           ```ini
            Strict-Transport-Security       max-age=480;includeSubDomains; preload
            X-Content-Type-Options          nosniff
            X-XSS-Protection                1; mode=block
        ```
- Secure Self Signed Certificate
    - Home > Server Certificates > Actions: Create Self-Signed Certificate
    - Specify a friendly name for the certificate: `localhostssl` (Unless ReadMe Requires smth else)
    - Select a certificate store for the new certificate: `Web Hosting` (Unless ReadMe Requires smth else)
- Secure general IIS
    - Make IIS run in retail mode, add `<deployment retail='true' />` within the `system.web` section in C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config
    - IIS uses HTTP only cookies, add `<httpCookies httpOnlyCookies='true' />` within the `system.web` section in `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ASP.NETWebAdminFiles\web.config`
  - Remove all extensions from: IIS Manager > Request Filtering
  - Restore the permissions on C:\inetpub and C:\inetpub\wwwroot to default

### Secure FileZilla-Server
1. Steps
    1. FileZilla Server Admin UI
        1. Server listeners
            1. 0.0.0.0 => 21 => Require explicit FTP over TLS
            1. :: => 21 => Require explicit FTP over TLS
        1. Protocols settings
            1. (Node)
                1. Autoban
                    1. Band IP address after: 10 times
                    1. If they happened within: `3600` seconds (1 hour)
                    1. The ban will last: `10800` seconds (3 hours)
                1. Timeouts
                    1. Login timeout: 60 seconds
                    1. Activity timeout: 60 seconds
                1. Performance
                    1. Number of threads: 4
                    1. Customize TCP receive buffer size for data socket: Unchecked
                    1. Customize TCP send buffer size for data socket: Unchecked
                    Four. Filters: <Empty>
            1. FTP and FTP over TLS (FTPS)
                1. Connection Security
                    1. Minimum allowed TLS version: v1.3
                    1. TLS certificate: Use a self-signed X.509 certificate
                1. Welcome message: If README wants you to set a login message, you should set one. Otherwise, leave it blank
                 1. Passive mode:
                    1. Don't use 'customer port range' or 49152 to 65534
                    1. Use the default host for local connections: Checked
        1. Rights management
            1. (node)
                1. Use system user the server is running under
            1. Group
                1. Administrators: no mount points
                1. Users: no mount points
            1. Users:
                1. <system user>: User is enabled: Unchecked
                1. User
                    1. Anonymous user: delete anonymous user
                    1. Check this user is in the ReadMe or not: delete user is not in ReadMe
                    1. User is enabled: Checked
                    Four. Authentication: Use system credentials to log in
                    Five. Member of groups: select Administrators or Users according to ReadMe
            1. Administration
                1. Connection: default
                1. Connection security
                    1. Minimum allowed TLS version: v1.3
                    1. TLS certificate: Use a self-signed X.509 certificate
            1. Logging
                1. Logging level: Verbose
                1. Log output: To file
                1. Maximum number of log files: 5
                1. Log rotation policy: Rotate log file when its size reaches the maximum size
                1. Maximum file size: 100 MiB
        1. Updates:
            1. Check for FileZilla Server update: Once a week
            1. When checking for updates: check for: Stable version only
            1. Path to program to be invoked when updates are available: <Empty>
## PHP CRITICAL
 - XAMPP config file C:/xampp/php/php.ini
 - IIS config file C:\Program Files\PHP\php.ini (may be different)
 - If you don't know the config file, use everything.exe
     - Search for php.ini and open file location
 - Open config file (php.ini) and change these configs
    - expose_php = off
    - allow_url_foepn = off
    - allow_url_include = off
    - error_reporting = E_ALL
    - display_errors = off
    - display_startup_errors = off
    - log_errors = on
    - error_log = “[file path of log file]”
    - max_execution_time = 30
    - max_imput_time = 60
    - session.use_strict_mode = 1
    - seesion.use_cookies = 1
    - session.use_only_cookies = 1
    - session.use_trans_sid = 0
    - session.cookie_httponly = 1
    - session.cookie_secure = 1
    - session.auto_start = Off
    - fastcgi.logging = 0
    - disable_functions = exec, passthru, shell_exec, system, proc_open, popen, curl_exec, curl_multi_exec, parse_ini_file, show_source, phpinfo
    - report_memleaks = on
    - register_globals = off
    - ignore_repeated_errors = Off
    - allow_webdav_methods = Off
- Look for alternate webshells, they use the extension .php
### APACHE CRITICAL
 - Setup
     - Download Apache in XAMPP: https://www.apachefriends.org/download.html
     - Download Apache as a standalone service: https://www.apachefriends.org/download.html
     - Open XAMPP control panel and start the apache service
     - Start Apache through services
     - Check C:\xampp\apache\conf\extra\httpd-xampp.conf for sus stuff
 - Location of config files is
     - C:\xampp\apache\conf\httpd.conf
     - Make sure httpd.conf has secured permissions through Properties > Security tab
         - ServerSignature Off
         - ServerTokens Prod
         - TraceEnable Off
         - LowLevel Warn
         - LimitRequestFieldSize 8190
         - User apache
         - Group apache
         - FileEtag None
     - C:\xampp\apache\conf\original\extra\httpd-ssl.conf
        - SSLCipherSuite ALL:!aNULL:!ADH:!eNULL:!LOW:!EXP:RC4+RSA:+HIGH:+MEDIUM
         - SSLProtocol –ALL +TLSv1 +TLSv1.1 +TLSv1.2
          - SSLHonorCipherOrder on
         - SSLEngine on

### MySQL
- Start MySQL through XAMPP Control Panel and Windows Services
     - Config File location is
        - C:\xampp\mysql\bin\my.ini
            - bind-address=127.0.0.1
            - skip-grant-tables=0
            - secure-auth=1
            - symbolic-links=0
            - max_connect_errors=10
            - local_infile = 0
Everyone no longer has full control access to my.ini
### Group Policy Vulns
Computer Configuration > Administrative Templates > Windows Components > AutoPlay Policies >  Set the default behavior for AutoRun: Enabled: Do not execute any autorun commands
gpedit.msc > Computer Configuration > Administrative Templates > System > Logon > Enable “Do not display network selection UI”
## Tomcat
 #### Installation
 - Donwload link for just tomcat: http://tomcat.apache.org/
    - Start tomcat service
 - XAMPP download (comes with tomcat): https://www.apachefriends.org/download.html
    - Start through XAMPP Control Panel
#### Security
- In server.xml (under Connector port)
    - Server=""   (Removes the Server Banner)
    - SSLEnabled="true" scheme="https" keystoreFile="conf/keystore" keystorePass="[password]" clientAuth="false" sslProtocol="SSLv3"    (Enables SSL)
- In server.xml (under Connectors section)
    - allowTrace="false" (Disables Trace HTTP method)
- In context.xml (under the Context directive)
    - usehttponly="true" (Add only http cookie)
- Remove unwanted or insecure applications like:
    - ROOT - The Default welcome page
    - Docs - Tomcat documentation
    - Add more as you find

## Active Directory
### Installation
- Install through Server Manager > Add Roles or Features, check "Active Directory Domain Services" and "DNS Server" (DNS might not be needed, look at the ReadMe)
- Click on the flag and select, "Promote This Server to a Domain Controller"
- Follow all the steps
### Security
- Since the computer is a Domain Controller, users are managed through dsa.msc (Active Directory Users and Computers)
    - Forest > Users OU > add all required users > remove all unauthorized users (UsersUO contains both users and groups)
    - Unable to delete user?
        - Click user >  Go to `Object` tab > `Prevent object from accidental deletion` > Uncheck
    - If `Prevent object from accidental deletion` is grayed out
        - Go to `Security` tab > `Advanced` > Give yourself ownership and full control > Go back to `Object` tab > `Prevent object from accidental deletion` > Uncheck
- Check every group
    - Remove unauthorized users and add authorized users to those respective groups
- Set User Policies
    - Right click every user > Properties > Account
        - `Uncheck`
            - "Password Never Expires"
            - "Store Passwords using Reversible Encryption"
            - "User is Disabled"
            - "Use only Kerberos DES Encryption types for this account"
            - "Do not require Kerberos preauthentication"
            - "Require Smart Card for Interactive Logon"
        - `Check`
            - Everything else should be checked
- Group Policies
    - For all groups > Double click group
        - Open `Managed By` tab > Check for malicious groups managing them > Click clear
        - Specifically for Administrative groups, check if its managed by a malicous group or underprivilaged group (ex. Users) or else that group can promote themselves to higher positions
- Builtin Groups
    - Open `Builtin` folder
        -  Check groups for unauthorized users
- Domain Controllers
    - Go to `Domain Controllers` OU
        - Make sure there are no unauthorized domain controllers
- Computers
    - Go to `Computers` OU > Check for unauthorized computers
    - For every computer > Properties > Delegation > `Do not trust this computer for delegation` checked
- Make sure computers aren't managed by groups or users, use common sense
- Change all user passwords, at Nationals change user passwords to something more secure, and something that can't be guessed
  ```
  Get-ADUser -filter * | Set-ADAccountPassword -Reset -NewPassword (ConvertTo-SecureString -AsPlainText "CyberPatriot123!" -Force)
  ```
- Check the permissions
    - `C:\Windows\NTDS`, `C:\Windows\NTDS\NTDS.dit`, and `C:\Windows\SYSVYOL`
- Make sure Computers aren't Pre-Windows 2000
    - Right-click computer > Properties > Operating System > Pre-Windows 2000 computers operating system won't show
- In ADSI Edit
    - Connect to > Replace Default Naming Context with Configuration > CN=Services > CN=Windows NT > Right Click CN=Directory Service > Properties > DHeuristics > Set to 0000000
- Adsi Edit
    - Connect to > Default Naming Context > Root > Properties > Security > Remove "Anonymous Logon" and any other insecure permissions, e.g. Everyone having full control
- Create an SSL certificate
    - Install AD Certificate Services through Server Manager > Configure it, Default Options are fine
- Check permissions on SYSVOL and NETLOGON shares
- `LDAP root level dont permit anonymous access`
    - dsa.msc  > Default Naming Context > Root Level > Properties > Security > Check for Anonymous Logon > Remove Anonymous Logon

## DNS
- DNS is Active Directory Integrated
    - Right-click zone > Properties > General > Change zone type > Check bottom box
- Sign the zone
    - Right-click zone > DNSSEC > Sign the Zone > Use default settings to sign the zone > Finish
- Enforce signing
    - `dnscmd /config /enablednssec 1` `dnscmd /config /retrieveroottrustanchors`
- Configs
    - `Disable Zone Transfers`
        -  Right-click zone > Zone Transfers > Uncheck, Allow Zone Transfers
    - `Disable Dynamic Updates`
        - Right-click zone > Properties > General > Set Dynamic Updates to “None”
    -  `Enable Automatic Scavenging of stale records`
        - Right-click DNS Server > Advanced > Check, Enable Automatic Scavenging of stale records
    - `Set Aging/Scavenging for all zones`
        - Right-click DNS server > Set Aging/Scavenging for all zones > 7 days, make sure "Scavenge stale resource records is selected", also check "Apply these settings to the existing Active Directory-integrated zones
    - `Enable Event Logging`
        - Right-click DNS server > Properties > Event Logging > All events
    - `DNS only listens to one IPv4 address`
        - Right-click DNS server > Properties > Interfaces > Check "Only the following IP Address" > Check the IPv4 and Uncheck the IPv6
    - `Disable Recursion and Secure cache against pollution `
        - Right-click DNS server > Properties > Advanced > Check Disable Recursion and Secure cache against pollution
    - `Disable Zone Transfers`
        - Right-click zone > Properties > Zone Transfers > Uncheck the box
    - `Align Log Archival Policies`
        - Configure log retention policy:
        - Right-click DNS server > Properties > Log File Properties > Set Maximum Log File Size.
    - `DNS cache has been secured against pollution`
        - Right-click zone > Properties > Advanced > Check the box that says (Secure cache against pollution) 
    - `DNS Dynamic Updates have been disabled on the server`
        - Right-click zone → Properties → General → Set Dynamic Updates to “none”
    - `DNS protects against cache poisoning`
        - Set-ItemProperty -Path `"HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters" -Name MaximumUdpPacketSize -Type DWord -Value 0x4C5 -Force`
    - `DNS over HTTPS is required`
        - gpedit.msc > Computer Configuration > Administrative Templates > Network > DNS Client
            - `Enable DNS over HTTPS (DoH)` set to Enabled
    - `DNS global query block list disables IPv6 to IPv4 tunneling`
        - HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters\GlobalQueryBlockList
          - Includes isatap
        - dnscmd /config /enableglobalqueryblocklist 1
    - `DNS diagnostic logging for ServerLevelPluginDLLEvent enabled`
        - Set-DnsServerDiagnostics -EnableLoggingForPluginDllEvent $true
    - `DNS rate limiting enabled and configured`
        - Set-DnsServerRRL -Mode Enable -Force
        - Set-DnsServerResponseRateLimiting -ResetToDefault -Force
    - `SIGred has been mitigated`
        - HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\DNS\Parameters
        - Set TcpReceivePacketSize Value to 0xFF00 (decimal: 65280)
      

## Mail
### Installation
- Download using link: http://www.mailenable.com/download.asp

- Download the Standard Edition (FREE)
- Specify Username, Post Office and password to access it, and Domain Name
- Leave default location default, DNS Hosts default, and SMTP port default.
### Security
- MailEnable Managment > Messaging Manager > Post Offices > Mailboxes >
    - Delete unauthorized users
    - Add authorized users
    - [User] > Properties > Change password to CyberPatriot1! or something secure
    - [User] > Properties > Make sure users dont have mailbox types set as ADMIN
    - [User] > Properties > Messages > Check for suspicious messages or messages
- MailEnable Managment > Messaging Manager > Properties > Security tab > Click Encrypt Passwords > Follow Instructions. 
- Make sure that the welcome message is set according to the readme, and that it doesn't contain anything untoward or sensitive
    - mmc.exe > MailEnable Management > Servers > localhost > Services and Connectors > SMTP (right click) > Properties > General > Uncheck the box that says “Use Alternate Welcome Message”
- SMPT logging should be enabled
    - mmc.exe > MailEnable Management > Servers > localhost > Services and Connectors > SMTP (right click) > Properties > Logging > Check the Logging box
- MailEnable drops connections after too many failed commands
    - mmc.exe > MailEnable Management > Servers > localhost > Services and Connectors > SMTP (right click) > Properties > Security > Connection Dropping > Change the box to a secure value
- Check the permissions on files and directories
- SMTP VRFY Command Disabled
    - mmc.exe > MailEnable Management > Servers > localhost > Services and Connectors > SMTP (right click) > Properties > Advanced SMTP > Allowed SMTP Commands > Uncheck VRFY
## Wordpress
- ### Installation
    - Start and install Apache, MySQL, and PHP from Xampp
    - Download and extract Wordpress from here
    - Create new database in MySQL (named wordpress)
    - Move wordpress folder to htdocs
    - Visit localhost/wordpress and continue installation from there
    - Database is localhost
### Site Specifics (Users, Plugins, Security)
- ### User Privilege Levels
    - Administrators - Full control to pretty much everything, can manage/create users, make others admins, etc
    - Editors - Can edit website and also modify posts    - Author - Create, edit, publish, and manage their own posts
    - Contributor - Can write and manage their own posts but can’t post anything. Created posts will be notified to admins and will be published through them
    - Followers - Can only look and comment on posts, can receive notifications
    - Users - Can only view and comment
- ### Plugins
    - Software designed to improve websites
          - Management is pretty similar to management on different applications

    - Remove unneeded plugins
          - Dashboard -> Plugins -> Select and Delete

    - Update outdated plugins, and install helpful ones
        - Wordfence
        - Sucuri Security
        - Bulletproof Security
        - Miniorange
- ### Security
    - Apache, MySQL, PHP
    - Updates
        - TAKE A BACKUP BEFORE UPDATING
        - Dashboard -> Updates
        - Click Update or Check for updates
    - User Management
        - Add and delete any users, make sure users do not have any more privileges then they should have

## MediaWiki
- CMS (Content management system)
- MediaWiki
    - Open Source
    - Used by many wiki websites
        - ex. Wikipedia
- https://www.mediawiki.org/
- ### Installation
    - Download: https://www.mediawiki.org/wiki/Download
        - Install PHP and database (i.e. MySQL)
            - MediaWiki stores content, users, etc. in database
            - PHP
            - Web server to serve wiki content
            - Usually on a stack like XAMPP
- ### Setup - Database
    - MediaWiki stores user content in a database, so we need to create one
    - PHPMyAdmin
        - localhost/phpmyadmin → Databases
    - Create the database
        - Create → Database
    - Create database user
        - Check all privileges → Add new user
    - hostname → local
        - Check grant all privileges on database
- ### Setup - PHP
    - php.ini
    - max_execution_time = 600
        - apache might timeout on you if you don't set this
    - Extensions
        - MediaWiki requires certain PHP extensions
        - extension=[extension name]
        - https://www.mediawiki.org/wiki/Manual:Installation_requirements
- ### Setup - MediaWiki
    - Extract files from MediaWiki and place new folder inside wherever your website is (i.e. C:\xampp\htdocs\wiki)
    - Go to folder in browser to complete setup (i.e. localhost/wiki)
        - Will prompt you for MySQL user and database info
        - Plenty of configurations in setup, most are self explanatory
        - Setup will prompt to download LocalSettings.php (config file)
- ### Configuration - Users and Groups
    - GUI
        - Users through GUI
            - Special Pages > Users and Rights > User List
                - View and configure users
            - Other configuration pages in User Rights
                - i.e. change passwords
        - Groups
            - 8 default groups
            - Can view what groups user is in on user list
            - https://www.mediawiki.org/wiki/Help:User_rights_and_groups
      - Config
          - LocalSettings.php
            - $wgGroupPermissions[group][right] = true/false;
            - ex. $wgGroupPermissions['user']['edit'] = false;
                - disables editing for users
            - Full list of permissions + more info: https://www.mediawiki.org/wiki/Manual:User_rights
- ### Configuration - Security
    - Disable Uploads (if possible)
        - $wgEnableUploads = false;
        - Very easy for attacker to upload malicious code to wiki
        - If uploads are necessary, scan file extensions (default below)
        - $wgFileExtensions = [ 'png', 'gif', 'jpg', 'jpeg', 'webp', ];
    - Group, User permissions
        - Depends on what README says and you need on website
        - $wgGroupPermissions['user']['createpage'] = false;
        - $wgGroupPermissions['*']['edit'] = false;
        - $wgGroupPermissions['sysop']['edit'] = true;
            - prevent anybody from editing or creating pages, allow sysops to

- ### General Security
    - Apache, MySQL, PHP Security
        - or whatever database and web server MediaWiki is running on
    - Permissions on configuration files and wiki
    - Google
        - https://www.mediawiki.org/wiki/MediaWiki
        - Documentation of things like user permissions and directives
        - Also has some pages on security
 
## VSCode
- Config File Location: C:\Users\\[User]\AppData\Roaming\Code\User\settings.json
- Delete the `security.workspace.trust.enabled` to enable workspace trust
  
### Startups
- Look through these registry paths to find startups
    - `[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run]`
    - `[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce]`
    - `[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServices]`
    - `[HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce]`
    - `[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]`
    - `[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce]`
    - `[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServices]`
    - `[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce]`
- Donwload for autoruns
    - https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
    - Look through scheduled tasks easily and efficentlly
- File Explorer Startups:
    - Usually nothing in here but still check before deleting these files
    - C:\Users\'username'\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup
    - C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp
    - Win Key + R > shell:startup, delete everything
- Task Scheduler
    - Check for sus stuff scheduled
    - Right click > Disable, then Right Click > Delete
    - Make sure to disable task and delete file if also malicious
    - Autoruns also works
 ### Remove unwanted files
1. Search with es.exe
    1. Install Everything first and run it
    1. Search
        ```
        bat cmd ps1 php pl py aspx asp cgi 
        txt ini 
        mp3 ogg wav wma mp4 mov wmv wmc mkv 
        bmp jpeg jpg gif png tiff
        zip 7z rar gz cab 
        attack|scaner|scan|crack|archive|shark|hack|walk|exploit|hashcat|torrent
        fake|analyze|zenmap|nmap|netcat|ncat|nc.exe|tini
        game|movie|fun|say|talk|mine|zoo|samba|smb
        animal|dog|duck|chick|pig|frog|bird|feather|fish|shark|cow
        serial|number|credential|credit|card|password|passwd|pass|pa$s|p@ss|p@ss
        john|cracker|ripper|attach|exploit
        ```
## Last Ditch
1. Go to [Vuln Sheet](https://docs.google.com/spreadsheets/d/1_LfLrgwvwyMixKxUR9geiHVZxOzhpl8N3ZtvUxcA6lg/edit?gid=0#gid=0)

