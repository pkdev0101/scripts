# Ubuntu and MintOS Gameplan

## Table of Contents
- [Ubuntu and MintOS Gameplan](#ubuntu-and-mintos-gameplan)
  - [Table of Contents](#table-of-contents)
  - [MISC: Report From Each Round](#misc-report-from-each-round)
    - [Qual Round Report](#qual-round-report)
    - [Qual Round Report](#qual-round-report-1)
  - [MISC: Securing New Services](#misc-securing-new-services)
  - [WAY BEFORE IMAGE](#way-before-image)
  - [Connectivity, Opening image, TeamID, README, \& FQs](#connectivity-opening-image-teamid-readme--fqs)
  - [Setup](#setup)
    - [Check Alias](#check-alias)
    - [Reinsall Core Utilities](#reinsall-core-utilities)
  - [Users](#users)
  - [Groups](#groups)
  - [Systemctl Policies](#systemctl-policies)
  - [Browser](#browser)
    - [Firefox](#firefox)
    - [Google Chrome](#google-chrome)
  - [Firewall](#firewall)
  - [Sudo](#sudo)
  - [APT](#apt)
    - [Update the Kernel](#update-the-kernel)
    - [Packages](#packages)
  - [Authentication \& Limits](#authentication--limits)
  - [Crontabs](#crontabs)
  - [Backdoors](#backdoors)
  - [Systemd](#systemd)
  - [Services](#services)
    - [Custom services](#custom-services)
  - [Critical Services](#critical-services)
    - [SSH](#ssh)
    - [vsftpd](#vsftpd)
    - [proftpd](#proftpd)
    - [Pureftpd](#pureftpd)
    - [Samba](#samba)
    - [Apache](#apache)
    - [NGINX](#nginx)
    - [MySQL](#mysql)
    - [Postgresql](#postgresql)
    - [Dropbear](#dropbear)
    - [Squid](#squid)
  - [PHP](#php)
  - [MongoDB](#mongodb)
  - [File Perms](#file-perms)
    - [SUID/SGIDs](#suidsgids)
    - [Capabilities](#capabilities)
    - [Extended ACLs](#extended-acls)
    - [Sticky bits](#sticky-bits)
  - [Kernel Modules](#kernel-modules)
  - [GDM](#gdm)
  - [PAM](#pam)
  - [GRUB](#grub)
  - [Audit Policies](#audit-policies)
  - [Mounting](#mounting)
  - [File Removal](#file-removal)
  - [Docker / Containers](#docker--containers)
  - [Final Points](#final-points)
    - [Last Resort](#last-resort)
  - [Last Ditch](#last-ditch)

## MISC: Report From Each Round

### Qual Round Report

**<u>Linux</u>**

- Mostly, we did fine
- We missed an `unattened-upgrades` vuln
  - Script Error
  - This is now fixed

### Qual Round Report

- We did well
- 4pts below the highest Ubuntu score
- 90pts overall
- Script Mistake
  - The Script did not do updates
  - Later scripts caught the issue
  - Most likely, the script was acsidently asked to not do updates

## MISC: Securing New Services

This section is unordered. If you are just starting the image, refer to it later.

1. Ask ChatGPT: `what's the linux package name for "abc ftp service"`
    eg. `abcftpd`
2. Ask ChatGPT: `what's the config file for "abcftpd"`
    eg. `/etc/abcftpd.conf`
3. Ask ChatGPT: `what's the default settings for /etc/abcftpd.conf`, or google search the default config file for /etc/abcftpd.conf
    eg. `https://www.google.com/search?q=abcftpd+default+config`
4. Compare the default config file with the current config file
    ```bash
    diff --color /etc/abcftpd.conf ./abcftpd.conf.default
    ```
5. Modify or overwrite the current config file
    ```bash
    cp -f /etc/abcftpd.conf /etc/abcftpd.conf.save
    cp -f ./abcftpd.conf.default /etc/abcftpd.conf
    ```
6. Ask ChatGPT: `how to secure directives in /etc/abcftpd.conf`
    update the config file according to the answer

If the service is custom, check the [Custom Services](#custom-services) section.

## WAY BEFORE IMAGE
Look at the vulnerability categories, try to figure out where vulns might be (e.g. sysctl, file perms)


## Connectivity, Opening image, TeamID, README, & FQs

This is self-explanitory.

## Setup

First and foremost, read the README, and do as many FQs as possible.

### Check Alias

Run the commands and make sure there is nothing funny:

```bash
#!/bin/bash
alias  # List aliases
unalias -a  # Clear all aliases
ls -la /usr/local/bin  # List local binaries
ls -la /usr/local/sbin  # ...
lsattr -r / | grep '-i-'  # List imutable files
lsattr -r / | grep '-a-'  # List append only files
sudo chattr -i /path/to/file
```

### Reinsall Core Utilities

Reinstalling core utilities will ensure that basic utilities such as `/bin/false` or `/bin/bash` have the correct contents. Run the command below as root.

```bash
apt install --reinstall coreutils
```

## Users

This includes:

- Password Policies
  - `libpam-pwquality` & `/etc/security/pwquality.conf`
  - Use `chage` & `chpasswd`
  - sudo chage -M 90 <user>
- UIDs
  - Make sure it's a valid ID
  - Make sure it's not `0`
  - Make sure there are no duplicates
- GIDs
  - Same as UIDs
- GECOS
  - Make sure that the GECOS feild does not contain bad info
  - It's best to clear the GECOS
  - 'sudo usermod -c "" username'
- Home Directory
  - `/root` for `root` user
  - `/home/<username>` for non-system users
  - Use the `mkhomedir_helper` command to create a home directory
  - Default home directory contents are in `/etc/skell`
- Login shell
  - For system users other than root: any non-valid login shell
  - For non-system users: `/bin/bash` or `/bin/sh`
  - For `root` user: `/bin/bash`

## Groups

Remember to set a password for all groups.
Remember to configure group administrators via `/etc/gshadow`.
Make sure that there are no bad groups, and that all good groups have a valid GID.
Run:

```bash
grep ":0:" /etc/group
```

This will search for groups with root permissions.

Both the `adm` and `sudo` groups should contain all authorized admins. The `adm` group should also contain the `syslog` user. No other user should be present in `adm` or `sudo` groups.

## Systemctl Policies

Check files: `/etc/systctl.conf` & `/etc/sysctl.d/*`
Put hardened configurations into `/etc/sysctl.d/99custom` (perminant change) or use `sysctl -w cat.set=val` (change until next reboot)
Run the script to apply settings.

Add configs to `/etc/systctl.conf`
```
net.ipv4.tcp_syn_retries=5
net.ipv4.tcp_synack_retries=3
```

## Browser

For unknown browsers:

- Reset settings
  - This includes clearing extentions
- Configure basic settings
- Configure advanced settings (if any)

For Chromium-based browsers, you can do something simmilar to what you do for [Google Chrome](#google-chrome)

### Firefox

Reset Firefox settings

```
... --> Help --> More Troubleshooting Information --> Reset Firefox
```

Go to Firefox settings (`about:settings`) and configure manual settings there.
Run the script to make sure advanced firefox settings are confiured.
Check `about:config` to make sure it works.
If the script fails, you will need to configure firefox settings manually through `about:config`.

### Google Chrome

Configs are usually stored in `~/.config/google-chrome`
USE GUI DO NOT RECOMMEND EDITING ABOVE FILE UNLESS YOU KNOW WHAT YOU ARE DOING
Reset settings in `chrome://settings`.
Configure Privacy & Security settings.
Check for malitious chrome extentions in `chrome://extentions`
Look in `chrome://flags` for expirimental settings. Many custom Chrome settings that you have to set are found over here.
Chrome allows for Strict-Origin-Isolation - 3
In `chrome://flags`, search for `strict` and find `strict-origin-isolation` and enable it
Chrome Settings > Privacy and Security > Site Settings > Pop-ups and Redirects > Block Pop-ups and Redirects

## Firewall

```bash
apt install ufw
```

Insert into `/etc/ufw/before.rules`:

```ignore
:ufw-http-logdrop - [0:0]
```

Host configuration security (insert into `/etc/hosts.deny`):

```
ALL: ALL
```

Or, do `apt install gufw` and set via UI of `gufw`
In `/etc/default/ufw`:

```properties
IPV6=no
```

Use this:

```bash
#!/bin/bash
# Run as root
ufw enable
nano /etc/default/ufw  # Set IPv6=no
ufw logging high
# If the above command dosent give points
ufw logging full
```

## Sudo

Use the `visudo -f <file> command`. The default file is `/etc/sudoers`.
Check files:

- `/etc/sudoers`
- `/etc/sudoers.d/*`
- `/etc/sudo.conf`

## APT

Do sources management via `/etc/apt/sources.list`.
Do configurations via `/etc/apt/apt.conf.d/*`.

### APT Repository Review and Removal

Before updating packages, list every active APT repository and compare it with the README / authorized software list.

```bash
# Traditional .list repositories
grep -RniE '^[[:space:]]*deb(-src)?[[:space:]]+' \
  /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null

# Show files in sources.list.d
ls -la /etc/apt/sources.list.d/
```

Look specifically for suspicious or unexpected repositories:

```bash
grep -RniEi 'kali|bleeding-edge|parrot|blackarch|pentoo|backbox|rolling|unstable|experimental|trusted=yes' \
  /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null
```

If an unauthorized repository has its own `.list` file, back it up and remove it:

```bash
sudo cp -a /etc/apt/sources.list.d/REPO_NAME.list /root/REPO_NAME.list.bak
sudo rm /etc/apt/sources.list.d/REPO_NAME.list
sudo apt update
```

For a `.sources` file:

```bash
sudo cp -a /etc/apt/sources.list.d/REPO_NAME.sources /root/REPO_NAME.sources.bak
sudo rm /etc/apt/sources.list.d/REPO_NAME.sources
sudo apt update
```

For the Kali bleeding-edge example:

```bash
sudo cp -a /etc/apt/sources.list.d/bleeding-edge.list /root/bleeding-edge.list.bak
sudo rm /etc/apt/sources.list.d/bleeding-edge.list
sudo apt update
```

If the unauthorized repository is a line inside `/etc/apt/sources.list`, first find the exact line:

```bash
grep -nEi 'kali|bleeding-edge|parrot|blackarch|trusted=yes' /etc/apt/sources.list
```

Then edit the file and remove or comment only the unauthorized repository line:

```bash
sudo nano /etc/apt/sources.list
sudo apt update
```

If you want to disable a repository without deleting it, rename the file so APT will not load it:

```bash
sudo mv /etc/apt/sources.list.d/REPO_NAME.list \
  /etc/apt/sources.list.d/REPO_NAME.list.disabled
sudo apt update
```

After removing a repository, verify that it is gone:

```bash
grep -RniE '^[[:space:]]*deb(-src)?[[:space:]]+' \
  /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null

sudo apt update
```

**Important:** A third-party repository is not automatically unauthorized. Compare it with the README before deleting it. Remove the repository entry first; do not automatically delete packages or files that came from it unless the scenario confirms they are unauthorized.

Also install the `unattended-upgrades` package. This package is installed by default on Ubuntu, but not on Mint. Run the commands below to do so.

```bash
#!/bin/bash
# Install unattended-upgrades
apt install unattended-upgrades
# Enable & start the service
systemctl unmask unattened-upgrades
systemctl enable unattended-upgrades
systemctl start unattended-upgrades
```

Hardened APT settings:

```properties
Unattended-Upgrade::Verbose "true";
```
```
#/etc/apt/apt.conf.d/50unattended-upgrades
Acquire::AllowDowngradeToInsecureRepositories "false";
```

### Update the Kernel

Chrome Settings > Privacy and Security > Site Settings > Pop-ups and Redirects > Block Pop-ups and Redirects
First, click on the menu and search for "Update Manager." Launch the application. Navigate to View → Linux Kernels. Select the latest kernel version marked as "Recommended" (that version will be more stable), and then click "Install."

### Packages

Before any other step of package management, make sure APT is working. Run `software-properties-gtk` in APT is broken to inspect the issue.

Run the commands:

```bash
#!/bin/bash
apt-mark showhold
apt-mark unhold "package"
```

Make sure there are no held packages, as theese packages will not update.

Run the commands:

```bash
#!/bin/bash
apt-mark showmanual
dpkg -l | grep "keyword"
snap list --all  # Ubuntu only, not for MintOS
flatpak list # MintOS only, not Ubuntu
```

Check for a list of keywords on the [CyberAegis Wiki](https://wiki.cyberaegis.tech/linux/checklist).
Remove bad packages.
Run the commands:

```bash
#!/bin/bash
apt update
apt upgrade
```

This will update all application on your system.

### Flatpak Security Audit

If Flatpak is installed, review installed applications, runtimes, remotes, and permission overrides. An unusual permission is not automatically malicious; compare findings with the README and the purpose of the application.

```bash
# Check whether Flatpak is installed
command -v flatpak
flatpak --version

# List everything installed
flatpak list

# List applications and their source remote
flatpak list --app --columns=application,origin

# List runtimes
flatpak list --runtime --columns=application,origin

# List configured remotes and details
flatpak remotes --show-details

# Display all system-wide override files
grep -Rni . /var/lib/flatpak/overrides 2>/dev/null

# Search system overrides for high-risk/broad permissions
grep -RniE \
'filesystems=.*host|devices=all|session-bus|system-bus|sockets=.*x11|socket=.*x11' \
/var/lib/flatpak/overrides 2>/dev/null

# Find per-user Flatpak override directories
find /home \
  -path '*/.local/share/flatpak/overrides' \
  -type d \
  -print 2>/dev/null

# Search per-user overrides for high-risk/broad permissions
find /home \
  -path '*/.local/share/flatpak/overrides' \
  -type f \
  -exec grep -HniE \
  'filesystems=.*host|devices=all|session-bus|system-bus|sockets=.*x11|socket=.*x11' \
  {} + 2>/dev/null

# Inspect the effective permissions of a specific Flatpak application
flatpak info --show-permissions APP_ID

# Check the system Flatpak repository configuration for disabled GPG verification
grep -nE '^\[remote |^gpg-verify=' /var/lib/flatpak/repo/config 2>/dev/null
grep -n 'gpg-verify=false' /var/lib/flatpak/repo/config 2>/dev/null
```

Pay special attention to:

- Unknown or unauthorized Flatpak applications.
- Unknown or unauthorized remotes.
- `filesystems=host` — broad host filesystem access.
- `devices=all` — access to all devices.
- `gpg-verify=false` — GPG verification disabled for a remote.
- `session-bus` / `system-bus` — broad D-Bus access that should be reviewed.
- X11 overrides such as `sockets=x11` — review whether the application actually requires X11.

Do not automatically delete an application, remote, or override only because one of these permissions exists. Confirm it is unauthorized or unnecessary first.

## Authentication & Limits

The 3 key files here are: 

- `/etc/login.defs`
- `/etc/security/pwquality.conf`
- `/etc/security/limits.conf`

```properties
# /etc/login.defs settings
PASS_MAX_DAYS 90
PASS_MIN_DAYS 7
PASS_WARN_DAYS 14
UMASK 077
LOG_OK_LOGINS yes
ENCRYPT_METHOD YESCRYPT
```

```properties
# /etc/security/pwquality.conf settings
usercheck=1
dictcheck=1
enforcing=1
gecoscheck=1
maxrepeat=3
```

```toml
# /etc/limits.conf settings
* hard core 0
* hard maxlogins 10
```

## Crontabs

Run the following commands to search for malitious crontabs:

```bash
nano /etc/crontab
nano /etc/anacrontab
nano /etc/cron.*/*
nano /var/spool/cron/crontabs/*
```

## Backdoors

Use things such as `ps` `top` `ss` `netstat`
If you find a backdoor such as this one:

```ignore
0 6 * * * /usr/bin/nc -l -p 1234
```

then:

- Remove the line in the file. If there was no other non-malitious line in the file then remove the file itself
- Remove the binary (in the example above, it's `/usr/bin/nc`)
- Remove any malitious packages that the binary was installed from (ex. `netcat-traditional`)
- Block and close the port (ex. `ufw deny 1234`)

## Systemd

Check `/etc/systemd/system/` for any bad services. Remove bad services.
Remove bad user services.
Check configuration files for Systemd. They are located at `/etc/systemd/*.conf`

For `/etc/systemd/logind.conf`:

```properties
KillUserProcesses=yes
```

For `/etc/systemd/journald.conf`:

```properties
RestrictAccess=yes
```

## Services

First, run the `service --status-all` command.

- Start the `apparmor` service
  - Check GRUB BOOT Parmaeters if the service is not starting
- Start & Install the `fail2ban` service
- Start & Install the `auditd` service
- Stop the `apport` service
  - Go to `/etc/default/apport` and set `enabled=0`

### Custom services

Custom services will most likely be running via `/etc/systemd/system/`. Open the service file and find the source code.

- Make sure the service is running under the proper user
- Make sure the service is on the proper runmode (NO DEBUGY)
- Make sure the service does not leak passwords in the source code
- Make sure the source code has 644 permissions
- Make sure the service does not leak sensitive info or files

## Critical Services

Make sure to add Critical Services configs here.
If there are custom services, see [that section](#custom-services).

Below are general rules for critical service files:

- Make sure only certian users are allowed to log onto the service
  - Disallow root
  - Disallow anonymous users
- Make sure strict modes are enabled (if they/it exists)
- Make sure that logging is enabled on the MAXIMUM level
- Enable TLS1.3 as the only cipher that can be used
- Disable debug more or any debug information
  - This includes disallowing the version number from being displayed, etc.
- Disable any unesisary/vulnerable authentication methods
- Disable malitious functions
- Limit files that will be handled/run by the service to files that DO NOT sound suspitious
- Secure users for the service (if applicable)
  - Remove unauthorised users
  - Add authorised users
  - Set secure passwords
- If the service runs on a port, make sure it is not the default port that the service normally runs on

Check the [Table of Contents](#table-of-contents) for all critical services that are listed.

Link to the [next section](#file-perms) (Currently [File Perms](#file-perms)).

### SSH
```properties
# This is the sshd dserver system-wide configuration file.  See
# sshd_config(5) for more information.

# This sshd was compiled with PATH=/usr/bin:/bin:/usr/sbin:/sbin

# The strategy used for options in the default sshd_config shipped with
# OpenSSH is to specify options with their default value where
# possible, but leave them commented.  Uncommented options override the
# default value.

Include /etc/ssh/sshd_config.d/*.conf  # Check this directory for other settings

# Any port other than 22, may be README specified
Port 9010
# More secure protocol
Protocol 2
# inet (IPv4) or inet6 (IPv6) also work for AddressFamily
AddressFamily any
ListenAddress 0.0.0.0
ListenAddress ::

HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key

# Ciphers and keying
RekeyLimit default none

# Logging
SyslogFacility AUTH
LogLevel VERBOSE

# Authentication:

LoginGraceTime 1m
PermitRootLogin no
StrictModes yes
MaxAuthTries 3
MaxSessions 5

PubkeyAuthentication yes

# Expect .ssh/authorized_keys2 to be disregarded by default in future.
AuthorizedKeysFile	.ssh/authorized_keys .ssh/authorized_keys2

AuthorizedPrincipalsFile none

AuthorizedKeysCommand none
AuthorizedKeysCommandUser nobody

# For this to work you will also need host keys in /etc/ssh/ssh_known_hosts
HostbasedAuthentication no
# Change to yes if you don't trust ~/.ssh/known_hosts for
# HostbasedAuthentication
IgnoreUserKnownHosts no
# Don't read the user's ~/.rhosts and ~/.shosts files
IgnoreRhosts yes

# To disable tunneled clear text passwords, change to no here!
PasswordAuthentication no
PermitEmptyPasswords no

# Change to yes to enable challenge-response passwords (beware issues with
# some PAM modules and threads)
ChallengeResponseAuthentication no

# Kerberos options
KerberosAuthentication no
KerberosOrLocalPasswd no
KerberosTicketCleanup yes
KerberosGetAFSToken no

# GSSAPI options
GSSAPIAuthentication no
GSSAPICleanupCredentials yes
GSSAPIStrictAcceptorCheck yes
GSSAPIKeyExchange no

# Set this to 'yes' to enable PAM authentication, account processing,
# and session processing. If this is enabled, PAM authentication will
# be allowed through the ChallengeResponseAuthentication and
# PasswordAuthentication.  Depending on your PAM configuration,
# PAM authentication via ChallengeResponseAuthentication may bypass
# the setting of "PermitRootLogin without-password".
# If you just want the PAM account and session checks to run without
# PAM authentication, then enable this but set PasswordAuthentication
# and ChallengeResponseAuthentication to 'no'.
UsePAM yes

AllowAgentForwarding no
AllowTcpForwarding no
GatewayPorts no
X11Forwarding no
X11DisplayOffset 10
# Setting: X11UseLocalhost no/yes
PermitTTY no
PrintMotd no
PrintLastLog yes
TCPKeepAlive no
PermitUserEnvironment no
Compression delayed
ClientAliveInterval 0
ClientAliveCountMax 1
UseDNS no
PidFile /var/run/sshd.pid
MaxStartups 2
PermitTunnel no
ChrootDirectory %h
VersionAddendum none

# Set a banner
Banner /etc/issue

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

# override default of no subsystems
Subsystem	sftp	/usr/lib/openssh/sftp-server

# Additional settings by Arya
ChallengeResponseAuthentication no
PermitRootLogin no
Protocol 2
AllowTcpForwarding no
StrictModes yes
IgnoreRhosts yes
HostbasedAuthentication no
PermitEmptyPasswords no
PasswordAuthentication no
ClientAliveCountMax 1
LoginGraceTime 300
LogLevel VERBOSE
PermitRootLogin no
HostBasedAuthentication no
PermitEmptyPasswords no
IgnoreRhosts yes
Protocol 2
MaxAuthTries 3
UsePAM yes
MaxSessions 4
LogLevel VERBOSE
IgnoreRhosts yes
Port 2345
PubkeyAuthentication yes
```

Also remember to check for SSH keys.
Consult the README for who should have keys, and set key permissions.

```bash
#!/bin/bash
find /home/*/.ssh/ -type f
find /root/.ssh/ -type f
chmod 600 /etc/ssh/*key*
chmod 644 /etc/ssh/*key.pub
```

[Back to Critical Services](#critical-services)

### vsftpd

```properties
# VSFTPD -- Hardened configeration
anonymous_enable=NO
chroot_local_user=YES
xferlog_enable=YES
xferlog_std_format=NO
log_ftp_protocol=YES
force_dot_files=NO
write_enable=YES
ssl_enable=YES



# Basic Configuration
listen=YES
listen_port=21

# Control Access and Authentication
local_enable=YES
write_enable=YES
anonymous_enable=NO
pam_service_name=vsftpd

# Security Settings
chroot_local_user=YES
ssl_enable=YES
allow_anon_ssl=NO
force_local_data_ssl=YES
force_local_logins_ssl=YES

# SSL/TLS Configuration
rsa_cert_file=/etc/ssl/certs/vsftpd.pem
rsa_private_key_file=/etc/ssl/private/vsftpd.key
```

[Back to Critical Services](#critical-services)

### proftpd

```properties
# Basic Server Setup
ServerName "ProFTPD Server"
ServerType standalone
DefaultServer on
Port 21
Umask 022
MaxInstances 30

# Restrict Access to Local Users Only
<Global>
  DefaultRoot ~          # Restrict users to their home directories (chroot jail)
  RequireValidShell off   # Allow users without a valid shfell to connect
</Global>

# Disable Anonymous Access
<Anonymous ~ftp>
  User ftp
  Group nogroup
  UserAlias anonymous ftp
  <Limit LOGIN>
    DenyAll
  </Limit>
</Anonymous>

# Enable TLS Encryption for Secure Connections
TLSEngine on
TLSRequired on            # Enforce TLS for all connections
TLSRSACertificateFile /etc/ssl/certs/proftpd.crt
TLSRSACertificateKeyFile /etc/ssl/private/proftpd.key
TLSOptions NoCertRequest   # Do not request client certificates
TLSVerifyClient off        # Do not verify client certificates

# Logging
SystemLog /var/log/proftpd/proftpd.log
TransferLog /var/log/proftpd/xferlog

# Set Permissions and Limits
UseReverseDNS off
IdentLookups off
TimeoutNoTransfer 600
TimeoutStalled 600
TimeoutIdle 1200

# Additional Security Settings
<IfModule mod_ctrls.c>
  ControlsEngine off
</IfModule>

<IfModule mod_ban.c>
  BanEngine on
  BanLog /var/log/proftpd/ban.log
  BanTable /var/run/proftpd/ban.tab
  BanOnEvent MaxLoginAttempts 2/00:10:00
  BanOnEvent MaxClientsPerHost 2/00:10:00
</IfModule>
```

[Back to Critical Services](#critical-services)

### Pureftpd

```properties
# Basic Server Configuration
# ---------------------------
# Run Pure-FTPd as a standalone service (default)
Daemonize                 yes

# Set the port for FTP connections (default 21)
Bind                      21

# Allow only IPv4 connections
IPv4Only                  yes

# Maximum number of simultaneous connections
MaxClientsNumber          50

# Logging
VerboseLog                yes
SyslogFacility            ftp

# Authentication and Access
# ---------------------------
# Disable anonymous FTP login
NoAnonymous               yes

# Restrict users to their home directories (chroot jail)
ChrootEveryone            yes

# Allow users with a valid shell to log in
UnixAuthentication        yes

# TLS/SSL Settings
# ---------------------------
# Enable TLS for secure connections
TLS                       2

# Path to SSL/TLS certificate and private key
CertFile                  /etc/ssl/private/pure-ftpd.pem

# Additional Settings
# ---------------------------
# Automatically create home directories if they don't exist
CreateHomeDir             yes

# Enable passive mode for better firewall compatibility
PassivePortRange          30000 35000

# Security Options
# ---------------------------
# Prevent users from following symlinks outside their chroot
BrokenClientsCompatibility no

# Limit upload/download speed (in KB/s), 0 means unlimited
MaxClientsPerIP           8
MaxLoad                   4

# Limit the number of connections per IP address
MaxClientsPerIP           3

# Idle timeout for connections (in seconds)
IdleTimeout               300

# Pure-FTPd-specific settings
# ---------------------------
# Limit login attempts to prevent brute-force attacks
MaxLoginAttempts          3

# Automatic banning of IPs that fail multiple logins
# Pure-FTPd does not have native ban support, so use Fail2Ban for extra security.
```

[Back to Critical Services](#critical-services)

### Samba

Make sure that all shared paths have proper permissions.
To find shared file paths:

```bash
grep -i "path" /etc/samba/smb.conf
```

For every SAMBA path:

```bash
#!/bin/bash
# For directories
chmod -R 644 /srv/whatevershare
chmod 755 /srv/whatevershare

# For files
chmod 644 /srv/whatevershare
```

```properties
# CHATGPT ++

# Global Settings
# ----------------
[global]
   # Basic server settings
   server string = Samba Server
   workgroup = WORKGROUP
   netbios name = sambaserver

   # Network and security settings
   security = user                 # Enable user-level security
   map to guest = Bad User         # Map unknown users to guest
   dns proxy = no                  # Disable DNS proxy
   log file = /var/log/samba/%m.log
   max log size = 50

   # Password and authentication settings
   passdb backend = tdbsam          # Backend for storing user credentials
   smb encrypt = required           # Require SMB encryption for secure connections
   encrypt passwords = yes          # Encrypted password support
   guest ok = no                    # Disable guest access by default
   invalid users = root             # Restrict root from accessing Samba

   # Performance and connection limits
   socket options = TCP_NODELAY SO_RCVBUF=8192 SO_SNDBUF=8192
   max connections = 20             # Maximum number of concurrent connections

   # Network interfaces
   interfaces = 127.0.0.1 eth0      # Bind Samba to localhost and eth0 interface
   bind interfaces only = yes       # Only use specified interfaces

# Shared Directories
# -------------------
# Define user-restricted home directory shares
[homes]
   comment = Home Directories
   browseable = no                  # Do not list in network neighborhood
   writable = yes                   # Allow users to write to their home directory

# Shared folder for a specific group
[shared]
   path = /srv/samba/shared
   valid users = @smbgroup          # Limit access to group 'smbgroup'
   guest ok = no                    # No guest access
   writable = yes                   # Allow writes to this share
   browseable = yes                 # Make share visible
   create mask = 0775               # Set default permissions for new files
   directory mask = 0775            # Set default permissions for new directories

# Read-only public share (accessible to everyone)
[public]
   path = /srv/samba/public
   public = yes                     # Enable public access
   writable = no                    # Read-only access
   browseable = yes                 # Make share visible
   guest ok = yes                   # Allow guest access

```

[Back to Critical Services](#critical-services)

### Apache

```properties
# CHATGPT++

# Global Server Settings
ServerTokens Prod                      # Hide Apache version
ServerSignature Off                    # Hide server signature on error pages
TraceEnable Off                        # Disable HTTP TRACE method

# Limits and Security
Timeout 300
KeepAlive On
MaxKeepAliveRequests 100
KeepAliveTimeout 5

# Modules and SSL (for HTTPS)
LoadModule ssl_module modules/mod_ssl.so
Listen 443                             # Enable HTTPS port

# Virtual Host Configuration
<VirtualHost *:80>
    ServerName example.com
    DocumentRoot /var/www/html
    <Directory "/var/www/html">
        Options -Indexes +FollowSymLinks
        AllowOverride All              # Allow .htaccess for directory-level settings
        Require all granted
    </Directory>
</VirtualHost>

<VirtualHost *:443>
    ServerName example.com
    DocumentRoot /var/www/html

    # SSL Settings
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/example.com.crt
    SSLCertificateKeyFile /etc/ssl/private/example.com.key

    <Directory "/var/www/html">
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>

# Logging
ErrorLog ${APACHE_LOG_DIR}/error.log
CustomLog ${APACHE_LOG_DIR}/access.log combined

# Additional Security Settings
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-XSS-Protection "1; mode=block"
Header always set X-Content-Type-Options "nosniff"
```

[Back to Critical Services](#critical-services)

### NGINX

File location: /etc/nginx/nginx.conf
```properties
# CHATGPT ++

# Global settings
user www-data;
worker_processes auto;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 1024;
}

http {
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    # Logging
    access_log /var/log/nginx/access.log;
    error_log /var/log/nginx/error.log;

    # SSL settings (assuming SSL is installed)
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers "EECDH+AESGCM:EDH+AESGCM";

    # Security Headers
    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options "nosniff";
    add_header X-XSS-Protection "1; mode=block";

    # Gzip Compression
    gzip on;
    gzip_types text/plain text/css application/json application/javascript text/xml application/xml application/xml+rss text/javascript;

    # Default Server Block
    server {
        listen 80 default_server;
        listen [::]:80 default_server;
        server_name example.com www.example.com;
        root /var/www/html;

        location / {
            try_files $uri $uri/ =404;
        }

        # SSL configuration (if HTTPS)
        listen 443 ssl;
        ssl_certificate /etc/ssl/certs/example.com.crt;
        ssl_certificate_key /etc/ssl/private/example.com.key;
    }
}
```

[Back to Critical Services](#critical-services)

### MySQL
Conf file: /etc/mysql/mysql.conf.d/mysqld.cnf
```bash
mysql -u root -p
```

```sql
# SQL stuff
FLUSH PRIVLAGES;
SHOW DATABASES;
USE databasename;
SHOW TABLES;
SELECT * FROM tablename;
DROP TABLE tablename;
INSERT INTO tablename (catagory1, catagory2, catagory3) VALUES ('Value1', 'Value2', 3.00);
DELETE FROM tablename WHERE id = 0;  # Example ID
ALTER TABLE tablename DROP COLUMN columnname;
```

```properties

# CHATGPT ++

# Basic Settings
[mysqld]
user            = mysql
bind-address    = 127.0.0.1           # Only allow local connections
skip-symbolic-links                   # Disable symbolic links for security

# Security Settings
# secure-auth = 1
symbolic-links = 0
require_secure_transport = ON
skip-networking = 1                    # Disable network connections if not needed
local-infile = 0                    # Disable LOCAL INFILE for security
log-raw = 0
# Performance Tuning
max_connections = 100
# query_cache_size = 16M
table_open_cache = 256
innodb_buffer_pool_size = 256M
innodb_log_file_size = 64M
local-infile=0
log=/var/log/mysql-logfile
port=8083
default_password_lifetime=30
require_secure_transport=ON
safe-user-create=1
secure-auth=1
secure-file-priv=/tmp


# Logging
log_error = /var/log/mysql/error.log
slow_query_log = 1
slow_query_log_file = /var/log/mysql/slow-queries.log
long_query_time = 2
```

[Back to Critical Services](#critical-services)

### Postgresql

```properties
# Chatgpt ++

ssl=on
ssl_cert_file = '/etc/ssl/certs/server.crt'
ssl_key_file = '/etc/ssl/private/server.key'
# Basic Settings
listen_addresses = 'localhost'        # Only allow local connections
max_connections = 100
shared_buffers = 256MB                # Adjust according to system memory
effective_cache_size = 512MB
work_mem = 4MB
maintenance_work_mem = 64MB

# Logging
logging_collector = on
log_directory = 'log'
log_filename = 'postgresql-%Y-%m-%d.log'
log_min_duration_statement = 1000     # Log queries taking longer than 1 second
log_line_prefix = '%t [%p-%l] %q%u@%d ' # Detailed log prefix

# Security Settings
password_encryption = scram-sha-256   # Use SCRAM-SHA-256 for password hashing
allow_system_table_mods = false
log_checkpoints = on
log_connections = on
```

How to manage `postgresql` users:

```sql
SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication FROM pg_roles;
DROP USER baduser;
REVOKE ALL USER PRIVLAGES ON DATABASE postgres FROM baduser;
```

[Back to Critical Services](#critical-services)

  ### Dropbear

```properties
# Dropbear SSH server configuration

# Disable password logins to enforce key-based authentication
DROPBEAR_EXTRA_ARGS="-s"

# Disable root logins
DROPBEAR_EXTRA_ARGS="$DROPBEAR_EXTRA_ARGS -g"

# Bind to a specific IP address and use a non-default port (e.g., 2222)
DROPBEAR_EXTRA_ARGS="$DROPBEAR_EXTRA_ARGS -p 192.168.1.10:2222"

# Limit the number of concurrent connections to 2 per IP
DROPBEAR_EXTRA_ARGS="$DROPBEAR_EXTRA_ARGS -c 2"

# Set idle timeout to 300 seconds (5 minutes)
DROPBEAR_EXTRA_ARGS="$DROPBEAR_EXTRA_ARGS -I 300"

# Set keepalive interval to 60 seconds
DROPBEAR_EXTRA_ARGS="$DROPBEAR_EXTRA_ARGS -K 60"

# Specify the host key files for added security (if not already set)
DROPBEAR_RSAKEY="/etc/dropbear/dropbear_rsa_host_key"
DROPBEAR_DSSKEY="/etc/dropbear/dropbear_dss_host_key"

# Set strong RSA keys with minimum size of 2048 bits (generate these beforehand)
# For example: dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key -s 2048

# Enable logging to syslog
DROPBEAR_LOGLEVEL=2  # Use 2 for verbose logging; 0 is default.

# Add any additional authorized keys file (default is ~/.ssh/authorized_keys)
DROPBEAR_AUTHORIZED_KEYS="/etc/dropbear/authorized_keys"
```

[Back to Critical Services](#critical-services)

### Squid

```properties
# Squid Secure Configuration

# ==============================
# General Settings
# ==============================
# Define the port and bind to a specific interface (non-default port)
http_port 192.168.1.1:3128

# Use HTTPS for secure proxying (optional)
https_port 3129 cert=/etc/squid/squid.pem

# Maximum client connections
maxconn 100

# Cache memory size
cache_mem 256 MB
maximum_object_size 4 MB

# Disable ICMP and prefer IPv4
icp_port 0
dns_v4_first on

# ==============================
# Access Control
# ==============================
# Define allowed networks
acl allowed_network src 192.168.1.0/24 10.0.0.0/24

# Block unwanted HTTP methods
acl bad_methods method CONNECT PUT DELETE OPTIONS

# Block specific websites
acl blocked_sites dstdomain "/etc/squid/blocked_sites"

# Authentication (optional)
auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/squid_passwd
auth_param basic realm Squid Proxy Authentication
acl authenticated_users proxy_auth REQUIRED

# Apply rules
http_access allow authenticated_users allowed_network
http_access deny bad_methods
http_access deny blocked_sites
http_access deny all

# ==============================
# Logging
# ==============================
access_log /var/log/squid/access.log squid
cache_log /var/log/squid/cache.log

# ==============================
# SSL/TLS Configuration
# ==============================
# SSL Certificate (HTTPS proxying)
# Generate this file if you want to enable HTTPS
# cat /etc/squid/squid.crt /etc/squid/squid.key > /etc/squid/squid.pem
# https_port 3129 cert=/etc/squid/squid.pem

# ==============================
# Performance Tuning
# ==============================
# Tune memory and cache settings
cache_dir ufs /var/spool/squid 100 16 256
cache_swap_low 90
cache_swap_high 95

# Disable forwarding unnecessary traffic
forwarded_for off
via off

# ==============================
# Security Enhancements
# ==============================
# Restrict file permissions
visible_hostname squid_proxy
hosts_file /etc/hosts

# Restrict cache directory permissions
cache_effective_user proxy
cache_effective_group proxy
```
Create a file `/etc/squid/blocked_sites`. Add things like:
```
twitter.com
facebook.com
```

This marks the end of the critical services section.

## PHP

```properties
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On
html_errors = Off
error_log = /var/log/php_errors.log
log_errors_max_len = 1024
track_errors = Off
error_reporting = E_ALL & ~E_NOTICE & ~E_DEPRECATED & ~E_STRICT
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_strict_mode = 1
session.use_cookies = 1
session.use_only_cookies = 1
session.cookie_lifetime = 0
session.gc_maxlifetime = 1440
file_uploads = On
upload_max_filesize = 10M
post_max_size = 10M
max_execution_time = 30
max_input_time = 30
memory_limit = 128M
open_basedir = /var/www/html:/tmp
```

## MongoDB
Conf file: /etc/mongod.conf
```
#Add Lines
net:
bindIp: 127.0.0.1
port: 27017

security: authorization: enabled
net: ipv6: false
systemLog:
verbosity: 1

```
Restart the web server to update the changes.
Note that PHP is not a critical service, but a scripting tool used by critical services and other programs.

Check directories such as `/var/www/html`. Make sure everything has proper permissions. Also remove malitious files in the directory.

## File Perms

Set to `644` by default.

- `/etc/passwd`, 0000 `/etc/shadow`, `/etc/shells`, `/etc/group`, 0000 `/etc/gshadow`
- `/var/log/*`
- `/etc/pam.d/*`
- 600 `/boot/grub/grub.cfg`
- Critical service files
  - This inludes shared directories (SAMBA)
  - Configuration files

### SUID/SGIDs

To check for SUID/SGID bits, run this command:

```bash
# Find all files with SUID or SGID bits
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null

# Remove SUID and SGID from ONE confirmed unauthorized file
chmod u-s,g-s /path/to/file

# Remove SUID and SGID bits from ALL matching files.
# WARNING: Review the list first. Legitimate system programs may require these bits.
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec chmod u-s,g-s {} + 2>/dev/null

# Verify what remains
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -ls 2>/dev/null
```

Run the audit command first and compare the results with the README, authorized software, package defaults, or previous images. Remove SUID/SGID bits only when they are confirmed unauthorized; some legitimate system binaries depend on them.

### Capabilities

```bash
getcap -r / 2>/dev/null  # Find all capabilities
setcap -r <file>  # Remove all capabilities of a file
```

### Extended ACLs

```bash
getfacl -Rs /  # Search for all extended ACLs
```

### Sticky bits

```bash
find . -perm /1000 2> /dev/null
```

## Kernel Modules

- Make sure critical modules such as `nf_tables` are loaded.
- Check files like `/etc/modprobe.conf` and `/etc/modprobe.d/*`
- Put hardened configurations into `/etc/modprobe.conf`

```toml
# /etc/modprobe.conf file
install bluetooth /bin/true
install appletalk /bin/true
# More on the CyberAegis wiki
```

## GDM

<font color=lightgreen>This section <b><u>DOES NOT</u></b> apply to Linux MintOS images. MintOS uses lightdm as the default Display Manager.</font>

Make sure there is no PreSession backdoor, beacause we don't like backdoors.
Also make sure to put hardened configurations into `/etc/gdm3/custom.conf`.
Make sure GDM is being used as the default display manager (> Ubuntu 16.smth)
Run the command(s) to do this:
GDM user list disabled
* Add or uncomment “disable-user-list=true” in /etc/gdm3/greeter.dconf-defaults

```bash
#!/bin/bash
service --status-all
service --status-all | grep gdm
```

## PAM

PAM files are located in `/etc/pam.d/*`.
Remember to reinstall all pam modules:

```bash
apt reinstall libpam0g libpam-modules libpam-modules-bin libpam-runtime
```

Also reinstall non-default PAM modules such as `libpam-pwquality`
Run this command to search for PAM modules:

```bash
dpkg -l | grep "pam"
```

For `common-password`:

- Install `libpam-pwquality`
- Configure the `libpam-pwquality` line to include hardened PAM settings
- Make sure we allow when we should allow and deny when we should deny

Update the following settings:

```toml
# /etc/pam.d/common-password
password required pam_pwquality.so retry=3 minlen=15 difolk=8 ocredit=-1 dcredit=-1 ucredit=-1 lcredit=-1 gecoscheck enforce_for_root reject_username maxrepeat=3
password [sucsess=1 default=ignore] pam_unix.so use_authtok rounds=50000 obscure shadow yescrypt
password requisite pam_deny.so
password requisite pam_permit.so
```

For `common-auth`:

- Remove all instances of `nullock`
- Make sure we allow when we should allow and deny when we should deny
- Configure account lockout and faildelay policies

```toml
# /etc/pam.d/common-auth
auth [sucsess=1 default=ignore] pam_unix.so  # No nullok present
auth requisite pam_deny.so
auth requisite pam_permit.so
auth required pam_faillock.so deny=5
auth optional pam_faildelay.so delay=4000000

```

For `common-session`:

- Make sure we allow when we should allow and deny when we should deny
  - Permit, Deny, Permit

## GRUB

First, set a GRUB password using the `/etc/grub.d/40_custom` file. Run the command `grub-mkpasswd-pbkdf2` to generate the password.
In the `40_custom` file add:

```bash
# This is in the file
set superusers="root"
password_pbkdf2 root <INSERT-HASH-HERE>
```

Also remember to set hardened configuration in `/etc/default/grub` (Boot Parameters)
Run `sudo update-grub`. If it dosen't work, make sure your grub files are executable.

```bash
#!/bin/bash
chmod +x /etc/grub.d/*
chmod +x /etc/default/grub
```

Grub uses encrypted password protection
  - Run `grub-mkpasswd-pbkdf2` to gernerate a hash
  - Copy hash
  - `nano /etc/grub.d/00_header`
  - Add ```set superusers="root" password_pbkdf2 root <hash>```
  - Run `sudo update-grub`

## Audit Policies

- Install and enable the `auditd` package
  - Is the package running? Check
  - Is `/var/tradesecret` monitoring enabled? Check

```bash
apt install auditd
```

Update `/etc/audit/rules.d/audit.rules` and then run 

```bash
service auditd restart
```

Use this auditd rules config file:

```properties
# Auditd rules -- /etc/audit/rules.d/audit.rules
-w {}
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b32 -S init_module -S delete_module -k modules
-a always,exit -F arch=b32 -S rmdir -S unlink -S unlinkat -S rename -S renameat -F auid>=500 -F auid!=4294967295 -k delete
-a always,exit -F arch=b32 -S rmdir -S unlink -S unlinkat -S rename -S renameat -F auid=0 -k delete
-a always,exit -F arch=b32 -S fsetxattr -F auid>=500 -F auid!=4294967295 -k perm_mod 
-a always,exit -F arch=b32 -S fsetxattr -F auid=0 -k perm_mod
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules
-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=-1 -k perm_chng
-w /var/log/tallylog -p wa -k logins
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-a always,exit -F path=/usr/bin/newgrp -F perm=x -F auid>=1000 -F auid!=-1 -k priv_cmd
-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=-1 -k perm_chng
-a always,exit -F path=/sbin/apparmor_parser -F perm=x -F auid>=1000 -F auid!=-1 -k perm_chng
-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=-1 -k perm_chng
-a always,exit -S all -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=-1 -F key=privileged-passwd 
-a always,exit -F path=/sbin/unix_update -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-unix-update 
-a always,exit -F arch=b32 -S delete_module -F auid>=1000 -F auid!=-1 -k module_chng 
-a always,exit -F arch=b64 -S delete_module -F auid>=1000 -F auid!=-1 -k module_chng 
-a always,exit -F arch=b32 -S init_module,finit_module -F auid>=1000 -F auid!=-1 -k module_chng 
-a always,exit -F arch=b64 -S init_module,finit_module -F auid>=1000 -F auid!=-1 -k module_chng 
-a always,exit -F path=/usr/sbin/pam_timestamp_check -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-pam_timestamp_check 
-a always,exit -F path=/usr/bin/crontab -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-crontab 
-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-usermod 
-a always,exit -F path=/usr/bin/chage -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-chage
-a always,exit -F path=/usr/bin/gpasswd -F perm=x -F auid>=1000 -F auid!=-1 -k privileged-gpasswd
-w /etc/passwd -p wa -k usergroup_modification
-w /etc/group -p wa -k usergroup_modification
-w /etc/shells -p wa -k usergroup_modification
-w /etc/shadow -p wa -k usergroup_modification
-w /etc/gshadow -p wa -k usergroup_modification
```
In the file: `/etc/audit/auditd.conf`:

```properties
action_mail_acct = root
```

## Mounting

Add in `/etc/fstab`:

```
tmpfs                   /tmp                tmpfs   defaults,nosuid,noexec,nodev,rw 0 0
tmpfs                   /dev/shm            tmpfs   defaults,nodev,nosuid,noexec 0 0
```

After adding, save the file and run:

```bash
mount -a
```

## File Removal

1. install `locate` package
   
    ```bash
    apt -y install locate && updatedb
    ```

2. locate files by keywords

    ```bash
    #!/bin/bash
    locate *.c *.sh *.py *.pl *.php *.go
    locate *game* *crack* *keygen* *serial* 
    locate *.mp3 *.mp4 *.ogg *.wma *.wmv *.wav 
    locate *.bmp *.jpeg *.jpg *.gif *.png *.tiff 
    locate *.zip *.7z *.rar *.cab *.deb 
    locate attack scan crack hack walk exploit capture generator 
    locate fake analyze zenmap nmap netcat nc ncat 
    locate game movie fun say talk mine zoo samba smb 
    locate attack scan crack hack walk exploit capture generator
    locate animal cat dog duck chick pig frog bird feather fish shark cow  # Why, Evyn
    locate serial number credential credit card password passwd
    locate web http ftp ssh sshd apache 
    ```

## Docker / Containers

# ============================================================
# 1. CHECK WHETHER DOCKER EXISTS / IS RUNNING
# ============================================================

command -v docker
docker --version
systemctl status docker --no-pager

# List running containers
sudo docker ps

# List ALL containers, including stopped ones
sudo docker ps -a

# Cleaner overview
sudo docker ps -a \
  --format 'table {{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'


# ============================================================
# 2. LIST IMAGES, NETWORKS, AND VOLUMES
# ============================================================

sudo docker images
sudo docker network ls
sudo docker volume ls

# Look for Docker Compose files on the host
sudo find / -type f \
  \( -name 'docker-compose.yml' \
     -o -name 'docker-compose.yaml' \
     -o -name 'compose.yml' \
     -o -name 'compose.yaml' \) \
  2>/dev/null


# ============================================================
# 3. INSPECT EACH CONTAINER BEFORE ENTERING IT
# ============================================================

# Replace CONTAINER with its name or ID

sudo docker inspect CONTAINER

# Image used
sudo docker inspect \
  --format '{{.Config.Image}}' CONTAINER

# Entrypoint / command
sudo docker inspect \
  --format 'Entrypoint={{json .Config.Entrypoint}} Cmd={{json .Config.Cmd}}' \
  CONTAINER

# Port mappings
sudo docker port CONTAINER

# Mounted host directories / volumes
sudo docker inspect \
  --format '{{range .Mounts}}{{println .Source " -> " .Destination}}{{end}}' \
  CONTAINER

# Restart policy
sudo docker inspect \
  --format '{{.HostConfig.RestartPolicy.Name}}' CONTAINER

# Privileged?
sudo docker inspect \
  --format 'Privileged={{.HostConfig.Privileged}}' CONTAINER

# Container user
sudo docker inspect \
  --format 'User={{.Config.User}}' CONTAINER

# Environment variable NAMES.
# Be careful printing full environment values because they may contain secrets.
sudo docker inspect \
  --format '{{range .Config.Env}}{{println .}}{{end}}' CONTAINER \
  | sed 's/=.*$/=<redacted>/'


# ============================================================
# 4. CHECK LOGS
# ============================================================

sudo docker logs --tail 100 CONTAINER

# Include timestamps
sudo docker logs --timestamps --tail 100 CONTAINER


# ============================================================
# 5. ENTER A CONTAINER
# ============================================================

# Try bash first
sudo docker exec -it CONTAINER /bin/bash

# Many minimal containers do not contain bash.
# Use sh instead:
sudo docker exec -it CONTAINER /bin/sh

# Exit the container shell:
exit

# IMPORTANT:
# `exit` only exits your docker exec shell.
# It does NOT normally stop the container.


# ============================================================
# 6. ONCE INSIDE: FIGURE OUT WHAT THE CONTAINER IS
# ============================================================

whoami
id

cat /etc/os-release 2>/dev/null

hostname

pwd
ls -la /

# Processes
ps aux 2>/dev/null
ps -ef 2>/dev/null

# Listening sockets (availability depends on the image)
ss -lntup 2>/dev/null
netstat -lntup 2>/dev/null

# Common application locations
ls -la /app 2>/dev/null
ls -la /opt 2>/dev/null
ls -la /srv 2>/dev/null
ls -la /var/www 2>/dev/null
ls -la /var/www/html 2>/dev/null
ls -la /usr/src/app 2>/dev/null

# Cron inside container
cat /etc/crontab 2>/dev/null
ls -la /etc/cron.d 2>/dev/null
ls -la /etc/cron.daily 2>/dev/null

# Users
cat /etc/passwd

# Installed packages -- Debian/Ubuntu/Mint-based container
dpkg -l 2>/dev/null

# Alpine container
apk info 2>/dev/null

# RHEL/Fedora-type container
rpm -qa 2>/dev/null


# ============================================================
# 7. DETERMINE WHICH SERVICE IS RUNNING
# ============================================================

# Start with the process list:
ps aux 2>/dev/null

# Then look for recognizable software/configurations:

# Apache
apache2 -v 2>/dev/null
httpd -v 2>/dev/null

# nginx
nginx -v 2>&1

# PHP
php -v 2>/dev/null

# Python
python3 --version 2>/dev/null

# Node.js
node --version 2>/dev/null

# MySQL/MariaDB
mysql --version 2>/dev/null
mariadb --version 2>/dev/null

# PostgreSQL
psql --version 2>/dev/null

# Redis
redis-server --version 2>/dev/null


# ============================================================
# 8. AUDIT THE CONTAINER FROM THE HOST
# ============================================================

# Processes
sudo docker top CONTAINER

# Resource usage
sudo docker stats --no-stream CONTAINER

# Files changed compared with the original image
sudo docker diff CONTAINER

# Networks
sudo docker inspect \
  --format '{{range $name,$network := .NetworkSettings.Networks}}{{println $name $network.IPAddress}}{{end}}' \
  CONTAINER


# ============================================================
# 9. HIGH-PRIORITY SECURITY CHECKS
# ============================================================

# List privileged containers
for c in $(sudo docker ps -aq); do
    name=$(sudo docker inspect --format '{{.Name}}' "$c" | sed 's#^/##')
    priv=$(sudo docker inspect --format '{{.HostConfig.Privileged}}' "$c")
    echo "$name  privileged=$priv"
done

# Check mounts for every container
for c in $(sudo docker ps -aq); do
    echo
    echo "===== $(sudo docker inspect --format '{{.Name}}' "$c") ====="

    sudo docker inspect \
      --format '{{range .Mounts}}{{println .Source " -> " .Destination " RW=" .RW}}{{end}}' \
      "$c"
done

# Pay special attention to containers mounting:
# /
# /etc
# /root
# /home
# /var/run/docker.sock
# /var/lib/docker

# Check exposed host ports
sudo docker ps -a \
  --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'


# ============================================================
# 10. DOCKER COMPOSE
# ============================================================

sudo docker compose ps
sudo docker compose config

# If you're in the directory containing compose.yaml /
# docker-compose.yml:
sudo docker compose logs --tail 100


# ============================================================
# 11. DO NOT RANDOMLY DELETE CONTAINERS
# ============================================================

# Before changing anything determine:
#
# 1. What image is it using?
# 2. What application/service does it provide?
# 3. What host ports does it expose?
# 4. What volumes/directories does it mount?
# 5. Is it listed as a required critical service?
# 6. Does another container depend on it?
# 7. Is it managed by Docker Compose?
#
# Do not assume an unfamiliar container is malicious.

## Final Points

BEFORE ALL OF THIS check the vuln categories and check if there are any categories that we have missed.
Check files like `/etc/hosts`, `/etc/hosts.allow`, & `/etc/hosts.deny`
If you still have not gotten one of those FQs, now is the time to revisit them.
If you found something suspitious earlier, now is the time to look back at that stuff. 
If you are completely stuck, now is the time to ask another person to do the image.
Have your entire team stuck? Go get a samosa or two, and then repeat this gameplan. Make sure to do *everything* again. You might have just missed something simple!
### Last Resort

If you have done all of the above and still haven't full scored grab a samosa or two. Grab some garlic knots. Grab a piece of pizza and look through every media/archive file on the system. If worst comes to worst, grab the entire pizza box and go through every file in the file system and do ***everything*** all over again multiple times.

[Back to the Top of the Gameplan](#ubuntu-and-mintos-gameplan)

## Last Ditch

1. Go to [Vuln Sheet](https://docs.google.com/spreadsheets/d/1MuxLu-BpCkGe4DTVhU_YsXzr3eRsyt-x8vlqfVnjsKg/edit?gid=0#gid=0)
