#requires -Version 5.1
#requires -RunAsAdministrator

<#
    XAMPP CyberPatriot Hardening Script
    Windows PowerShell 5.1

    Targets:
      - Apache / reverse proxy
      - Tomcat (when present)
      - PHP
      - phpMyAdmin
      - MariaDB / MySQL
      - Windows Firewall
      - Listening ports
      - Web-root permissions
      - Suspicious web files / PHP code
      - Configuration inventory
      - Application dependency / exposure discovery
      - Post-hardening local health checks

    Safety:
      - Backs up configuration before modification
      - Preserves critical services
      - Does NOT delete accounts, databases, or web content
      - Quarantines exact standalone PHP request-to-command web shells outside XAMPP
      - Does NOT automatically disable Apache modules
      - Does NOT automatically change database passwords
      - Does NOT enable or modify MariaDB SSL/TLS settings
      - Audits potentially dangerous findings for manual review
      - Uses UTF-8 without BOM when rewriting configuration files

    Changes applied or audited:
      Apache:
        - Sets ServerTokens Prod, ServerSignature Off and TraceEnable Off
        - Reviews directory indexing, aliases, virtual hosts, modules and proxy targets
        - Runs Apache configuration syntax validation with httpd.exe -t

      PHP:
        - Sets expose_php Off, display_errors Off, display_startup_errors Off,
          log_errors On, html_errors Off, enable_dl Off and allow_url_include Off
        - Enables stricter session behavior, cookie-only sessions and HttpOnly cookies
        - Sets session.cookie_samesite to Lax when supported and no explicit value exists
        - Leaves app-sensitive items such as disable_functions, allow_url_fopen,
          upload limits, temp paths and extensions as manual review findings

      phpMyAdmin:
        - Enforces cookie authentication using a managed config.inc.php block
        - Sets AllowNoPassword false and disables arbitrary server selection
        - Clears effective auto-login user/password values used by config authentication
        - Generates or preserves a managed blowfish_secret
        - Keeps database account password verification as a manual finding

      MariaDB / MySQL:
        - Removes incompatible settings previously added by older hardening runs
        - Creates safe log and secure-file-priv directories where applicable
        - Leaves database users, passwords and SSL/TLS untouched

      Web root and exposure review:
        - Audits broad writable ACLs on htdocs
        - Audits suspicious PHP code patterns and diagnostic files such as phpinfo.php
        - Quarantines only exact standalone PHP request-to-command web shells
        - Inventories Tomcat, listening ports, routes and application dependencies

    Usage:
      If execution policy blocks launch, run this in the PowerShell session first:
        Set-ExecutionPolicy -Scope Process Bypass -Force

      Audit only:
        .\xampp_hardening.ps1 -AuditOnly

      Apply safe hardening:
        .\xampp_hardening.ps1

      Custom XAMPP location:
        .\xampp_hardening.ps1 -XamppRoot "D:\xampp"
#>

[CmdletBinding()]
param(
    [string]$XamppRoot = "C:\xampp",
    [switch]$AuditOnly
)

Set-ExecutionPolicy -Scope Process Bypass -Force

$ErrorActionPreference = "Continue"

# ============================================================
# LOGGING / OUTPUT
# ============================================================

function Write-Pass {
    param([string]$Message)
    Write-Host "[PASS]  $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN]  $Message" -ForegroundColor Yellow
}

function Write-Fixed {
    param([string]$Message)
    Write-Host "[FIXED] $Message" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO]  $Message" -ForegroundColor Gray
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[FAIL]  $Message" -ForegroundColor Red
}

function Write-Exposure {
    param([string]$Message)
    Write-Host "[EXPOSURE] $Message" -ForegroundColor Magenta
}

function Write-Dependency {
    param([string]$Message)
    Write-Host "[DEPENDENCY] $Message" -ForegroundColor DarkCyan
}

function Write-Unknown {
    param([string]$Message)
    Write-Host "[UNKNOWN] $Message" -ForegroundColor DarkYellow
}

$Timestamp  = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupRoot = Join-Path $XamppRoot "hardening-backup-$Timestamp"
$LogFile    = Join-Path $env:TEMP "xampp-hardening-$Timestamp.log"

function Write-Log {
    param([string]$Message)

    try {
        $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message"
        Add-Content -LiteralPath $LogFile -Value $line -ErrorAction SilentlyContinue
    }
    catch {
        # Logging failure must never stop hardening.
    }
}

# ============================================================
# POWERSHELL 5.1 SAFE UTF-8 WRITER
# ============================================================

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Content
    )

    $encoding = New-Object System.Text.UTF8Encoding($false)

    [System.IO.File]::WriteAllText(
        $Path,
        $Content,
        $encoding
    )
}

# ============================================================
# COMMAND CHECK
# ============================================================

function Test-CommandAvailable {
    param([string]$Name)

    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

# ============================================================
# HEADER
# ============================================================

Write-Host ""
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "       XAMPP CYBERPATRIOT HARDENING SCRIPT" -ForegroundColor Cyan
Write-Host "             WINDOWS POWERSHELL 5.1" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host ""

Write-Info "PowerShell version: $($PSVersionTable.PSVersion)"
Write-Info "XAMPP root: $XamppRoot"
Write-Info "Log file: $LogFile"

if ($PSVersionTable.PSVersion.Major -ne 5) {
    Write-Warn "This script is designed and tested for Windows PowerShell 5.1 syntax."
}

if ($AuditOnly) {
    Write-Warn "AUDIT ONLY MODE - configuration files will NOT be modified."
}
else {
    Write-Warn "HARDENING MODE - safe configuration changes may be applied."
}

# ============================================================
# VERIFY XAMPP
# ============================================================

if (-not (Test-Path -LiteralPath $XamppRoot)) {
    Write-Fail "XAMPP directory does not exist: $XamppRoot"
    exit 1
}

$ApacheRoot     = Join-Path $XamppRoot "apache"
$PhpRoot        = Join-Path $XamppRoot "php"
$MySQLRoot      = Join-Path $XamppRoot "mysql"
$PhpMyAdminRoot = Join-Path $XamppRoot "phpMyAdmin"
$Htdocs         = Join-Path $XamppRoot "htdocs"
$TomcatRoot     = Join-Path $XamppRoot "tomcat"
$TomcatConf     = Join-Path $TomcatRoot "conf"
$TomcatWebapps  = Join-Path $TomcatRoot "webapps"
$TomcatServerXml = Join-Path $TomcatConf "server.xml"
$TomcatWebXml    = Join-Path $TomcatConf "web.xml"
$TomcatContextXml = Join-Path $TomcatConf "context.xml"

$ApacheConf     = Join-Path $ApacheRoot "conf\httpd.conf"
$ApacheExtra    = Join-Path $ApacheRoot "conf\extra"
$PhpIni         = Join-Path $PhpRoot "php.ini"
$MyIni          = Join-Path $MySQLRoot "bin\my.ini"
$PmaConfig      = Join-Path $PhpMyAdminRoot "config.inc.php"
$HttpdExe       = Join-Path $ApacheRoot "bin\httpd.exe"
$PhpExe         = Join-Path $PhpRoot "php.exe"
$MysqlExe       = Join-Path $MySQLRoot "bin\mysql.exe"

Write-Pass "XAMPP installation found."

# ============================================================
# BACKUP
# ============================================================

if (-not $AuditOnly) {

    Write-Host ""
    Write-Host "========== BACKUP ==========" -ForegroundColor Cyan

    try {
        New-Item `
            -ItemType Directory `
            -Path $BackupRoot `
            -Force `
            -ErrorAction Stop | Out-Null

        Write-Pass "Created backup directory."
        Write-Info $BackupRoot
    }
    catch {
        Write-Fail "Could not create backup directory."
        Write-Fail $_.Exception.Message
        exit 1
    }

    $BackupTargets = @(
        $ApacheConf,
        $ApacheExtra,
        $PhpIni,
        $MyIni,
        $PmaConfig,
        $TomcatConf
    )

    foreach ($Target in $BackupTargets) {

        if (-not (Test-Path -LiteralPath $Target)) {
            continue
        }

        try {
            $name = Split-Path $Target -Leaf
            $destination = Join-Path $BackupRoot $name

            if (Test-Path -LiteralPath $Target -PathType Container) {
                Copy-Item `
                    -LiteralPath $Target `
                    -Destination $destination `
                    -Recurse `
                    -Force `
                    -ErrorAction Stop
            }
            else {
                Copy-Item `
                    -LiteralPath $Target `
                    -Destination $destination `
                    -Force `
                    -ErrorAction Stop
            }

            Write-Pass "Backed up: $Target"
            Write-Log "BACKUP: $Target"
        }
        catch {
            Write-Fail "Could not back up: $Target"
            Write-Fail $_.Exception.Message
            exit 1
        }
    }
}

# ============================================================
# CONFIG DIRECTIVE HELPER
# ============================================================

function Set-ConfigDirective {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Pattern,

        [Parameter(Mandatory = $true)]
        [string]$Replacement,

        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Warn "Missing configuration file: $Path"
        return
    }

    try {
        $content = [System.IO.File]::ReadAllText($Path)
    }
    catch {
        Write-Fail "Unable to read: $Path"
        return
    }

    if ($content -notmatch $Pattern) {
        Write-Info "$Description - directive not found; manual review recommended."
        return
    }

    $newContent = [regex]::Replace(
        $content,
        $Pattern,
        $Replacement,
        [System.Text.RegularExpressions.RegexOptions]::Multiline
    )

    if ($newContent -eq $content) {
        Write-Pass $Description
        return
    }

    if ($AuditOnly) {
        Write-Warn "Would fix: $Description"
        return
    }

    try {
        Write-Utf8NoBom `
            -Path $Path `
            -Content $newContent

        Write-Fixed $Description
        Write-Log "FIXED: $Description"
    }
    catch {
        Write-Fail "Failed to modify: $Description"
        Write-Fail $_.Exception.Message
    }
}

function Set-PhpMyAdminCookieAuth {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,

        [Parameter(Mandatory = $true)]
        [string]$PhpExe
    )

    $markerPattern = '(?ms)^// BEGIN XAMPP PHPMYADMIN HARDENING\r?\n.*?^// END XAMPP PHPMYADMIN HARDENING\r?\n?'

    try {
        $original = [System.IO.File]::ReadAllText($ConfigPath)
    }
    catch {
        Write-Fail "Unable to read phpMyAdmin configuration."
        Write-Fail $_.Exception.Message
        return $false
    }

    $secretMatch = [regex]::Match($original, "(?m)^// Managed cookie secret: ([a-f0-9]{32})\r?$")
    if ($secretMatch.Success) {
        $secret = $secretMatch.Groups[1].Value
    }
    else {
        $bytes = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($bytes)
        }
        finally {
            $rng.Dispose()
        }

        $secret = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    }

    $base = [regex]::Replace($original, $markerPattern, '').TrimEnd()
    $base = [regex]::Replace($base, '\?>\s*$', '').TrimEnd()

    if (
        $base -notmatch '^\s*<\?php\b' -or
        ([regex]::Matches($base, '<\?')).Count -ne 1 -or
        $base.Contains('?>')
    ) {
        Write-Fail "Custom phpMyAdmin PHP tag layout detected."
        Write-Warn "phpMyAdmin configuration unchanged; adapt config.inc.php manually."
        return $false
    }

    $block = @'
// BEGIN XAMPP PHPMYADMIN HARDENING
// Managed cookie secret: __SECRET__
$cfg['blowfish_secret'] = '__SECRET__';
$cfg['AllowArbitraryServer'] = false;
if (isset($cfg['Servers']) && is_array($cfg['Servers'])) {
    foreach ($cfg['Servers'] as &$xamppHardenedServer) {
        if (!is_array($xamppHardenedServer)) { continue; }
        $xamppHardenedServer['auth_type'] = 'cookie';
        $xamppHardenedServer['AllowNoPassword'] = false;
        // Remove automatic-login credentials from the effective phpMyAdmin configuration.
        $xamppHardenedServer['user'] = '';
        $xamppHardenedServer['password'] = '';
    }
    unset($xamppHardenedServer);
}
// END XAMPP PHPMYADMIN HARDENING
'@

    $block = $block.Replace('__SECRET__', $secret)
    $updated = $base + "`r`n`r`n" + $block + "`r`n"

    if ($updated -eq $original) {
        Write-Pass "phpMyAdmin cookie authentication hardening already present."
        return $true
    }

    if ($AuditOnly) {
        Write-Warn "Would enforce phpMyAdmin cookie authentication and reject empty-password phpMyAdmin logins."
        return $true
    }

    if (-not (Test-Path -LiteralPath $PhpExe -PathType Leaf)) {
        Write-Fail "XAMPP php.exe not found; cannot validate phpMyAdmin configuration."
        Write-Warn "phpMyAdmin configuration unchanged."
        return $false
    }

    try {
        $candidate = Join-Path $BackupRoot 'phpmyadmin-config-candidate.php'
        Write-Utf8NoBom -Path $candidate -Content $updated

        & $PhpExe -l $candidate | Out-Host
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "Updated phpMyAdmin configuration failed PHP syntax validation."
            Write-Warn "phpMyAdmin configuration unchanged."
            return $false
        }

        Write-Utf8NoBom -Path $ConfigPath -Content $updated
        Write-Fixed "phpMyAdmin cookie authentication enforced."
        Write-Log "FIXED: phpMyAdmin cookie authentication enforced."
        return $true
    }
    catch {
        Write-Fail "Failed to update phpMyAdmin configuration."
        Write-Fail $_.Exception.Message
        return $false
    }
}

# ============================================================
# APACHE
# ============================================================

Write-Host ""
Write-Host "========== APACHE ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $ApacheConf) {

    Write-Pass "Apache httpd.conf found."

    Set-ConfigDirective `
        -Path $ApacheConf `
        -Pattern '(?im)^\s*ServerTokens\s+\S+\s*$' `
        -Replacement 'ServerTokens Prod' `
        -Description 'ServerTokens set to Prod'

    Set-ConfigDirective `
        -Path $ApacheConf `
        -Pattern '(?im)^\s*ServerSignature\s+\S+\s*$' `
        -Replacement 'ServerSignature Off' `
        -Description 'ServerSignature disabled'

    try {
        $apacheText = [System.IO.File]::ReadAllText($ApacheConf)
    }
    catch {
        Write-Fail "Could not read Apache configuration."
        Write-Fail $_.Exception.Message
        Write-Warn "Stopping to avoid overwriting an unreadable Apache configuration."
        exit 1
    }

    # --------------------------------------------------------
    # TRACE
    # --------------------------------------------------------

    if ($apacheText -match '(?im)^\s*TraceEnable\s+\S+') {

        Set-ConfigDirective `
            -Path $ApacheConf `
            -Pattern '(?im)^\s*TraceEnable\s+\S+\s*$' `
            -Replacement 'TraceEnable Off' `
            -Description 'HTTP TRACE disabled'
    }
    else {

        if ($AuditOnly) {
            Write-Warn "TraceEnable is not explicitly disabled."
        }
        else {
            try {
                $newApacheText = $apacheText.TrimEnd() +
                    "`r`n`r`n# CyberPatriot hardening`r`nTraceEnable Off`r`n"

                Write-Utf8NoBom `
                    -Path $ApacheConf `
                    -Content $newApacheText

                Write-Fixed "Added TraceEnable Off"
                Write-Log "FIXED: Added TraceEnable Off"
            }
            catch {
                Write-Fail "Could not add TraceEnable Off."
            }
        }
    }

    # --------------------------------------------------------
    # APACHE CONFIG FILE COLLECTION
    # --------------------------------------------------------

    $confFiles = @($ApacheConf)

    if (Test-Path -LiteralPath $ApacheExtra) {

        $extraFiles = Get-ChildItem `
            -LiteralPath $ApacheExtra `
            -Filter "*.conf" `
            -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer } |
            Select-Object -ExpandProperty FullName

        if ($extraFiles) {
            $confFiles += $extraFiles
        }
    }

    # --------------------------------------------------------
    # DIRECTORY INDEXING
    # --------------------------------------------------------

    Write-Info "Checking Apache directory indexing..."

    foreach ($conf in $confFiles) {

        $matches = Select-String `
            -LiteralPath $conf `
            -Pattern '^\s*Options\s+.*\bIndexes\b' `
            -ErrorAction SilentlyContinue

        foreach ($match in $matches) {

            Write-Warn "Directory indexing may be enabled:"
            Write-Host "       ${conf}:$($match.LineNumber)"
            Write-Host ("       {0}" -f $match.Line.Trim())
        }
    }

    # --------------------------------------------------------
    # LISTEN DIRECTIVES
    # --------------------------------------------------------

    Write-Info "Apache Listen directives:"

    foreach ($conf in $confFiles) {

        Select-String `
            -LiteralPath $conf `
            -Pattern '^\s*Listen\s+' `
            -ErrorAction SilentlyContinue |
            ForEach-Object {

                Write-Host (
                    "       {0}:{1} {2}" -f `
                    $_.Path,
                    $_.LineNumber,
                    $_.Line.Trim()
                )
            }
    }

    # --------------------------------------------------------
    # SERVER NAME
    # --------------------------------------------------------

    Write-Info "Apache ServerName directives:"

    foreach ($conf in $confFiles) {

        Select-String `
            -LiteralPath $conf `
            -Pattern '^\s*ServerName\s+' `
            -ErrorAction SilentlyContinue |
            ForEach-Object {

                Write-Host (
                    "       {0}:{1} {2}" -f `
                    $_.Path,
                    $_.LineNumber,
                    $_.Line.Trim()
                )
            }
    }

    # --------------------------------------------------------
    # ALIASES
    # --------------------------------------------------------

    Write-Info "Apache aliases:"

    foreach ($conf in $confFiles) {

        Select-String `
            -LiteralPath $conf `
            -Pattern '^\s*Alias\s+' `
            -ErrorAction SilentlyContinue |
            ForEach-Object {

                Write-Host (
                    "       {0}:{1}" -f `
                    $_.Path,
                    $_.LineNumber
                )

                Write-Host ("       {0}" -f $_.Line.Trim())
            }
    }

    # --------------------------------------------------------
    # VIRTUAL HOSTS
    # --------------------------------------------------------

    Write-Info "Apache VirtualHost declarations:"

    foreach ($conf in $confFiles) {

        Select-String `
            -LiteralPath $conf `
            -Pattern '<VirtualHost' `
            -ErrorAction SilentlyContinue |
            ForEach-Object {

                Write-Host (
                    "       {0}:{1}" -f `
                    $_.Path,
                    $_.LineNumber
                )

                Write-Host ("       {0}" -f $_.Line.Trim())
            }
    }
}
else {
    Write-Warn "Apache httpd.conf not found."
}

# ============================================================
# APACHE MODULE AUDIT
# ============================================================

Write-Host ""
Write-Host "========== APACHE MODULES ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $ApacheConf) {

    $Modules = Select-String `
        -LiteralPath $ApacheConf `
        -Pattern '^\s*LoadModule\s+' `
        -ErrorAction SilentlyContinue

    if ($Modules) {

        foreach ($Module in $Modules) {
            Write-Host ("       {0}" -f $Module.Line.Trim())
        }
    }
    else {
        Write-Warn "No LoadModule directives found."
    }

    Write-Warn "Review modules against required competition services."
    Write-Warn "Modules are NOT automatically disabled."
}

# ============================================================
# APPLICATION STACK / REVERSE PROXY DISCOVERY
# ============================================================

Write-Host ""
Write-Host "========== APPLICATION STACK DISCOVERY ==========" -ForegroundColor Cyan

$DiscoveredProxyTargets = @()

if (Test-Path -LiteralPath $ApacheConf) {
    $proxyPatterns = @(
        '^\s*ProxyPass\s+',
        '^\s*ProxyPassReverse\s+',
        '^\s*RewriteRule\s+',
        '^\s*<Location\b',
        '^\s*Alias\s+'
    )

    foreach ($conf in $confFiles) {
        foreach ($proxyPattern in $proxyPatterns) {
            $proxyMatches = Select-String -LiteralPath $conf -Pattern $proxyPattern -ErrorAction SilentlyContinue
            foreach ($proxyMatch in $proxyMatches) {
                Write-Dependency ("Apache application-routing directive: {0}:{1}" -f $proxyMatch.Path, $proxyMatch.LineNumber)
                Write-Host ("       {0}" -f $proxyMatch.Line.Trim())

                $urls = [regex]::Matches($proxyMatch.Line, '(?i)(?:https?|ws|wss)://[A-Za-z0-9\.\-\[\]:]+')
                foreach ($urlMatch in $urls) {
                    $DiscoveredProxyTargets += $urlMatch.Value
                }
            }
        }
    }

    $proxyModules = Select-String -LiteralPath $ApacheConf `
        -Pattern '^\s*LoadModule\s+(proxy|proxy_http|proxy_wstunnel|rewrite)_module\b' `
        -ErrorAction SilentlyContinue

    foreach ($proxyModule in $proxyModules) {
        Write-Dependency ("Apache module may support an application dependency: {0}" -f $proxyModule.Line.Trim())
    }
}

$DiscoveredProxyTargets = @($DiscoveredProxyTargets | Sort-Object -Unique)

if ($DiscoveredProxyTargets.Count -gt 0) {
    Write-Info "Discovered Apache backend/proxy targets:"
    foreach ($target in $DiscoveredProxyTargets) {
        Write-Host ("       {0}" -f $target)
    }
}
else {
    Write-Info "No explicit HTTP/WebSocket proxy targets were discovered."
}

# ============================================================
# TOMCAT
# ============================================================

Write-Host ""
Write-Host "========== TOMCAT ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $TomcatRoot) {
    Write-Pass ("Tomcat component found: {0}" -f $TomcatRoot)

    if (Test-Path -LiteralPath $TomcatServerXml) {
        Write-Pass "Tomcat server.xml found."

        $connectorMatches = Select-String `
            -LiteralPath $TomcatServerXml `
            -Pattern '<Connector\b' `
            -ErrorAction SilentlyContinue

        if ($connectorMatches) {
            Write-Info "Tomcat connector declarations:"
            foreach ($connector in $connectorMatches) {
                Write-Host ("       {0}:{1} {2}" -f $connector.Path, $connector.LineNumber, $connector.Line.Trim())
            }
        }

        try {
            [xml]$tomcatXml = Get-Content -LiteralPath $TomcatServerXml -Raw -ErrorAction Stop
            $connectors = @($tomcatXml.Server.Service.Connector)

            foreach ($connector in $connectors) {
                if ($null -eq $connector) { continue }

                $port = [string]$connector.port
                $address = [string]$connector.address
                $protocol = [string]$connector.protocol

                if ([string]::IsNullOrWhiteSpace($address)) {
                    $address = "(all/default interfaces)"
                }

                Write-Dependency ("Tomcat connector: address={0} port={1} protocol={2}" -f $address, $port, $protocol)

                if ($port -eq "8009" -and ($address -eq "(all/default interfaces)" -or $address -eq "0.0.0.0" -or $address -eq "::")) {
                    Write-Exposure "Tomcat AJP connector appears capable of listening beyond loopback. Verify that remote AJP access is required."
                }
            }
        }
        catch {
            Write-Warn "Could not parse Tomcat server.xml as XML; connector lines above remain available for review."
        }
    }
    else {
        Write-Warn "Tomcat server.xml not found at expected location."
    }

    if (Test-Path -LiteralPath $TomcatWebapps) {
        Write-Info "Tomcat deployed applications:"
        $webapps = @(Get-ChildItem -LiteralPath $TomcatWebapps -ErrorAction SilentlyContinue)
        foreach ($webapp in $webapps) {
            Write-Host ("       {0,-30} {1}" -f $webapp.Name, $webapp.LastWriteTime)
        }

        Write-Info "Recently modified Tomcat application files:"
        Get-ChildItem -LiteralPath $TomcatWebapps -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -match '\.(war|jar|class|jsp|jspx|xml|properties|bat|cmd|ps1|exe)$' } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 40 FullName, LastWriteTime |
            Format-Table -AutoSize
    }
}
else {
    Write-Info "Tomcat component not found."
}

# ============================================================
# PHP
# ============================================================

Write-Host ""
Write-Host "========== PHP ==========" -ForegroundColor Cyan

# Adapted from PHP-Harden-Windows.ps1 for XAMPP/Apache.
# Normal INI sections are global PHP settings; PATH/HOST sections are scoped.
function Update-XamppPhpSettings {
    param([string]$Content, [System.Collections.IDictionary]$Settings)
    $newline = "`n"
    if ($Content.Contains("`r`n")) { $newline = "`r`n" }
    $lines = [regex]::Split($Content, '\r?\n')
    $result = New-Object 'System.Collections.Generic.List[string]'
    $seen = @{}
    $scoped = $false
    foreach ($line in $lines) {
        if ($line -match '^[ \t]*\[(PATH|HOST)[ \t]*=') {
            # Add any missing globals before the first conditional section.
            foreach ($key in $Settings.Keys) {
                if (-not $seen.ContainsKey($key)) {
                    $result.Add("$key=$($Settings[$key])"); $seen[$key] = $true
                }
            }
            $scoped = $true
        }
        if (-not $scoped -and $line -match '^[ \t]*([^;#= \t]+)[ \t]*=') {
            $key = $Matches[1]
            if ($Settings.Contains($key)) {
                if (-not $seen.ContainsKey($key)) {
                    $result.Add("$key=$($Settings[$key])"); $seen[$key] = $true
                }
                continue
            }
        }
        $result.Add($line)
    }
    foreach ($key in $Settings.Keys) {
        if (-not $seen.ContainsKey($key)) { $result.Add("$key=$($Settings[$key])") }
    }
    return $result -join $newline
}

if (Test-Path -LiteralPath $PhpIni) {
    $phpExe = Join-Path $PhpRoot 'php.exe'
    try {
        $phpOriginal = [IO.File]::ReadAllText($PhpIni)
        $phpSettings = [ordered]@{
            expose_php = 'Off'
            display_errors = 'Off'
            display_startup_errors = 'Off'
            log_errors = 'On'
            html_errors = 'Off'
            enable_dl = 'Off'
            allow_url_include = 'Off'
            'session.use_strict_mode' = '1'
            'session.use_cookies' = '1'
            'session.use_only_cookies' = '1'
            'session.use_trans_sid' = '0'
            'session.cookie_httponly' = '1'
        }
        # Do not infer HTTPS-only deployment from a listening port 443.
        # Keep explicit SameSite choices, including application-required None.
        $globalPhp = [regex]::Split($phpOriginal, '(?im)^[ \t]*\[(?:PATH|HOST)[ \t]*=')[0]
        $sameSite = [regex]::Matches($globalPhp, '(?im)^[ \t]*session\.cookie_samesite[ \t]*=[ \t]*([^\r\n]*)')
        $sameSiteValue = ''
        if ($sameSite.Count) { $sameSiteValue = ($sameSite[$sameSite.Count - 1].Groups[1].Value -split ';', 2)[0].Trim().Trim('"', "'") }
        if (-not (Test-Path -LiteralPath $phpExe -PathType Leaf)) {
            throw 'XAMPP php.exe missing; cannot validate PHP settings. PHP configuration unchanged.'
        }
        $versionOutput = & $phpExe -n -v 2>&1
        if ($LASTEXITCODE -ne 0 -or "$versionOutput" -notmatch 'PHP (\d+)\.(\d+)\.(\d+)') {
            throw 'Cannot identify XAMPP PHP version. PHP configuration unchanged.'
        }
        $phpVersion = [version]("{0}.{1}.{2}" -f $Matches[1], $Matches[2], $Matches[3])
        if ($phpVersion -ge [version]'7.3' -and [string]::IsNullOrWhiteSpace($sameSiteValue)) {
            $phpSettings['session.cookie_samesite'] = 'Lax'
        }
        elseif ($sameSiteValue) { Write-Info "Preserving explicit PHP session SameSite policy: $sameSiteValue" }
        else { Write-Warn 'SameSite requires PHP 7.3 or newer; review PHP upgrade requirements.' }
        $phpUpdated = Update-XamppPhpSettings -Content $phpOriginal -Settings $phpSettings
        if ($AuditOnly) {
            foreach ($key in $phpSettings.Keys) { Write-Info "PHP target: $key=$($phpSettings[$key])" }
            Write-Info 'PHP audit only: no configuration or validation files written.'
        }
        elseif ($phpUpdated -ne $phpOriginal) {
            $phpCandidate = Join-Path $BackupRoot 'php-candidate.ini'
            Write-Utf8NoBom -Path $phpCandidate -Content $phpUpdated
            # Parse only: never execute application PHP or include/prepend files.
            & $phpExe -n -r 'exit(parse_ini_file($argv[1], true, INI_SCANNER_RAW) === false ? 1 : 0);' -- $phpCandidate
            if ($LASTEXITCODE -ne 0) { throw 'PHP rejected candidate INI syntax; original PHP configuration retained.' }
            Write-Utf8NoBom -Path $PhpIni -Content $phpUpdated
            Write-Fixed 'Applied XAMPP PHP session, error disclosure and dynamic-loading hardening.'
            Write-Log 'FIXED: XAMPP PHP baseline; original php.ini saved in backup directory.'
        }
        else { Write-Pass 'XAMPP PHP baseline already configured.' }
        Write-Warn 'Test application login and cross-site sign-in after restarting Apache; SameSite=Lax can affect cross-site POST flows.'
        if ($phpOriginal -match '(?im)^[ \t]*\[(PATH|HOST)[ \t]*=') {
            Write-Warn 'Scoped PATH/HOST PHP settings were preserved and can override global hardening. Review them manually.'
        }
    }
    catch { Write-Fail "PHP hardening: $($_.Exception.Message)" }
}
else { Write-Warn 'php.ini not found.' }

# ============================================================
# PHP SECURITY AUDIT
# ============================================================

Write-Host ""
Write-Host "========== PHP SECURITY AUDIT ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $PhpIni) {

    $InterestingSettings = @(
        "error_log",
        "upload_tmp_dir",
        "session.save_path",
        "allow_url_fopen",
        "allow_url_include",
        "file_uploads",
        "upload_max_filesize",
        "post_max_size",
        "max_execution_time",
        "memory_limit",
        "open_basedir",
        "disable_functions",
        "session.cookie_secure",
        "session.cookie_httponly",
        "session.cookie_samesite"
    )

    foreach ($Setting in $InterestingSettings) {

        $escapedSetting = [regex]::Escape($Setting)

        $settingResults = Select-String `
            -LiteralPath $PhpIni `
            -Pattern ("^\s*{0}\s*=" -f $escapedSetting) `
            -ErrorAction SilentlyContinue

        if ($settingResults) {

            foreach ($result in $settingResults) {
                Write-Host ("       {0}" -f $result.Line.Trim())
            }
        }
    }

    Write-Warn "disable_functions remains audit-only."
    Write-Warn "Blindly disabling PHP functions can break the critical service."
    Write-Warn 'MANUAL: Enable session.cookie_secure only after confirming all PHP login flows use HTTPS.'
    Write-Warn 'MANUAL: Review URL fetching, upload validation and non-executable upload storage before changing allow_url_fopen or upload limits.'
    Write-Warn 'MANUAL: Check error_log, upload_tmp_dir and session.save_path locations and service permissions; shared writable temp directories need review.'
    Write-Warn 'MANUAL: Review enabled extensions and application dependencies before disabling FTP, IMAP, SNMP, COM or debugging extensions.'
    Write-Info 'PHP extension configuration (review only):'
    Select-String -LiteralPath $PhpIni -Pattern '^[ \t]*(zend_extension|extension)[ \t]*=' |
        ForEach-Object { Write-Host ("       {0}" -f $_.Line.Trim()) }
    $phpInfoPage = Join-Path $Htdocs 'dashboard\phpinfo.php'
    if (Test-Path -LiteralPath $phpInfoPage) {
        Write-Warn "MANUAL: Restrict diagnostic page $phpInfoPage after checking its purpose and web access; filename alone is not a web-shell signature."
    }

}

# ============================================================
# PHPMYADMIN
# ============================================================

Write-Host ""
Write-Host "========== PHPMYADMIN ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $PhpMyAdminRoot) {

    Write-Pass "phpMyAdmin directory found."

    if (Test-Path -LiteralPath $PmaConfig) {

        Write-Pass "phpMyAdmin config.inc.php found."
        Set-PhpMyAdminCookieAuth -ConfigPath $PmaConfig -PhpExe $PhpExe | Out-Null

        try {
            $PmaText = [System.IO.File]::ReadAllText($PmaConfig)
        }
        catch {
            $PmaText = ""
            Write-Fail "Unable to read phpMyAdmin configuration."
        }

        # Avoid complicated PowerShell quote escaping.
        # Search individual lines using simpler regex patterns.

        $authConfigFound = $false
        $allowNoPasswordFound = $false
        $blankPasswordFound = $false
        $managedPmaHardeningFound = $PmaText -match '(?ms)^// BEGIN XAMPP PHPMYADMIN HARDENING\r?\n.*?^// END XAMPP PHPMYADMIN HARDENING\r?\n?'
        $managedCookieAuthFound = $managedPmaHardeningFound -and
            $PmaText -match "(?m)^\s*`$xamppHardenedServer\['auth_type'\]\s*=\s*'cookie'\s*;"
        $managedNoPasswordRejected = $managedPmaHardeningFound -and
            $PmaText -match "(?m)^\s*`$xamppHardenedServer\['AllowNoPassword'\]\s*=\s*false\s*;"

        $pmaLines = $PmaText -split "`r?`n"

        foreach ($line in $pmaLines) {

            if (
                $line -match 'auth_type' -and
                $line -match 'config'
            ) {
                $authConfigFound = $true
            }

            if (
                $line -match 'AllowNoPassword' -and
                $line -match '(?i)true'
            ) {
                $allowNoPasswordFound = $true
            }

            if (
                $line -match '\[''password''\]' -and
                $line -match '=\s*'''''
            ) {
                $blankPasswordFound = $true
            }
        }

        if ($managedCookieAuthFound) {
            Write-Pass "phpMyAdmin cookie authentication is enforced by the managed hardening block."
        }
        elseif ($authConfigFound) {
            Write-Warn "phpMyAdmin may be using config authentication."
            Write-Warn "Review whether cookie authentication is appropriate."
        }
        else {
            Write-Pass "No obvious config authentication detected."
        }

        if ($managedNoPasswordRejected) {
            Write-Pass "phpMyAdmin empty-password logins are rejected by the managed hardening block."
        }
        elseif ($allowNoPasswordFound) {
            Write-Warn "phpMyAdmin may allow passwordless authentication."
        }
        else {
            Write-Pass "AllowNoPassword=true was not detected."
        }

        if ($managedCookieAuthFound -and $blankPasswordFound) {
            Write-Pass "Blank phpMyAdmin auto-login credential is ignored because cookie authentication is enforced."
            Write-Warn "MANUAL: Verify MariaDB database accounts have nonempty passwords; this script does not check or change them."
        }
        elseif ($blankPasswordFound) {
            Write-Warn "Possible blank phpMyAdmin database password detected."
        }
        else {
            Write-Pass "No obvious blank phpMyAdmin password assignment detected."
            Write-Warn "MANUAL: Verify MariaDB database accounts have nonempty passwords; this script does not check or change them."
        }
    }
    else {
        Write-Warn "phpMyAdmin config.inc.php not found."
    }
}
else {
    Write-Info "phpMyAdmin not installed."
}

# ============================================================
# MYSQL / MARIADB CONFIGURATION HARDENING
# ============================================================

# Edit only the requested option group; normalize dash/underscore aliases and
# collapse duplicates so an older value cannot override the repair.
function Set-MySQLParam {
    param([string]$Param, [string]$Value, [string]$ConfigFile,
          [string]$Section = "mysqld", [switch]$Remove)
    $content = [IO.File]::ReadAllText($ConfigFile)
    $newline = "`n"
    if ($content.Contains("`r`n")) { $newline = "`r`n" }
    $lines = [regex]::Split($content, '\r?\n')
    $result = New-Object 'System.Collections.Generic.List[string]'
    $inSection = $false
    $foundSection = $false
    $written = $false
    $optionPattern = '^[ \t]*' + ([regex]::Escape($Param) -replace '[_-]', '[_-]') + '(?:[ \t]*=|[ \t]*(?:[#;].*)?$)'
    foreach ($line in $lines) {
        if ($line -match '^[ \t]*\[([^]]+)\]') {
            if ($inSection -and -not $written -and -not $Remove) {
                $result.Add("$Param=$Value"); $written = $true
            }
            $inSection = $Matches[1] -ieq $Section
            if ($inSection) { $foundSection = $true }
        }
        if ($inSection -and $line -match $optionPattern) { continue }
        $result.Add($line)
    }
    if (-not $Remove -and -not $written) {
        if (-not $foundSection) { $result.Add("[$Section]") }
        $result.Add("$Param=$Value")
    }
    $updated = $result -join $newline
    if ($updated -eq $content) { return }
    if ($AuditOnly) { Write-Warn "Would update [$Section] option: $Param"; return }
    Write-Utf8NoBom -Path $ConfigFile -Content $updated
    Write-Fixed "Updated [$Section] option: $Param"
}

Write-Host ""
Write-Host "========== MYSQL / MARIADB ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $MySQLRoot) {

    Write-Pass "MySQL/MariaDB directory found."

    if (Test-Path -LiteralPath $MyIni) {

        Write-Pass "my.ini found."

        # --no-defaults must be first: broken my.ini must not prevent detection.
        $serverExe = Join-Path $MySQLRoot "bin\mysqld.exe"
        $MySQLVersion = "Unknown"
        if (Test-Path -LiteralPath $serverExe) {
            $versionOutput = & $serverExe --no-defaults --version 2>&1
            if ($LASTEXITCODE -eq 0 -and "$versionOutput" -match 'MariaDB') {
                $MySQLVersion = "MariaDB"
            }
            elseif ($LASTEXITCODE -eq 0 -and "$versionOutput" -match 'MySQL') {
                $MySQLVersion = "MySQL"
            }
        }
        Write-Info "Detected database: $MySQLVersion"
        if ($MySQLVersion -eq "Unknown") {
            Write-Warn "Cannot identify the server binary; skipping database configuration changes."
        }
        else {
            # Repair all active server groups, including version-specific groups.
            $content = [IO.File]::ReadAllText($MyIni)
            $groups = @('mysqld') + @([regex]::Matches($content, '(?im)^[ \t]*\[([^]]+)\]') |
                ForEach-Object { $_.Groups[1].Value } |
                Where-Object { $_ -match '^(mysqld|server|mariadb|mariadbd)(-.*)?$' })
            $groups = @($groups | Select-Object -Unique)
            foreach ($group in $groups) {
                # This misspelled option is unsupported by both server families.
                Set-MySQLParam -Param sha256_password_auto_generate_rsa_key_pair -Remove -ConfigFile $MyIni -Section $group
                if ($MySQLVersion -eq "MariaDB") {
                    foreach ($option in @('default_authentication_plugin', 'default_table_encryption')) {
                        Set-MySQLParam -Param $option -Remove -ConfigFile $MyIni -Section $group
                    }
                }
            }

            # Create directories before referencing them; do not replace service ACLs.
            $logDir = Join-Path $MySQLRoot "logs"
            $secureFileDir = Join-Path $MySQLRoot "secure-file-priv"
            try {
                foreach ($directory in @($logDir, $secureFileDir)) {
                    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
                        if ($AuditOnly) { Write-Warn "Would create: $directory" }
                        else { New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null }
                    }
                }
                Set-MySQLParam -Param log_error -Value ('"' + (Join-Path $logDir 'error.log').Replace('\', '/') + '"') -ConfigFile $MyIni
                Set-MySQLParam -Param slow_query_log_file -Value ('"' + (Join-Path $logDir 'slow.log').Replace('\', '/') + '"') -ConfigFile $MyIni
                Set-MySQLParam -Param secure_file_priv -Value ('"' + $secureFileDir.Replace('\', '/') + '"') -ConfigFile $MyIni
                Set-MySQLParam -Param local_infile -Value '0' -ConfigFile $MyIni
            }
            catch { Write-Fail "Database configuration update failed: $($_.Exception.Message)" }

            Write-Info "Preserved network binding, replication, SQL mode, service identity and firewall rules."
            Write-Warn "Verify the database service account can write its data/log directories."
            Write-Info "Restart MySQL from XAMPP after resolving any reported configuration errors, then check the error log."
        }
    }
    else {
        Write-Warn "my.ini not found at expected location:"
        Write-Host "       $MyIni"
    }

    if (Test-Path -LiteralPath $MysqlExe) {

        Write-Pass "mysql.exe found."

        Write-Info "Manual database account audit command:"
        Write-Host ""
        Write-Host ('       "{0}" -u root -p' -f $MysqlExe)
        Write-Host ""
    }
    else {
        Write-Warn "mysql.exe not found."
    }
}
else {
    Write-Info "MySQL/MariaDB component not found."
}

# ============================================================
# WINDOWS SERVICES
# ============================================================

Write-Host ""
Write-Host "========== WINDOWS SERVICES ==========" -ForegroundColor Cyan

if (Test-CommandAvailable "Get-CimInstance") {

    try {

        $Services = Get-CimInstance `
            -ClassName Win32_Service `
            -ErrorAction Stop |
            Where-Object {
                $_.Name -match 'apache|mysql|maria|tomcat' -or
                $_.DisplayName -match 'apache|mysql|maria|tomcat' -or
                $_.PathName -match 'xampp'
            }

        if ($Services) {

            foreach ($Service in $Services) {

                Write-Host ""
                Write-Host "Service:     $($Service.Name)"
                Write-Host "DisplayName: $($Service.DisplayName)"
                Write-Host "State:       $($Service.State)"
                Write-Host "StartMode:   $($Service.StartMode)"
                Write-Host "Path:        $($Service.PathName)"
            }
        }
        else {
            Write-Info "No XAMPP-related Windows services detected."
        }
    }
    catch {
        Write-Warn "Unable to enumerate Windows services."
    }
}
else {
    Write-Warn "Get-CimInstance is unavailable."
}

# ============================================================
# LISTENING PORTS
# ============================================================

Write-Host ""
Write-Host "========== LISTENING PORTS ==========" -ForegroundColor Cyan

$Listening = @()

if (Test-CommandAvailable "Get-NetTCPConnection") {

    try {
        $Listening = @(
            Get-NetTCPConnection `
                -State Listen `
                -ErrorAction Stop |
                Sort-Object LocalPort
        )
    }
    catch {
        Write-Warn "Unable to retrieve listening TCP connections."
    }
}
else {
    Write-Warn "Get-NetTCPConnection is unavailable."
    Write-Info "Falling back to netstat.exe."

    try {
        & "$env:SystemRoot\System32\netstat.exe" -ano |
            Select-String "LISTENING"
    }
    catch {
        Write-Warn "netstat fallback failed."
    }
}

if ($Listening.Count -gt 0) {

    foreach ($Connection in $Listening) {

        $ProcessName = "Unknown"

        try {
            $Process = Get-Process `
                -Id $Connection.OwningProcess `
                -ErrorAction Stop

            $ProcessName = $Process.ProcessName
        }
        catch {
            $ProcessName = "Unknown"
        }

        if (
            $ProcessName -match 'httpd|apache|mysql|maria|php|tomcat|java' -or
            $Connection.LocalPort -eq 80 -or
            $Connection.LocalPort -eq 443 -or
            $Connection.LocalPort -eq 3306 -or
            $Connection.LocalPort -eq 8080 -or
            $Connection.LocalPort -eq 8009 -or
            $Connection.LocalPort -eq 22
        ) {

            Write-Host (
                "{0,-22} {1,-7} PID={2,-7} {3}" -f `
                $Connection.LocalAddress,
                $Connection.LocalPort,
                $Connection.OwningProcess,
                $ProcessName
            )
        }
    }
}

# ============================================================
# NETWORK EXPOSURE / DEPENDENCY MAP
# ============================================================

Write-Host ""
Write-Host "========== NETWORK EXPOSURE / DEPENDENCIES ==========" -ForegroundColor Cyan

if ($Listening.Count -gt 0) {
    $interestingPorts = @(22, 80, 443, 3306, 8009, 8080)

    foreach ($Connection in @($Listening | Where-Object { $interestingPorts -contains $_.LocalPort })) {
        $procName = "Unknown"
        $procPath = ""

        try {
            $proc = Get-Process -Id $Connection.OwningProcess -ErrorAction Stop
            $procName = $proc.ProcessName
            try { $procPath = $proc.Path } catch { $procPath = "" }
        }
        catch {}

        $scope = "specific-interface"
        if ($Connection.LocalAddress -eq "127.0.0.1" -or $Connection.LocalAddress -eq "::1") {
            $scope = "loopback-only"
        }
        elseif ($Connection.LocalAddress -eq "0.0.0.0" -or $Connection.LocalAddress -eq "::") {
            $scope = "all-interfaces"
        }

        $message = "{0}:{1} PID={2} process={3} scope={4}" -f `
            $Connection.LocalAddress,
            $Connection.LocalPort,
            $Connection.OwningProcess,
            $procName,
            $scope

        if ($scope -eq "all-interfaces") {
            Write-Exposure $message
        }
        else {
            Write-Dependency $message
        }

        if (-not [string]::IsNullOrWhiteSpace($procPath)) {
            Write-Host ("       Path: {0}" -f $procPath)
        }
    }
}
else {
    Write-Unknown "Listening-port information was unavailable."
}

# ============================================================
# MYSQL NETWORK EXPOSURE
# ============================================================

Write-Host ""
Write-Host "========== MYSQL NETWORK EXPOSURE ==========" -ForegroundColor Cyan

if ($Listening.Count -gt 0) {

    $mysqlListeners = @(
        $Listening |
        Where-Object { $_.LocalPort -eq 3306 }
    )

    if ($mysqlListeners.Count -gt 0) {

        foreach ($Listener in $mysqlListeners) {

            if (
                $Listener.LocalAddress -eq "0.0.0.0" -or
                $Listener.LocalAddress -eq "::"
            ) {
                Write-Warn "MySQL port 3306 is listening on all interfaces."
            }
            elseif (
                $Listener.LocalAddress -eq "127.0.0.1" -or
                $Listener.LocalAddress -eq "::1"
            ) {
                Write-Pass "MySQL is bound to localhost: $($Listener.LocalAddress)"
            }
            else {
                Write-Info "MySQL listening on $($Listener.LocalAddress):3306"
            }
        }
    }
    else {
        Write-Pass "No TCP listener detected on port 3306."
    }
}
else {
    Write-Info "TCP connection information unavailable; MySQL exposure not automatically evaluated."
}

# ============================================================
# WINDOWS FIREWALL
# ============================================================

Write-Host ""
Write-Host "========== WINDOWS FIREWALL ==========" -ForegroundColor Cyan

if (Test-CommandAvailable "Get-NetFirewallProfile") {

    try {

        $profiles = Get-NetFirewallProfile -ErrorAction Stop

        foreach ($profile in $profiles) {

            if ($profile.Enabled) {
                Write-Pass "$($profile.Name) firewall enabled."
            }
            else {
                Write-Warn "$($profile.Name) firewall DISABLED."
            }
        }
    }
    catch {
        Write-Warn "Unable to query Windows Firewall profiles."
    }
}
else {
    Write-Warn "Get-NetFirewallProfile is unavailable."
}

Write-Info "Searching firewall rules related to XAMPP..."

if (Test-CommandAvailable "Get-NetFirewallRule") {

    try {

        $xamppFirewallRules = @(
            Get-NetFirewallRule `
                -ErrorAction Stop |
                Where-Object {
                    $_.DisplayName -match 'xampp|apache|mysql|maria|php'
                }
        )

        if ($xamppFirewallRules.Count -gt 0) {

            $xamppFirewallRules |
                Select-Object DisplayName, Enabled, Direction, Action |
                Format-Table -AutoSize
        }
        else {
            Write-Info "No firewall rules with obvious XAMPP-related names found."
        }
    }
    catch {
        Write-Warn "Unable to enumerate Windows Firewall rules."
    }
}
else {
    Write-Warn "Get-NetFirewallRule is unavailable."
}

# ============================================================
# HTDOCS ACL AUDIT
# ============================================================

Write-Host ""
Write-Host "========== WEB ROOT PERMISSIONS ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $Htdocs) {

    Write-Info "ACL for: $Htdocs"

    try {

        $acl = Get-Acl -LiteralPath $Htdocs -ErrorAction Stop

        foreach ($entry in $acl.Access) {

            Write-Host (
                "{0,-35} {1,-30} {2}" -f `
                $entry.IdentityReference,
                $entry.FileSystemRights,
                $entry.AccessControlType
            )

            $identity = [string]$entry.IdentityReference
            $rights   = [string]$entry.FileSystemRights
            try {
                $identitySid = $entry.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
                $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
                if ($identitySid -in @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-32-546', 'S-1-5-7') -and
                    $entry.AccessControlType -eq 'Allow' -and ($entry.FileSystemRights -band $writeMask)) {
                    Write-Warn "MANUAL: Broad group $identity has $rights on htdocs. Review CreateFiles/AppendData rights and preserve required application write locations."
                }
            }
            catch { Write-Warn 'Could not resolve an ACL identity for broad-write auditing.' }


            if (
                $identity -match 'Everyone' -and
                $rights -match 'FullControl|Modify|Write'
            ) {
                Write-Warn "Everyone may have write access to htdocs."
            }

            if (
                $identity -match 'ANONYMOUS LOGON' -and
                $rights -match 'FullControl|Modify|Write'
            ) {
                Write-Warn "ANONYMOUS LOGON may have write access to htdocs."
            }

            if (
                $identity -match 'Guests' -and
                $rights -match 'FullControl|Modify|Write'
            ) {
                Write-Warn "Guests may have write access to htdocs."
            }
        }
    }
    catch {
        Write-Warn "Unable to inspect htdocs ACL."
        Write-Warn $_.Exception.Message
    }
}
else {
    Write-Warn "htdocs directory not found."
}

# ============================================================
# SUSPICIOUS WEB FILE NAMES
# ============================================================

Write-Host ""
Write-Host "========== WEB ROOT FILE AUDIT ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $Htdocs) {

    $SuspiciousNames = @(
        "shell.php",
        "cmd.php",
        "c99.php",
        "r57.php",
        "webshell.php",
        "backdoor.php"
    )

    foreach ($Name in $SuspiciousNames) {

        $foundFiles = Get-ChildItem `
            -LiteralPath $Htdocs `
            -Recurse `
            -ErrorAction SilentlyContinue |
            Where-Object {
                -not $_.PSIsContainer -and
                $_.Name -ieq $Name
            }

        foreach ($file in $foundFiles) {

            Write-Warn "Suspicious filename:"
            Write-Host ("       {0}" -f $file.FullName)
        }
    }

    Write-Info "Recently modified executable/script files:"

    Get-ChildItem `
        -LiteralPath $Htdocs `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Where-Object {
            -not $_.PSIsContainer -and
            $_.Extension -match '\.(php|phtml|cgi|pl|py|exe|bat|cmd|ps1)$'
        } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 30 FullName, LastWriteTime |
        Format-Table -AutoSize
}

# ============================================================
# PHP CODE AUDIT
# ============================================================

function Test-StandalonePhpWebShell {
    param([string]$Content)
    # Deliberately match a whole, minimal executable file, not a substring in
    # comments, documentation, or a larger application. No PHP is executed.
    $inputPattern = '\$_(?<input>REQUEST|GET|POST)\s*\[\s*["''](?<key>[A-Za-z0-9_]+)["'']\s*\]'
    $sameInput = '\$_\k<input>\s*\[\s*["'']\k<key>["'']\s*\]'
    $pattern = '\A\s*<\?php\s+if\s*\(\s*isset\s*\(\s*' + $inputPattern +
        '\s*\)\s*\)\s*\{\s*(?:system|shell_exec|exec|passthru)\s*\(\s*' +
        $sameInput + '\s*\)\s*;\s*\}\s*(?:\?>)?\s*\z'
    return [regex]::IsMatch($Content, $pattern)
}

function Assert-NoReparseAncestor {
    param([string]$Path)
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing a junction/symlink path: $current"
            }
        }
        $parent = [IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Move-ConfirmedWebShell {
    param([string]$Path, [string]$WebRoot,
          [string]$QuarantineBase = (Join-Path $env:ProgramData 'XamppWebShellQuarantine'))
    $source = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetFullPath($WebRoot).TrimEnd('\', '/') + '\'
    $base = [IO.Path]::GetFullPath($QuarantineBase)
    if (-not $source.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Quarantine source is outside the intended web root.'
    }
    if (($base.TrimEnd('\') + '\').StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Quarantine destination must be outside the web root.'
    }
    Assert-NoReparseAncestor $source
    Assert-NoReparseAncestor $base
    $item = Get-Item -LiteralPath $source -ErrorAction Stop
    if ($item.Length -gt 8192 -or $item.Extension -notmatch '^\.(php|phtml)$') { return }
    $content = [IO.File]::ReadAllText($source)
    if (-not (Test-StandalonePhpWebShell $content)) { return }
    $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($AuditOnly) {
        Write-Warn "Would quarantine confirmed standalone web shell: $source (SHA256 $hash)"
        return
    }
    $sourceAcl = Get-Acl -LiteralPath $source -ErrorAction Stop
    $destination = Join-Path $base ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $destination -Force -ErrorAction Stop | Out-Null
    # Restrict evidence to Administrators and SYSTEM using language-independent SIDs.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $destination -AclObject $acl -ErrorAction Stop
    $evidence = Join-Path $destination 'payload.quarantined'
    $manifest = [ordered]@{
        OriginalPath = $source; QuarantinePath = $evidence; SHA256 = $hash
        LastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('o')
        OriginalAclSddl = $sourceAcl.Sddl
        Reason = 'Standalone PHP directly executes a request parameter as an OS command'
        QuarantinedAtUtc = [DateTime]::UtcNow.ToString('o')
    }
    # Create an independently secured evidence copy before removing the served file.
    [IO.File]::WriteAllBytes($evidence, [IO.File]::ReadAllBytes($source))
    Write-Utf8NoBom -Path (Join-Path $destination 'manifest.json') -Content ($manifest | ConvertTo-Json)
    Assert-NoReparseAncestor $source
    if ((Get-FileHash -LiteralPath $evidence -Algorithm SHA256).Hash -ne $hash -or
        (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $hash) {
        throw "File changed during quarantine; source retained. Evidence directory: $destination"
    }
    Remove-Item -LiteralPath $source -ErrorAction Stop
    Write-Fixed "Quarantined web shell: $source -> $evidence"
    Write-Log "QUARANTINED: $source -> $evidence SHA256=$hash"
}

Write-Host ""
Write-Host "========== PHP CODE AUDIT ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $Htdocs) {

    $Patterns = @(
        'eval\s*\(',
        'base64_decode\s*\(',
        'shell_exec\s*\(',
        'passthru\s*\(',
        'system\s*\(',
        'exec\s*\(',
        'proc_open\s*\(',
        'popen\s*\('
    )

    $phpFiles = @(
        Get-ChildItem `
            -LiteralPath $Htdocs `
            -Recurse `
            -ErrorAction SilentlyContinue |
            Where-Object {
                -not $_.PSIsContainer -and
                (
                    $_.Extension -ieq ".php" -or
                    $_.Extension -ieq ".phtml"
                )
            }
    )

    if ($phpFiles.Count -eq 0) {
        Write-Info "No PHP files found under htdocs."
    }
    else {

        foreach ($phpFile in $phpFiles) {
            try { Move-ConfirmedWebShell -Path $phpFile.FullName -WebRoot $Htdocs }
            catch { Write-Fail "Quarantine failed for $($phpFile.FullName): $($_.Exception.Message)" }
        }
        $phpFiles = @($phpFiles | Where-Object { Test-Path -LiteralPath $_.FullName })

        foreach ($Pattern in $Patterns) {

            $phpFilePaths = @($phpFiles | ForEach-Object { $_.FullName })

            if ($phpFilePaths.Count -gt 0) {
                $Results = Select-String `
                    -LiteralPath $phpFilePaths `
                    -Pattern $Pattern `
                    -ErrorAction SilentlyContinue
            }
            else {
                $Results = @()
            }

            foreach ($Result in $Results) {

                Write-Warn "Potentially dangerous PHP function:"

                Write-Host (
                    "       {0}:{1}" -f `
                    $Result.Path,
                    $Result.LineNumber
                )

                $lineText = $Result.Line.Trim()

                if ($lineText.Length -gt 200) {
                    $lineText = $lineText.Substring(0, 200) + "..."
                }

                Write-Host ("       {0}" -f $lineText)
            }
        }
    }

    Write-Warn "PHP function matches are NOT automatically malicious."
    Write-Warn "Review findings before deleting or modifying anything."
}

# ============================================================
# TOMCAT WEBAPP PERMISSIONS / FILE AUDIT
# ============================================================

Write-Host ""
Write-Host "========== TOMCAT WEBAPP SECURITY AUDIT ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $TomcatWebapps) {
    try {
        $tomcatAcl = Get-Acl -LiteralPath $TomcatWebapps -ErrorAction Stop
        foreach ($entry in $tomcatAcl.Access) {
            $identity = [string]$entry.IdentityReference
            $rights = [string]$entry.FileSystemRights

            if (
                $identity -match 'Everyone|ANONYMOUS LOGON|Guests' -and
                $rights -match 'FullControl|Modify|Write'
            ) {
                Write-Warn ("Broad write permission on Tomcat webapps: {0} -> {1}" -f $identity, $rights)
            }
        }
    }
    catch {
        Write-Warn "Unable to inspect Tomcat webapps ACL."
    }

    $suspiciousJavaNames = @(
        "shell.jsp",
        "cmd.jsp",
        "webshell.jsp",
        "backdoor.jsp"
    )

    foreach ($name in $suspiciousJavaNames) {
        $hits = @(
            Get-ChildItem -LiteralPath $TomcatWebapps -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ieq $name }
        )

        foreach ($hit in $hits) {
            Write-Warn ("Suspicious Tomcat web filename requires review: {0}" -f $hit.FullName)
        }
    }

    Write-Warn "Filename and modification-time findings are indicators only; do not delete application files without verification."
}

# ============================================================
# CONFIGURATION INVENTORY
# ============================================================

Write-Host ""
Write-Host "========== XAMPP CONFIG INVENTORY ==========" -ForegroundColor Cyan

$ConfigInventory = @(
    Get-ChildItem `
        -LiteralPath $XamppRoot `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Where-Object {
            -not $_.PSIsContainer -and
            (
                $_.Extension -ieq ".conf" -or
                $_.Extension -ieq ".ini" -or
                $_.Extension -ieq ".cnf" -or
                $_.Name -ieq ".htaccess" -or
                $_.Name -ieq "config.inc.php"
            )
        }
)

if ($ConfigInventory.Count -gt 0) {

    $ConfigInventory |
        Select-Object FullName, LastWriteTime |
        Format-Table -AutoSize
}
else {
    Write-Info "No configuration files found by inventory scan."
}

# ============================================================
# APACHE CONFIGURATION TEST
# ============================================================

Write-Host ""
Write-Host "========== APACHE CONFIG TEST ==========" -ForegroundColor Cyan

if (Test-Path -LiteralPath $HttpdExe) {

    Write-Info "Running Apache configuration syntax test..."

    try {

        & $HttpdExe -d $ApacheRoot -f $ApacheConf -t

        $ApacheTestExitCode = $LASTEXITCODE

        if ($ApacheTestExitCode -eq 0) {
            Write-Pass "Apache configuration syntax OK."
        }
        else {
            Write-Fail "Apache configuration test FAILED."
            Write-Warn "Do NOT restart Apache until the configuration is corrected."

            if (-not $AuditOnly) {
                Write-Warn "Backup location:"
                Write-Host "       $BackupRoot"
            }
        }
    }
    catch {
        Write-Fail "Unable to run Apache configuration test."
        Write-Fail $_.Exception.Message
    }
}
else {
    Write-Warn "Apache httpd.exe not found:"
    Write-Host "       $HttpdExe"
}

# ============================================================
# IMPORTANT SERVICE STATUS
# ============================================================

Write-Host ""
Write-Host "========== FINAL SERVICE CHECK ==========" -ForegroundColor Cyan

$ImportantProcesses = @(
    Get-Process -ErrorAction SilentlyContinue |
    Where-Object {
        $_.ProcessName -match 'httpd|apache|mysql|maria|tomcat|java'
    }
)

if ($ImportantProcesses.Count -gt 0) {

    foreach ($process in $ImportantProcesses) {

        Write-Host (
            "       {0,-20} PID={1}" -f `
            $process.ProcessName,
            $process.Id
        )
    }
}
else {
    Write-Warn "No Apache/MySQL process detected."
    Write-Warn "This may be normal if XAMPP services were not running before the script."
}

# ============================================================
# POST-HARDENING HEALTH CHECKS
# ============================================================

Write-Host ""
Write-Host "========== POST-HARDENING HEALTH CHECKS ==========" -ForegroundColor Cyan

function Test-LocalTcpPort {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Port
    )

    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $ok = $async.AsyncWaitHandle.WaitOne(1500, $false)

        if (-not $ok) {
            $client.Close()
            return $false
        }

        $client.EndConnect($async)
        $client.Close()
        return $true
    }
    catch {
        return $false
    }
}

$healthPorts = @(80, 443, 3306, 8009, 8080)

foreach ($port in $healthPorts) {
    $configuredOrListening = $false

    if ($Listening.Count -gt 0 -and @($Listening | Where-Object { $_.LocalPort -eq $port }).Count -gt 0) {
        $configuredOrListening = $true
    }

    if ($port -eq 8080 -or $port -eq 8009) {
        if (Test-Path -LiteralPath $TomcatServerXml) {
            $tomcatPortText = [System.IO.File]::ReadAllText($TomcatServerXml)
            if ($tomcatPortText -match ('port\s*=\s*["'']{0}["'']' -f $port)) {
                $configuredOrListening = $true
            }
        }
    }

    if ($configuredOrListening) {
        if (Test-LocalTcpPort -Port $port) {
            Write-Pass ("Local TCP health check succeeded on port {0}." -f $port)
        }
        else {
            Write-Warn ("Port {0} appears relevant/configured but did not accept a local TCP connection." -f $port)
        }
    }
}

if (Test-CommandAvailable "Invoke-WebRequest") {
    foreach ($url in @("http://127.0.0.1/", "https://127.0.0.1/")) {
        try {
            $params = @{
                Uri = $url
                Method = "Head"
                UseBasicParsing = $true
                TimeoutSec = 4
                ErrorAction = "Stop"
            }

            if ($url -like "https:*") {
                # Windows PowerShell 5.1 has no -SkipCertificateCheck.
                # Do not globally bypass certificate validation.
                Write-Info "HTTPS application check skipped to avoid changing certificate-validation policy in PowerShell 5.1."
                continue
            }

            $response = Invoke-WebRequest @params
            Write-Pass ("HTTP health check {0} -> {1}" -f $url, [int]$response.StatusCode)
        }
        catch {
            Write-Warn ("HTTP health check failed for {0}: {1}" -f $url, $_.Exception.Message)
        }
    }
}

if ($DiscoveredProxyTargets.Count -gt 0) {
    Write-Info "Discovered proxy targets should be tested end-to-end after any service restart:"
    foreach ($target in $DiscoveredProxyTargets) {
        Write-Host ("       {0}" -f $target)
    }
}

# ============================================================
# FINAL REPORT
# ============================================================

Write-Host ""
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "                     COMPLETE" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host ""

if ($AuditOnly) {
    Write-Pass "Audit completed without modifying XAMPP configuration."
}
else {
    Write-Pass "XAMPP hardening completed."

    Write-Host ""
    Write-Host "Backup:"
    Write-Host "       $BackupRoot"
}

Write-Host ""
Write-Host "Log:"
Write-Host "       $LogFile"
Write-Host ""

Write-Warn "Manual CyberPatriot checks still required:"

Write-Host @"

  [ ] Verify Apache/XAMPP is an authorized critical service
  [ ] Verify phpMyAdmin is required
  [ ] Verify MySQL/MariaDB is required
  [ ] Verify Tomcat is required if installed
  [ ] Map every required frontend/backend dependency before disabling components

  APACHE
  [ ] Review Apache aliases
  [ ] Review all VirtualHost declarations
  [ ] Review enabled Apache modules
  [ ] Review directory indexing
  [ ] Review Listen directives
  [ ] Review access controls for administrative paths
  [ ] Review SSL/TLS configuration if HTTPS is required
  [ ] Review ProxyPass / ProxyPassReverse / WebSocket proxy rules
  [ ] Preserve proxy/rewrite modules required by discovered applications

  TOMCAT
  [ ] Review server.xml connectors and their bind addresses
  [ ] Determine whether 8080 must be externally reachable or loopback-only
  [ ] Determine whether AJP/8009 is required
  [ ] Review deployed webapps and WAR files
  [ ] Review Tomcat webapps ACLs
  [ ] Review recently modified JAR/JSP/WAR/class files

  PHP
  [ ] Review allow_url_fopen
  [ ] Review file_uploads
  [ ] Review upload limits
  [ ] Review open_basedir
  [ ] Review disable_functions
  [ ] Review PHP session cookie configuration

  PHPMYADMIN
  [ ] Verify authentication method
  [ ] Verify passwordless login is disabled
  [ ] Verify phpMyAdmin is not unnecessarily exposed remotely

  MYSQL / MARIADB
  [ ] Review SELECT User,Host FROM mysql.user
  [ ] Find anonymous database users
  [ ] Find root accounts allowed from remote hosts
  [ ] Review accounts using Host='%'
  [ ] Review database privileges
  [ ] Review test databases
  [ ] Review local-infile
  [ ] Review network binding
  [ ] Determine whether TCP/3306 should be remotely accessible

  WINDOWS
  [ ] Review Windows Firewall rules
  [ ] Review XAMPP service executable paths
  [ ] Review htdocs ACLs
  [ ] Review XAMPP directory ACLs
  [ ] Review listening ports and classify loopback vs all-interface exposure
  [ ] Review recently modified web files
  [ ] Distinguish Windows-service components from standalone processes
  [ ] Verify firewall rules match required application exposure

  WEB CONTENT
  [ ] Investigate suspicious PHP filenames
  [ ] Investigate dangerous PHP function matches
  [ ] Do NOT delete a file based only on a filename/function match

  FINAL
  [ ] Verify Apache still starts
  [ ] Verify MySQL/MariaDB still starts if required
  [ ] Verify Tomcat still starts if required
  [ ] Verify the critical website loads
  [ ] Verify reverse-proxied backends and WebSockets still work
  [ ] Verify required application/database functionality

"@

Write-Pass "Finished."
