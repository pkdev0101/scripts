#requires -Version 5.1
#requires -RunAsAdministrator
<#
XAMPP phpMyAdmin hardening. Run with -AuditOnly to preview.
Reports database password setup as a manual follow-up; does not check or change passwords.
Does not modify my.ini, database accounts, TLS, firewall rules or service ACLs.
Backs up both edited files and restores them if validation fails.

Changes applied:
  - Switches phpMyAdmin to cookie authentication.
  - Sets AllowNoPassword false so phpMyAdmin rejects empty-password logins.
  - Disables arbitrary server selection.
  - Clears effective auto-login user/password values from the managed runtime config.
  - Generates or preserves a managed 32-character blowfish_secret.
  - Limits phpMyAdmin access to the local machine with Apache Require local.
  - Disables directory indexing and .htaccess overrides for phpMyAdmin.
  - Denies access to the phpMyAdmin setup directory.

Safety behavior:
  - Supports -AuditOnly.
  - Validates PHP syntax before applying config.inc.php.
  - Validates Apache syntax before and after applying httpd-xampp.conf.
  - Restores the original files if validation fails.
  - Does not restart Apache automatically.
  - Does not check or change MariaDB account passwords.

References:
https://docs.phpmyadmin.net/en/release_5_2_0/config.html
https://www.apachefriends.org/faq_windows
#>
[CmdletBinding()]
param(
    [string]$XamppRoot = 'C:\xampp',
    [switch]$AuditOnly
)
$ErrorActionPreference = 'Stop'
$XamppRoot = (Resolve-Path -LiteralPath $XamppRoot).Path
$pmaRoot = Join-Path $XamppRoot 'phpMyAdmin'
$config = Join-Path $pmaRoot 'config.inc.php'
$apacheConfig = Join-Path $XamppRoot 'apache\conf\extra\httpd-xampp.conf'
$apacheRoot = Join-Path $XamppRoot 'apache'
$httpd = Join-Path $apacheRoot 'bin\httpd.exe'
$php = Join-Path $XamppRoot 'php\php.exe'
foreach ($path in @($config, $apacheConfig, $httpd, $php)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required file missing: $path" }
}
$originalPhp = [IO.File]::ReadAllText($config)
$originalApache = [IO.File]::ReadAllText($apacheConfig)
$phpMarker = '(?ms)^// BEGIN XAMPP PHPMYADMIN HARDENING\r?\n.*?^// END XAMPP PHPMYADMIN HARDENING\r?\n?'
$apacheMarker = '(?ms)^# BEGIN XAMPP PHPMYADMIN HARDENING\r?\n.*?^# END XAMPP PHPMYADMIN HARDENING\r?\n?'
$phpBase = [regex]::Replace($originalPhp, $phpMarker, '').TrimEnd()
# Support standard XAMPP config files only. Avoid inserting PHP into HTML.
$phpBase = [regex]::Replace($phpBase, '\?>\s*$', '').TrimEnd()
if ($phpBase -notmatch '^\s*<\?php\b' -or
    ([regex]::Matches($phpBase, '<\?')).Count -ne 1 -or $phpBase.Contains('?>')) {
    throw 'Custom PHP tag layout detected. No files changed; adapt this configuration manually.'
}
$apacheBase = [regex]::Replace($originalApache, $apacheMarker, '').TrimEnd()
$directory = $pmaRoot.Replace('\', '/')
if ($directory -match '["\r\n$]') { throw 'Unsupported character in XAMPP path.' }

Write-Host 'Planned: cookie login; reject empty passwords; disallow arbitrary servers.'
Write-Host 'Planned: local-only phpMyAdmin access; deny setup directory; disable .htaccess overrides and indexing.'
Write-Warning 'NEEDS MANUAL REVIEW: Verify a database login account has a nonempty password before using cookie authentication. Password status is not checked by this script.'
if ($AuditOnly) {
    Write-Host 'Audit only: no files changed. Configuration syntax checks will run when applying.'
    return
}

# Retain our secret on subsequent runs; generate 32 random printable bytes initially.
$secretMatch = [regex]::Match($originalPhp, "(?m)^// Managed cookie secret: ([a-f0-9]{32})\r?$")
if ($secretMatch.Success) { $secret = $secretMatch.Groups[1].Value }
else {
    $bytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $secret = -join ($bytes | ForEach-Object { $_.ToString('x2') })
}
$phpBlock = @'
// BEGIN XAMPP PHPMYADMIN HARDENING
// Managed cookie secret: __SECRET__
$cfg['blowfish_secret'] = '__SECRET__';
$cfg['AllowArbitraryServer'] = false;
if (isset($cfg['Servers']) && is_array($cfg['Servers'])) {
    foreach ($cfg['Servers'] as &$xamppHardenedServer) {
        if (!is_array($xamppHardenedServer)) { continue; }
        $xamppHardenedServer['auth_type'] = 'cookie';
        $xamppHardenedServer['AllowNoPassword'] = false;
        // Remove automatic-login credentials from the effective configuration.
        $xamppHardenedServer['user'] = '';
        $xamppHardenedServer['password'] = '';
    }
    unset($xamppHardenedServer);
}
// END XAMPP PHPMYADMIN HARDENING
'@
$phpBlock = $phpBlock.Replace('__SECRET__', $secret)
$apacheBlock = @"
# BEGIN XAMPP PHPMYADMIN HARDENING
<Directory "$directory">
    AllowOverride None
    Options -Indexes
    AuthMerging Off
    Require local
</Directory>
<Directory "$directory/setup">
    AllowOverride None
    AuthMerging Off
    Require all denied
</Directory>
# END XAMPP PHPMYADMIN HARDENING
"@
$newPhp = $phpBase + "`r`n`r`n" + $phpBlock + "`r`n"
$newApache = $apacheBase + "`r`n`r`n" + $apacheBlock + "`r`n"

# Validate the existing Apache configuration before touching files.
& $httpd -d $apacheRoot -f (Join-Path $apacheRoot 'conf\httpd.conf') -t
if ($LASTEXITCODE -ne 0) { throw 'Existing Apache configuration is invalid. No files changed.' }
$backup = Join-Path $XamppRoot ('phpmyadmin-backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $backup | Out-Null
Copy-Item -LiteralPath $config -Destination (Join-Path $backup 'config.inc.php')
Copy-Item -LiteralPath $apacheConfig -Destination (Join-Path $backup 'httpd-xampp.conf')
Write-Host "Backup: $backup"
$encoding = New-Object Text.UTF8Encoding($false)
try {
    # Stage/lint outside the served phpMyAdmin directory before installing PHP.
    $candidate = Join-Path $backup 'candidate.php'
    [IO.File]::WriteAllText($candidate, $newPhp, $encoding)
    & $php -l $candidate
    if ($LASTEXITCODE -ne 0) { throw 'Updated PHP configuration failed syntax validation.' }
    [IO.File]::WriteAllText($config, $newPhp, $encoding)
    [IO.File]::WriteAllText($apacheConfig, $newApache, $encoding)
    & $httpd -d $apacheRoot -f (Join-Path $apacheRoot 'conf\httpd.conf') -t
    if ($LASTEXITCODE -ne 0) { throw 'Updated Apache configuration failed syntax validation.' }
}
catch {
    Copy-Item -LiteralPath (Join-Path $backup 'config.inc.php') -Destination $config -Force
    Copy-Item -LiteralPath (Join-Path $backup 'httpd-xampp.conf') -Destination $apacheConfig -Force
    throw "Configuration files restored. $($_.Exception.Message)"
}
Write-Host 'Applied and syntax checked. Restart Apache from XAMPP, then open http://localhost/phpmyadmin/.'
Write-Host 'Verify password login locally and denied access from another machine. Local reverse proxies require a separate access review.'
Write-Host 'Existing credential literals may remain in the original config and backup; cookie authentication ignores the server login credentials.'
Write-Host 'No services were restarted. MariaDB must already be running for database login.'

Write-Warning 'NEEDS FIX IF PASSWORD IS BLANK: Configure a nonempty database account password manually. phpMyAdmin rejects blank-password logins; this script does not check or change database passwords.'
