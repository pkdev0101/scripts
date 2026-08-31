<#
.SYNOPSIS
    Collects a normalized snapshot of a live Windows Server install for baseline diffing.

.DESCRIPTION
    Records file metadata, services, drivers, scheduled tasks, autorun registry
    values, accounts, listeners and alternate data streams.

    NOTE: This version does NOT enumerate file ACLs or ownership. Per-service
    security descriptors are still captured (via sc.exe sdshow, a few hundred
    cheap queries) because that is where service-hijack privesc shows up.

    v2 CHANGES
      - C:\Users, C:\inetpub and loose files at the drive root are now collected.
        Planted "prohibited files" (creditcards.txt, media, hacking tools) live
        in user profiles; the old root list could not see them at all.
      - Should-SkipDir trailing-separator bug fixed. Exclusions ending in '\'
        never matched the folder itself, only its children, so excluded folders
        had their own files collected while subfolders were skipped.
      - \Windows\Temp\ deliberately REMOVED from the exclusion list. Dropped
        payloads land there constantly.
      - HKU / per-user hives are now walked for autorun keys. The old list was
        HKLM-only, so per-user Run keys were invisible.
      - files.csv gains a Preview column: the first 200 characters of small
        text files, so a 27-byte creditcards.txt is self-evident in the report.

    Output is written to files.csv as the walk proceeds, so partial results
    survive an interrupt.

.EXAMPLE
    # Baseline, on a clean image:
    .\Collect-Snapshot.ps1 -OutDir C:\snap-clean -Label clean -Hash

.EXAMPLE
    # Suspect image:
    .\Collect-Snapshot.ps1 -OutDir C:\snap-sus -Label suspect -Hash

.EXAMPLE
    # Fastest possible pass - metadata only:
    .\Collect-Snapshot.ps1 -OutDir C:\snap-sus -Label suspect -ProgressMs 3000

.NOTES
    Run elevated. Run the binaries from read-only media where possible.
#>

[CmdletBinding()]
param(
    [string]   $OutDir       = "C:\snapshot-$env:COMPUTERNAME",
    [string]   $Label        = $env:COMPUTERNAME,
    [string[]] $Roots        = @(),
    [string[]] $ExcludeRoots = @(),     # subtrees to skip (used for parallel sharding)
    [switch]   $Hash,                   # SHA256 of executables
    [switch]   $Signature,              # Authenticode signature check (implied by -Hash)
    [switch]   $SkipAds,                # skip the alternate data stream check
    [switch]   $SkipUsers,              # v2: do not walk C:\Users (faster, but blind to planted files)
    [switch]   $NoPreview,              # v2: do not capture text previews of small files
    [switch]   $SkipSystem,             # filesystem only
    [switch]   $SystemOnly,             # services/tasks/registry/accounts only
    [int]      $ProgressMs   = 500,     # progress refresh interval in ms
    [int]      $RecentDays   = 365      # only collect files created or modified within this many days; 0 = all
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'Continue'
$sw = [Diagnostics.Stopwatch]::StartNew()
$recentCutoffUtc = if ($RecentDays -gt 0) { (Get-Date).ToUniversalTime().AddDays(-[Math]::Abs($RecentDays)) } else { $null }

# Signature check is included whenever hashing is on - both read the file
# once and the data is needed together on the compare side.
if ($Hash) { $Signature = $true }

# ---------------------------------------------------------------------------
# Output structure - created first so you can see it working immediately
# ---------------------------------------------------------------------------
try {
    $null = New-Item -ItemType Directory -Force -Path $OutDir -ErrorAction Stop
    $sysDir = Join-Path $OutDir 'system'
    $null = New-Item -ItemType Directory -Force -Path $sysDir -ErrorAction Stop
} catch {
    Write-Host "FATAL: cannot create '$OutDir': $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$errLog = Join-Path $OutDir 'errors.log'
"=== $(Get-Date -Format o) ===" | Out-File $errLog -Encoding UTF8

function Log    ($m, $c='Gray') { Write-Host ("[{0,7:n1}s] {1}" -f $sw.Elapsed.TotalSeconds, $m) -ForegroundColor $c }
function Banner ($m) { Write-Host ""; Write-Host ("[{0,7:n1}s] === {1} ===" -f $sw.Elapsed.TotalSeconds, $m) -ForegroundColor Cyan }
function LogErr ($where, $e) { "[{0,7:n1}s] {1} :: {2}" -f $sw.Elapsed.TotalSeconds, $where, $e | Out-File $errLog -Append -Encoding UTF8 }

# ---------------------------------------------------------------------------
# Progress (throttled - stopwatch property read, never Get-Date)
# ---------------------------------------------------------------------------
$script:lastBar  = 0
$script:lastLine = 0

function Short-Path([string]$p, [int]$max = 78) {
    if ([string]::IsNullOrEmpty($p)) { return '' }
    if ($p.Length -le $max) { return $p }
    return $p.Substring(0, 9) + '...' + $p.Substring($p.Length - ($max - 12))
}

function Show-Activity {
    param([string]$Activity, [string]$Status, [string]$Current, [int]$Percent = -1, [switch]$Force)
    $ms = $sw.ElapsedMilliseconds
    if ($Force -or ($ms - $script:lastBar) -ge $ProgressMs) {
        $script:lastBar = $ms
        $p = @{ Activity = $Activity; Status = $Status }
        if ($Current) { $p.CurrentOperation = Short-Path $Current 100 }
        if ($Percent -ge 0) { $p.PercentComplete = [Math]::Min(100, $Percent) }
        Write-Progress @p
    }
    if ($Force -or ($ms - $script:lastLine) -ge ($ProgressMs * 10)) {
        $script:lastLine = $ms
        Write-Host ("[{0,7:n1}s]   {1}  |  {2}" -f ($ms/1000), $Status, (Short-Path $Current)) -ForegroundColor DarkGray
    }
}
function End-Activity([string]$a) { Write-Progress -Activity $a -Completed }

Log "Output: $OutDir"
Log "PowerShell $($PSVersionTable.PSVersion) | 64-bit: $([Environment]::Is64BitProcess)"
if ($recentCutoffUtc) { Log "File collection cutoff: created or modified since $($recentCutoffUtc.ToString('o')) UTC" }
$elev = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
         [Security.Principal.WindowsBuiltInRole]::Administrator)
Log "Elevated: $elev" $(if ($elev) { 'Green' } else { 'Yellow' })

# ---------------------------------------------------------------------------
# Roots
# ---------------------------------------------------------------------------
if (-not $Roots -or $Roots.Count -eq 0) {
    $Roots = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)

    # v2: user profiles are where planted prohibited files almost always live.
    # Profile churn is handled by the $ExcludeDir additions below, not by
    # skipping the tree wholesale.
    if (-not $SkipUsers) {
        $usersRoot = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $usersRoot) { $Roots += $usersRoot }
    }

    # v2: other common drop locations outside the four original roots
    foreach ($extra in @('inetpub','Temp','PerfLogs','Intel','Scripts','Tools','Share','Shares')) {
        $p = Join-Path $env:SystemDrive $extra
        if (Test-Path -LiteralPath $p) { $Roots += $p }
    }
}
$Roots = @($Roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
if (-not $SystemOnly -and $Roots.Count -eq 0) { Log "FATAL: no valid roots" 'Red'; exit 1 }

# ---------------------------------------------------------------------------
# Normalization - hostname and paths only. No SIDs, since no ACLs are read.
# ---------------------------------------------------------------------------
$ThisHost = $env:COMPUTERNAME
$SysDrive = $env:SystemDrive
$WinDir   = $env:SystemRoot
$PF       = $env:ProgramFiles
$PF86     = ${env:ProgramFiles(x86)}
$PD       = $env:ProgramData

function Normalize-Text([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return '' }
    # Plain string replace, not regex - avoids pathological backtracking on long values
    return $s.Replace("$ThisHost\", 'MACHINE\')
}
function Normalize-Path([string]$p) {
    if ([string]::IsNullOrEmpty($p)) { return '' }
    if ($PF86 -and $p.StartsWith($PF86, 'OrdinalIgnoreCase')) { return '%PF86%'   + $p.Substring($PF86.Length)   }
    if ($PF   -and $p.StartsWith($PF,   'OrdinalIgnoreCase')) { return '%PF%'     + $p.Substring($PF.Length)     }
    if ($PD   -and $p.StartsWith($PD,   'OrdinalIgnoreCase')) { return '%PD%'     + $p.Substring($PD.Length)     }
    if ($p.StartsWith($WinDir,          'OrdinalIgnoreCase')) { return '%WINDIR%' + $p.Substring($WinDir.Length) }
    if ($p.StartsWith($SysDrive,        'OrdinalIgnoreCase')) { return '%SYSDRV%' + $p.Substring($SysDrive.Length) }
    return $p
}

# ---------------------------------------------------------------------------
# Exclusions - churn that differs between any two boots
# ---------------------------------------------------------------------------
$ExcludeDir = @(
    # v2: \Windows\Temp\ intentionally NOT excluded - dropped payloads land there.
    '\Windows\Logs\','\Windows\Prefetch\','\Windows\Debug\',
    '\Windows\SoftwareDistribution\','\Windows\Panther\','\Windows\Installer\',
    '\Windows\ServiceProfiles\','\Windows\Servicing\','\Windows\CbsTemp\',
    '\Windows\System32\winevt\','\Windows\System32\config\','\Windows\System32\LogFiles\',
    '\Windows\System32\sru\','\Windows\System32\wbem\Repository\','\Windows\System32\spool\',
    '\Windows\System32\Tasks\','\Windows\WinSxS\Temp\','\Windows\WinSxS\ManifestCache\',
    '\Windows\assembly\temp\','\ProgramData\Microsoft\Windows Defender\',
    '\ProgramData\Microsoft\Windows\WER\','\ProgramData\Microsoft\Search\',
    '\ProgramData\Microsoft\Diagnosis\','\ProgramData\USOShared\','\ProgramData\USOPrivate\',
    '\ProgramData\Package Cache\','\ProgramData\Microsoft\Crypto\','\ProgramData\Microsoft\Network\',
    # v2: per-profile churn. Deliberately does NOT exclude \AppData\Local\Temp\
    # or \AppData\Roaming\ - both are prime persistence and payload locations.
    '\AppData\Local\Microsoft\Windows\INetCache\',
    '\AppData\Local\Microsoft\Windows\WebCache\',
    '\AppData\Local\Microsoft\Windows\Explorer\',
    '\AppData\Local\Microsoft\Windows\History\',
    '\AppData\Local\Microsoft\Edge\User Data\',
    '\AppData\Local\Google\Chrome\User Data\',
    '\AppData\Local\Packages\','\AppData\Local\CrashDumps\',
    '\AppData\Local\ConnectedDevicesPlatform\','\AppData\Local\PlaceholderTileLogoFolder\'
)
$ExcludeExt = @('.log','.etl','.evtx','.tmp','.dmp','.bak','.old','.pf','.blf','.regtrans-ms','.jrs','.chk')
$ExeExt     = @('.exe','.dll','.sys','.scr','.ocx','.cpl','.drv','.msi','.msc','.com',
                '.ps1','.psm1','.bat','.cmd','.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.jar','.py')

# v2: small text-ish files get their first 200 chars captured into files.csv.
# A 27-byte file called creditcards.txt that shows its own contents in the
# report needs no follow-up investigation - you read the line and act.
$PreviewExt      = @('.txt','.csv','.ini','.cfg','.conf','.log','.md','.json','.xml','.bat','.cmd','.ps1','.vbs','.js','.sh','.reg','.htm','.html','.sql','.yml','.yaml')
$PreviewMaxBytes = 4096
$PreviewChars    = 200

function Should-SkipDir([string]$full) {
    # v2 FIX: every $ExcludeDir pattern ends in '\', but DirectoryInfo.FullName
    # does not. IndexOf('\Windows\Temp\') against 'C:\Windows\Temp' returned -1,
    # so the folder itself was walked and only its SUBfolders were skipped.
    # Every exclusion was silently half-working. Probe with a trailing separator.
    $probe = if ($full.EndsWith('\')) { $full } else { $full + '\' }
    foreach ($e in $ExcludeDir)   { if ($probe.IndexOf($e, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    foreach ($x in $ExcludeRoots) { if ($full.StartsWith($x, [StringComparison]::OrdinalIgnoreCase))    { return $true } }
    return $false
}

# v2: capture the leading bytes of a small text file for the report.
function Get-FilePreview([IO.FileInfo]$file) {
    if ($NoPreview) { return '' }
    if ($file.Length -eq 0 -or $file.Length -gt $PreviewMaxBytes) { return '' }
    if ($PreviewExt -notcontains $file.Extension.ToLowerInvariant()) { return '' }
    try {
        $fs = New-Object IO.FileStream($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                  ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            $buf = New-Object byte[] ([Math]::Min($file.Length, $PreviewMaxBytes))
            $read = $fs.Read($buf, 0, $buf.Length)
            $txt = [Text.Encoding]::UTF8.GetString($buf, 0, $read)
        } finally { $fs.Dispose() }
        # collapse whitespace, drop control chars, truncate
        $txt = ($txt -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '') -replace '\s+', ' '
        $txt = $txt.Trim()
        if ($txt.Length -gt $PreviewChars) { $txt = $txt.Substring(0, $PreviewChars) + '...' }
        return $txt
    } catch { return '' }
}

function Test-RecentFileInfo([IO.FileInfo]$file) {
    if (-not $recentCutoffUtc) { return $true }
    if ($file.CreationTimeUtc -ge $recentCutoffUtc) { return $true }
    if ($file.LastWriteTimeUtc -ge $recentCutoffUtc) { return $true }
    return $false
}

# ---------------------------------------------------------------------------
# PHASE 1: filesystem walk (streams to disk)
# ---------------------------------------------------------------------------
$filesCsv = Join-Path $OutDir 'files.csv'
$writer = New-Object System.IO.StreamWriter($filesCsv, $false, [Text.Encoding]::UTF8)
$writer.WriteLine('"Path","Type","Size","Created","Written","Attr","Sha256","Signed","Preview"')

function CsvLine([object[]]$f) { ($f | ForEach-Object { '"' + (([string]$_) -replace '"','""') + '"' }) -join ',' }

$entryCount = 0; $dirCount = 0; $hashCount = 0; $sigCount = 0
$ads = New-Object System.Collections.Generic.List[object]
$sha256 = if ($Hash) { [Security.Cryptography.SHA256]::Create() } else { $null }

# Script extensions - these are never signed by Authenticode so skip sig check
$ScriptExt = @('.ps1','.psm1','.bat','.cmd','.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.py')

if (-not $SystemOnly) {
    Banner 'Phase 1/2: Filesystem inventory'
    Log "Roots: $($Roots -join ' | ')"
    if ($ExcludeRoots) { Log "Excluding: $($ExcludeRoots -join ' | ')" }

    # v2: loose files sitting directly at the drive root (C:\payload.exe,
    # C:\passwords.txt) belong to no root above. Enumerate that one level
    # explicitly without recursing into Windows/Users/etc a second time.
    try {
        $rootDi = New-Object System.IO.DirectoryInfo ($env:SystemDrive + '\')
        foreach ($f in $rootDi.EnumerateFiles()) {
            $ext = $f.Extension.ToLowerInvariant()
            if ($ExcludeExt -contains $ext) { continue }
            if (-not (Test-RecentFileInfo $f)) { continue }
            $writer.WriteLine((CsvLine @(
                (Normalize-Path $f.FullName), 'F', $f.Length,
                $f.CreationTimeUtc.ToString('o'), $f.LastWriteTimeUtc.ToString('o'),
                $f.Attributes.ToString(), '', '', (Get-FilePreview $f)
            )))
            $entryCount++
        }
    } catch { LogErr 'driveroot' $_.Exception.Message }

    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    foreach ($r in $Roots) { $stack.Push($r) }

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $dirCount++

        if (($dirCount -band 15) -eq 0) {
            Show-Activity -Activity 'Phase 1/2: Filesystem inventory' `
                -Status ("{0:n0} folders | {1:n0} entries | {2:n0} hashed | {3:n0} signed | {4:n0} queued" -f $dirCount, $entryCount, $hashCount, $sigCount, $stack.Count) `
                -Current $dir
            $writer.Flush()
        }

        try { $di = New-Object System.IO.DirectoryInfo $dir } catch { LogErr "dirinfo:$dir" $_.Exception.Message; continue }

        # --- subdirectories ---
        try {
            foreach ($sub in $di.EnumerateDirectories()) {
                $isReparse = ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
                if (-not $isReparse -and -not (Should-SkipDir $sub.FullName)) { $stack.Push($sub.FullName) }
                $writer.WriteLine((CsvLine @(
                    (Normalize-Path $sub.FullName), 'D', 0,
                    $sub.CreationTimeUtc.ToString('o'), $sub.LastWriteTimeUtc.ToString('o'),
                    $sub.Attributes.ToString(), '', '', ''
                )))
                $entryCount++
            }
        } catch { LogErr "enumdirs:$dir" $_.Exception.Message }

        # --- files ---
        try {
            foreach ($f in $di.EnumerateFiles()) {
                $ext = $f.Extension.ToLowerInvariant()
                if ($ExcludeExt -contains $ext) { continue }
                if (-not (Test-RecentFileInfo $f)) { continue }
                $np = Normalize-Path $f.FullName
                $sha  = ''
                $signed = ''
                $isExe    = $ExeExt    -contains $ext
                $isScript = $ScriptExt -contains $ext

                if ($Hash -and $isExe -and $f.Length -lt 250MB) {
                    try {
                        $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                                  ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete), 65536, [IO.FileOptions]::SequentialScan)
                        try   { $sha = [BitConverter]::ToString($sha256.ComputeHash($fs)).Replace('-',''); $hashCount++ }
                        finally { $fs.Dispose() }
                    } catch { $sha = '<locked>' }
                }

                # Signature check - skip scripts (Authenticode not meaningful for them)
                # Status values: Valid | NotSigned | HashMismatch | NotTrusted |
                #                UnknownError (revocation unreachable) | <skipped>
                if ($Signature -and $isExe -and -not $isScript -and $f.Length -lt 250MB) {
                    try {
                        $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
                        $signed = $sig.Status.ToString()
                        if ($sig.Status -eq 'Valid') { $sigCount++ }
                    } catch { $signed = '<error>' }
                } elseif ($isScript) {
                    $signed = '<script>'
                }

                if (-not $SkipAds -and $isExe) {
                    try {
                        Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop |
                            Where-Object { $_.Stream -ne ':$DATA' } |
                            ForEach-Object { $ads.Add([pscustomobject]@{ Path=$np; Stream=$_.Stream; Length=$_.Length }) }
                    } catch {}
                }

                $preview = Get-FilePreview $f

                $writer.WriteLine((CsvLine @(
                    $np, 'F', $f.Length,
                    $f.CreationTimeUtc.ToString('o'), $f.LastWriteTimeUtc.ToString('o'),
                    $f.Attributes.ToString(), $sha, $signed, $preview
                )))
                $entryCount++
            }
        } catch { LogErr "enumfiles:$dir" $_.Exception.Message }
    }
    End-Activity 'Phase 1/2: Filesystem inventory'
}

$writer.Flush(); $writer.Close(); $writer.Dispose()
if ($sha256) { $sha256.Dispose() }

if (-not $SystemOnly) {
    $sz = (Get-Item $filesCsv).Length / 1MB
    Log ("Inventory complete: {0:n0} entries | {1:n0} folders | {2:n0} hashed | {3:n0} signed | files.csv {4:n1} MB" -f $entryCount, $dirCount, $hashCount, $sigCount, $sz) 'Green'
}
$ads | Export-Csv (Join-Path $sysDir 'ads.csv') -NoTypeInformation -Encoding UTF8
if (-not $SystemOnly) { Log "  alternate data streams found: $($ads.Count)" }

# ---------------------------------------------------------------------------
# PHASE 2: system state - each step isolated so one failure won't kill the run
# ---------------------------------------------------------------------------
$steps = @('services','service DLLs','drivers','scheduled tasks','autorun registry',
           'WMI persistence','startup folders','accounts','groups','listeners','shares','firewall','hosts')
$stepIdx = 0
function Step([string]$name) {
    $script:stepIdx++
    Show-Activity -Activity 'Phase 2/2: System state' `
                  -Status ("step {0} of {1}" -f $script:stepIdx, $steps.Count) `
                  -Current $name -Percent ([int](100 * $script:stepIdx / $steps.Count)) -Force
    Log "  -> $name"
}
function Try-Step([string]$name, [scriptblock]$body) {
    Step $name
    try { & $body } catch { Log "     FAILED: $($_.Exception.Message)" 'Red'; LogErr $name $_.Exception.ToString() }
}

if (-not $SkipSystem) {
Banner 'Phase 2/2: System state'

Try-Step 'services' {
    Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
        $sd = ''
        try { $sd = ((& "$env:SystemRoot\System32\sc.exe" sdshow $_.Name 2>$null) | Where-Object { $_ -match '^[DOGS]:' }) -join '' } catch {}
        [pscustomobject]@{
            Name=$_.Name; DisplayName=$_.DisplayName
            PathName=(Normalize-Text (Normalize-Path $_.PathName))
            StartMode=$_.StartMode; State=$_.State
            StartName=(Normalize-Text $_.StartName)
            ServiceType=$_.ServiceType; Description=$_.Description
            Sddl=$sd
        }
    } | Sort-Object Name | Export-Csv (Join-Path $sysDir 'services.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'service DLLs' {
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop | ForEach-Object {
        $p = Get-ItemProperty "$($_.PSPath)\Parameters" -ErrorAction SilentlyContinue
        if ($p -and $p.ServiceDll) {
            [pscustomobject]@{ Service=$_.PSChildName
                               ServiceDll=(Normalize-Path ([Environment]::ExpandEnvironmentVariables([string]$p.ServiceDll))) }
        }
    } | Sort-Object Service | Export-Csv (Join-Path $sysDir 'servicedlls.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'drivers' {
    Get-CimInstance Win32_SystemDriver -ErrorAction Stop |
        Select-Object Name, State, StartMode, @{n='PathName';e={ Normalize-Path $_.PathName }} |
        Sort-Object Name | Export-Csv (Join-Path $sysDir 'drivers.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'scheduled tasks' {
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $acts = ($_.Actions | ForEach-Object {
            if ($_.Execute) { "$($_.Execute) $($_.Arguments)" } elseif ($_.ClassId) { "COM:$($_.ClassId)" } else { "$_" } }) -join ' ;; '
        [pscustomobject]@{
            Path=($_.TaskPath + $_.TaskName); State=$_.State
            UserId=(Normalize-Text $_.Principal.UserId); RunLevel=$_.Principal.RunLevel
            Actions=(Normalize-Text (Normalize-Path $acts))
            Triggers=(($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ',')
            Author=(Normalize-Text $_.Author)
        }
    } | Sort-Object Path | Export-Csv (Join-Path $sysDir 'tasks.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'autorun registry' {
    $autoKeys = @(
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
     'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
     'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
     'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
     'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
     'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
     'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32'
     'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
     'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad'
     'HKLM:\SOFTWARE\Classes\exefile\shell\open\command'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
     'HKLM:\SOFTWARE\Microsoft\Command Processor'
     'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components'
     'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers'
    )
    # v2: the list above is HKLM-only, so per-user Run keys - a classic and
    # heavily used persistence spot - were completely invisible. Mount HKU and
    # add the per-user equivalents for every loaded profile hive.
    $userSubKeys = @(
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        'SOFTWARE\Microsoft\Command Processor'
        'SOFTWARE\Classes\exefile\shell\open\command'
        'Environment'
    )
    if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) {
        $null = New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue
    }
    foreach ($sid in (Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue |
                      Where-Object { $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notmatch '_Classes$' })) {
        foreach ($sub in $userSubKeys) { $autoKeys += "HKU:\$($sid.PSChildName)\$sub" }
    }

    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($k in $autoKeys) {
        if (Test-Path $k) {
            $keys.Add($k)
            Get-ChildItem $k -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $keys.Add([string]$_.PSPath) }
        }
    }
    $keys | Select-Object -Unique | ForEach-Object {
        $kp = $_
        $props = Get-ItemProperty -LiteralPath $kp -ErrorAction SilentlyContinue
        if ($props) {
            $props.PSObject.Properties |
                Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } |
                ForEach-Object {
                    [pscustomobject]@{
                        Key=($kp -replace '^Microsoft\.PowerShell\.Core\\Registry::','')
                        Name=$_.Name
                        Value=(Normalize-Text (Normalize-Path ([string]$_.Value)))
                    }
                }
        }
    } | Sort-Object Key,Name | Export-Csv (Join-Path $sysDir 'autoruns.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'WMI persistence' {
    Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue |
        Select-Object Name, @{n='Detail';e={ Normalize-Text ($_ | Out-String) }} |
        Export-Csv (Join-Path $sysDir 'wmi_consumers.csv') -NoTypeInformation -Encoding UTF8
    Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
        Select-Object @{n='Binding';e={ Normalize-Text ($_ | Out-String) }} |
        Export-Csv (Join-Path $sysDir 'wmi_bindings.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'startup folders' {
    # v2: shell:startup for all users and each profile. Cheap, and a very
    # common persistence spot that the registry keys above do not cover.
    $startupDirs = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    $usersBase = Join-Path $env:SystemDrive 'Users'
    if (Test-Path -LiteralPath $usersBase) {
        Get-ChildItem $usersBase -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $startupDirs += (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        }
    }
    $startupDirs | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object {
        $d = $_
        Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ Folder=(Normalize-Path $d); Item=$_.Name; Size=$_.Length
                               Written=$_.LastWriteTimeUtc.ToString('o') }
        }
    } | Sort-Object Folder,Item | Export-Csv (Join-Path $sysDir 'startupfolders.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'accounts' {
    Get-LocalUser -ErrorAction Stop |
        Select-Object Name, Enabled, PasswordRequired, PasswordExpires, PasswordLastSet, LastLogon, Description |
        Sort-Object Name | Export-Csv (Join-Path $sysDir 'localusers.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'groups' {
    Get-LocalGroup -ErrorAction Stop | ForEach-Object {
        $g = $_.Name
        Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ Group=$g; Member=(Normalize-Text $_.Name) }
        }
    } | Sort-Object Group,Member | Export-Csv (Join-Path $sysDir 'groupmembers.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'listeners' {
    Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort
                           Process=$p.ProcessName; Path=(Normalize-Path $p.Path) }
    } | Sort-Object LocalPort | Export-Csv (Join-Path $sysDir 'listeners.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'shares' {
    Get-SmbShare -ErrorAction Stop | Select-Object Name, Path, Description |
        Export-Csv (Join-Path $sysDir 'shares.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'firewall' {
    Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Enabled -eq 'True' } |
        Select-Object Name, DisplayName, Direction, Action, Profile |
        Sort-Object Name | Export-Csv (Join-Path $sysDir 'firewall.csv') -NoTypeInformation -Encoding UTF8
}

Try-Step 'hosts' {
    Copy-Item "$env:SystemRoot\System32\drivers\etc\hosts" (Join-Path $sysDir 'hosts.txt') -ErrorAction Stop
}

End-Activity 'Phase 2/2: System state'
}   # end -not $SkipSystem

# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $edition  = if ($cv.EditionID) { $cv.EditionID } else { 'Unknown' }
    # "Server" = Desktop Experience, "Server Core" = Core. Diffing across these
    # two produces tens of thousands of meaningless results, so it is in the key.
    $instType = if ($cv.InstallationType) { $cv.InstallationType } else { 'Unknown' }
    # UBR is deliberately NOT in the key, so a baseline still matches a patched image.
    $baselineKey = '{0}-{1}-{2}-{3}' -f $edition, ($instType -replace '\s',''), $os.BuildNumber, $env:PROCESSOR_ARCHITECTURE

    [pscustomobject]@{
        Label=$Label; Computer=$ThisHost; Collected=(Get-Date).ToString('o')
        OS=$os.Caption; ProductName=$cv.ProductName
        EditionID=$edition; InstallType=$instType; Arch=$env:PROCESSOR_ARCHITECTURE
        Build=$os.BuildNumber; UBR=$cv.UBR; BaselineKey=$baselineKey
        InstallDate=$os.InstallDate; Roots=($Roots -join ';')
        RecentDays=$RecentDays; RecentCutoffUtc=$(if($recentCutoffUtc){$recentCutoffUtc.ToString('o')}else{'ALL'})
        Hashed=[bool]$Hash; Signed=[bool]$Signature; Entries=$entryCount
    } | Export-Csv (Join-Path $OutDir 'manifest.csv') -NoTypeInformation -Encoding UTF8
    Log "BaselineKey: $baselineKey (UBR $($cv.UBR))" 'Green'
} catch { Log "manifest FAILED: $($_.Exception.Message)" 'Red'; LogErr 'manifest' $_.Exception.ToString() }

# ---------------------------------------------------------------------------
$errCount = [Math]::Max(0, (Get-Content $errLog | Measure-Object -Line).Lines - 1)
Log ""
Log "=========================================================" 'Cyan'
Log ("COMPLETE in {0:n0}s | {1:n0} entries | {2:n0} folders | {3} logged errors" -f $sw.Elapsed.TotalSeconds, $entryCount, $dirCount, $errCount) 'Green'
Log "Output: $OutDir" 'Green'
Log "=========================================================" 'Cyan'
Get-ChildItem $OutDir -Recurse -File |
    Select-Object @{n='File';e={ $_.FullName.Replace($OutDir,'') }},
                  @{n='KB';e={ [math]::Round($_.Length/1KB,1) }} | Format-Table -AutoSize