<#
.SYNOPSIS
    One-command triage: collect a snapshot, auto-match a stored baseline, diff, report.

.DESCRIPTION
    NOTE: This version performs no ACL or ownership analysis. Findings are based
    on file additions/removals/modifications, persistence mechanisms, and
    baseline-independent heuristics.

    v2 CHANGES
      SCORING
        - ServiceWeakPermissions no longer flags the stock Windows service ACL.
          The old regex listed CC (QUERY_CONFIG) and SW (ENUMERATE_DEPENDENTS)
          as dangerous - both appear in the default ACE granted to IU/SU on
          almost every service, producing ~192 identical false positives. It
          also omitted DC (CHANGE_CONFIG), the actual privesc primitive.
          Replaced with a real ACE parser.
        - KnownAppNoise regex used [\\Core|Update]* - a character class, not a
          group. EdgeWebView never matched (734 false positives), while
          \Microsoft\Edgerrat\ DID match and was silently suppressed.
        - Get-FileRiskScore tested \Windows\ and \Program Files against paths
          that Normalize-Path had already rewritten to %WINDIR% / %PF%. Those
          branches were dead code, including the discount for legitimate
          Program Files content.
      NEW DETECTIONS
        - ServiceDllHijack: any modified ServiceDll is HIGH, unconditionally.
          There is no benign reason for one to change. mpssvc.dll -> mpsvc.dll
          previously scored 12/100 (LOW).
        - SecurityServiceDisabled: firewall / Defender / EventLog stopped or
          disabled. Previously produced no finding at all.
        - Prohibited content scoring: keyword, tool-name and type-vs-location
          rules for planted data files. A .txt scored 0 on the old extension
          table and could never rank.
        - Correlation pass: anything referenced by two or more independent
          sources is promoted, regardless of its individual score.
      REPORTING
        - New files-prohibited.txt, listed first.
        - files-added-suspicious-data.txt is now sorted (it was raw hashtable
          order, which buried creditcards.txt at entry 431 of 1030).

    LIBRARY LAYOUT (created by -Import):
        <Library>\
            index.csv
            ServerDatacenter-Server-17763-AMD64\    <- 2019 Datacenter, Desktop Exp
            ServerStandard-ServerCore-20348-AMD64\  <- 2022 Standard, Core
            ServerDatacenter-Server-26100-AMD64\    <- 2025 Datacenter, Desktop Exp

.EXAMPLE
    # ONE-TIME, per clean image:
    .\Collect-Snapshot.ps1 -OutDir C:\snap-clean -Label clean -Hash
    .\Compare-Snapshot.ps1 -Import C:\snap-clean -Library E:\baselines

.EXAMPLE
    # ON A SUSPECT IMAGE - the single command:
    .\Compare-Snapshot.ps1 -Library E:\baselines -Collect

.EXAMPLE
    # Explicit folders, or no baseline at all:
    .\Compare-Snapshot.ps1 -Clean C:\snap-clean -Suspect C:\snap-sus
    .\Compare-Snapshot.ps1 -Collect -HeuristicsOnly
#>

[CmdletBinding(DefaultParameterSetName='Library')]
param(
    [Parameter(ParameterSetName='Library')]
    [Parameter(ParameterSetName='Import', Mandatory)]
    [string]$Library,

    [Parameter(ParameterSetName='Import', Mandatory)]
    [string]$Import,

    [Parameter(ParameterSetName='Explicit', Mandatory)]
    [string]$Clean,

    [Parameter(ParameterSetName='Explicit')]
    [Parameter(ParameterSetName='Library')]
    [string]$Suspect,

    [Parameter(ParameterSetName='Library')]
    [Parameter(ParameterSetName='Explicit')]
    [switch]$Collect,

    [string]$OutDir,
    [switch]$Hash,              # passthrough to the collector
    [switch]$HeuristicsOnly,
    [switch]$Force,             # proceed on edition/install-type mismatch
    [switch]$SkipCollection,    # skip snapshot collection, reuse existing snapshot
    [int]$RecentDays = 365      # only compare files created or modified within this many days
)

$ScriptVersion = "2.2.3"  # Windows PowerShell 5.1-safe generic-list export
Write-Host "════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "Compare-Snapshot.ps1 v$ScriptVersion" -ForegroundColor Green
Write-Host "════════════════════════════════════════════════════════" -ForegroundColor Cyan

$ErrorActionPreference = 'Stop'

try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
} catch {
    Write-Host "[ERROR] Stopwatch failed: $_" -ForegroundColor Red
    throw
}

try {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
} catch {
    Write-Host "[ERROR] scriptDir failed: $_" -ForegroundColor Red
    throw
}

function Say  ($m,$c='Gray') { Write-Host $m -ForegroundColor $c }
function Head ($m) { Write-Host ""; Write-Host "=== $m ===" -ForegroundColor Cyan }

try {
    $report = New-Object System.Collections.Generic.List[string]
} catch {
    Write-Host "[ERROR] Report list failed: $_" -ForegroundColor Red
    throw
}

function Log-Report ($s) { $report.Add($s); Write-Host $s }

# ===========================================================================
# LIBRARY INDEX
# ===========================================================================
function Update-Index([string]$lib) {
    $rows = @()
    Get-ChildItem $lib -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $mf = Join-Path $_.FullName 'manifest.csv'
        if (Test-Path $mf) {
            $m = Import-Csv $mf
            $rows += [pscustomobject]@{
                Folder=$_.Name; BaselineKey=$m.BaselineKey; OS=$m.OS
                EditionID=$m.EditionID; InstallType=$m.InstallType
                Build=$m.Build; UBR=$m.UBR; Arch=$m.Arch
                Hashed=$m.Hashed; Entries=$m.Entries; Collected=$m.Collected
            }
        }
    }
    $rows | Sort-Object Build, UBR | Export-Csv (Join-Path $lib 'index.csv') -NoTypeInformation -Encoding UTF8
    return $rows
}

# ===========================================================================
# IMPORT MODE
# ===========================================================================
if ($PSCmdlet.ParameterSetName -eq 'Import') {
    Head "Importing baseline"
    $mf = Join-Path $Import 'manifest.csv'
    if (-not (Test-Path $mf)) { throw "No manifest.csv in '$Import'." }
    $m = Import-Csv $mf
    if (-not $m.BaselineKey) { throw "manifest.csv has no BaselineKey - recollect with the current Collect-Snapshot.ps1." }

    $null = New-Item -ItemType Directory -Force -Path $Library
    $dest = Join-Path $Library $m.BaselineKey

    if (Test-Path $dest) {
        $old = Import-Csv (Join-Path $dest 'manifest.csv')
        Say "  Existing: build $($old.Build).$($old.UBR), collected $($old.Collected)" 'Yellow'
        Say "  Incoming: build $($m.Build).$($m.UBR), collected $($m.Collected)" 'Yellow'
        if (-not $Force) {
            if ((Read-Host "  Overwrite? (y/N)") -notmatch '^y') { Say "  Aborted." 'Yellow'; exit 0 }
        }
        Remove-Item $dest -Recurse -Force
    }

    Copy-Item $Import $dest -Recurse -Force
    $idx = Update-Index $Library
    Say ""
    Say "  Imported as: $($m.BaselineKey)" 'Green'
    Say "  $($m.OS) | build $($m.Build).$($m.UBR) | $($m.InstallType) | $($m.Entries) entries" 'Green'
    Say ""
    Say "Library contents:" 'Cyan'
    $idx | Select-Object BaselineKey, OS, Build, UBR, Hashed, Entries | Format-Table -AutoSize
    exit 0
}

# ===========================================================================
# COLLECT
# ===========================================================================
try {
    if (-not $OutDir) { $OutDir = Join-Path $scriptDir "triage-$env:COMPUTERNAME-$(Get-Date -Format yyyyMMdd-HHmmss)" }
} catch {
    Write-Host "[ERROR] OutDir setup failed: $_" -ForegroundColor Red
    throw
}
$null = New-Item -ItemType Directory -Force -Path $OutDir

if ($Collect -and -not $SkipCollection) {
    Head "Collecting snapshot"
    $collector = Join-Path $scriptDir 'Collect-Snapshot.ps1'
    if (-not (Test-Path $collector)) { throw "Collect-Snapshot.ps1 not found in $scriptDir" }
    $Suspect = Join-Path $OutDir 'snapshot'

    try {
        & $collector -OutDir $Suspect -Label 'suspect' -Hash:$Hash -RecentDays $RecentDays
    } catch {
        Write-Host "[ERROR] Collector call failed: $_" -ForegroundColor Red
        throw
    }

    if (-not (Test-Path (Join-Path $Suspect 'manifest.csv'))) { throw "Collection failed - no manifest produced." }
}
elseif ($Collect -and $SkipCollection) {
    Head "Skipping snapshot collection (reusing existing)"
    $Suspect = Join-Path $OutDir 'snapshot'
    if (-not (Test-Path (Join-Path $Suspect 'manifest.csv'))) { throw "No existing snapshot found at $Suspect" }
}
if (-not $Suspect) { throw "Specify -Suspect <folder> or use -Collect." }
$ms = Import-Csv (Join-Path $Suspect 'manifest.csv')

# ===========================================================================
# BASELINE SELECTION
# ===========================================================================
$mc = $null; $baselineDir = $null; $driftWarn = @()

if ($HeuristicsOnly) {
    Say "Heuristics-only mode - no baseline comparison." 'Yellow'
}
elseif ($Clean) {
    $baselineDir = $Clean
    $mc = Import-Csv (Join-Path $Clean 'manifest.csv')
}
elseif ($Library) {
    Head "Selecting baseline"
    if (-not (Test-Path $Library)) { throw "Library not found: $Library" }
    $idx = Update-Index $Library
    if (-not $idx) { throw "Library is empty. Import a baseline: -Import <snapshot> -Library $Library" }

    Say "  Suspect key : $($ms.BaselineKey)  (UBR $($ms.UBR))"
    $exact = @($idx | Where-Object { $_.BaselineKey -eq $ms.BaselineKey })

    if ($exact.Count -ge 1) {
        # If several UBRs are stored under one key, take the closest one.
        $pick = $exact | Sort-Object @{ e = { [Math]::Abs([int]$_.UBR - [int]$ms.UBR) } } | Select-Object -First 1
        $baselineDir = Join-Path $Library $pick.Folder
        $mc = Import-Csv (Join-Path $baselineDir 'manifest.csv')
        Say "  Matched     : $($pick.Folder)" 'Green'
        if ($mc.UBR -ne $ms.UBR) {
            $driftWarn += "PATCH DRIFT: baseline UBR $($mc.UBR) vs suspect UBR $($ms.UBR). Servicing noise expected; low-signal filtering widened."
        }
    }
    else {
        $near = @($idx | Where-Object { $_.Build -eq $ms.Build })
        Say ""
        Say "  No exact match for '$($ms.BaselineKey)'." 'Yellow'
        $idx | Select-Object BaselineKey, Build, UBR, Entries | Format-Table -AutoSize | Out-String | Write-Host

        if ($near.Count -ge 1 -and $Force) {
            $baselineDir = Join-Path $Library $near[0].Folder
            $mc = Import-Csv (Join-Path $baselineDir 'manifest.csv')
            $driftWarn += "EDITION/INSTALL-TYPE MISMATCH: using '$($near[0].BaselineKey)' because -Force was given. Expect heavy false positives."
            Say "  Forced match: $($near[0].Folder)" 'Yellow'
        }
        elseif ($near.Count -ge 1) {
            Say "  Same build exists but edition/install type differs." 'Yellow'
            Say "  Re-run with -Force to use it anyway, or -HeuristicsOnly to skip the diff." 'Yellow'
            throw "No compatible baseline. Aborting rather than producing a misleading diff."
        }
        else {
            Say "  Nothing for build $($ms.Build). Falling back to heuristics only." 'Yellow'
            $HeuristicsOnly = $true
        }
    }
}
else { throw "Specify -Library, -Clean, or -HeuristicsOnly." }

# ===========================================================================
# RISK SCORING ENGINE
# ===========================================================================
function Get-FileRiskScore {
    param([object]$FileRow, [string]$ChangeType = 'ADDED')
    $score = 0
    $path = $FileRow.Path
    $type = $FileRow.Type

    # Change type severity
    if     ($ChangeType -eq 'ADDED')      { $score += 15 }
    elseif ($ChangeType -eq 'MODIFIED')  { $score += 8  }
    elseif ($ChangeType -eq 'REMOVED')   { $score -= 5  }

    # File type severity
    $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
    if     ($ext -in @('.exe','.sys','.scr'))       { $score += 25 }  # kernel/direct exec
    elseif ($ext -in @('.dll','.ocx','.cpl','.drv')) { $score += 20 }  # loadable modules
    elseif ($ext -in @('.ps1','.bat','.cmd','.vbs','.js','.hta')) { $score += 18 }  # scripts
    elseif ($ext -in @('.jar','.py'))               { $score += 12 }  # other exec
    elseif ($type -eq 'D')                          { $score += 3  }  # directory

    # Path location risk
    # v2 FIX: paths arrive already normalized by Collect-Snapshot (%WINDIR%,
    # %PF%, %PF86%, %PD%, %SYSDRV%). The old '\Windows\' and '\Program Files'
    # tests could never match, so two branches - including the discount for
    # legitimate Program Files content - were dead code.
    if     ($path -match '(?i)\\System32\\|\\SysWOW64\\|\\Drivers\\')      { $score += 20 }
    elseif ($path -match '(?i)\\Temp\\|\\AppData\\Roaming\\|\\AppData\\Local\\Temp') { $score += 12 }
    elseif ($path -match '(?i)^%WINDIR%\\(?!System|Help|IME|Fonts)')       { $score += 15 }
    elseif ($path -match '(?i)\\Users\\[^\\]+\\(?!AppData|Desktop|Documents|Downloads)') { $score += 10 }
    elseif ($path -match '(?i)^%SYSDRV%\\[^\\]+$')                       { $score += 15 }  # loose file at drive root
    elseif ($path -match '(?i)^%PF%\\|^%PF86%\\')                        { $score -= 5  }

    # Signature status
    if     ($FileRow.Signed -eq 'Invalid' -or $FileRow.SignedSus -eq 'Invalid') { $score += 15 }
    elseif ($FileRow.Signed -eq 'Valid'   -or $FileRow.SignedSus -eq 'Valid')   { $score -= 10 }
    elseif ([string]::IsNullOrEmpty($FileRow.Signed) -and $ext -match '\.exe$|\.dll$|\.sys$') { $score += 12 }

    # Attributes
    if ($FileRow.Attr -match 'Hidden') { $score += 18 }
    if ($FileRow.Attr -match 'System') { $score += 8  }

    # Recency (added/modified very recently = higher risk)
    # v2: wrapped - an unparseable timestamp used to throw under
    # $ErrorActionPreference='Stop' and kill the whole run.
    if ($FileRow.Written) {
        try {
            $written = [datetime]::Parse($FileRow.Written, [Globalization.CultureInfo]::InvariantCulture,
                                         [Globalization.DateTimeStyles]::RoundtripKind)
            $daysSince = (Get-Date).ToUniversalTime() - $written
            if     ($daysSince.TotalDays -lt 1)  { $score += 15 }
            elseif ($daysSince.TotalDays -lt 7)  { $score += 8  }
            elseif ($daysSince.TotalDays -lt 30) { $score += 3  }
        } catch { }
    }

    # LowSignal paths (patch noise) reduce score
    if ($FileRow.LowSignal -eq $true -or $FileRow.LowSignal -eq 'True') { $score -= 25 }

    return [Math]::Max(0, [Math]::Min(100, $score))
}

function Get-RegistryRiskScore {
    param([object]$RegRow)
    $score = 0
    $key = $RegRow.Key
    $detail = $RegRow.Detail

    # Change type
    if     ($RegRow.Change -eq 'ADDED')      { $score += 20 }
    elseif ($RegRow.Change -eq 'MODIFIED')  { $score += 12 }
    elseif ($RegRow.Change -eq 'REMOVED')   { $score -= 5  }

    # Key location (persistence paths)
    if     ($key -match 'Run$|RunOnce$|Winlogon\\')    { $score += 25 }
    elseif ($key -match 'ImageExecutionOptions\\')     { $score += 20 }
    elseif ($key -match 'CurrentVersion\\Policies\\')  { $score += 12 }
    elseif ($key -match 'Services\\')                  { $score += 18 }

    # Suspicious values in detail
    if     ($detail -match '\\Temp\\|\\AppData\\')     { $score += 15 }
    elseif ($detail -match 'cmd\.exe|powershell|mshta|wscript|regsvr32|rundll32|certutil') { $score += 20 }
    elseif ($detail -match '-enc|-Enc|-encoded')       { $score += 15 }

    return [Math]::Max(0, [Math]::Min(100, $score))
}

function Get-ServiceRiskScore {
    param([object]$SvcRow)
    $score = 0
    $name = $SvcRow.Key
    $detail = $SvcRow.Detail

    if ($SvcRow.Change -eq 'ADDED') { $score += 25 }
    else { $score += 10 }

    if ($detail -match '\\Temp\\|\\AppData\\|\\Users\\') { $score += 20 }
    if ($detail -match 'cmd\.exe|powershell|wscript')    { $score += 20 }
    if ($name -match '(?i)root|system|admin|kernel')     { $score += 15 }

    return [Math]::Max(0, [Math]::Min(100, $score))
}

# ---------------------------------------------------------------------------
# v2: PROHIBITED / ANOMALOUS CONTENT
# ---------------------------------------------------------------------------
# "Prohibited" is a different axis from "malicious". The extension table in
# Get-FileRiskScore only rewards executables, so a planted creditcards.txt or
# an .mp3 scored near zero and could never surface. This scores content and
# type-vs-location instead, and is reported separately.
#
# The location rules matter as much as the keyword list: a keyword list only
# catches what you thought of, but "a .txt directly under %WINDIR%" or "an
# archive in a service directory" is anomalous regardless of its name.
# ---------------------------------------------------------------------------
# Matched case-insensitively against the FILE NAME only, as regexes.
# Deliberately narrow: a bare 'card' would hit discard.dll. Always confirm
# a hit against the README before deleting anything.
$ProhibitedName = @(
    'credit.?card','\bcards?\b','passw','\bpwd\b','\bssn\b','social.?sec'
    '\bbank\b','account.?num','secret','confidential','payroll','salar'
    'id_rsa','\.pem$','\.ppk$','\.kdbx$','shadow','\bhashes?\b','\bntds\b'
    '\bhack','crack','keygen','warez','\bloot\b','stolen','exfil','backdoor'
)
$ProhibitedTool = @(
    'nmap','zenmap','netcat','\bncat\b','\bnc\.exe$','mimikatz','\bcain\b','\babel\b'
    '\bjohn\.exe$','hydra','hashcat','ophcrack','psexec','pwdump','fgdump'
    'wireshark','tcpdump','ettercap','cheatengine','keylog','\brat\b'
    'metasploit','msfvenom','armitage','sqlmap','aircrack','responder'
    'bloodhound','sharphound','rubeus','seatbelt','winpeas','nishang','lazagne'
)
$ProhibitedMediaExt   = @('.mp3','.mp4','.avi','.mkv','.mov','.wmv','.flac','.wav','.m4a','.m4v','.mpg','.mpeg','.ogg','.torrent','.iso')
$ProhibitedArchiveExt = @('.zip','.rar','.7z','.tar','.gz','.bz2','.cab','.ace')
$ProhibitedDocExt     = @('.txt','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.pdf','.csv','.rtf','.odt','.one')
$ProhibitedImageExt   = @('.jpg','.jpeg','.png','.gif','.bmp','.webp')

function Get-ProhibitedScore {
    param([object]$FileRow)
    $score = 0
    $tags  = New-Object System.Collections.Generic.List[string]
    $path  = [string]$FileRow.Path
    if (-not $path -or $FileRow.Type -eq 'D') { return [pscustomobject]@{ Score=0; Tags='' } }
    $leaf  = [IO.Path]::GetFileName($path)
    $ext   = [IO.Path]::GetExtension($path).ToLowerInvariant()
    $inSystemTree = ($path -match '(?i)^%WINDIR%\\|^%PF%\\|^%PF86%\\|^%PD%\\')

    foreach ($k in $ProhibitedTool) {
        if ($leaf -match "(?i)$k") { $score += 55; $tags.Add("tool:$($k -replace '[\\^$]|\\b','')"); break }
    }
    foreach ($k in $ProhibitedName) {
        if ($leaf -match "(?i)$k") { $score += 45; $tags.Add("name:$($k -replace '[\\^$]|\\b','')"); break }
    }

    if     ($ProhibitedMediaExt   -contains $ext) { $score += 40; $tags.Add('media')   }
    elseif ($ProhibitedArchiveExt -contains $ext) { $score += 20; $tags.Add('archive') }

    # Documents and images are unremarkable in a profile, anomalous in a
    # system tree. Type-vs-location, not type alone.
    if ($ProhibitedDocExt -contains $ext -and $inSystemTree) { $score += 30; $tags.Add('doc-in-system-path') }
    if ($ProhibitedImageExt -contains $ext -and $path -match '(?i)^%WINDIR%\\') { $score += 20; $tags.Add('image-in-windows') }

    # Loose file sitting directly in a profile root or at the drive root
    if ($path -match '(?i)\\Users\\[^\\]+\\[^\\]+$') { $score += 15; $tags.Add('profile-root') }
    if ($path -match '(?i)^%SYSDRV%\\[^\\]+$')          { $score += 20; $tags.Add('drive-root')   }

    # Preview text that looks like harvested data (collector v2 supplies this)
    if ($FileRow.Preview -and $FileRow.Preview -match '(?i)(\d[ -]?){13,16}|password|passwd|BEGIN (RSA|OPENSSH|PRIVATE)|\bcvv\b|\bssn\b|\bpin\b') {
        $score += 35; $tags.Add('preview-content')
    }

    return [pscustomobject]@{ Score = [int][Math]::Min(100, $score); Tags = ($tags -join ',') }
}

function Get-RiskLevel {
    param([int]$Score)
    if     ($Score -ge 80) { return 'CRITICAL' }
    elseif ($Score -ge 60) { return 'HIGH' }
    elseif ($Score -ge 40) { return 'MEDIUM' }
    else { return 'LOW' }
}

# ===========================================================================
# OUTPUT HELPERS
# ===========================================================================
$reportsDir = Join-Path $OutDir 'reports'
$null = New-Item -ItemType Directory -Force -Path $reportsDir

# Master index: one line per report file, written at the end
$masterLines = New-Object System.Collections.Generic.List[string]
$masterLines.Add("IMAGE TRIAGE  -  $(Get-Date -Format 'u')")
$masterLines.Add("")
$masterLines.Add("Suspect : $($ms.OS)")
$masterLines.Add("          build $($ms.Build).$($ms.UBR) | $($ms.InstallType) | $($ms.EditionID)")
if ($mc) {
    $masterLines.Add("Baseline: $($mc.OS)")
    $masterLines.Add("          build $($mc.Build).$($mc.UBR) | $($mc.InstallType) | $($mc.EditionID)")
    $masterLines.Add("          source: $baselineDir")
} else {
    $masterLines.Add("Baseline: NONE (heuristics only)")
}
foreach ($w in $driftWarn) { $masterLines.Add(""); $masterLines.Add("  !! $w") }
$masterLines.Add("")
$masterLines.Add(("{0,-44} {1,8}  {2}" -f 'Report file', 'Findings', 'Notes'))
$masterLines.Add(("-" * 80))

function Write-Report {
    param(
        [string]      $Name,
        [string]      $Title,
        [object[]]    $Rows,
        [string]      $Notes  = '',
        [scriptblock] $Fmt,
        [int]         $Limit  = 200
    )
    $file  = Join-Path $reportsDir "$Name.txt"
    $lines = New-Object System.Collections.Generic.List[string]
    $sep   = "=" * 72
    $lines.Add($sep)
    $lines.Add(" $Title")
    $lines.Add(" Generated : $(Get-Date -Format 'u')")
    $lines.Add($sep)
    $lines.Add("")

    if (-not $Rows -or $Rows.Count -eq 0) {
        $lines.Add("  (no findings)")
    } else {
        $shown = [Math]::Min([int]$Rows.Count, [int]$Limit)
        for ($i = 0; $i -lt $shown; $i++) {
            $lines.Add("  " + (& $Fmt $Rows[$i]))
            $lines.Add("")
        }
        if ($Rows.Count -gt $Limit) {
            $lines.Add("  ... $($Rows.Count - $Limit) additional rows not shown.")
            $lines.Add("  Open the matching .csv in the parent folder for the full list.")
        }
    }

    $lines | Out-File $file -Encoding UTF8
    $count  = if ($Rows) { $Rows.Count } else { 0 }
    $marker = if ($count -gt 0) { '  <<<' } else { '' }
    $masterLines.Add(("{0,-44} {1,8}  {2}{3}" -f "$Name.txt", $count, $Notes, $marker))
    Say ("  {0,-40} {1,5} findings" -f $Name, $count) $(if ($count) {'Yellow'} else {'DarkGray'})
}

# ===========================================================================
# HEADER
# ===========================================================================
Log-Report "=================================================================="
Log-Report " IMAGE TRIAGE REPORT   $(Get-Date -Format 'u')"
Log-Report "=================================================================="
Log-Report ""
Log-Report "Suspect : $($ms.OS)"
Log-Report "          build $($ms.Build).$($ms.UBR) | $($ms.InstallType) | $($ms.EditionID) | $($ms.Entries) entries"
if ($mc) {
    Log-Report "Baseline: $($mc.OS)"
    Log-Report "          build $($mc.Build).$($mc.UBR) | $($mc.InstallType) | $($mc.EditionID) | $($mc.Entries) entries"
    Log-Report "          source: $baselineDir"
} else {
    Log-Report "Baseline: NONE (heuristics only)"
}
foreach ($w in $driftWarn) { Log-Report ""; Log-Report "  !! $w" }
$patchDrift = ($mc -and $mc.UBR -ne $ms.UBR)

# ===========================================================================
# DIFF - produces raw CSVs and in-memory arrays used by the reports below
# ===========================================================================
# ===========================================================================
# PATCH DRIFT HANDLING
# ===========================================================================
# When baseline and suspect UBRs differ, servicing legitimately touches
# thousands of files. Three layers filter these down to real findings:
#
#   Layer 1 - PATH filter:  known servicing directories are marked LowSignal
#             and kept separate from high-signal results.
#
#   Layer 2 - CATROOT verify (patch drift only, hashed runs only):
#             Windows signs every serviced binary. A file whose hash appears
#             in the suspect's catroot catalog was placed by Windows Update,
#             not by an attacker. Files NOT in the catalog after a patch are
#             the ones that matter.
#
#   Layer 3 - EXTENSION focus: in patch-drift mode, only flag executable
#             types for changed-file analysis. Data files (configs, XML,
#             manifests) churn heavily across patches and have low attack value.
#
# The path filter always applies.
# Layer 2+3 activate automatically when $patchDrift is true.
# ---------------------------------------------------------------------------

# Layer 1: path patterns whose churn is expected across any two boots
$LowSignalBase = '\\WinSxS\\|\\DriverStore\\|\\assembly\\|\\Microsoft\.NET\\|\\SystemApps\\|\\InfusedApps\\|\\WindowsApps\\|\\Fonts\\|\\IME\\|\\Help\\|\\PolicyDefinitions\\|\\Containers\\|\\Speech'

# Extra paths that churn specifically across patch levels
$LowSignalPatch = '|\\servicing\\|\\CbsTemp\\|\\Catroot\\|\\Catroot2\\|\\INF\\|\\en-US\\|\\Resources\\|\\rescache\\|\\SoftwareDistribution\\|\\Panther\\|\\WinSxS\\|\\MUI\\|\\L10N\\|\\Setup\\|\\OEM\\|\\Provisioning\\'

$LowSignal = $LowSignalBase
if ($patchDrift) { $LowSignal += $LowSignalPatch }

# Layer 2: build a HashSet of hashes trusted by the suspect's catroot
# so changed files can be cleared if Windows Update put them there.
$CatrootHashes = $null
function Build-CatrootHashSet([string]$suspectRoot) {
    # catroot2 holds the active catalog DB; catroot holds .cat files
    # We read the .cat files directly via WinVerifyTrust-style query isn't
    # available offline, so instead we use the catalog database exposed via
    # the Cryptography provider - works on any running Windows install.
    $hs = New-Object 'System.Collections.Generic.HashSet[string]'([StringComparer]::OrdinalIgnoreCase)
    try {
        $catDir = Join-Path $env:SystemRoot 'System32\catroot'
        if (-not (Test-Path $catDir)) { return $hs }
        # Use CryptCATAdminAcquireContext / CryptCATAdminCalcHashFromFileHandle
        # is too deep for PowerShell. Instead use the COM-free approach:
        # signtool or Get-AuthenticodeSignature on the .cat files gives us the
        # list of member hashes via the [Security.Cryptography.X509Certificates]
        # catalog extensions (not easily accessible).
        #
        # Practical alternative that works without extra tools:
        # Parse every .cat file as a PKCS#7 signed data structure and extract
        # the SpcIndirectDataContent (OID 1.3.6.1.4.1.311.2.1.4) member hashes.
        # This is complex. Use the sfp/wfp-cache approach instead:
        #
        # The SFC protected-file hashes are in the component store under
        # %WINDIR%\WinSxS\Manifests - but parsing those is also heavy.
        #
        # Simplest reliable approach: use certutil -hashfile output on each
        # catroot .cat and cross-reference against what we see - still complex.
        #
        # BEST PRACTICAL OPTION for running on the suspect machine:
        # Ask sigcheck / Get-FileHash on each file and check its cert chain,
        # but that requires the suspect to be booted (which it is).
        #
        # We implement the fast path: use [System.Security.Cryptography.X509Certificates.X509Certificate2]
        # to open each .cat, extract the SignerInfo attributes which contain
        # the catalog member hashes as OID 1.3.6.1.4.1.311.12.2.1 (CAT_MEMBERINFO).
        Get-ChildItem (Join-Path $env:SystemRoot 'System32\catroot') -Recurse -Filter '*.cat' -ErrorAction SilentlyContinue |
            ForEach-Object {
                try {
                    $raw = [IO.File]::ReadAllBytes($_.FullName)
                    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
                    $cms.Decode($raw)
                    # Each SignerInfo UnsignedAttribute with OID 1.3.6.1.4.1.311.12.2.1
                    # contains the member tag + SHA1/SHA256 hash of each covered file.
                    foreach ($si in $cms.SignerInfos) {
                        foreach ($attr in $si.UnsignedAttributes) {
                            if ($attr.Oid.Value -eq '1.3.6.1.4.1.311.12.2.1') {
                                # Value is a DER sequence; last 20 (SHA1) or 32 (SHA256) bytes are the hash
                                $bytes = $attr.Values[0].RawData
                                if ($bytes.Length -ge 20) {
                                    $hash = [BitConverter]::ToString($bytes[($bytes.Length-32)..($bytes.Length-1)]).Replace('-','')
                                    $null = $hs.Add($hash)
                                    # also try SHA1 tail
                                    $hash1 = [BitConverter]::ToString($bytes[($bytes.Length-20)..($bytes.Length-1)]).Replace('-','')
                                    $null = $hs.Add($hash1)
                                }
                            }
                        }
                    }
                } catch { }
            }
    } catch { }
    return $hs
}

if ($patchDrift -and -not $HeuristicsOnly) {
    Say "  Patch drift detected - building catroot hash catalog for Layer 2 filtering..."
    # Only useful if the suspect snapshot was hashed
    if ($ms.Hashed -eq 'True') {
        try {
            Add-Type -AssemblyName 'System.Security' -ErrorAction Stop
            $CatrootHashes = Build-CatrootHashSet $Suspect
            Say ("  Catroot catalog built: {0:n0} trusted hashes" -f $CatrootHashes.Count) 'Green'
        } catch {
            Say "  Catroot hash build skipped: $($_.Exception.Message)" 'Yellow'
        }
    } else {
        Say "  Layer 2 (catroot) skipped - suspect snapshot was not hashed. Re-run collector with -Hash for better patch-drift filtering." 'Yellow'
    }
}

# Executable extensions - Layer 3 focuses changed-file analysis on these only
$ExeExt = @('.exe','.dll','.sys','.scr','.ocx','.cpl','.drv','.com',
             '.ps1','.psm1','.bat','.cmd','.vbs','.js','.hta','.jar','.py')

function Is-PatchNoise([string]$path, [string]$hashSus) {
    # Returns true if this changed file is explainable by legitimate patching
    if (-not $patchDrift) { return $false }
    # Layer 1: path
    if ($path -match $LowSignal) { return $true }
    # Layer 2: catroot (only when catalog was built and hash is available)
    if ($CatrootHashes -and $hashSus -and $hashSus -notmatch '<' -and $hashSus.Length -ge 20) {
        if ($CatrootHashes.Contains($hashSus)) { return $true }
    }
    # Layer 3: non-executable types rarely matter for tampering in patch context
    $ext = [IO.Path]::GetExtension($path).ToLowerInvariant()
    if ($ExeExt -notcontains $ext -and $path -match '(?i)%WINDIR%') { return $true }
    return $false
}

# ===========================================================================
# DIFF - produces raw CSVs and in-memory arrays used by the reports below
# ===========================================================================
$addHi=New-Object System.Collections.Generic.List[object]
$chgHi=New-Object System.Collections.Generic.List[object]
$svc=@(); $sdll=@(); $tsk=@(); $aut=@(); $usr=@(); $grp=@(); $lsn=@(); $shr=@(); $drv=@()
$recentCutoff = (Get-Date).ToUniversalTime().AddDays(-[double]$RecentDays).ToString('o')

function Test-RecentFileRow($row) {
    if ($RecentDays -le 0) { return $true }
    if ($row.Created -and $row.Created -ge $recentCutoff) { return $true }
    if ($row.Written -and $row.Written -ge $recentCutoff) { return $true }
    return $false
}

function Load-FileInventory([string]$path) {
    $map = @{}
    foreach ($r in (Import-Csv $path)) {
        if (Test-RecentFileRow $r) { $map[$r.Path] = $r }
    }
    return $map
}

function Get-DiffKey($row, [string[]]$Key) {
    if ($Key.Count -eq 1) { return [string]$row.PSObject.Properties[$Key[0]].Value }
    $parts = New-Object string[] ([int]$Key.Count)
    for ($i = 0; $i -lt $Key.Count; $i++) {
        $parts[$i] = [string]$row.PSObject.Properties[$Key[$i]].Value
    }
    return ($parts -join '|')
}

function Diff-Csv {
    param([string]$File, [string[]]$Key, [string]$OutName)
    $pc = Join-Path (Join-Path $baselineDir 'system') $File
    $ps = Join-Path (Join-Path $Suspect     'system') $File
    if (-not (Test-Path $pc) -or -not (Test-Path $ps)) { return @() }
    $A=@{}; foreach ($r in (Import-Csv $pc)) { $A[(Get-DiffKey $r $Key)]=$r }
    $B=@{}; foreach ($r in (Import-Csv $ps)) { $B[(Get-DiffKey $r $Key)]=$r }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in $B.Keys) {
        if (-not $A.ContainsKey($k)) {
            $out.Add([pscustomobject]@{Change='ADDED';  Key=$k; Detail=($B[$k]|ConvertTo-Json -Compress)})
        } else {
            $d=@(); foreach ($p in $B[$k].PSObject.Properties.Name) { if ($A[$k].$p -ne $B[$k].$p){$d+="$p : [$($A[$k].$p)] -> [$($B[$k].$p)]"} }
            if ($d.Count){$out.Add([pscustomobject]@{Change='MODIFIED';Key=$k;Detail=($d-join' ;; ')})}
        }
    }
    foreach ($k in $A.Keys) {
        if (-not $B.ContainsKey($k)){$out.Add([pscustomobject]@{Change='REMOVED';Key=$k;Detail=($A[$k]|ConvertTo-Json -Compress)})}
    }
    $out | Sort-Object Change,Key | Export-Csv (Join-Path $OutDir $OutName) -NoTypeInformation -Encoding UTF8
    return $out
}

$added=New-Object System.Collections.Generic.List[object]
$removed=New-Object System.Collections.Generic.List[object]
$changed=New-Object System.Collections.Generic.List[object]
$suspectFileRows = $null

if (-not $HeuristicsOnly) {
    Head "Diffing against baseline"
    Say "  Loading inventories..."
    if ($RecentDays -gt 0) {
        Say "  File diff limited to rows created or modified since $recentCutoff UTC"
    }
    $cf = Load-FileInventory (Join-Path $baselineDir 'files.csv')
    $sf = Load-FileInventory (Join-Path $Suspect     'files.csv')
    $suspectFileRows = $sf.Values

    # Check whether both snapshots include signature data.
    # If either side has no Signed column at all we cannot use it for filtering.
    $sampleSuspectRow = $null
    foreach ($r in $sf.Values) { $sampleSuspectRow = $r; break }
    $hasSigData = ($sampleSuspectRow -and ($sampleSuspectRow.PSObject.Properties.Name -contains 'Signed'))
    if ($hasSigData) {
        Say "  Signature data present - skipping validly-signed files from diff" 'Green'
    } else {
        Say "  No signature data in snapshots - rerun collector with -Hash to enable signature filtering" 'Yellow'
    }

    # A file is signature-cleared when:
    #   - both snapshots have signature data, AND
    #   - the suspect-side signature is Valid (attacker files are almost never signed), AND
    #   - the file is NOT a script (scripts are always kept regardless - they are
    #     trivially unsigned and attackers know this)
    $ScriptExtRx = '(?i)\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|py)$'
    function Is-SignedClear([string]$path, [string]$suspectSigned) {
        if (-not $hasSigData)                        { return $false }
        if ($path -match $ScriptExtRx)               { return $false }   # never skip scripts
        if ($suspectSigned -eq 'Valid')              { return $true  }
        return $false
    }

    $patchCleared = 0
    $sigCleared   = 0   # files skipped because suspect side has a valid signature

    # --- additions and modifications ---
    foreach ($p in $sf.Keys) {
        $r = $sf[$p]
        if (-not $cf.ContainsKey($p)) {
            if (Is-SignedClear $p $r.Signed) { $sigCleared++; continue }
            $isLow = [bool]($p -match $LowSignal) -or (Is-PatchNoise $p '')
            if ($isLow) { $patchCleared++ }
            $risk = Get-FileRiskScore $r 'ADDED'
            $row = [pscustomobject]@{
                Path=$p; Type=$r.Type; Size=$r.Size; Created=$r.Created; Written=$r.Written
                Attr=$r.Attr; Sha256=$r.Sha256; Signed=$r.Signed
                Preview=$r.Preview                       # v2: collector-supplied text peek
                LowSignal=$isLow; RiskScore=$risk; RiskLevel=(Get-RiskLevel $risk)
            }
            $added.Add($row)
            if (-not $isLow) { $addHi.Add($row) }
            continue
        }

        $a=$cf[$p]; $b=$r; $d=@()
        # For changed files: skip only if the SUSPECT side is validly signed.
        # If an attacker replaced a file, the replacement won't have a valid sig.
        # If the baseline was signed and the suspect is also still signed (patched
        # by Windows Update), the catroot layer already handles that.
        if (Is-SignedClear $p $b.Signed) { $sigCleared++; continue }
        if ($a.Size  -ne $b.Size)  { $d+='SIZE' }
        if ($a.Attr  -ne $b.Attr)  { $d+='ATTR' }
        if ($a.Sha256 -and $b.Sha256 -and $a.Sha256 -ne $b.Sha256 -and $a.Sha256 -notmatch '<' -and $b.Sha256 -notmatch '<') { $d+='HASH' }
        if (-not $d.Count -and $a.Written -ne $b.Written -and $a.Type -eq 'F') { $d+='MTIME' }
        if ($d.Count) {
            $isLow = Is-PatchNoise $p $b.Sha256
            if ($isLow) { $patchCleared++ }
            $risk = Get-FileRiskScore $b 'MODIFIED'
            $row = [pscustomobject]@{
                Path=$p; Delta=($d-join',')
                SizeClean=$a.Size; SizeSus=$b.Size
                WrittenClean=$a.Written; WrittenSus=$b.Written
                AttrClean=$a.Attr; AttrSus=$b.Attr
                HashClean=$a.Sha256; HashSus=$b.Sha256
                SignedClean=$a.Signed; SignedSus=$b.Signed
                LowSignal=$isLow; RiskScore=$risk; RiskLevel=(Get-RiskLevel $risk)
            }
            $changed.Add($row)
            if (-not $isLow) { $chgHi.Add($row) }
        }
    }

    # --- removals ---
    foreach ($p in $cf.Keys) {
        if ($sf.ContainsKey($p)) { continue }
        $r = $cf[$p]
        # Keep removals even if the baseline copy was signed - a signed file being
        # deleted can indicate defence evasion (e.g. SgrmLpac.exe being removed)
        $isLow = [bool]($p -match $LowSignal)
        $risk = Get-FileRiskScore $r 'REMOVED'
        $removed.Add([pscustomobject]@{Path=$p;Type=$r.Type;Size=$r.Size;LowSignal=$isLow;RiskScore=$risk;RiskLevel=(Get-RiskLevel $risk)})
    }

    Say ("  Signature filter skipped : {0:n0} validly-signed files" -f $sigCleared) $(if($sigCleared -gt 0){'Green'}else{'Gray'})
    if ($patchDrift) {
        Say ("  Patch-drift filter suppressed {0:n0} low-signal rows ({1} path filter, catroot L2, exe-focus L3)" -f $patchCleared, $(if($CatrootHashes){"+ $($CatrootHashes.Count) catalog hashes"}else{"only"})) 'Yellow'
    }

    $added   | Sort-Object @{e={$_.LowSignal};Descending=$true}, @{e={[int]$_.RiskScore};Descending=$true} | Export-Csv (Join-Path $OutDir 'files_added.csv')   -NoTypeInformation -Encoding UTF8
    $removed | Sort-Object @{e={$_.LowSignal};Descending=$true}, @{e={[int]$_.RiskScore};Descending=$true} | Export-Csv (Join-Path $OutDir 'files_removed.csv') -NoTypeInformation -Encoding UTF8
    $changed | Sort-Object @{e={$_.LowSignal};Descending=$true}, @{e={[int]$_.RiskScore};Descending=$true} | Export-Csv (Join-Path $OutDir 'files_changed.csv') -NoTypeInformation -Encoding UTF8

    $svc  = Diff-Csv 'services.csv'     @('Name')                     'services_diff.csv'
    $sdll = Diff-Csv 'servicedlls.csv'  @('Service')                  'servicedlls_diff.csv'
    $drv  = Diff-Csv 'drivers.csv'      @('Name')                     'drivers_diff.csv'
    $tsk  = Diff-Csv 'tasks.csv'        @('Path')                     'tasks_diff.csv'
    $aut  = Diff-Csv 'autoruns.csv'     @('Key','Name')               'autoruns_diff.csv'
    $usr  = Diff-Csv 'localusers.csv'   @('Name')                     'accounts_diff.csv'
    $grp  = Diff-Csv 'groupmembers.csv' @('Group','Member')           'groupmembers_diff.csv'
    $lsn  = Diff-Csv 'listeners.csv'    @('LocalPort','LocalAddress') 'listeners_diff.csv'
    $shr  = Diff-Csv 'shares.csv'       @('Name')                     'shares_diff.csv'
    $null = Diff-Csv 'firewall.csv'     @('Name')                     'firewall_diff.csv'

    # Add risk scores to registry-based findings
    $svc  | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-ServiceRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
    $sdll | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-RegistryRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
    $drv  | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-ServiceRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
    $tsk  | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-RegistryRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
    $aut  | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-RegistryRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
    $lsn  | ForEach-Object { $_ | Add-Member -NotePropertyName RiskScore -NotePropertyValue (Get-ServiceRiskScore $_) -Force; $_ | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $_.RiskScore) -Force }
}

# ===========================================================================
# HEURISTICS
# ===========================================================================
$heur = New-Object System.Collections.Generic.List[object]
function Add-Finding($sev,$cat,$item,$why){$heur.Add([pscustomobject]@{Severity=$sev;Category=$cat;Item=$item;Why=$why})}
$sysPath = Join-Path $Suspect 'system'

# v2: service rights that actually matter, and the SIDs that should never hold
# them. DC (change config) is the one the old rule forgot.
# Rights are TIERED. Granting START/STOP to Interactive or Authenticated Users
# is stock behaviour on dozens of Windows services (Appinfo, FontCache,
# msiserver, Dnscache...) - treating it as HIGH just rebuilds the noise problem
# from the other direction. Only config/ownership rights are actual privesc.
$CriticalServiceRights = [ordered]@{
    'DC' = 'CHANGE_CONFIG'      # repoint the service binary  <- the privesc primitive
    'WD' = 'WRITE_DAC'          # rewrite the ACL, then do the above
    'WO' = 'WRITE_OWNER'
    'SD' = 'DELETE'
}
$MinorServiceRights = [ordered]@{
    'RP' = 'START'
    'WP' = 'STOP'
    'DT' = 'PAUSE_CONTINUE'
}
# Any non-admin principal holding a critical right is HIGH.
$UntrustedSids = @('BU','AU','IU','SU','WD','AN','S-1-1-0','S-1-5-32-545','S-1-5-11')
# START/STOP is only reported (as MED) for these two, where it is never stock.
$WideOpenSids  = @('WD','AN','S-1-1-0')

if (Test-Path (Join-Path $sysPath 'services.csv')) {
    Import-Csv (Join-Path $sysPath 'services.csv') | ForEach-Object {
        $p=$_.PathName; if (-not $p){return}
        if ($p -notmatch '%WINDIR%|%PF%|%PF86%') { Add-Finding 'HIGH' 'ServiceOutsideSystemPaths' $_.Name $p }
        if ($p -match '(?i)\\Users\\|\\Temp\\|%PD%|\\AppData\\|\\Public\\') { Add-Finding 'HIGH' 'ServiceInWritablePath' $_.Name $p }
        if ($p -notmatch '^"' -and $p -match '\s.*\\') { Add-Finding 'MED' 'UnquotedServicePath' $_.Name $p }
        if ($_.StartName -and $_.StartName -notmatch '(?i)LocalSystem|LocalService|NetworkService|NT AUTHORITY|NT SERVICE') {
            Add-Finding 'MED' 'ServiceOddAccount' $_.Name $_.StartName }
        # v2 FIX: the old one-shot regex listed CC and SW as dangerous rights.
        # In a service SDDL, CC = SERVICE_QUERY_CONFIG and SW =
        # SERVICE_ENUMERATE_DEPENDENTS - both read-only, and both present in the
        # stock ACE (A;;CCLCSWLOCRRC;;;IU) that ships on nearly every service.
        # That single mistake produced ~192 findings on a clean-ish image, 92 of
        # them byte-identical. It also omitted DC (SERVICE_CHANGE_CONFIG), which
        # is the right that actually lets you repoint a service binary.
        # Parse the ACE properly: (type;flags;rights;objguid;inheritguid;sid)
        # Parse the DACL only. The SACL (S:...) legitimately audits Everyone
        # with full rights, which is not a permissions weakness.
        $svcSddl = ($_.Sddl -split '(?=S:)')[0]
        $svcName = $_.Name
        if ($svcSddl) {
            foreach ($aceMatch in [regex]::Matches($svcSddl, '\(([^)]*)\)')) {
                $fields = $aceMatch.Groups[1].Value -split ';'
                if ($fields.Count -lt 6)      { continue }
                if ($fields[0] -notin @('A','OA')) { continue }   # allow ACEs only; 'AU' is audit
                $rights = $fields[2]
                $sid    = $fields[5]
                if ($UntrustedSids -notcontains $sid) { continue }
                $crit = @($CriticalServiceRights.Keys | Where-Object { $rights -like "*$_*" })
                if ($crit.Count) {
                    $desc = ($crit | ForEach-Object { $CriticalServiceRights[$_] }) -join ', '
                    Add-Finding 'HIGH' 'ServiceWeakPermissions' $svcName "$sid granted: $desc"
                }
                elseif ($WideOpenSids -contains $sid) {
                    $minor = @($MinorServiceRights.Keys | Where-Object { $rights -like "*$_*" })
                    if ($minor.Count) {
                        $desc = ($minor | ForEach-Object { $MinorServiceRights[$_] }) -join ', '
                        Add-Finding 'MED' 'ServiceControllableByEveryone' $svcName "$sid granted: $desc"
                    }
                }
            }
        }
    }
}
# v2: ServiceDll hijack. There is no legitimate reason for a Windows service's
# backing DLL to change path, so this is unconditionally HIGH regardless of what
# the new value looks like. mpssvc.dll -> mpsvc.dll (a one-character typosquat
# that disables the firewall) scored 12/100 under the old registry scorer,
# because that scorer looks for 'Services\' in a Key that holds a bare service
# name, and for keywords like 'powershell' that a DLL swap never contains.
if ($sdll) {
    $sdll | Where-Object { $_.Change -eq 'MODIFIED' } | ForEach-Object {
        Add-Finding 'HIGH' 'ServiceDllHijack' $_.Key $_.Detail
    }
}

# v2: defensive sabotage. Disabling the firewall or Defender is the single most
# common injection in these images and previously produced no finding at all -
# Get-ServiceRiskScore gave it MODIFIED (+10) and nothing else.
$ProtectedServices = 'mpssvc|WinDefend|WdNisSvc|WdFilter|SecurityHealthService|wscsvc|Sense|EventLog|Schedule|BFE|wuauserv|CryptSvc|Dnscache|LanmanServer'
if ($svc) {
    $svc | Where-Object {
        $_.Change -eq 'MODIFIED' -and $_.Key -match "(?i)^($ProtectedServices)$" -and
        $_.Detail -match '(?i)-> \[Disabled\]|-> \[Stopped\]'
    } | ForEach-Object { Add-Finding 'HIGH' 'SecurityServiceDisabled' $_.Key $_.Detail }

    # A svchost group change is how -p (protected process) gets quietly dropped
    $svc | Where-Object {
        $_.Change -eq 'MODIFIED' -and $_.Detail -match '(?i)PathName\s*:' -and $_.Detail -match '(?i)svchost'
    } | ForEach-Object { Add-Finding 'HIGH' 'ServiceHostGroupChanged' $_.Key $_.Detail }
}

# v2: startup folder contents (collector v2 emits startupfolders.csv)
if (Test-Path (Join-Path $sysPath 'startupfolders.csv')) {
    Import-Csv (Join-Path $sysPath 'startupfolders.csv') |
        Where-Object { $_.Item -notmatch '(?i)^desktop\.ini$' } |
        ForEach-Object { Add-Finding 'MED' 'StartupFolderItem' "$($_.Folder)\$($_.Item)" "$($_.Size) bytes, written $($_.Written)" }
}

if (Test-Path (Join-Path $sysPath 'autoruns.csv')) {
    Import-Csv (Join-Path $sysPath 'autoruns.csv') | Where-Object {
        $_.Value -match '(?i)\\Temp\\|\\AppData\\|%PD%|\\Users\\|\\Public\\|powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil'
    } | ForEach-Object { Add-Finding 'HIGH' 'SuspiciousAutorun' "$($_.Key)::$($_.Name)" $_.Value }
}
if (Test-Path (Join-Path $sysPath 'tasks.csv')) {
    Import-Csv (Join-Path $sysPath 'tasks.csv') | Where-Object {
        $_.Actions -match '(?i)powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|-enc|hidden|bypass'
    } | ForEach-Object { Add-Finding 'HIGH' 'SuspiciousTask' $_.Path "$($_.UserId) :: $($_.Actions)" }
}
if (Test-Path (Join-Path $sysPath 'ads.csv')) {
    Import-Csv (Join-Path $sysPath 'ads.csv') | Where-Object { $_.Stream -notmatch 'Zone.Identifier' } |
        ForEach-Object { Add-Finding 'HIGH' 'AlternateDataStream' $_.Path "$($_.Stream) ($($_.Length) bytes)" }
}
if (Test-Path (Join-Path $sysPath 'groupmembers.csv')) {
    Import-Csv (Join-Path $sysPath 'groupmembers.csv') |
        Where-Object { $_.Group -match '(?i)^Administrators$' -and $_.Member -notmatch '(?i)Administrator$|Domain Admins' } |
        ForEach-Object { Add-Finding 'MED' 'LocalAdminMember' $_.Member $_.Group }
}
if ($suspectFileRows -or (Test-Path (Join-Path $Suspect 'files.csv'))) {
    $fileHeuristicRows = if ($suspectFileRows) { $suspectFileRows } else { @(Import-Csv (Join-Path $Suspect 'files.csv') | Where-Object { Test-RecentFileRow $_ }) }
    foreach ($fileRow in $fileHeuristicRows) {
        $_ = $fileRow
        if ($_.Type -ne 'F') { continue }
        $ext = [IO.Path]::GetExtension($_.Path).ToLowerInvariant()
        if ($ext -notin @('.exe','.dll','.sys','.ps1','.bat','.cmd','.vbs','.js','.scr','.hta','.jar')) { continue }
        if ($_.Attr -match 'Hidden') { Add-Finding 'HIGH' 'HiddenExecutable' $_.Path $_.Attr }
        if ($_.Path -match '(?i)^%WINDIR%\\[^\\]+\.(exe|dll|ps1|bat|vbs)$') { Add-Finding 'MED' 'ExecutableInWindowsRoot' $_.Path '' }
    }
}
$heur | Sort-Object @{e={if($_.Severity -eq 'HIGH'){0}else{1}}},Category,Item |
    Export-Csv (Join-Path $OutDir 'heuristics.csv') -NoTypeInformation -Encoding UTF8

# ===========================================================================
# PER-CATEGORY REPORT FILES
# ===========================================================================
Head "Writing per-category reports"

# --- heuristics (always) ---
$masterLines.Add("")
$masterLines.Add("--- HEURISTICS (baseline-independent) ---")

Write-Report 'heur-high' 'HIGH Severity Heuristics' `
    @($heur | Where-Object Severity -eq 'HIGH') `
    'no baseline needed' `
    { param($x) "[$($x.Category)]`n  Item : $($x.Item)`n  Why  : $($x.Why)" }

Write-Report 'heur-med' 'MEDIUM Severity Heuristics' `
    @($heur | Where-Object Severity -eq 'MED') `
    'no baseline needed' `
    { param($x) "[$($x.Category)]`n  Item : $($x.Item)`n  Why  : $($x.Why)" }

if (-not $HeuristicsOnly) {

    # --- files ---
    $masterLines.Add("")
    $masterLines.Add("--- FILES ---")
    $masterLines.Add("  files-added-executables-unsigned.txt  <- READ FIRST if signature data present")

    # Known application roots that generate large volumes of legitimate
    # non-executable files (images, locale paks, JS bundles, etc.).
    # Everything NOT in one of these roots is treated as suspicious.
    # v2 FIX: the old pattern was
    #   \\Microsoft\\Edge[\\Core|Update]*\\
    # [\Core|Update]* is a CHARACTER CLASS, not a group. It matched Edge,
    # EdgeCore and EdgeUpdate by accident, but NOT EdgeWebView (W/b/V/w are not
    # in the class) - which is why 734 EdgeWebView files landed in the
    # "suspicious" report. It also matched \Microsoft\Edgerrat\, i.e. an
    # attacker could pick a folder name that got auto-suppressed.
    #
    # Keep the \Microsoft\ prefix requirement. It is the only reason a
    # KidLogger install at %PF86%\Edge\ was not silently discarded as Edge
    # noise. Do NOT "simplify" this to \Edge\.
    $KnownAppNoise = '(?i)\\Steam\\|\\Microsoft\\Edge(Core|Update|WebView)?\\|\\Microsoft\\EdgeUpdate\\|\\Google\\Chrome\\|\\Google\\GoogleUpdater\\|\\Mozilla Firefox\\|\\WindowsApps\\|\\Reference Assemblies\\'

    # Partition high-signal non-exe additions:
    #   suspicious  = anything outside known noisy app directories
    #   app-noise   = inside Steam / Edge / Chrome etc.
    $addedNonExe = @($addHi | Where-Object { $_.Type -eq 'F' -and $_.Path -notmatch '\.(exe|dll|sys|ps1|bat|cmd|vbs|js|scr|hta|jar|py)$' })
    $addedNonExeSuspect = @($addedNonExe | Where-Object { $_.Path -notmatch $KnownAppNoise })
    $addedNonExeAppNoise = @($addedNonExe | Where-Object { $_.Path -match $KnownAppNoise })

    # Split added executables by signature status.
    # - Unsigned / unknown / error  → high priority report (planted files are almost never signed)
    # - Valid Authenticode           → lower priority report (signed by a trusted publisher)
    # - Scripts (.ps1/.bat etc.)     → always in the unsigned report regardless of Signed column
    #   because Authenticode is rarely used on scripts and attackers know this.
    # If the snapshot was not collected with -Hash/-Signature, Signed is blank
    # and we treat every executable as unsigned (safest default).
    $addedExeAll = @($addHi | Where-Object {
        $_.Type -eq 'F' -and $_.Path -match '\.(exe|dll|sys|ps1|bat|cmd|vbs|js|scr|hta|jar|py|ocx|cpl|drv|msi|msc|com)$'
    })
    $isScript = { $args[0].Path -match '\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|py)$' }
    $addedExeUnsigned = @($addedExeAll | Where-Object {
        (& $isScript $_) -or
        [string]::IsNullOrEmpty($_.Signed) -or
        $_.Signed -notin @('Valid')
    })
    $addedExeSigned = @($addedExeAll | Where-Object {
        -not (& $isScript $_) -and $_.Signed -eq 'Valid'
    })

    Write-Report 'files-added-executables-unsigned' 'Added Executables - Unsigned or Unknown Signature (HIGH PRIORITY)' `
        @($addedExeUnsigned | Sort-Object @{e={[int]$_.RiskScore};Descending=$true}) `
        'read first - unsigned files are the primary indicator of planted code' `
        { param($x)
            $sigLine = if ($x.Signed) { $x.Signed } else { '(signature not collected - rerun with -Hash)' }
            "[$($x.RiskLevel):$($x.RiskScore)] $($x.Path)`n  Size   : $($x.Size) bytes`n  Created: $($x.Created)`n  Written: $($x.Written)`n  Attr   : $($x.Attr)`n  Signed : $sigLine`n  SHA256 : $(if($x.Sha256){$x.Sha256}else{'(not hashed)'})"
        }

try {
    Write-Report 'files-added-executables-signed' 'Added Executables - Valid Authenticode Signature (lower priority)' `
            @($addedExeSigned) `
            'signed by trusted publisher - still review if path is unusual' `
            { param($x)
                "$($x.Path)`n  Size   : $($x.Size) bytes`n  Written: $($x.Written)`n  SHA256 : $(if($x.Sha256){$x.Sha256}else{'(not hashed)'})"
            } `
            -Limit ([int]2000)
} catch {
    Write-Host "[ERROR] files-added-executables-signed failed: $_" -ForegroundColor Red
    Write-Host "[ERROR] Exception: $($_.Exception)" -ForegroundColor Red
    throw
}

    # v2: PROHIBITED CONTENT - scored on content and type-vs-location rather
    # than on executability, and reported first. Under the old extension table
    # a planted creditcards.txt scored 28/100 and sat at entry 431 of 1030 in
    # an unsorted report, between two EdgeWebView locale paks.
    $prohibited = New-Object System.Collections.Generic.List[object]
    foreach ($cand in @($addHi | Where-Object { $_.Type -eq 'F' })) {
        try {
            $pr = Get-ProhibitedScore $cand
        } catch {
            Write-Host "[ERROR] Get-ProhibitedScore failed: $_" -ForegroundColor Red
            throw
        }

        if ($pr.Score -ge 20) {
            try {
                $cand | Add-Member -NotePropertyName ProhScore -NotePropertyValue ([int]$pr.Score) -Force
                $cand | Add-Member -NotePropertyName ProhTags  -NotePropertyValue ([string]$pr.Tags)  -Force
            } catch {
                Write-Host "[ERROR] Add-Member failed: $_" -ForegroundColor Red
                throw
            }

            # let it carry into the quick-scan top findings too
            if ($pr.Score -gt [int]$cand.RiskScore) {
                $cand | Add-Member -NotePropertyName RiskScore -NotePropertyValue $pr.Score -Force
                $cand | Add-Member -NotePropertyName RiskLevel -NotePropertyValue (Get-RiskLevel $pr.Score) -Force
            }
            $prohibited.Add($cand)
        }
    }
    try {
        if ($prohibited.Count -gt 0) {
            # Do not wrap a generic List[object] directly in @(...). Windows
            # PowerShell 5.1 can fail that conversion with ArgumentException:
            # "Argument types do not match". Piping enumerates it safely.
            $prohibited | Sort-Object -Property @{Expression={[int]$_.ProhScore}; Descending=$true} |
                Export-Csv (Join-Path $OutDir 'files_prohibited.csv') -NoTypeInformation -Encoding UTF8
        } else {
            @() | Export-Csv (Join-Path $OutDir 'files_prohibited.csv') -NoTypeInformation -Encoding UTF8
        }
    } catch {
        Write-Host "[ERROR] Prohibited export failed: $_" -ForegroundColor Red
        Write-Host "[ERROR] Exception type: $($_.Exception.GetType().FullName)" -ForegroundColor Red
        throw
    }

    Write-Report 'files-prohibited' 'PROHIBITED / ANOMALOUS CONTENT (READ FIRST)' `
        @($prohibited | Sort-Object @{e={[int]$_.ProhScore};Descending=$true}) `
        'candidates - confirm against the README before deleting' `
        { param($x)
            $pv = if ($x.Preview) { "`n  Preview: $($x.Preview)" } else { '' }
            "[$($x.ProhScore)] $($x.Path)`n  Tags   : $($x.ProhTags)`n  Size   : $($x.Size) bytes  Attr: $($x.Attr)  Written: $($x.Written)$pv"
        } `
        -Limit ([int]500)

    # Suspicious non-exe additions - data files outside known app directories
    # v2: this call previously passed the array unsorted, so ordering was raw
    # hashtable order. Sorted by risk now.
    Write-Report 'files-added-suspicious-data' 'Added Data Files in System/User Paths (REVIEW)' `
        @($addedNonExeSuspect | Sort-Object @{e={[int]$_.RiskScore};Descending=$true}) `
        'non-exe in %WINDIR%/%PD%/Users - read carefully' `
        { param($x)
            $pv = if ($x.Preview) { "`n  Preview: $($x.Preview)" } else { '' }
            "[$($x.RiskScore)] $($x.Path)`n  Size: $($x.Size) bytes  Attr: $($x.Attr)  Written: $($x.Written)$pv"
        } `
        -Limit ([int]2000)

    # App-noise non-exe additions - Steam/Edge/Chrome image assets etc
    Write-Report 'files-added-other' 'Added Non-Executable Files (app directories - likely noise)' `
        $addedNonExeAppNoise `
        'Steam/Edge/Chrome assets - usually safe' `
        { param($x) "$($x.Path)`n  Size: $($x.Size) bytes  Attr: $($x.Attr)  Written: $($x.Written)" } `
        -Limit ([int]2000)

    Write-Report 'files-added-dirs' 'Added Directories (high-signal paths)' `
        @($addHi | Where-Object { $_.Type -eq 'D' }) `
        'new folder structure' `
        { param($x) "$($x.Path)`n  Created: $($x.Created)  Attr: $($x.Attr)" }

    Write-Report 'files-hidden' 'Hidden Files and Directories' `
        @($added | Where-Object { $_.Attr -match 'Hidden' }) `
        '' `
        { param($x) "$($x.Path)`n  Size: $($x.Size) bytes  Attr: $($x.Attr)  Written: $($x.Written)" }

    Write-Report 'files-modified-content' 'Modified Files - Content Changed (SIZE or HASH)' `
        @($chgHi | Where-Object { $_.Delta -match 'HASH|SIZE' } | Sort-Object @{e={[int]$_.RiskScore};Descending=$true}) `
        'replaced-in-place binaries' `
        { param($x)
            "[$($x.RiskLevel):$($x.RiskScore)] $($x.Path)`n  Delta    : $($x.Delta)`n  Size     : $($x.SizeClean) -> $($x.SizeSus)`n  HashClean: $($x.HashClean)`n  HashSus  : $($x.HashSus)"
        }

    Write-Report 'files-modified-meta' 'Modified Files - Metadata Only (ATTR or MTIME)' `
        @($chgHi | Where-Object { $_.Delta -notmatch 'HASH|SIZE' }) `
        'timestomping / attr changes' `
        { param($x)
            "$($x.Path)`n  Delta    : $($x.Delta)`n  AttrClean: $($x.AttrClean)`n  AttrSus  : $($x.AttrSus)`n  Written  : $($x.WrittenClean) -> $($x.WrittenSus)"
        }

    Write-Report 'files-removed' 'Removed Files (high-signal paths)' `
        @($removed | Where-Object { -not $_.LowSignal }) `
        'missing system files' `
        { param($x) "$($x.Path)  [Type:$($x.Type)  Size:$($x.Size)]" }

    Write-Report 'files-added-lowsignal' 'Added Files - Low Signal (WinSxS / servicing)' `
        @($added | Where-Object { $_.LowSignal }) `
        'expected patch noise' `
        { param($x) "$($x.Path)  [$($x.Size)b]" }

    # --- services & drivers ---
    $masterLines.Add("")
    $masterLines.Add("--- SERVICES & DRIVERS ---")

    Write-Report 'services-added' 'New Services' `
        @($svc | Where-Object Change -eq 'ADDED') `
        '' `
        { param($x)
            $d=$x.Detail|ConvertFrom-Json
            "$($x.Key)`n  Path     : $($d.PathName)`n  StartMode: $($d.StartMode)`n  Account  : $($d.StartName)`n  Type     : $($d.ServiceType)"
        }

    Write-Report 'services-modified' 'Modified Services' `
        @($svc | Where-Object Change -eq 'MODIFIED') `
        '' `
        { param($x) "$($x.Key)`n  Changes: $($x.Detail)" }

    Write-Report 'servicedlls' 'New / Changed ServiceDll Values' `
        @($sdll | Where-Object Change -ne 'REMOVED') `
        'svchost-hosted payloads' `
        { param($x) "$($x.Key)  [$($x.Change)]`n  Detail: $($x.Detail)" }

    Write-Report 'drivers-added' 'New Drivers' `
        @($drv | Where-Object Change -eq 'ADDED') `
        'kernel-level implants' `
        { param($x)
            $d=$x.Detail|ConvertFrom-Json
            "$($x.Key)`n  Path     : $($d.PathName)`n  StartMode: $($d.StartMode)`n  State    : $($d.State)"
        }

    # --- persistence ---
    $masterLines.Add("")
    $masterLines.Add("--- PERSISTENCE ---")

    Write-Report 'tasks-added' 'New Scheduled Tasks' `
        @($tsk | Where-Object Change -eq 'ADDED') `
        '' `
        { param($x)
            $d=$x.Detail|ConvertFrom-Json
            "$($x.Key)`n  Actions : $($d.Actions)`n  RunAs   : $($d.UserId)`n  RunLevel: $($d.RunLevel)`n  Triggers: $($d.Triggers)"
        }

    Write-Report 'tasks-modified' 'Modified Scheduled Tasks' `
        @($tsk | Where-Object Change -eq 'MODIFIED') `
        '' `
        { param($x) "$($x.Key)`n  Changes: $($x.Detail)" }

    Write-Report 'autoruns' 'New / Changed Autorun Registry Values' `
        @($aut | Where-Object Change -ne 'REMOVED') `
        'Run keys, Winlogon, LSA, IFEO ...' `
        { param($x) "[$($x.Change)]  $($x.Key)`n  Changes: $($x.Detail)" }

    # --- accounts & network ---
    $masterLines.Add("")
    $masterLines.Add("--- ACCOUNTS & NETWORK ---")

    Write-Report 'accounts' 'Local Account Changes' `
        @($usr | Where-Object Change -ne 'REMOVED') `
        '' `
        { param($x) "[$($x.Change)] $($x.Key)`n  Detail: $($x.Detail)" }

    Write-Report 'groups' 'Local Group Membership Changes' `
        @($grp | Where-Object Change -eq 'ADDED') `
        'new admin members?' `
        { param($x) "[$($x.Change)] $($x.Key)`n  Detail: $($x.Detail)" }

    Write-Report 'listeners' 'New Listening Ports' `
        @($lsn | Where-Object Change -eq 'ADDED') `
        'backdoor ports' `
        { param($x)
            $d=$x.Detail|ConvertFrom-Json
            "$($x.Key)`n  Process: $($d.Process)`n  Path   : $($d.Path)"
        }

    Write-Report 'shares' 'New SMB Shares' `
        @($shr | Where-Object Change -eq 'ADDED') `
        '' `
        { param($x)
            $d=$x.Detail|ConvertFrom-Json
            "$($x.Key)`n  Path       : $($d.Path)`n  Description: $($d.Description)"
        }
}

# ===========================================================================
# v2: CORRELATION PASS
# ===========================================================================
# The highest-value rule in practice: anything referenced by two or more
# INDEPENDENT sources is almost never noise, regardless of what it scored.
#
#   mpssvc          -> services-modified + servicedlls
#   Kidlogger.exe   -> tasks-added + files-added + files-hidden + unsigned-exe
#   Rubble          -> accounts + groups + a new profile-shaped directory
#
# One join surfaces all three without any hand-tuned scoring.
# ---------------------------------------------------------------------------
Head "Correlating findings across sources"

$corr = @{}   # entity -> list of "source :: item"

function Add-Corr([string]$entity, [string]$source, [string]$item) {
    if (-not $entity) { return }
    $e = $entity.ToLowerInvariant().Trim()
    if ($e.Length -lt 4) { return }
    if ($e -match '^(true|false|null|auto|manual|running|stopped|system|windows|microsoft)$') { return }
    if (-not $corr.ContainsKey($e)) { $corr[$e] = New-Object System.Collections.Generic.List[string] }
    $tag = "$source :: $item"
    if (-not $corr[$e].Contains($tag)) { $corr[$e].Add($tag) }
}

# Pull file leaf names and account/service names out of any free text
function Add-CorrFromText([string]$text, [string]$source, [string]$item) {
    if (-not $text) { return }
    foreach ($m in [regex]::Matches($text, '(?i)[^\s",;:()\[\]]+\.[a-z0-9]{2,4}\b')) {
        Add-Corr ([IO.Path]::GetFileName($m.Value.Trim([char[]]@('\','"',',',';')))) $source $item
    }
    foreach ($m in [regex]::Matches($text, '(?i)MACHINE\\([\w .-]+)')) {
        Add-Corr $m.Groups[1].Value $source $item
    }
}

if (-not $HeuristicsOnly) {
    foreach ($r in $addHi)   { Add-Corr ([IO.Path]::GetFileName($r.Path)) 'files-added' $r.Path
                               if ($r.Type -eq 'D') { Add-Corr ([IO.Path]::GetFileName($r.Path.TrimEnd([char]'\'))) 'files-added-dir' $r.Path } }
    foreach ($r in $chgHi)   { Add-Corr ([IO.Path]::GetFileName($r.Path)) 'files-modified' $r.Path }
    foreach ($r in @($added | Where-Object { $_.Attr -match 'Hidden' })) { Add-Corr ([IO.Path]::GetFileName($r.Path)) 'files-hidden' $r.Path }
    foreach ($r in $svc)     { Add-Corr $r.Key 'services' $r.Key; Add-CorrFromText $r.Detail 'services' $r.Key }
    foreach ($r in $sdll)    { Add-Corr $r.Key 'servicedlls' $r.Key; Add-CorrFromText $r.Detail 'servicedlls' $r.Key }
    foreach ($r in $tsk)     { Add-Corr $r.Key 'tasks' $r.Key; Add-CorrFromText $r.Detail 'tasks' $r.Key }
    foreach ($r in $aut)     { Add-CorrFromText $r.Detail 'autoruns' $r.Key }
    foreach ($r in $usr)     { Add-Corr $r.Key 'accounts' $r.Key }
    foreach ($r in $grp)     { Add-CorrFromText $r.Detail 'groups' $r.Key }
    foreach ($r in $drv)     { Add-Corr $r.Key 'drivers' $r.Key; Add-CorrFromText $r.Detail 'drivers' $r.Key }
    foreach ($r in $lsn)     { Add-CorrFromText $r.Detail 'listeners' $r.Key }
}
foreach ($h in $heur)        { Add-Corr $h.Item "heur:$($h.Category)" $h.Item
                               Add-CorrFromText $h.Item "heur:$($h.Category)" $h.Category
                               Add-CorrFromText $h.Why  "heur:$($h.Category)" $h.Category }

$correlated = @(
    $corr.GetEnumerator() | ForEach-Object {
        $sources = @($_.Value | ForEach-Object { ($_ -split ' :: ')[0] } | Sort-Object -Unique)
        if ($sources.Count -ge 2) {
            [pscustomobject]@{
                Entity      = $_.Key
                SourceCount = $sources.Count
                Sources     = ($sources -join ', ')
                Evidence    = ($_.Value -join ' | ')
            }
        }
    }
) | Sort-Object @{e={[int]$_.SourceCount};Descending=$true}, Entity

$correlated | Export-Csv (Join-Path $OutDir 'correlated.csv') -NoTypeInformation -Encoding UTF8

Write-Report 'correlated' 'CORRELATED FINDINGS (2+ independent sources) - READ FIRST' `
    @($correlated) `
    'cross-referenced - noise almost never appears twice' `
    { param($x) "[$($x.SourceCount) sources] $($x.Entity)`n  Seen in : $($x.Sources)`n  Evidence: $($x.Evidence)" } `
    -Limit ([int]300)

Say ("  {0,-40} {1,5} entities" -f 'correlated', $correlated.Count) $(if($correlated.Count){'Yellow'}else{'DarkGray'})

# ===========================================================================
# MASTER INDEX  (REPORT.txt)
# ===========================================================================
$masterLines.Add("")
$masterLines.Add("-" * 80)
$masterLines.Add("Completed in $([int]$sw.Elapsed.TotalSeconds)s")
$masterLines.Add("Raw CSVs   : $OutDir")
$masterLines.Add("Reports    : $reportsDir")
$masterLines | Out-File (Join-Path $OutDir 'REPORT.txt') -Encoding UTF8

# ===========================================================================
# INTEGRATED QUICK-SCAN FOR IMMEDIATE TRIAGE
# ===========================================================================

Write-Host ""
Write-Host "=== QUICK-SCAN: TOP FINDINGS ===" -ForegroundColor Cyan

$quickScanDir = Join-Path $OutDir 'quick-scan'
$null = New-Item -ItemType Directory -Force -Path $quickScanDir

$allFindings = New-Object System.Collections.Generic.List[object]

# Scan all CSVs for HIGH+ risk findings
$csvFiles = @(
    'files_added.csv'
    'files_changed.csv'
    'files_removed.csv'
    'services_diff.csv'
    'drivers_diff.csv'
    'tasks_diff.csv'
    'autoruns_diff.csv'
    'listeners_diff.csv'
)

foreach ($csvFile in $csvFiles) {
    $csvPath = Join-Path $OutDir $csvFile
    if (-not (Test-Path $csvPath)) { continue }

    $rows = Microsoft.PowerShell.Utility\Import-Csv $csvPath -ErrorAction SilentlyContinue
    if (-not $rows) { continue }

    foreach ($row in $rows) {
        # Extract risk score
        $score = 50
        if ($row.RiskScore) {
            $null = [int]::TryParse($row.RiskScore, [ref]$score)
        }

        # Only keep HIGH (60+) and CRITICAL (80+)
        if ($score -ge 60) {
            $display = if ($row.Path) { $row.Path } `
                      elseif ($row.Key) { $row.Key } `
                      elseif ($row.Item) { $row.Item } `
                      else { ($row | ConvertTo-Json -Compress).Substring(0, 80) }

            $level = if ($score -ge 80) { 'CRITICAL' } else { 'HIGH' }

            $allFindings.Add([pscustomobject]@{
                Score = $score
                Level = $level
                Type = $csvFile -replace '\.csv$'
                Item = $display
                Row = $row
            })
        }
    }
}

if ($allFindings.Count -gt 0) {
    # Sort by score (highest first)
    $sorted = $allFindings | Sort-Object @{e={[int]$_.Score};Descending=$true}

    # Show top 10 on console
    $consoleCount = [Math]::Min(10, [int]$sorted.Count)
    Write-Host ""
    Write-Host "Found $($sorted.Count) HIGH+ risk findings. Top ${consoleCount}:" -ForegroundColor Yellow
    Write-Host ""

    for ($i = 0; $i -lt $consoleCount; $i++) {
        $f = $sorted[$i]
        $color = if ($f.Level -eq 'CRITICAL') { 'Red' } else { 'Yellow' }
        Write-Host "$($i+1). [$($f.Level):$($f.Score)] $($f.Type)" -ForegroundColor $color
        Write-Host "   $($f.Item.Substring(0, [Math]::Min(100, [int]$f.Item.Length)))"
    }

    if ($sorted.Count -gt $consoleCount) {
        Write-Host ""
        Write-Host "... and $($sorted.Count - $consoleCount) more findings." -ForegroundColor Gray
    }

    # Generate TOP-FINDINGS.txt
    $topFile = Join-Path $quickScanDir 'TOP-FINDINGS.txt'
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("=" * 90)
    $lines.Add(" TOP CRITICAL FINDINGS - REVIEW IMMEDIATELY")
    $lines.Add(" Generated: $(Get-Date -Format 'u')")
    $lines.Add(" Total: $($sorted.Count) findings")
    $lines.Add("=" * 90)
    $lines.Add("")

    $topCount = [Math]::Min(20, [int]$sorted.Count)
    for ($i = 0; $i -lt $topCount; $i++) {
        $f = $sorted[$i]
        $lines.Add("")
        $lines.Add(" $($i+1). [$($f.Level) : $($f.Score)] $($f.Type)")
        $lines.Add("    $($f.Item)")
    }

    if ($sorted.Count -gt 20) {
        $lines.Add("")
        $lines.Add(" ... and $($sorted.Count - 20) more findings.")
        $lines.Add(" See quick-scan/*.csv files for complete list.")
    }

    $lines | Out-File $topFile -Encoding UTF8

    # Generate RISK-SUMMARY.txt
    $summaryFile = Join-Path $quickScanDir 'RISK-SUMMARY.txt'
    $critCount = @($sorted | Where-Object { $_.Level -eq 'CRITICAL' }).Count
    $highCount = @($sorted | Where-Object { $_.Level -eq 'HIGH' }).Count

    $sumLines = @(
        "=" * 72
        " QUICK-SCAN RISK SUMMARY"
        " Generated: $(Get-Date -Format 'u')"
        "=" * 72
        ""
        " CRITICAL  : $critCount findings (score 80+)"
        " HIGH      : $highCount findings (score 60-79)"
        " TOTAL     : $($sorted.Count) findings"
        ""
        "BREAKDOWN BY CATEGORY:"
        ""
    )

    foreach ($type in ($sorted.Type | Sort-Object -Unique)) {
        $count = @($sorted | Where-Object Type -eq $type).Count
        $sumLines += "  $type : $count"
    }

    $sumLines += ""
    $sumLines += "NEXT STEPS:"
    $sumLines += "1. Review TOP-FINDINGS.txt (this directory)"
    $sumLines += "2. Check /reports/ for detailed analysis"
    $sumLines += "3. Use /quick-scan/*.csv for drill-down"

    $sumLines | Out-File $summaryFile -Encoding UTF8

    # Create filtered CSVs (CRITICAL only)
    foreach ($level in @('CRITICAL', 'HIGH')) {
        $filtered = $sorted | Where-Object { $_.Level -eq $level }
        if ($filtered.Count -eq 0) { continue }

        foreach ($type in ($filtered.Type | Sort-Object -Unique)) {
            $typeRows = @($filtered | Where-Object Type -eq $type | Select-Object -ExpandProperty Row)
            if ($typeRows.Count -eq 0) { continue }

            $outFile = Join-Path $quickScanDir "$type.$level.csv"
            $typeRows | Microsoft.PowerShell.Utility\Export-Csv $outFile -NoTypeInformation -Encoding UTF8 -Force
        }
    }

    Write-Host ""
    Write-Host "[+] TOP-FINDINGS.txt" -ForegroundColor Green
    Write-Host "    $topFile" -ForegroundColor Cyan
    Write-Host "[+] RISK-SUMMARY.txt" -ForegroundColor Green
    Write-Host "    $summaryFile" -ForegroundColor Cyan
    Write-Host "[+] Filtered CSVs (CRITICAL/HIGH only)" -ForegroundColor Green
    Write-Host "    $quickScanDir\*.CRITICAL.csv" -ForegroundColor Cyan
    Write-Host "    $quickScanDir\*.HIGH.csv" -ForegroundColor Cyan
} else {
    Write-Host ""
    Write-Host "[+] No HIGH+ risk findings detected" -ForegroundColor Green
}

# ===========================================================================
# CONSOLE SUMMARY
# ===========================================================================
Log-Report ""
Log-Report "=================================================================="
Log-Report " SUMMARY"
Log-Report "=================================================================="
Log-Report "  $(@($heur|Where-Object Severity -eq 'HIGH').Count) HIGH + $(@($heur|Where-Object Severity -eq 'MED').Count) MED heuristic findings"
if (-not $HeuristicsOnly) {
    Log-Report "  Files  : $($addHi.Count) added (high-signal) | $($chgHi.Count) modified (high-signal) | $(@($removed|Where-Object{-not $_.LowSignal}).Count) removed"
    Log-Report "  Signature filter skipped  : $sigCleared validly-signed files (not in diff)"
    Log-Report "  Added executables : $($addedExeUnsigned.Count) unsigned/unknown  |  $($addedExeSigned.Count) signed"
    Log-Report "  Suspicious data files in system paths : $($addedNonExeSuspect.Count)  (see files-added-suspicious-data.txt)"
    Log-Report "  PROHIBITED content candidates : $($prohibited.Count)  (see files-prohibited.txt)"
    Log-Report "  Services: $(@($svc|Where-Object Change -eq 'ADDED').Count) new | $(@($drv|Where-Object Change -eq 'ADDED').Count) new drivers | $(@($tsk|Where-Object Change -eq 'ADDED').Count) new tasks"
    Log-Report "  Autoruns: $(@($aut|Where-Object Change -ne 'REMOVED').Count) changes | Listeners: $(@($lsn|Where-Object Change -eq 'ADDED').Count) new | Groups: $(@($grp|Where-Object Change -eq 'ADDED').Count) new members"
}
Log-Report "  Correlated entities (2+ sources) : $($correlated.Count)  (see correlated.txt)"
Log-Report ""
Say "Master index : $(Join-Path $OutDir 'REPORT.txt')"  'Green'
Say "Per-category : $reportsDir\*.txt"                   'Green'
Say "Raw CSVs     : $OutDir\*.csv"                       'Green'
