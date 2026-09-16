#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Captures a Process Monitor (Procmon) trace scoped to one or more PIDs, exports it to CSV, and
    lists every registry location the PID(s) touched.

.DESCRIPTION
    Drives Sysinternals Procmon from the command line to record file/registry/process/network
    activity system-wide, then filters the resulting log down to just the target PID(s) and
    saves it as CSV. Procmon has no CLI switch to filter by PID at capture time (that requires
    a GUI-built .pmc filter file), so this captures everything to a backing file and filters
    on export instead - simpler and no binary .pmc file to maintain.

    Also writes a "_registry.txt" file alongside the CSV: every unique key/value path touched by
    a Reg* operation (RegOpenKey, RegSetValue, RegQueryValue, ...) for the target PID(s), one per
    line, sorted.

    Two capture modes:
      - Fixed duration: pass -DurationSeconds, Procmon stops itself after N seconds (/Runtime).
      - Until the process exits: omit -DurationSeconds (or pass 0); the script waits for every
        target PID to exit, then sends Procmon /Terminate. Note /Terminate closes ALL Procmon
        instances on the box, not just the one this script started.

.PARAMETER ProcessId
    One or more PIDs to trace. Must currently be running unless -Force is passed.

.PARAMETER DurationSeconds
    Capture length in seconds. 0 (default) = capture until every target PID exits.

.PARAMETER OutputDir
    Directory for the .pml backing file and .csv exports. Default: .\ProcmonCaptures next to
    this script.

.PARAMETER ProcmonPath
    Path to Procmon.exe/Procmon64.exe. Default: auto-detect - checks the copy bundled under
    .\SysinternalsSuite, then PATH.

.PARAMETER KeepIntermediateFiles
    Keep the raw .pml and the unfiltered "_all.csv" alongside the filtered CSV. Default: deletes
    both once the filtered CSV is written (the .pml can get large fast).

.PARAMETER Force
    Skip the "process is currently running" check before capture starts.

.EXAMPLE
    .\Monitor-ProcessProcmon.ps1 -ProcessId 4821 -DurationSeconds 60
    Traces PID 4821 for 60 seconds, writes a filtered CSV and a registry-locations .txt to
    .\ProcmonCaptures.

.EXAMPLE
    .\Monitor-ProcessProcmon.ps1 -ProcessId 4821,5010 -KeepIntermediateFiles
    Traces both PIDs until they both exit, keeping the raw .pml and full unfiltered CSV too.

.NOTES
    Run elevated - Procmon needs it to load its kernel driver. First run on a box also pops the
    Sysinternals EULA unless /AcceptEula has already been accepted for that user (this script
    always passes /AcceptEula).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [Alias('PID')]
    [int[]] $ProcessId,

    [int]    $DurationSeconds = 0,
    [Alias('Path')]
    [string] $OutputDir       = (Join-Path $PSScriptRoot 'ProcmonCaptures'),
    [string] $ProcmonPath,
    [switch] $KeepIntermediateFiles,
    [switch] $Force
)

$ErrorActionPreference = 'Stop'

function Log ($m, $c = 'Gray') { Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $m" -ForegroundColor $c }

# ---------------------------------------------------------------------------
# Resolve Procmon executable
# ---------------------------------------------------------------------------
if (-not $ProcmonPath) {
    $exeName    = if ([Environment]::Is64BitOperatingSystem) { 'Procmon64.exe' } else { 'Procmon.exe' }
    $bundled    = Join-Path $PSScriptRoot "SysinternalsSuite\$exeName"
    $onPath     = Get-Command $exeName -ErrorAction SilentlyContinue
    $onPathAlt  = Get-Command 'Procmon.exe' -ErrorAction SilentlyContinue

    if     (Test-Path $bundled) { $ProcmonPath = $bundled }
    elseif ($onPath)            { $ProcmonPath = $onPath.Source }
    elseif ($onPathAlt)         { $ProcmonPath = $onPathAlt.Source }
    else {
        throw "Procmon not found. Checked '$bundled' and PATH. Pass -ProcmonPath explicitly or " +
              "download it from https://learn.microsoft.com/sysinternals/downloads/procmon."
    }
}
if (-not (Test-Path $ProcmonPath)) { throw "ProcmonPath '$ProcmonPath' does not exist." }
Log "Using Procmon: $ProcmonPath" Cyan

# ---------------------------------------------------------------------------
# Validate target PID(s)
# ---------------------------------------------------------------------------
$running = @()
foreach ($id in $ProcessId) {
    $p = Get-Process -Id $id -ErrorAction SilentlyContinue
    if ($p) {
        $running += $id
        Log "Target PID $id is running" Green
    } elseif (-not $Force) {
        throw "PID $id is not currently running. Pass -Force to capture anyway (e.g. it's about to be started)."
    } else {
        Log "PID $id is not currently running (continuing - -Force was passed)" Yellow
    }
}

# ---------------------------------------------------------------------------
# Output paths
# ---------------------------------------------------------------------------
$null   = New-Item -ItemType Directory -Force -Path $OutputDir
$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$tag    = ($ProcessId -join '_')
$pml    = Join-Path $OutputDir "procmon_pid${tag}_$stamp.pml"
$csvAll = Join-Path $OutputDir "procmon_pid${tag}_${stamp}_all.csv"
$csvOut = Join-Path $OutputDir "procmon_pid${tag}_$stamp.csv"
$regOut = Join-Path $OutputDir "procmon_pid${tag}_${stamp}_registry.txt"

# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------
$captureArgs = @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', $pml)
if ($DurationSeconds -gt 0) { $captureArgs += @('/Runtime', $DurationSeconds) }

Log "Starting capture -> $pml" Cyan
$capture = Start-Process -FilePath $ProcmonPath -ArgumentList $captureArgs -PassThru

if ($DurationSeconds -gt 0) {
    Log "Capturing for $DurationSeconds second(s) (Procmon will self-terminate)..." Cyan
    $capture.WaitForExit()
} else {
    if ($running.Count -eq 0) {
        throw "No PIDs were running at capture start and -DurationSeconds was not set - nothing to wait on."
    }
    Log "Capturing until PID(s) $($running -join ', ') exit (Ctrl+C to abort early)..." Cyan
    Wait-Process -Id $running -ErrorAction SilentlyContinue
    Log 'Target process(es) exited - stopping Procmon (/Terminate closes all Procmon instances on this box)...' Cyan
    Start-Process -FilePath $ProcmonPath -ArgumentList '/Terminate' -Wait
}

# give the driver a moment to flush the backing file after termination
Start-Sleep -Seconds 2
if (-not (Test-Path $pml)) { throw "Expected backing file '$pml' was not created - capture failed." }

# ---------------------------------------------------------------------------
# Export PML -> CSV (full trace, unfiltered)
# ---------------------------------------------------------------------------
Log "Exporting trace to CSV -> $csvAll" Cyan
Start-Process -FilePath $ProcmonPath `
    -ArgumentList @('/OpenLog', $pml, '/SaveAs', $csvAll, '/Quiet', '/Minimized') `
    -Wait

if (-not (Test-Path $csvAll)) { throw "Expected export '$csvAll' was not created." }

# ---------------------------------------------------------------------------
# Filter to target PID(s)
# ---------------------------------------------------------------------------
Log 'Filtering export to target PID(s)...' Cyan

# Module-qualified so a shadowing function/alias for Import-Csv/Export-Csv/Out-File anywhere on
# $env:PSModulePath or in the caller's profile (common on locked-down servers) can't intercept
# these calls and silently reject parameters (e.g. -Path) the real cmdlet accepts fine.
$rows = Microsoft.PowerShell.Utility\Import-Csv $csvAll
if ($rows.Count -eq 0) {
    Log 'Export is empty - nothing captured.' Yellow
} else {
    try {
        $pidCol = ($rows[0].PSObject.Properties.Name | Where-Object { $_ -match '^PID$' } | Select-Object -First 1)
        if (-not $pidCol) { throw "Could not find a PID column in '$csvAll'. Columns present: $($rows[0].PSObject.Properties.Name -join ', ')" }

        # Process Name is stripped everywhere, not just the filtered output - it's already implied
        # by the PID we filtered on, and it's the column Procmon repeats on every single row.
        $nameCol = ($rows[0].PSObject.Properties.Name | Where-Object { $_ -match '^Process Name$' } | Select-Object -First 1)
        if ($nameCol) { $rows = $rows | Select-Object -ExcludeProperty $nameCol -Property * }

        $filtered = $rows | Where-Object { $ProcessId -contains [int]$_.$pidCol }
        $filtered | Microsoft.PowerShell.Utility\Export-Csv -Path $csvOut -NoTypeInformation
        Log "$($filtered.Count) of $($rows.Count) event(s) matched PID(s) $($ProcessId -join ', ')" Green

        # If the unfiltered export is being kept, re-save it too so Process Name doesn't survive
        # in that file either.
        if ($KeepIntermediateFiles -and $nameCol) {
            $rows | Microsoft.PowerShell.Utility\Export-Csv -Path $csvAll -NoTypeInformation -Force
        }

        # ---------------------------------------------------------------------------
        # Registry access locations - every unique key/value path touched by a Reg* operation
        # ---------------------------------------------------------------------------
        $opCol   = ($rows[0].PSObject.Properties.Name | Where-Object { $_ -match '^Operation$' } | Select-Object -First 1)
        $pathCol = ($rows[0].PSObject.Properties.Name | Where-Object { $_ -match '^Path$' }      | Select-Object -First 1)
        if ($opCol -and $pathCol) {
            $regPaths = $filtered |
                Where-Object { $_.$opCol -match '^Reg' } |
                ForEach-Object { $_.$pathCol } |
                Where-Object { $_ } |
                Sort-Object -Unique

            $regPaths | Microsoft.PowerShell.Utility\Out-File -FilePath $regOut -Encoding UTF8
            Log "$($regPaths.Count) unique registry location(s) -> $regOut" Green
        } else {
            Log "Could not find Operation/Path columns - skipping registry location list." Yellow
        }
    } catch {
        # ParameterBindingException et al. render with the outer script's invocation info by
        # default, hiding which internal line/cmdlet actually failed - surface the real one.
        Log "FAILED at '$($_.InvocationInfo.Line.Trim())' (line $($_.InvocationInfo.ScriptLineNumber)): $($_.Exception.Message)" Red
        throw
    }
}

if (-not $KeepIntermediateFiles) {
    Remove-Item $csvAll, $pml -ErrorAction SilentlyContinue
    Log 'Removed intermediate .pml and unfiltered CSV (pass -KeepIntermediateFiles to retain them).' Gray
}

Log "Done -> $csvOut" Green
if (Test-Path $regOut) { Log "Registry locations -> $regOut" Green }

# ---------------------------------------------------------------------------
# Split CSV by Operation Type (automatic)
# ---------------------------------------------------------------------------
try {
    Log 'Splitting events by Operation type...' Cyan

    $splitRows = Microsoft.PowerShell.Utility\Import-Csv -Path $csvOut

    if ($splitRows -and $splitRows.Count -gt 0) {
        $operationColumn = $splitRows[0].PSObject.Properties.Name |
            Where-Object { $_ -eq 'Operation' } |
            Select-Object -First 1

        if ($operationColumn) {
            $outputDir = Split-Path -Parent $csvOut
            $splitStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            $splitCount = 0

            $operationGroups = $splitRows | Group-Object -Property $operationColumn

            foreach ($group in $operationGroups) {
                $opType = [string]$group.Name
                $safe = [regex]::Replace($opType, '[\\/:*?"<>|]', '_')
                $safe = $safe -replace '_+', '_'
                $safe = $safe.Trim('_')

                if ([string]::IsNullOrWhiteSpace($safe)) {
                    $safe = 'unknown'
                }

                $outFile = Join-Path $outputDir ("procmon_pid{0}_{1}_op_{2}.csv" -f $tag, $splitStamp, $safe)
                $group.Group | Microsoft.PowerShell.Utility\Export-Csv -Path $outFile -NoTypeInformation -Force

                Log ("  {0} : {1} event(s)" -f $opType, $group.Count) Gray
                $splitCount++
            }

            Log ("Created {0} file(s) grouped by Operation type." -f $splitCount) Green
        }
        else {
            Log 'Could not find the Operation column; skipping per-operation CSV files.' Yellow
        }
    }
    else {
        Log 'Filtered CSV contains no rows; skipping per-operation CSV files.' Yellow
    }
}
catch {
    Log ("Error splitting by Operation: {0}" -f $_.Exception.Message) Yellow
}

$csvOut
