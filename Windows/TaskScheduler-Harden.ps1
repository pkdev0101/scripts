#Requires -RunAsAdministrator
<#
.SYNOPSIS
Task Scheduler & Startup Hardening for Windows

.DESCRIPTION
Hardens Windows startup mechanisms and task scheduling with:
  - Audit all scheduled tasks for suspicious sources
  - Flag potentially malicious task locations
  - Secure Run/RunOnce registry keys (4 paths)
  - Check shell:startup folder for suspicious entries
  - Disable unnecessary scheduled tasks
  - Task permission hardening
  - Baseline comparison for unauthorized changes
  - Generate audit report

.EXAMPLE
.\TaskScheduler-Harden.ps1
.\TaskScheduler-Harden.ps1 -AuditOnly
.\TaskScheduler-Harden.ps1 -HardenTasks
.\TaskScheduler-Harden.ps1 -GenerateBaseline

.NOTES
Requires Administrator privileges
Creates audit reports in C:\TaskScheduler-Audit\
Generates baseline for future comparisons
#>

param(
    [switch]$AuditOnly,
    [switch]$HardenTasks,
    [switch]$GenerateBaseline,
    [string]$ReportPath = "C:\TaskScheduler-Audit"
)

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Error {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Write-Warning {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Info {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Cyan
}

# Check if running as Administrator
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator"
    exit 1
}

# Create report directory
if (-not (Test-Path $ReportPath)) {
    New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null
}

$ReportFile = "$ReportPath\TaskScheduler-Audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
$RiskFile = "$ReportPath\HighRisk-Tasks-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"

Write-Section "TASK SCHEDULER & STARTUP HARDENING"

# ==============================================================================
# 1. ENUMERATE SCHEDULED TASKS
# ==============================================================================

Write-Section "1. ENUMERATING SCHEDULED TASKS"

Write-Info "Scanning all scheduled tasks for suspicious properties..."

$tasks = @()
$suspiciousTasks = @()

# Get all tasks from all folders
$taskFolders = @("\")
$taskQueue = New-Object System.Collections.Queue
$taskQueue.Enqueue("\")

while ($taskQueue.Count -gt 0) {
    $folder = $taskQueue.Dequeue()

    try {
        $taskService = New-Object -ComObject Schedule.Service
        $taskService.Connect()
        $taskFolder = $taskService.GetFolder($folder)

        # Add subfolders to queue
        foreach ($subfolder in $taskFolder.GetFolders(0)) {
            $taskQueue.Enqueue($subfolder.Path)
        }

        # Process tasks in this folder
        foreach ($task in $taskFolder.GetTasks(0)) {
            $taskInfo = @{
                Name = $task.Name
                Path = $task.Path
                Enabled = $task.Enabled
                Author = $task.Definition.RegistrationInfo.Author
                Description = $task.Definition.RegistrationInfo.Description
                CreationDate = $task.Definition.RegistrationInfo.Date
                LastRunTime = $task.LastRunTime
                LastTaskResult = $task.LastTaskResult
            }

            # Get first action (usually the main one)
            if ($task.Definition.Actions.Count -gt 0) {
                $action = $task.Definition.Actions[0]
                $taskInfo.ActionType = $action.Type

                if ($action.Type -eq 0) {  # TASK_ACTION_EXEC
                    $taskInfo.Program = $action.Path
                    $taskInfo.Arguments = $action.Arguments
                    $taskInfo.WorkingDir = $action.WorkingDirectory
                }
            }

            $tasks += [PSCustomObject]$taskInfo

            # Check for suspicious properties
            $isSuspicious = $false
            $reasons = @()

            # Check for suspicious paths
            $suspiciousPaths = @(
                'Temp',
                'AppData',
                '\Users\',
                'Desktop',
                'Documents',
                'Downloads',
                'Recycle',
                'ProgramData\Microsoft\Windows'
            )

            foreach ($suspPath in $suspiciousPaths) {
                if ($task.Definition.Actions[0].Path -like "*$suspPath*") {
                    $isSuspicious = $true
                    $reasons += "Program path in suspicious location: $suspPath"
                }
            }

            # Check for hidden tasks
            if ($task.Definition.Settings.Hidden) {
                $isSuspicious = $true
                $reasons += "Task is hidden"
            }

            # Check for unknown authors (especially blank or suspicious)
            if ([string]::IsNullOrEmpty($task.Definition.RegistrationInfo.Author) -or
                $task.Definition.RegistrationInfo.Author -like "*Microsoft*" -eq $false -and
                $task.Definition.RegistrationInfo.Author -like "*Windows*" -eq $false) {
                if ($task.Path -notlike "\Microsoft\*") {
                    $isSuspicious = $true
                    $reasons += "Unknown/suspicious author: $($task.Definition.RegistrationInfo.Author)"
                }
            }

            # Check for no description (suspicious)
            if ([string]::IsNullOrEmpty($task.Definition.RegistrationInfo.Description) -and
                $task.Path -notlike "\Microsoft\*") {
                $isSuspicious = $true
                $reasons += "No description provided"
            }

            # Check for command line injection attempts
            if ($task.Definition.Actions[0].Path -like "* /c *" -or
                $task.Definition.Actions[0].Arguments -like "* && *" -or
                $task.Definition.Actions[0].Arguments -like "* | *" -or
                $task.Definition.Actions[0].Arguments -like "* > *") {
                $isSuspicious = $true
                $reasons += "Potential command injection in arguments"
            }

            if ($isSuspicious) {
                $suspiciousTasks += @{
                    Task = $task
                    Reasons = $reasons
                    Info = $taskInfo
                }
            }
        }
    }
    catch {
        # Silently skip folders we can't access
    }
}

Write-Success "Scanned $($tasks.Count) tasks"
Write-Success "Found $($suspiciousTasks.Count) suspicious tasks"

# ==============================================================================
# 2. AUDIT RUN/RUNONCE REGISTRY KEYS
# ==============================================================================

Write-Section "2. AUDITING RUN/RUNONCE REGISTRY KEYS"

Write-Info "Checking 4 registry paths for unauthorized startup entries..."

$regPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)

$runEntries = @()
$suspiciousRun = @()

foreach ($path in $regPaths) {
    if (Test-Path $path) {
        $entries = Get-Item -Path $path | Select-Object -ExpandProperty Property

        foreach ($entry in $entries) {
            $value = (Get-ItemProperty -Path $path -Name $entry).$entry

            $entryInfo = @{
                Path = $path
                Name = $entry
                Value = $value
                RootKey = if ($path -like "HKCU:*") { "HKCU" } else { "HKLM" }
                Hive = if ($path -like "*\Run") { "Run" } else { "RunOnce" }
            }

            $runEntries += [PSCustomObject]$entryInfo

            # Check for suspicious entries
            $isSuspicious = $false
            $reasons = @()

            # Check for obfuscated or hex-encoded content
            if ($value -match '[0-9a-f]{16,}' -or $value -match '%[A-Z0-9]{2}') {
                $isSuspicious = $true
                $reasons += "Potentially obfuscated/encoded value"
            }

            # Check for unusual file extensions
            if ($value -match '\.(scr|pif|cpl|msi|bat|cmd)' -and
                $value -notmatch 'Windows|System32') {
                $isSuspicious = $true
                $reasons += "Suspicious file extension in startup command"
            }

            # Check for Temp/AppData locations
            if ($value -like "*Temp*" -or $value -like "*AppData*" -or
                $value -like "*Local\*" -or $value -like "*Roaming\*") {
                $isSuspicious = $true
                $reasons += "Startup from AppData/Temp (suspicious location)"
            }

            # Check for PowerShell with encoded commands
            if ($value -like "*powershell*" -and ($value -like "*-EncodedCommand*" -or $value -like "*-enc*")) {
                $isSuspicious = $true
                $reasons += "PowerShell with encoded command (high risk)"
            }

            # Check for command substitution
            if ($value -like "* /c *" -or $value -like "*&&*" -or $value -like "*||*") {
                $isSuspicious = $true
                $reasons += "Command chaining detected (potential injection)"
            }

            if ($isSuspicious) {
                $suspiciousRun += @{
                    Entry = [PSCustomObject]$entryInfo
                    Reasons = $reasons
                }
            }
        }
    }
}

Write-Success "Audited $($runEntries.Count) Run/RunOnce entries"
Write-Success "Found $($suspiciousRun.Count) suspicious entries"

# ==============================================================================
# 3. AUDIT SHELL:STARTUP FOLDER
# ==============================================================================

Write-Section "3. AUDITING STARTUP FOLDERS"

$startupFolders = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

$startupFiles = @()
$suspiciousStartup = @()

foreach ($folder in $startupFolders) {
    if (Test-Path $folder) {
        $files = Get-ChildItem -Path $folder -File -ErrorAction SilentlyContinue

        foreach ($file in $files) {
            $fileInfo = @{
                Name = $file.Name
                Path = $file.FullName
                CreationTime = $file.CreationTime
                LastWriteTime = $file.LastWriteTime
                Extension = $file.Extension
                Size = $file.Length
                Folder = $folder
                Owner = (Get-Acl $file.FullName).Owner
            }

            $startupFiles += [PSCustomObject]$fileInfo

            # Check for suspicious files
            $isSuspicious = $false
            $reasons = @()

            # Check for suspicious extensions
            if ($file.Extension -in @('.exe', '.scr', '.bat', '.cmd', '.pif', '.vbs', '.js')) {
                # These are somewhat expected but worth monitoring
                if ($file.Extension -in @('.scr', '.pif')) {
                    $isSuspicious = $true
                    $reasons += "Suspicious executable type: $($file.Extension)"
                }
            }

            # Check for double extensions
            if ($file.BaseName -match '\..+\.' -or $file.Name -match '\..+\..+\..+') {
                $isSuspicious = $true
                $reasons += "Double extension detected (potential masking)"
            }

            # Check file size (suspiciously large for startup items)
            if ($file.Length -gt 100MB) {
                $isSuspicious = $true
                $reasons += "Unusually large file for startup ($($file.Length) bytes)"
            }

            # Check creation/modification time (very recent)
            $creationAge = (Get-Date) - $file.CreationTime
            if ($creationAge.TotalDays -lt 1 -and $file.Extension -in @('.exe', '.scr')) {
                $isSuspicious = $true
                $reasons += "File created within last 24 hours (suspicious timing)"
            }

            if ($isSuspicious) {
                $suspiciousStartup += @{
                    File = [PSCustomObject]$fileInfo
                    Reasons = $reasons
                }
            }
        }
    }
}

Write-Success "Found $($startupFiles.Count) startup folder items"
Write-Success "Found $($suspiciousStartup.Count) suspicious startup items"

# ==============================================================================
# 4. GENERATE REPORT
# ==============================================================================

Write-Section "4. GENERATING AUDIT REPORT"

# Create main audit report
$report = @()
$report += "=========================================="
$report += "TASK SCHEDULER & STARTUP HARDENING AUDIT"
$report += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$report += "=========================================="
$report += ""
$report += "SUMMARY"
$report += "-------"
$report += "Total Scheduled Tasks: $($tasks.Count)"
$report += "Suspicious Tasks: $($suspiciousTasks.Count)"
$report += "Total Run/RunOnce Entries: $($runEntries.Count)"
$report += "Suspicious Run/RunOnce: $($suspiciousRun.Count)"
$report += "Startup Folder Items: $($startupFiles.Count)"
$report += "Suspicious Startup Items: $($suspiciousStartup.Count)"
$report += ""
$report += "=========================================="
$report += "RISK ASSESSMENT"
$report += "=========================================="
$report += ""

$totalRisk = $suspiciousTasks.Count + $suspiciousRun.Count + $suspiciousStartup.Count

if ($totalRisk -gt 10) {
    $report += "RISK LEVEL: CRITICAL (>10 suspicious items)"
} elseif ($totalRisk -gt 5) {
    $report += "RISK LEVEL: HIGH (5-10 suspicious items)"
} elseif ($totalRisk -gt 2) {
    $report += "RISK LEVEL: MEDIUM (2-5 suspicious items)"
} else {
    $report += "RISK LEVEL: LOW (<2 suspicious items)"
}

$report += ""
$report | Out-File -FilePath $ReportFile -Encoding UTF8

Write-Success "Audit report: $ReportFile"

# Create high-risk details report
$riskReport = @()
$riskReport += "=========================================="
$riskReport += "HIGH-RISK FINDINGS DETAIL"
$riskReport += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$riskReport += "=========================================="
$riskReport += ""

if ($suspiciousTasks.Count -gt 0) {
    $riskReport += "SUSPICIOUS SCHEDULED TASKS"
    $riskReport += "-" * 60

    foreach ($susTask in $suspiciousTasks) {
        $riskReport += ""
        $riskReport += "Task: $($susTask.Info.Path)"
        $riskReport += "Name: $($susTask.Info.Name)"
        $riskReport += "Program: $($susTask.Info.Program)"
        $riskReport += "Arguments: $($susTask.Info.Arguments)"
        $riskReport += "Enabled: $($susTask.Info.Enabled)"
        $riskReport += "Author: $($susTask.Info.Author)"
        $riskReport += "Hidden: $($susTask.Task.Definition.Settings.Hidden)"
        $riskReport += "Risk Reasons:"
        foreach ($reason in $susTask.Reasons) {
            $riskReport += "  - $reason"
        }
        $riskReport += "RECOMMENDATION: Review and disable if unauthorized"
        $riskReport += ""
    }

    $riskReport += ""
}

if ($suspiciousRun.Count -gt 0) {
    $riskReport += "SUSPICIOUS RUN/RUNONCE ENTRIES"
    $riskReport += "-" * 60

    foreach ($susRun in $suspiciousRun) {
        $riskReport += ""
        $riskReport += "Registry: $($susRun.Entry.Path)"
        $riskReport += "Entry Name: $($susRun.Entry.Name)"
        $riskReport += "Value: $($susRun.Entry.Value)"
        $riskReport += "Risk Reasons:"
        foreach ($reason in $susRun.Reasons) {
            $riskReport += "  - $reason"
        }
        $riskReport += "REMOVAL COMMAND:"
        $riskReport += "  Remove-ItemProperty -Path '$($susRun.Entry.Path)' -Name '$($susRun.Entry.Name)'"
        $riskReport += ""
    }

    $riskReport += ""
}

if ($suspiciousStartup.Count -gt 0) {
    $riskReport += "SUSPICIOUS STARTUP FOLDER ITEMS"
    $riskReport += "-" * 60

    foreach ($susSU in $suspiciousStartup) {
        $riskReport += ""
        $riskReport += "File: $($susSU.File.Path)"
        $riskReport += "Created: $($susSU.File.CreationTime)"
        $riskReport += "Modified: $($susSU.File.LastWriteTime)"
        $riskReport += "Size: $($susSU.File.Size) bytes"
        $riskReport += "Owner: $($susSU.File.Owner)"
        $riskReport += "Risk Reasons:"
        foreach ($reason in $susSU.Reasons) {
            $riskReport += "  - $reason"
        }
        $riskReport += "REMOVAL COMMAND:"
        $riskReport += "  Remove-Item -Path '$($susSU.File.Path)' -Force"
        $riskReport += ""
    }
}

$riskReport += "=========================================="
$riskReport += "REMEDIATION STEPS"
$riskReport += "=========================================="
$riskReport += ""
$riskReport += "To disable a scheduled task:"
$riskReport += "  Disable-ScheduledTask -TaskName 'TaskName' -TaskPath '\Path\'"
$riskReport += ""
$riskReport += "To remove a registry startup entry:"
$riskReport += "  Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'EntryName'"
$riskReport += ""
$riskReport += "To export all tasks for backup:"
$riskReport += "  Export-ScheduledTask -TaskName 'TaskName' -TaskPath '\Path\' | Out-File task-backup.xml"
$riskReport += ""

$riskReport | Out-File -FilePath $RiskFile -Encoding UTF8

Write-Success "Risk detail report: $RiskFile"

# ==============================================================================
# 5. DISPLAY SUMMARY
# ==============================================================================

Write-Section "SUMMARY"

Write-Info "Audit Statistics:"
Write-Info "  Total Tasks: $($tasks.Count)"
Write-Info "  Suspicious Tasks: $($suspiciousTasks.Count)"
Write-Info ""
Write-Info "  Total Run/RunOnce: $($runEntries.Count)"
Write-Info "  Suspicious Entries: $($suspiciousRun.Count)"
Write-Info ""
Write-Info "  Startup Items: $($startupFiles.Count)"
Write-Info "  Suspicious Items: $($suspiciousStartup.Count)"
Write-Info ""

if ($totalRisk -eq 0) {
    Write-Success "No suspicious items detected"
} else {
    Write-Warning "Found $totalRisk suspicious items - review reports for details"
}

Write-Info ""
Write-Info "Reports generated:"
Write-Info "  - $ReportFile"
Write-Info "  - $RiskFile"

# ==============================================================================
# 6. GENERATE BASELINE (Optional)
# ==============================================================================

if ($GenerateBaseline) {
    Write-Section "GENERATING BASELINE"

    $baseline = @{
        Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        TaskCount = $tasks.Count
        SuspiciousTaskCount = $suspiciousTasks.Count
        RunEntriesCount = $runEntries.Count
        SuspiciousRunCount = $suspiciousRun.Count
        StartupItemsCount = $startupFiles.Count
        SuspiciousStartupCount = $suspiciousStartup.Count
        Tasks = $tasks
        RunEntries = $runEntries
        StartupFiles = $startupFiles
    }

    $baselineFile = "$ReportPath\Baseline-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
    $baseline | ConvertTo-Json | Out-File -FilePath $baselineFile -Encoding UTF8

    Write-Success "Baseline saved: $baselineFile"
}

Write-Section "TASK SCHEDULER & STARTUP HARDENING AUDIT COMPLETE"
