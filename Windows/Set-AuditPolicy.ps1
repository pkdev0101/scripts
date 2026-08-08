#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Applies a comprehensive CIS/STIG-tuned audit policy on Windows Server 2022 or 2025.

.DESCRIPTION
    Automatically detects the OS version, then applies the CIS/STIG-recommended Success/Failure
    setting for every audit subcategory - enabling broad coverage (logon, account management,
    policy change, process creation, PowerShell logging, etc.) while deliberately leaving a small
    set of known high-noise, low-value subcategories (Kernel Object, SAM, Non Sensitive Privilege
    Use, RPC Events, IPsec Main/Quick/Extended Mode, Filtering Platform Packet Drop/Connection,
    etc. - see Set-SharedAuditPolicy for the full list and rationale) turned off, so the Security
    log stays comprehensive without drowning in noise. Can also be forced to a specific OS via
    the -OS parameter.

    Sources:
      - CIS Microsoft Windows Server 2022 STIG Benchmark v2.0.0
      - CIS Microsoft Windows Server 2025 Benchmark v1.0.0
      - DISA STIG Windows Server 2022/2025

.PARAMETER OS
    Force a specific OS profile. Valid values: 2022, 2025, Auto.
    Default: Auto (detects from running OS).

.PARAMETER IsDomainController
    Switch. Apply DC-specific settings (Kerberos, DS Access, Distribution Groups).
    Default: Member Server settings.

.PARAMETER BackupPath
    Path to save the auditpol backup CSV.
    Default: C:\AuditPolBackup_<datestamp>.csv

.PARAMETER TranscriptPath
    Path for PowerShell transcript files.
    Default: C:\PSTranscripts

.PARAMETER SkipBackup
    Skip the pre-change backup.

.PARAMETER WhatIf
    Show what would be applied without making changes.

.EXAMPLE
    .\Set-AuditPolicy.ps1
    # Auto-detects OS, applies member server settings

.EXAMPLE
    .\Set-AuditPolicy.ps1 -OS 2025 -IsDomainController
    # Force 2025 profile, DC settings

.EXAMPLE
    .\Set-AuditPolicy.ps1 -OS 2022 -WhatIf
    # Preview 2022 settings without applying
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Auto','2022','2025')]
    [string]$OS = 'Auto',

    [switch]$IsDomainController,

    [string]$BackupPath = "C:\AuditPolBackup_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",

    [string]$TranscriptPath = 'C:\PSTranscripts',

    [switch]$SkipBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ============================================================
# HELPER FUNCTIONS
# ============================================================

function Write-Banner {
    param([string]$Text, [string]$Color = 'Cyan')
    Write-Host "`n$('=' * 60)" -ForegroundColor $Color
    Write-Host "  $Text" -ForegroundColor $Color
    Write-Host "$('=' * 60)" -ForegroundColor $Color
}

function Write-Step {
    param([string]$Text)
    Write-Host "[*] $Text" -ForegroundColor Yellow
}

function Write-OK {
    param([string]$Text)
    Write-Host "    [+] $Text" -ForegroundColor Green
}

function Write-Skip {
    param([string]$Text)
    Write-Host "    [-] $Text" -ForegroundColor DarkGray
}

function Set-AuditSubcategory {
    param(
        [string]$Subcategory,
        [ValidateSet('enable','disable')]
        [string]$Success,
        [ValidateSet('enable','disable')]
        [string]$Failure,
        [string]$Reason = ''
    )

    # Pass each switch as one argument. PowerShell preserves spaces in array elements,
    # so embedding literal quotes around the subcategory produces auditpol error 87.
    $auditPolArguments = @('/set', "/subcategory:$Subcategory",
                           "/success:$Success", "/failure:$Failure")

    if ($PSCmdlet.ShouldProcess($Subcategory, "Set audit Success=$Success Failure=$Failure")) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            # Windows PowerShell 5.1 converts native stderr to error records. Temporarily
            # allow capture so the native exit code can be handled below.
            $ErrorActionPreference = 'Continue'
            $result = & auditpol.exe @auditPolArguments 2>&1
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($exitCode -ne 0) {
            Write-Warning "  auditpol failed for '$Subcategory': $result"
        } else {
            $status = @()
            if ($Success -eq 'enable') { $status += 'Success' }
            if ($Failure -eq 'enable') { $status += 'Failure' }
            $label = if ($status) { $status -join ' + ' } else { 'No Auditing' }
            Write-OK "$Subcategory -> $label$(if($Reason){" ($Reason)"})"
        }
    } else {
        $status = @()
        if ($Success -eq 'enable') { $status += 'Success' }
        if ($Failure -eq 'enable') { $status += 'Failure' }
        $label = if ($status) { $status -join ' + ' } else { 'No Auditing' }
        Write-Host "    [?] WHATIF: $Subcategory -> $label" -ForegroundColor Magenta
    }
}

function Set-AuditOption {
    param([string]$Option, [ValidateSet('enable','disable')][string]$Value)
    if ($PSCmdlet.ShouldProcess($Option, "Set audit option $Value")) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $result = & auditpol.exe /set /option:$Option /value:$Value 2>&1
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($exitCode -ne 0) {
            throw "auditpol failed to set option '$Option' to '$Value': $result"
        }
        Write-OK "Option $Option = $Value"
    }
}

function Set-RegistryValue {
    param([string]$Path, [string]$Name, [string]$Type, $Value, [string]$Description = '')
    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set registry $Type = $Value")) {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
        Write-OK "$Description$(if($Description){': '})$Name = $Value"
    }
}

# ============================================================
# OS DETECTION
# ============================================================

function Get-OSProfile {
    param([string]$Requested)

    # ---- If user forced a profile, honour it immediately ----
    if ($Requested -ne 'Auto') {
        Write-Step "OS profile manually forced to: Windows Server $Requested"
        return $Requested
    }

    # ---- Attempt to read OS information ----------------------
    $os      = $null
    $build   = $null
    $productType = $null
    $caption = 'Unknown'
    $detectionError = $null

    try {
        $os      = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $build   = [int]$os.BuildNumber
        $productType = [int]$os.ProductType
        $caption = $os.Caption
    } catch {
        $detectionError = $_.Exception.Message
    }

    # ---- Known build map (extend as new Server releases ship) ----
    # Build   OS
    # 26100+  Windows Server 2025
    # 20348   Windows Server 2022
    # 17763   Windows Server 2019
    # 17134   Windows Server, version 1803 (SAC)
    # 16299   Windows Server, version 1709 (SAC)
    # 14393   Windows Server 2016
    # 9600    Windows Server 2012 R2
    # 9200    Windows Server 2012

    $knownUnsupported = @(17134, 16299, 14393, 9600, 9200)

    # ---- Hard failure: CIM query itself failed ---------------
    if ($null -eq $os -or $null -eq $build) {
        Write-Host ""
        Write-Host "  +======================================================+" -ForegroundColor Red
        Write-Host "  |           !! OS DETECTION FAILURE !!                |" -ForegroundColor Red
        Write-Host "  +======================================================+" -ForegroundColor Red
        Write-Host ""
        Write-Host "  Could not query Win32_OperatingSystem via CIM." -ForegroundColor Red
        if ($detectionError) {
            Write-Host "  Error: $detectionError" -ForegroundColor Red
        }
        Write-Host ""
        Write-Host "  ACTION REQUIRED - choose one of the following:" -ForegroundColor Yellow
        Write-Host "    1. Re-run with -OS 2022  (apply Windows Server 2022 profile)" -ForegroundColor Yellow
        Write-Host "    2. Re-run with -OS 2025  (apply Windows Server 2025 profile)" -ForegroundColor Yellow
        Write-Host "    3. Run the following to check your OS manually:" -ForegroundColor Yellow
        Write-Host "         [System.Environment]::OSVersion" -ForegroundColor Gray
        Write-Host "         Get-CimInstance Win32_OperatingSystem | Select Caption,BuildNumber" -ForegroundColor Gray
        Write-Host ""
        throw "OS detection failed - cannot continue without a known profile. Use -OS to override."
    }

    # Win32_OperatingSystem.ProductType: 1=workstation, 2=domain controller, 3=member server.
    # Build numbers are shared by client and server releases, so the build alone is not sufficient.
    if ($productType -notin 2, 3) {
        throw "Unsupported OS: '$caption' (Build $build, ProductType $productType) is not Windows Server."
    }

    Write-Step "Detected OS: $caption (Build $build)"

    # ---- Known supported versions ----------------------------
    if ($build -ge 26100) {
        Write-OK "Matched: Windows Server 2025 (Build >= 26100)"
        return '2025'
    }

    if ($build -ge 20348) {
        Write-OK "Matched: Windows Server 2022 (Build >= 20348)"
        return '2022'
    }

    # ---- Windows Server 2019 - supported but not a named profile ----
    if ($build -ge 17763 -and $build -lt 20348) {
        Write-Host ""
        Write-Host "  +======================================================+" -ForegroundColor DarkYellow
        Write-Host "  |         !! OS VERSION REQUIRES YOUR INPUT !!        |" -ForegroundColor DarkYellow
        Write-Host "  +======================================================+" -ForegroundColor DarkYellow
        Write-Host ""
        Write-Host "  Detected: $caption (Build $build)" -ForegroundColor White
        Write-Host ""
        Write-Host "  Windows Server 2019 is not a named CIS benchmark profile" -ForegroundColor DarkYellow
        Write-Host "  in this script. The closest available profile is 2022." -ForegroundColor DarkYellow
        Write-Host ""
        Write-Host "  The 2022 profile adds the following subcategories not in 2019:" -ForegroundColor Gray
        Write-Host "    - Plug and Play Events (PNP Activity)" -ForegroundColor Gray
        Write-Host "    - Group Membership" -ForegroundColor Gray
        Write-Host "    - MPSSVC Rule-Level Policy Change" -ForegroundColor Gray
        Write-Host ""

        if ([Environment]::UserInteractive) {
            $choice = Read-Host "  Apply the 2022 profile anyway? [Y to continue / N to abort]"
            if ($choice -match '^[Yy]') {
                Write-Host "  Proceeding with 2022 profile on Windows Server 2019." -ForegroundColor Yellow
                Write-Host "  NOTE: Some subcategory names may not exist on 2019 - those" -ForegroundColor Yellow
                Write-Host "  commands will silently fail. All core categories will apply." -ForegroundColor Yellow
                return '2022'
            } else {
                throw "Aborted by user. Re-run with -OS 2022 or -OS 2025 to force a profile."
            }
        } else {
            # Non-interactive (scheduled task / CI pipeline) - fail safe, do not guess
            Write-Host "  Running non-interactively - cannot prompt for input." -ForegroundColor Red
            Write-Host "  Re-run with: -OS 2022" -ForegroundColor Yellow
            throw "Windows Server 2019 detected in non-interactive mode. Use -OS 2022 to proceed."
        }
    }

    # ---- Known unsupported versions --------------------------
    if ($build -in $knownUnsupported) {
        $versionName = switch ($build) {
            14393  { 'Windows Server 2016' }
            9600   { 'Windows Server 2012 R2' }
            9200   { 'Windows Server 2012' }
            17134  { 'Windows Server 1803 (SAC)' }
            16299  { 'Windows Server 1709 (SAC)' }
            default { "Build $build" }
        }
        Write-Host ""
        Write-Host "  +======================================================+" -ForegroundColor Red
        Write-Host "  |           !! UNSUPPORTED OS VERSION !!              |" -ForegroundColor Red
        Write-Host "  +======================================================+" -ForegroundColor Red
        Write-Host ""
        Write-Host "  Detected: $versionName (Build $build)" -ForegroundColor Red
        Write-Host ""
        Write-Host "  This OS version is not supported by this script." -ForegroundColor Red
        Write-Host "  The CIS/STIG profiles here target Server 2022 and 2025 only." -ForegroundColor Red
        Write-Host "  Applying them to $versionName may:" -ForegroundColor Red
        Write-Host "    - Reference subcategories that do not exist on this OS" -ForegroundColor Red
        Write-Host "    - Produce incorrect audit configurations" -ForegroundColor Red
        Write-Host "    - Fail silently in unpredictable ways" -ForegroundColor Red
        Write-Host ""
        Write-Host "  ACTION REQUIRED:" -ForegroundColor Yellow
        Write-Host "    Upgrade to Windows Server 2022 or 2025, or use a version-" -ForegroundColor Yellow
        Write-Host "    specific hardening guide for $versionName." -ForegroundColor Yellow
        Write-Host ""
        throw "Unsupported OS: $versionName (Build $build). Script halted."
    }

    # ---- Completely unknown build number ---------------------
    Write-Host ""
    Write-Host "  +======================================================+" -ForegroundColor Red
    Write-Host "  |         !! UNRECOGNISED OS BUILD NUMBER !!          |" -ForegroundColor Red
    Write-Host "  +======================================================+" -ForegroundColor Red
    Write-Host ""
    Write-Host "  OS      : $caption" -ForegroundColor White
    Write-Host "  Build   : $build" -ForegroundColor White
    Write-Host ""
    Write-Host "  This build number is not in the recognised list for this script." -ForegroundColor Red
    Write-Host "  It may be a preview/insider build, a non-Server edition," -ForegroundColor Red
    Write-Host "  or a future release not yet added to this script." -ForegroundColor Red
    Write-Host ""
    Write-Host "  Known supported builds:" -ForegroundColor Yellow
    Write-Host "    26100+  Windows Server 2025  -> use -OS 2025" -ForegroundColor Yellow
    Write-Host "    20348   Windows Server 2022  -> use -OS 2022" -ForegroundColor Yellow
    Write-Host "    17763   Windows Server 2019  -> use -OS 2022 (closest match)" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  ACTION REQUIRED - re-run with an explicit profile:" -ForegroundColor Yellow
    Write-Host "    .\Set-AuditPolicy.ps1 -OS 2025" -ForegroundColor Gray
    Write-Host "    .\Set-AuditPolicy.ps1 -OS 2022" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  If this is a newer Server release, update the build map" -ForegroundColor Yellow
    Write-Host "  in Get-OSProfile and submit a PR." -ForegroundColor Yellow
    Write-Host ""
    throw "Unrecognised OS build $build ($caption). Use -OS to specify a profile explicitly."
}

# ============================================================
# PREREQUISITE
# ============================================================

function Set-Prerequisites {
    Write-Step "Setting prerequisites..."

    # Force subcategory settings to override category settings
    # CIS 2.3.2.1 (L1) | STIG WN22-SO-000050
    Set-RegistryValue `
        -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
        -Name 'SCENoApplyLegacyAuditPolicy' `
        -Type DWord -Value 1 `
        -Description 'Force subcategory override (CIS 2.3.2.1)'
}

# ============================================================
# BACKUP
# ============================================================

function Invoke-Backup {
    param([string]$Path)
    Write-Step "Backing up current audit policy to: $Path"
    if ($PSCmdlet.ShouldProcess($Path, 'Backup auditpol')) {
        $previousErrorActionPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $result = & auditpol.exe /backup "/file:$Path" 2>&1
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        if ($exitCode -ne 0) {
            throw "auditpol backup failed for '$Path': $result"
        }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "auditpol reported success, but the backup file was not created: $Path"
        }
        Write-OK "Backup saved: $Path"
    }
}

# ============================================================
# SHARED SETTINGS (apply to both 2022 and 2025)
# ============================================================

function Set-SharedAuditPolicy {
    param([string]$Profile, [bool]$IsDC)

    # --------------------------------------------------------
    # SYSTEM
    # --------------------------------------------------------
    Write-Step "Category: System"

    # Security State Change - startup, shutdown, time changes
    # 2022 CIS: Success | 2025 CIS: Success | STIG: Success
    Set-AuditSubcategory 'Security State Change' -Success enable -Failure disable -Reason 'CIS L1'

    # Security System Extension - auth packages, logon processes
    # 2022 CIS: S+F | 2025 CIS: Success (L1), Failure (L2) | STIG: S+F
    # Apply S+F for maximum coverage on both profiles
    Set-AuditSubcategory 'Security System Extension' -Success enable -Failure enable -Reason 'CIS L1/STIG'

    # System Integrity - security subsystem violations
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'System Integrity' -Success enable -Failure enable -Reason 'CIS L1'

    # IPsec Driver
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'IPsec Driver' -Success enable -Failure enable -Reason 'CIS L1'

    # Other System Events - Firewall service, crypto key ops
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Other System Events' -Success enable -Failure enable -Reason 'CIS L1'

    # --------------------------------------------------------
    # LOGON / LOGOFF
    # --------------------------------------------------------
    Write-Step "Category: Logon/Logoff"

    # Logon - Events 4624, 4625, 4648
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Logon' -Success enable -Failure enable -Reason 'CIS L1'

    # Logoff - Event 4634
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Logoff' -Success enable -Failure disable -Reason 'CIS L1'

    # Account Lockout - Event 4740
    # 2022 CIS: Failure | 2025 CIS: Failure | STIG: S+F
    # Using S+F for broader visibility per STIG
    Set-AuditSubcategory 'Account Lockout' -Success enable -Failure enable -Reason 'STIG'

    # Special Logon - Events 4672, 4964
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Special Logon' -Success enable -Failure disable -Reason 'CIS L1'

    # Other Logon/Logoff Events - RDP, screen lock, cached creds
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Other Logon/Logoff Events' -Success enable -Failure enable -Reason 'CIS L1'

    # Group Membership - Event 4627
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Group Membership' -Success enable -Failure disable -Reason 'CIS L1'

    # Low-value / high-noise - No Auditing on both profiles
    Set-AuditSubcategory 'IPsec Main Mode' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'IPsec Quick Mode' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'IPsec Extended Mode' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Network Policy Server' -Success disable -Failure disable -Reason 'CIS No Auditing (non-NPS)'
    Set-AuditSubcategory 'User / Device Claims' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # OBJECT ACCESS
    # --------------------------------------------------------
    Write-Step "Category: Object Access"

    # File Share - Events 5140, 5142-5144
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'File Share' -Success enable -Failure enable -Reason 'CIS L1'

    # Detailed File Share - Event 5145
    # Both: Failure | STIG: Failure
    Set-AuditSubcategory 'Detailed File Share' -Success disable -Failure enable -Reason 'CIS L1'

    # Other Object Access Events - Event 4698 (Task Scheduler!)
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Other Object Access Events' -Success enable -Failure enable -Reason 'CIS L1 - catches Task Scheduler'

    # Removable Storage - Event 4663
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Removable Storage' -Success enable -Failure enable -Reason 'CIS L1'

    # File System - enable for SACL-tagged paths (FTPShare etc.)
    # CIS: No Auditing at category level, but needed for per-path SACLs
    Set-AuditSubcategory 'File System' -Success enable -Failure enable -Reason 'Per-path SACL support'

    # Registry - enable for SACL-tagged keys
    Set-AuditSubcategory 'Registry' -Success enable -Failure enable -Reason 'Per-path SACL support'

    # High-noise - No Auditing on both profiles
    Set-AuditSubcategory 'Kernel Object' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'SAM' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Certification Services' -Success disable -Failure disable -Reason 'CIS No Auditing (non-CA)'
    Set-AuditSubcategory 'Application Generated' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Handle Manipulation' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Filtering Platform Packet Drop' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Filtering Platform Connection' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Central Policy Staging' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # PRIVILEGE USE
    # --------------------------------------------------------
    Write-Step "Category: Privilege Use"

    # Sensitive Privilege Use - SeDebugPrivilege, SeTcbPrivilege etc.
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Sensitive Privilege Use' -Success enable -Failure enable -Reason 'CIS L1'

    # Non Sensitive - every file open = event. No Auditing both profiles
    Set-AuditSubcategory 'Non Sensitive Privilege Use' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Other Privilege Use Events' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # DETAILED TRACKING
    # --------------------------------------------------------
    Write-Step "Category: Detailed Tracking"

    # Process Creation - Event 4688
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Process Creation' -Success enable -Failure disable -Reason 'CIS L1'

    # Plug and Play - Event 6416
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Plug and Play Events' -Success enable -Failure disable -Reason 'CIS L1'

    # Process Termination - not in CIS L1, but pairs well with 4688
    Set-AuditSubcategory 'Process Termination' -Success enable -Failure disable -Reason 'Forensic value'

    # DPAPI - credential encrypt/decrypt operations
    Set-AuditSubcategory 'DPAPI Activity' -Success enable -Failure enable -Reason 'Credential monitoring'

    # Low value
    Set-AuditSubcategory 'RPC Events' -Success disable -Failure disable -Reason 'CIS No Auditing'
    Set-AuditSubcategory 'Token Right Adjusted' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # POLICY CHANGE
    # --------------------------------------------------------
    Write-Step "Category: Policy Change"

    # Audit Policy Change - Event 4719 (attacker disabling logs)
    # Both: Success | STIG: Success and Failure
    Set-AuditSubcategory 'Audit Policy Change' -Success enable -Failure enable -Reason 'CIS L1/STIG'

    # Authentication Policy Change - Kerberos, trust changes
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Authentication Policy Change' -Success enable -Failure disable -Reason 'CIS L1'

    # Authorization Policy Change - user rights assignments
    # Both: Success | STIG: Success
    Set-AuditSubcategory 'Authorization Policy Change' -Success enable -Failure disable -Reason 'CIS L1'

    # MPSSVC Rule-Level Policy Change - Firewall rule changes
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'MPSSVC Rule-Level Policy Change' -Success enable -Failure enable -Reason 'CIS L1'

    # Other Policy Change Events - EFS, TPM changes
    # Both: Failure | STIG varies
    Set-AuditSubcategory 'Other Policy Change Events' -Success disable -Failure enable -Reason 'CIS L1'

    # Filtering Platform - No Auditing both profiles
    Set-AuditSubcategory 'Filtering Platform Policy Change' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # ACCOUNT MANAGEMENT
    # --------------------------------------------------------
    Write-Step "Category: Account Management"

    # User Account Management - Events 4720, 4722-4726, 4738, 4740
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'User Account Management' -Success enable -Failure enable -Reason 'CIS L1'

    # Security Group Management - Events 4727-4735
    # Both: Success | STIG: Success and Failure - use S+F
    Set-AuditSubcategory 'Security Group Management' -Success enable -Failure enable -Reason 'CIS L1/STIG'

    # Computer Account Management - Events 4741-4743
    # 2022: S+F | 2025: Success (DC) - use S+F for both
    Set-AuditSubcategory 'Computer Account Management' -Success enable -Failure enable -Reason 'CIS L1'

    # Other Account Management Events
    # Both: Success (DC) | Using S+F for member server coverage
    Set-AuditSubcategory 'Other Account Management Events' -Success enable -Failure enable -Reason 'CIS L1'

    # Distribution Group Management - DC only for both profiles
    if ($IsDC) {
        Set-AuditSubcategory 'Distribution Group Management' -Success enable -Failure disable -Reason 'CIS L1 DC only'
    } else {
        Set-AuditSubcategory 'Distribution Group Management' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
    }

    # --------------------------------------------------------
    # DS ACCESS (DC Only)
    # --------------------------------------------------------
    Write-Step "Category: DS Access"

    if ($IsDC) {
        # Directory Service Access - CIS: Failure (DC)
        Set-AuditSubcategory 'Directory Service Access' -Success disable -Failure enable -Reason 'CIS L1 DC'

        # Directory Service Changes - CIS: Success (DC)
        Set-AuditSubcategory 'Directory Service Changes' -Success enable -Failure disable -Reason 'CIS L1 DC'

        Set-AuditSubcategory 'Directory Service Replication' -Success disable -Failure disable -Reason 'CIS No Auditing'
        Set-AuditSubcategory 'Detailed Directory Service Replication' -Success disable -Failure disable -Reason 'CIS No Auditing'
    } else {
        Set-AuditSubcategory 'Directory Service Access' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
        Set-AuditSubcategory 'Directory Service Changes' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
        Set-AuditSubcategory 'Directory Service Replication' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
        Set-AuditSubcategory 'Detailed Directory Service Replication' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
    }

    # --------------------------------------------------------
    # ACCOUNT LOGON
    # --------------------------------------------------------
    Write-Step "Category: Account Logon"

    # Credential Validation - Event 4776 (NTLM auth)
    # Both: Success and Failure | STIG: Success and Failure
    Set-AuditSubcategory 'Credential Validation' -Success enable -Failure enable -Reason 'CIS L1'

    if ($IsDC) {
        # Kerberos - DC only for both profiles
        Set-AuditSubcategory 'Kerberos Authentication Service' -Success enable -Failure enable -Reason 'CIS L1 DC'
        Set-AuditSubcategory 'Kerberos Service Ticket Operations' -Success enable -Failure enable -Reason 'CIS L1 DC'
    } else {
        Set-AuditSubcategory 'Kerberos Authentication Service' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
        Set-AuditSubcategory 'Kerberos Service Ticket Operations' -Success disable -Failure disable -Reason 'CIS No Auditing (MS)'
    }

    Set-AuditSubcategory 'Other Account Logon Events' -Success disable -Failure disable -Reason 'CIS No Auditing'

    # --------------------------------------------------------
    # GLOBAL OPTIONS
    # --------------------------------------------------------
    Write-Step "Global Audit Options"

    Set-AuditOption 'CrashOnAuditFail'      disable   # CIS 2.3.2.2 (L1) - Disabled
    Set-AuditOption 'AuditBaseObjects'       enable
    Set-AuditOption 'AuditBaseDirectories'   enable
    Set-AuditOption 'FullPrivilegeAuditing'  enable
}

# ============================================================
# OS-SPECIFIC DIFFERENCES
# ============================================================

function Set-OS2022Specifics {
    Write-Step "Applying Windows Server 2022-specific settings..."

    # Application Group Management - CIS 2022: No Auditing
    Set-AuditSubcategory 'Application Group Management' -Success disable -Failure disable `
        -Reason 'CIS 2022: No Auditing'

    # 2022 Security log target: 100MB
    $secLogSizeKB = 102400   # 100MB
    $appLogSizeKB = 32768    # 32MB

    Write-OK "Security log target: 100MB (CIS 2022)"
    return @{ SecLogKB = $secLogSizeKB; AppLogKB = $appLogSizeKB }
}

function Set-OS2025Specifics {
    Write-Step "Applying Windows Server 2025-specific settings..."

    # Application Group Management - CIS 2025 17.2.1 (L1): Success and Failure
    # Changed from No Auditing in 2022 to S+F in 2025
    Set-AuditSubcategory 'Application Group Management' -Success enable -Failure enable `
        -Reason 'CIS 2025 17.2.1 (L1) - NEW in 2025'

    # Other Account Management Events - CIS 2025 17.2.4: Success (DC) only
    # Already set in shared to S+F; no change needed for 2025 MS

    # 2025 Security log target: 192MB (CIS 2025 18.10.26.2.2 requires >= 196,608 KB)
    $secLogSizeKB = 196608   # 192MB - CIS 2025 minimum
    $appLogSizeKB = 32768    # 32MB

    Write-OK "Security log target: 192MB (CIS 2025 18.10.26.2.2 - minimum 196,608 KB)"
    return @{ SecLogKB = $secLogSizeKB; AppLogKB = $appLogSizeKB }
}

# ============================================================
# SUPPLEMENTARY CONTROLS (both OS versions)
# ============================================================

function Set-SupplementaryControls {
    param([hashtable]$LogSizes)

    # --------------------------------------------------------
    # COMMAND LINE IN PROCESS CREATION
    # CIS 18.9.3.1 (L1) - both versions
    # --------------------------------------------------------
    Write-Step "Enabling command line in process creation events (4688)..."
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
        -Name  'ProcessCreationIncludeCmdLine_Enabled' `
        -Type  DWord -Value 1 `
        -Description 'CIS 18.9.3.1 (L1)'

    # --------------------------------------------------------
    # POWERSHELL SCRIPT BLOCK LOGGING
    # --------------------------------------------------------
    Write-Step "Enabling PowerShell Script Block Logging..."
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
        -Name  'EnableScriptBlockLogging' `
        -Type  DWord -Value 1 `
        -Description 'PS Script Block Logging'

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
        -Name  'EnableScriptBlockInvocationLogging' `
        -Type  DWord -Value 1 `
        -Description 'PS Script Block Invocation Logging'

    # --------------------------------------------------------
    # POWERSHELL MODULE LOGGING
    # --------------------------------------------------------
    Write-Step "Enabling PowerShell Module Logging..."
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' `
        -Name  'EnableModuleLogging' `
        -Type  DWord -Value 1 `
        -Description 'PS Module Logging'

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' `
        -Name  '*' `
        -Type  String -Value '*' `
        -Description 'PS Module Logging - all modules'

    # --------------------------------------------------------
    # POWERSHELL TRANSCRIPTION
    # --------------------------------------------------------
    Write-Step "Enabling PowerShell Transcription to $TranscriptPath..."
    if (-not (Test-Path $TranscriptPath) -and -not $WhatIfPreference) {
        New-Item -ItemType Directory -Path $TranscriptPath -Force | Out-Null
    }

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' `
        -Name  'EnableTranscripting' `
        -Type  DWord -Value 1 `
        -Description 'PS Transcription'

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' `
        -Name  'EnableInvocationHeader' `
        -Type  DWord -Value 1 `
        -Description 'PS Transcription Header'

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' `
        -Name  'OutputDirectory' `
        -Type  String -Value $TranscriptPath `
        -Description 'PS Transcript Output Directory'

    # --------------------------------------------------------
    # EVENT LOG SIZES (via Group Policy path - preferred)
    # CIS 18.10.26 - both versions
    # --------------------------------------------------------
    Write-Step "Configuring event log sizes..."

    $secKB  = $LogSizes.SecLogKB
    $appKB  = $LogSizes.AppLogKB

    # Security log
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' `
        -Name  'MaxSize' -Type DWord -Value $secKB `
        -Description "Security log max size: $($secKB/1024)MB"

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' `
        -Name  'Retention' -Type String -Value '0' `
        -Description 'Security log - overwrite events as needed'

    # Application log
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' `
        -Name  'MaxSize' -Type DWord -Value $appKB `
        -Description "Application log max size: $($appKB/1024)MB"

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' `
        -Name  'Retention' -Type String -Value '0' `
        -Description 'Application log - overwrite events as needed'

    # System log
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' `
        -Name  'MaxSize' -Type DWord -Value $appKB `
        -Description "System log max size: $($appKB/1024)MB"

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' `
        -Name  'Retention' -Type String -Value '0' `
        -Description 'System log - overwrite events as needed'

    # Setup log
    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' `
        -Name  'MaxSize' -Type DWord -Value $appKB `
        -Description "Setup log max size: $($appKB/1024)MB"

    Set-RegistryValue `
        -Path  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' `
        -Name  'Retention' -Type String -Value '0' `
        -Description 'Setup log - overwrite events as needed'
}

# ============================================================
# VERIFICATION
# ============================================================

function Show-Summary {
    param([string]$Profile, [bool]$IsDC, [string]$Backup)

    Write-Banner "Verification - Current Audit Policy" -Color Green
    & auditpol /get /category:*

    Write-Banner "Summary" -Color Green
    Write-Host ""
    Write-Host "  Profile applied  : Windows Server $Profile" -ForegroundColor White
    Write-Host "  Role             : $(if ($IsDC) { 'Domain Controller' } else { 'Member Server' })" -ForegroundColor White
    Write-Host "  Backup           : $Backup" -ForegroundColor White
    Write-Host "  PS Transcripts   : $TranscriptPath" -ForegroundColor White
    Write-Host ""
    Write-Host "  KEY EVENT IDs:" -ForegroundColor Cyan
    $events = @(
        @{ID='4624'; Desc='Successful logon'},
        @{ID='4625'; Desc='Failed logon - brute force indicator'},
        @{ID='4648'; Desc='Explicit credential logon (runas/lateral movement)'},
        @{ID='4672'; Desc='Admin Special Logon'},
        @{ID='4688'; Desc='Process created (with full command line)'},
        @{ID='4698'; Desc='Scheduled task created - persistence indicator'},
        @{ID='4719'; Desc='Audit policy changed - attacker hiding tracks'},
        @{ID='4720'; Desc='User account created'},
        @{ID='4726'; Desc='User account deleted'},
        @{ID='4732'; Desc='Member added to security group'},
        @{ID='4740'; Desc='Account lockout'},
        @{ID='4776'; Desc='NTLM credential validation'},
        @{ID='5140'; Desc='Network share accessed'},
        @{ID='6416'; Desc='New external device installed'}
    )
    foreach ($e in $events) {
        Write-Host "    $($e.ID)  $($e.Desc)" -ForegroundColor Gray
    }

    Write-Host ""
    Write-Host "  Quick check commands:" -ForegroundColor Cyan
    Write-Host '    Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625]]" -MaxEvents 20' -ForegroundColor DarkGray
    Write-Host '    Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4698]]" -MaxEvents 20' -ForegroundColor DarkGray
    Write-Host '    Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4719]]" -MaxEvents 20' -ForegroundColor DarkGray
    Write-Host ""
}

# ============================================================
# MAIN
# ============================================================

Write-Banner "Windows Audit Policy Hardening - CIS/STIG"
Write-Host "  CIS Windows Server 2022 STIG Benchmark v2.0.0" -ForegroundColor Gray
Write-Host "  CIS Windows Server 2025 Benchmark v1.0.0" -ForegroundColor Gray
Write-Host "  DISA STIG Windows Server 2022/2025" -ForegroundColor Gray

if ($WhatIfPreference) {
    Write-Host "`n  MODE: WhatIf - no changes will be made`n" -ForegroundColor Magenta
}

# Detect / validate OS
$selectedProfile = Get-OSProfile -Requested $OS

# Summarise what we're about to do
Write-Host "`n  OS Profile : Windows Server $selectedProfile" -ForegroundColor White
Write-Host "  Role       : $(if ($IsDomainController) { 'Domain Controller' } else { 'Member Server' })" -ForegroundColor White
Write-Host "  Backup     : $(if ($SkipBackup) { 'SKIPPED' } else { $BackupPath })" -ForegroundColor White
Write-Host ""

# Backup
if (-not $SkipBackup) {
    Invoke-Backup -Path $BackupPath
}

# Prerequisites
Set-Prerequisites

# Shared settings (both OS versions)
Set-SharedAuditPolicy -Profile $selectedProfile -IsDC $IsDomainController.IsPresent

# OS-specific settings - returns log size hashtable
$logSizes = if ($selectedProfile -eq '2025') {
    Set-OS2025Specifics
} else {
    Set-OS2022Specifics
}

# NOTE: deliberately no "enable success+failure for every subcategory" blanket override here.
# That would clobber the CIS/STIG-tuned selections above and turn on the subcategories that were
# intentionally left disabled for being high-noise/low-value (Kernel Object, SAM, Non Sensitive
# Privilege Use - "every file open = event" per CIS - RPC Events, IPsec Main/Quick/Extended Mode,
# Filtering Platform Packet Drop/Connection, etc.). The Set-SharedAuditPolicy settings above are
# already comprehensive; this keeps the Security log usable instead of drowning it in noise.

# Supplementary controls
Set-SupplementaryControls -LogSizes $logSizes

# Summary
Show-Summary -Profile $selectedProfile -IsDC $IsDomainController.IsPresent -Backup $BackupPath

Write-Banner "Done - No reboot required" -Color Green
