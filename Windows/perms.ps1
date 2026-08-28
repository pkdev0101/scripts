#requires -RunAsAdministrator

<#
    Windows Permission Audit / Repair
    ---------------------------------
    AUDIT MODE is the default.

    Examples:

      Audit only:
        .\Repair-WindowsPermissions.ps1

      Audit + repair unsafe writable ACEs:
        .\Repair-WindowsPermissions.ps1 -Repair

      Include recursive checking:
        .\Repair-WindowsPermissions.ps1 -Recursive

      Repair recursively:
        .\Repair-WindowsPermissions.ps1 -Repair -Recursive

    IMPORTANT:
    This intentionally DOES NOT perform:
        icacls C:\Windows /reset /T
    or
        icacls C:\Windows\System32 /reset /T

    Those commands can destroy legitimate Windows ACLs.
#>

param(
    [switch]$Repair,
    [switch]$Recursive
)

$ErrorActionPreference = "Continue"

# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

$Targets = @(
    "C:\Windows",
    "C:\Windows\System32",
    "C:\Program Files",
    "C:\Program Files (x86)",
    "C:\inetpub",
    "C:\inetpub\wwwroot",
    "C:\inetpub\ftproot",
    "C:\FTP",
    "C:\FTPRoot"
)

# Principals that normally should NOT have broad write access
# to protected system/application directories.
$RiskyPrincipals = @(
    "Everyone",
    "BUILTIN\Users",
    "Users",
    "NT AUTHORITY\Authenticated Users",
    "Authenticated Users",
    "ANONYMOUS LOGON",
    "Guest",
    "Guests",
    "BUILTIN\Guests"
)

# Rights considered dangerous on protected directories.
$DangerousRights = @(
    "FullControl",
    "Modify",
    "Write",
    "WriteData",
    "CreateFiles",
    "CreateDirectories",
    "ChangePermissions",
    "TakeOwnership"
)

# ---------------------------------------------------------
# LOGGING
# ---------------------------------------------------------

$Time = Get-Date -Format "yyyyMMdd-HHmmss"

$LogDir = "$env:SystemDrive\PermissionAudit"

New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

$Report = "$LogDir\Permission-Audit-$Time.txt"
$AclBackup = "$LogDir\ACL-Backup-$Time.txt"

"Windows Permission Audit" | Out-File $Report
"Started: $(Get-Date)" | Out-File $Report -Append
"Repair mode: $Repair" | Out-File $Report -Append
"Recursive: $Recursive" | Out-File $Report -Append
"" | Out-File $Report -Append


# ---------------------------------------------------------
# BACK UP ACLS
# ---------------------------------------------------------

Write-Host ""
Write-Host "Backing up ACL information..." -ForegroundColor Cyan

foreach ($Target in $Targets) {

    if (Test-Path $Target) {

        "`n==============================" | Out-File $AclBackup -Append
        "PATH: $Target" | Out-File $AclBackup -Append
        "==============================" | Out-File $AclBackup -Append

        icacls "$Target" 2>&1 |
            Out-File $AclBackup -Append
    }
}


# ---------------------------------------------------------
# HELPER: TEST IF RIGHTS ARE DANGEROUS
# ---------------------------------------------------------

function Test-DangerousPermission {

    param(
        [System.Security.AccessControl.FileSystemAccessRule]$Rule
    )

    $RightsString = $Rule.FileSystemRights.ToString()

    foreach ($Right in $DangerousRights) {

        if ($RightsString -match $Right) {
            return $true
        }
    }

    return $false
}


# ---------------------------------------------------------
# CHECK A SINGLE PATH
# ---------------------------------------------------------

function Test-PathPermissions {

    param(
        [string]$Path
    )

    try {

        $Acl = Get-Acl -LiteralPath $Path -ErrorAction Stop

    }
    catch {

        Write-Warning "Could not read ACL: $Path"

        "ERROR: Could not read ACL: $Path" |
            Out-File $Report -Append

        return
    }

    foreach ($Rule in $Acl.Access) {

        if ($Rule.AccessControlType -ne "Allow") {
            continue
        }

        $Identity = $Rule.IdentityReference.Value

        $MatchedRiskyPrincipal = $false

        foreach ($Principal in $RiskyPrincipals) {

            if (
                $Identity -eq $Principal -or
                $Identity.EndsWith("\$Principal")
            ) {

                $MatchedRiskyPrincipal = $true
                break
            }
        }

        if (-not $MatchedRiskyPrincipal) {
            continue
        }

        if (-not (Test-DangerousPermission $Rule)) {
            continue
        }


        # -------------------------------------------------
        # FOUND UNSAFE PERMISSION
        # -------------------------------------------------

        Write-Host ""
        Write-Host "[!] Suspicious permission" -ForegroundColor Yellow
        Write-Host "    Path:      $Path"
        Write-Host "    Identity:  $Identity"
        Write-Host "    Rights:    $($Rule.FileSystemRights)"
        Write-Host "    Inherited: $($Rule.IsInherited)"

        @"
[!] Suspicious permission
Path:      $Path
Identity:  $Identity
Rights:    $($Rule.FileSystemRights)
Inherited: $($Rule.IsInherited)

"@ | Out-File $Report -Append


        # -------------------------------------------------
        # REPAIR
        # -------------------------------------------------

        if ($Repair) {

            # Do not try to remove inherited ACEs directly.
            # They must be corrected on the parent.
            if ($Rule.IsInherited) {

                Write-Host "    -> Inherited ACE; parent must be repaired." `
                    -ForegroundColor DarkYellow

                "REPAIR: Skipped inherited ACE." |
                    Out-File $Report -Append

                continue
            }

            try {

                $Acl.RemoveAccessRuleSpecific($Rule)

                Set-Acl `
                    -LiteralPath $Path `
                    -AclObject $Acl `
                    -ErrorAction Stop

                Write-Host "    -> Removed unsafe explicit ACE." `
                    -ForegroundColor Green

                "REPAIR: Removed explicit ACE." |
                    Out-File $Report -Append
            }
            catch {

                Write-Warning "Failed repairing: $Path"

                "REPAIR ERROR: $($_.Exception.Message)" |
                    Out-File $Report -Append
            }
        }
    }
}


# ---------------------------------------------------------
# MAIN AUDIT
# ---------------------------------------------------------

foreach ($Target in $Targets) {

    if (-not (Test-Path $Target)) {

        Write-Host "[SKIP] $Target does not exist." `
            -ForegroundColor DarkGray

        continue
    }

    Write-Host ""
    Write-Host "Checking: $Target" -ForegroundColor Cyan

    Test-PathPermissions -Path $Target


    # -----------------------------------------------------
    # OPTIONAL RECURSIVE SCAN
    # -----------------------------------------------------

    if ($Recursive) {

        Get-ChildItem `
            -LiteralPath $Target `
            -Directory `
            -Force `
            -Recurse `
            -ErrorAction SilentlyContinue |
        ForEach-Object {

            Test-PathPermissions -Path $_.FullName
        }
    }
}


# ---------------------------------------------------------
# SPECIAL ROOT ACL REPORT
# ---------------------------------------------------------

Write-Host ""
Write-Host "Current important root permissions:" `
    -ForegroundColor Cyan

foreach ($Target in $Targets) {

    if (Test-Path $Target) {

        Write-Host ""
        Write-Host "===== $Target ====="

        icacls "$Target"
    }
}


# ---------------------------------------------------------
# WINDOWS RESOURCE PROTECTION CHECK
# ---------------------------------------------------------

Write-Host ""
Write-Host "Checking Windows protected-file integrity..." `
    -ForegroundColor Cyan

Write-Host "Run the following separately if Windows/System32 ACLs" `
    "appear damaged:" -ForegroundColor Yellow

Write-Host ""
Write-Host "    DISM /Online /Cleanup-Image /RestoreHealth"
Write-Host "    sfc /scannow"


# ---------------------------------------------------------
# FINISHED
# ---------------------------------------------------------

Write-Host ""
Write-Host "============================================"
Write-Host "Permission audit complete." -ForegroundColor Green
Write-Host "Report:     $Report"
Write-Host "ACL backup: $AclBackup"
Write-Host "============================================"
