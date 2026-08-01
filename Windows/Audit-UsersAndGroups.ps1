# Audit-UsersAndGroups.ps1
# Read-only recon of local users and groups. Makes no changes - reports current state and flags
# common CyberPatriot-style misconfigurations (blank passwords, enabled Guest, unexpected admins,
# stale/disabled accounts still holding privileged membership, etc.).
#
# Companion to Users.ps1 (which enforces against users.txt/admins.txt and prompts before changing
# anything): run this first to see what you're actually starting from, and again afterward to
# confirm the cleanup took.
#
# Optional: if users.txt and admins.txt exist in this script's folder (same format Users.ps1
# expects - one account name per line), authorized-account membership is cross-checked too. Both
# are optional; the audit runs fine without them, it just skips the cross-reference findings.
#
# Run PowerShell as Administrator for complete group-membership visibility.

$ErrorActionPreference = "Continue"
$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$usersFile = Join-Path $scriptDirectory "users.txt"
$adminsFile = Join-Path $scriptDirectory "admins.txt"

$authorizedUsers = if (Test-Path $usersFile) {
    Get-Content $usersFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" } | Sort-Object -Unique
} else { $null }

$authorizedAdmins = if (Test-Path $adminsFile) {
    Get-Content $adminsFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" } | Sort-Object -Unique
} else { $null }

$allAuthorized = @($authorizedUsers) + @($authorizedAdmins) | Where-Object { $_ } | Sort-Object -Unique
$builtInAccounts = @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount")

$findings = @()
function Add-Finding {
    param([string]$Severity, [string]$Account, [string]$Issue)
    $script:findings += [PSCustomObject]@{ Severity = $Severity; Account = $Account; Issue = $Issue }
}

# ===========================================================================
# 1. Local user accounts
# ===========================================================================
Write-Host "=== Local User Accounts ===" -ForegroundColor Cyan
$users = Get-LocalUser | Sort-Object Name
$users | Format-Table Name, Enabled, PasswordRequired, PasswordExpires, PasswordLastSet, LastLogon, Description -AutoSize

foreach ($u in $users) {
    $sid = $u.SID.Value
    $isBuiltinAdmin = $sid -match "-500$"
    $isBuiltinGuest = $sid -match "-501$"

    if (-not $u.PasswordRequired) {
        Add-Finding "CRITICAL" $u.Name "Account does not require a password"
    }
    if ($isBuiltinGuest -and $u.Enabled) {
        Add-Finding "CRITICAL" $u.Name "Built-in Guest account (RID 501) is enabled"
    }
    if ($isBuiltinAdmin -and $u.Enabled) {
        Add-Finding "MEDIUM" $u.Name "Built-in Administrator account (RID 500) is enabled - if a separate named admin account is the intended one, consider disabling/renaming this one"
    }
    if ($u.Enabled -and $u.PasswordRequired -and $null -eq $u.PasswordExpires) {
        Add-Finding "LOW" $u.Name "Password never expires"
    }
    if ($u.Enabled -and $null -eq $u.PasswordLastSet) {
        Add-Finding "MEDIUM" $u.Name "Enabled account has never had a password set"
    }
    if ($allAuthorized -and $u.Name -notin $allAuthorized -and $u.Name -notin $builtInAccounts) {
        Add-Finding "HIGH" $u.Name "Local account exists but is not listed in users.txt or admins.txt"
    }
}

if ($allAuthorized) {
    foreach ($name in $allAuthorized) {
        if (-not (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)) {
            Add-Finding "MEDIUM" $name "Listed in users.txt/admins.txt but no matching local account exists"
        }
    }
}

# ===========================================================================
# 2. Local groups and membership
# ===========================================================================
Write-Host "`n=== Local Groups and Membership ===" -ForegroundColor Cyan
$groups = Get-LocalGroup | Sort-Object Name
foreach ($g in $groups) {
    $members = Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue
    Write-Host "`n[$($g.Name)]" -ForegroundColor Yellow
    if ($members) {
        $members | Format-Table Name, ObjectClass, PrincipalSource -AutoSize
    }
    else {
        Write-Host "  (no members)"
    }
}

# ===========================================================================
# 3. Privileged-group specific checks
# ===========================================================================
$privilegedGroups = @(
    "Administrators",
    "Backup Operators",
    "Power Users",
    "Remote Desktop Users",
    "Hyper-V Administrators",
    "Network Configuration Operators"
)

foreach ($gName in $privilegedGroups) {
    $members = Get-LocalGroupMember -Group $gName -ErrorAction SilentlyContinue
    foreach ($m in $members) {
        $shortName = ($m.Name -split '\\')[-1]

        if ($shortName -eq "Guest") {
            Add-Finding "CRITICAL" $shortName "Guest account is a member of privileged group '$gName'"
        }

        if ($gName -eq "Administrators" -and $authorizedAdmins -and
            $shortName -notin $authorizedAdmins -and $shortName -ne "Administrator") {
            Add-Finding "HIGH" $shortName "Member of Administrators but not listed in admins.txt"
        }

        $localAcct = Get-LocalUser -Name $shortName -ErrorAction SilentlyContinue
        if ($localAcct -and -not $localAcct.Enabled) {
            Add-Finding "MEDIUM" $shortName "Disabled account remains a member of privileged group '$gName' - membership doesn't go away when an account is disabled"
        }
    }
}

if ($authorizedAdmins) {
    $currentAdmins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
        Where-Object { $_.ObjectClass -eq "User" } |
        ForEach-Object { ($_.Name -split '\\')[-1] }

    foreach ($a in $authorizedAdmins) {
        if ($a -notin $currentAdmins) {
            Add-Finding "MEDIUM" $a "Listed in admins.txt but is not currently a member of Administrators"
        }
    }
}

# ===========================================================================
# 4. Findings summary
# ===========================================================================
Write-Host "`n=== Findings ===" -ForegroundColor Cyan
if ($findings.Count -eq 0) {
    Write-Host "No issues flagged." -ForegroundColor Green
}
else {
    $severityOrder = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3 }
    $findings |
        Sort-Object { $severityOrder[$_.Severity] } |
        Format-Table Severity, Account, Issue -AutoSize
}

$logPath = Join-Path $scriptDirectory ("UserGroupAudit_{0}.csv" -f (Get-Date -Format "yyyyMMdd_HHmmss"))
$findings | Export-Csv -Path $logPath -NoTypeInformation
Write-Host "`nFindings exported to $logPath" -ForegroundColor Green
