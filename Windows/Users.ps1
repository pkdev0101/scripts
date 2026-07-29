# Users and Groups Management Script
# Keep users.txt, admins.txt, and this script in the same folder.
# Run PowerShell as Administrator.

$ErrorActionPreference = "Continue"

# Locate files relative to the script
$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$usersFile = Join-Path $scriptDirectory "users.txt"
$adminsFile = Join-Path $scriptDirectory "admins.txt"

if (-not (Test-Path $usersFile)) {
    Write-Error "users.txt was not found in $scriptDirectory"
    exit 1
}

if (-not (Test-Path $adminsFile)) {
    Write-Error "admins.txt was not found in $scriptDirectory"
    exit 1
}

# Read and clean both lists
$authorizedUsers = Get-Content $usersFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" } |
    Sort-Object -Unique

$authorizedAdmins = Get-Content $adminsFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" } |
    Sort-Object -Unique

# All accounts authorized to exist
$allAuthorizedAccounts = @(
    $authorizedUsers
    $authorizedAdmins
) | Sort-Object -Unique

$builtInAccounts = @(
    "Administrator"
    "Guest"
    "DefaultAccount"
    "WDAGUtilityAccount"
)

# Detect current user so its password is not changed
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentUser = ($currentUser -split "\\")[-1]

$defaultPassword = ConvertTo-SecureString "CyberPatriot1!" -AsPlainText -Force

Write-Host "`n=== Checking local accounts ===" -ForegroundColor Cyan

$currentLocalUsers = Get-LocalUser |
    Where-Object { $_.Name -notin $builtInAccounts } |
    Select-Object -ExpandProperty Name

# Remove unauthorized accounts
foreach ($user in $currentLocalUsers) {
    if ($user -notin $allAuthorizedAccounts) {
        $confirm = Read-Host "Unauthorized account '$user' found. Remove it? [y/n]"

        if ($confirm -match "^(y|yes)$") {
            try {
                Remove-LocalUser -Name $user -ErrorAction Stop
                Write-Host "Removed unauthorized account: $user"
            }
            catch {
                Write-Warning "Could not remove $user`: $($_.Exception.Message)"
            }
        }
    }
}

# Create missing authorized accounts
foreach ($user in $allAuthorizedAccounts) {
    if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
        $confirm = Read-Host "Authorized account '$user' is missing. Create it? [y/n]"

        if ($confirm -match "^(y|yes)$") {
            try {
                New-LocalUser `
                    -Name $user `
                    -Password $defaultPassword `
                    -PasswordNeverExpires:$false `
                    -UserMayNotChangePassword:$false `
                    -ErrorAction Stop

                Add-LocalGroupMember `
                    -Group "Users" `
                    -Member $user `
                    -ErrorAction SilentlyContinue

                Write-Host "Created authorized account: $user"
            }
            catch {
                Write-Warning "Could not create $user`: $($_.Exception.Message)"
            }
        }
    }
}

# Configure authorized accounts
foreach ($user in $allAuthorizedAccounts) {
    $account = Get-LocalUser -Name $user -ErrorAction SilentlyContinue

    if (-not $account) {
        Write-Warning "Skipping $user because the account does not exist."
        continue
    }

    try {
        Enable-LocalUser -Name $user -ErrorAction Stop
        Set-LocalUser `
            -Name $user `
            -PasswordNeverExpires $false `
            -UserMayChangePassword $true `
            -ErrorAction Stop
    }
    catch {
        Write-Warning "Could not configure $user`: $($_.Exception.Message)"
    }

    # Do not reset the auto-login/current user's password
    if ($user -eq $currentUser) {
        Write-Host "Skipping password reset for current user: $user"
        continue
    }

    # Devourer of Gods has a different authorized password
    if ($user -eq "Devourer of Gods") {
        $password = ConvertTo-SecureString "cosmic" -AsPlainText -Force
    }
    else {
        $password = $defaultPassword
    }

    try {
        Set-LocalUser -Name $user -Password $password -ErrorAction Stop
        Write-Host "Configured account: $user"
    }
    catch {
        Write-Warning "Could not reset password for $user`: $($_.Exception.Message)"
    }
}

Write-Host "`n=== Checking administrator membership ===" -ForegroundColor Cyan

$currentAdmins = Get-LocalGroupMember -Group "Administrators" |
    Where-Object { $_.ObjectClass -eq "User" } |
    ForEach-Object {
        ($_.Name -split "\\")[-1]
    }

# Demote unauthorized administrators
foreach ($admin in $currentAdmins) {
    if (
        $admin -notin $authorizedAdmins -and
        $admin -ne "Administrator"
    ) {
        $confirm = Read-Host "Unauthorized administrator '$admin' found. Demote it? [y/n]"

        if ($confirm -match "^(y|yes)$") {
            try {
                Remove-LocalGroupMember `
                    -Group "Administrators" `
                    -Member $admin `
                    -ErrorAction Stop

                Write-Host "Demoted unauthorized administrator: $admin"
            }
            catch {
                Write-Warning "Could not demote $admin`: $($_.Exception.Message)"
            }
        }
    }
}

# Promote authorized administrators
foreach ($admin in $authorizedAdmins) {
    if (-not (Get-LocalUser -Name $admin -ErrorAction SilentlyContinue)) {
        Write-Warning "Cannot promote $admin because the account does not exist."
        continue
    }

    if ($admin -notin $currentAdmins) {
        $confirm = Read-Host "Authorized administrator '$admin' is not an admin. Promote it? [y/n]"

        if ($confirm -match "^(y|yes)$") {
            try {
                Add-LocalGroupMember `
                    -Group "Administrators" `
                    -Member $admin `
                    -ErrorAction Stop

                Write-Host "Promoted authorized administrator: $admin"
            }
            catch {
                Write-Warning "Could not promote $admin`: $($_.Exception.Message)"
            }
        }
    }
}

# Ensure normal users are not administrators
foreach ($user in $authorizedUsers) {
    if ($user -in $currentAdmins) {
        $confirm = Read-Host "Normal user '$user' is an administrator. Demote it? [y/n]"

        if ($confirm -match "^(y|yes)$") {
            try {
                Remove-LocalGroupMember `
                    -Group "Administrators" `
                    -Member $user `
                    -ErrorAction Stop

                Write-Host "Demoted normal user: $user"
            }
            catch {
                Write-Warning "Could not demote $user`: $($_.Exception.Message)"
            }
        }
    }
}

Write-Host "`n=== Disabling built-in accounts ===" -ForegroundColor Cyan

foreach ($builtInUser in $builtInAccounts) {
    if (Get-LocalUser -Name $builtInUser -ErrorAction SilentlyContinue) {
        try {
            Disable-LocalUser -Name $builtInUser -ErrorAction Stop
            Write-Host "Disabled built-in account: $builtInUser"
        }
        catch {
            Write-Warning "Could not disable $builtInUser`: $($_.Exception.Message)"
        }
    }
}

Write-Host "`nUser and administrator audit complete." -ForegroundColor Green
