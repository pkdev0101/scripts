# ad-users.ps1
# Run PowerShell as Administrator on the Domain Controller
# Requires Users.txt and Admins.txt in the same folder as this script

Import-Module ActiveDirectory

Write-Host "Starting AD user/admin cleanup and hardening..." -ForegroundColor Cyan

# =========================
# SETTINGS
# =========================

$DefaultPassword = "CyberPatriot1!"

$BuiltInAccounts = @(
    "Administrator",
    "Guest",
    "DefaultAccount",
    "WDAGUtilityAccount",
    "krbtgt"
)

$PrivilegedGroups = @(
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Administrators",
    "Account Operators",
    "Server Operators",
    "Backup Operators",
    "Print Operators",
    "DnsAdmins"
)

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Get-Location }

$UsersFile = Join-Path $ScriptDir "Users.txt"
$AdminsFile = Join-Path $ScriptDir "Admins.txt"

if (!(Test-Path $UsersFile)) {
    Write-Host "ERROR: Users.txt not found in $ScriptDir" -ForegroundColor Red
    exit
}

if (!(Test-Path $AdminsFile)) {
    Write-Host "ERROR: Admins.txt not found in $ScriptDir" -ForegroundColor Red
    exit
}

$authorizedADUsers = Get-Content $UsersFile |
    Where-Object { $_.Trim() -ne "" } |
    ForEach-Object { $_.Trim() }

$authorizedADAdmins = Get-Content $AdminsFile |
    Where-Object { $_.Trim() -ne "" } |
    ForEach-Object { $_.Trim() }

$authorizedAccounts = @($authorizedADUsers + $authorizedADAdmins + $BuiltInAccounts) |
    Select-Object -Unique

$authorizedAccountsToHarden = @($authorizedADUsers + $authorizedADAdmins) |
    Select-Object -Unique

$Domain = Get-ADDomain
$DomainNetBIOS = $Domain.NetBIOSName
$DomainDN = $Domain.DistinguishedName

# =========================
# GET CURRENT AD USERS
# =========================

$ADUsers = Get-ADUser -Filter * -Properties SamAccountName |
    Select-Object -ExpandProperty SamAccountName

# =========================
# REMOVE UNAUTHORIZED USERS
# =========================

Write-Host "`nChecking for unauthorized AD users..." -ForegroundColor Cyan

foreach ($user in $ADUsers) {
    if ($user -notin $authorizedAccounts) {
        $confirm = Read-Host -Prompt "Unauthorized AD user found: $user. Delete this user? [y/n]"

        if ($confirm -eq "y" -or $confirm -eq "yes") {
            try {
                Remove-ADUser -Identity $user -Confirm:$false
                Write-Host "Deleted user: $user" -ForegroundColor Green
            } catch {
                Write-Host "Failed to delete $user -- $($_.Exception.Message)" -ForegroundColor Red
            }
        } else {
            Write-Host "Skipped deleting $user" -ForegroundColor Yellow
        }
    }
}

$ADUsers = Get-ADUser -Filter * -Properties SamAccountName |
    Select-Object -ExpandProperty SamAccountName

# =========================
# ADD MISSING AUTHORIZED USERS / ADMINS
# =========================

Write-Host "`nChecking for missing authorized users/admins..." -ForegroundColor Cyan

foreach ($user in $authorizedAccountsToHarden) {
    if ($user -notin $ADUsers) {
        $confirm = Read-Host -Prompt "Authorized account missing: $user. Create this user? [y/n]"

        if ($confirm -eq "y" -or $confirm -eq "yes") {
            try {
                New-ADUser `
                    -Name $user `
                    -SamAccountName $user `
                    -AccountPassword (ConvertTo-SecureString -AsPlainText $DefaultPassword -Force) `
                    -Enabled $true `
                    -ChangePasswordAtLogon $false

                Write-Host "Created user: $user" -ForegroundColor Green
            } catch {
                Write-Host "Failed to create $user -- $($_.Exception.Message)" -ForegroundColor Red
            }
        } else {
            Write-Host "Skipped creating $user" -ForegroundColor Yellow
        }
    }
}

$ADUsers = Get-ADUser -Filter * -Properties SamAccountName |
    Select-Object -ExpandProperty SamAccountName

# =========================
# HARDEN AUTHORIZED USERS / ADMINS
# =========================

Write-Host "`nHardening authorized users/admins..." -ForegroundColor Cyan

foreach ($user in $authorizedAccountsToHarden) {
    if ($user -in $ADUsers) {
        try {
            Set-ADAccountPassword `
                -Identity $user `
                -NewPassword (ConvertTo-SecureString -AsPlainText $DefaultPassword -Force) `
                -Reset

            Set-ADUser `
                -Identity $user `
                -PasswordNeverExpires $false `
                -PasswordNotRequired $false `
                -AllowReversiblePasswordEncryption $false `
                -ChangePasswordAtLogon $false

            Set-ADAccountControl -Identity $user -DoesNotRequirePreAuth $false
            Set-ADAccountControl -Identity $user -TrustedForDelegation $false
            Set-ADAccountControl -Identity $user -TrustedToAuthForDelegation $false
            Set-ADAccountControl -Identity $user -AccountNotDelegated $true

            Enable-ADAccount -Identity $user

            Write-Host "Hardened account: $user" -ForegroundColor Green
        } catch {
            Write-Host "Failed to harden $user -- $($_.Exception.Message)" -ForegroundColor Red
        }
    } else {
        Write-Host "User not found, skipping hardening: $user" -ForegroundColor Yellow
    }
}

# =========================
# CLEAN UP PRIVILEGED GROUPS
# =========================

Write-Host "`nCleaning up privileged groups..." -ForegroundColor Cyan

foreach ($groupName in $PrivilegedGroups) {
    $group = Get-ADGroup -Identity $groupName -ErrorAction SilentlyContinue

    if ($group) {
        Write-Host "`nChecking group: $groupName" -ForegroundColor Cyan

        $members = Get-ADGroupMember -Identity $groupName -ErrorAction SilentlyContinue

        foreach ($member in $members) {
            try {
                if ($member.objectClass -eq "user") {
                    $sam = (Get-ADUser $member.DistinguishedName -Properties SamAccountName).SamAccountName

                    if ($sam -notin $authorizedADAdmins -and $sam -notin $BuiltInAccounts) {
                        $confirm = Read-Host -Prompt "Unauthorized privileged user $sam found in $groupName. Remove? [y/n]"

                        if ($confirm -eq "y" -or $confirm -eq "yes") {
                            Remove-ADGroupMember -Identity $groupName -Members $member.DistinguishedName -Confirm:$false
                            Write-Host "Removed $sam from $groupName" -ForegroundColor Green
                        } else {
                            Write-Host "Skipped removing $sam from $groupName" -ForegroundColor Yellow
                        }
                    }
                }

                if ($member.objectClass -eq "group") {
                    if ($groupName -eq "Domain Admins") {
                        $confirmNested = Read-Host -Prompt "Nested group $($member.Name) found in Domain Admins. Remove it? [y/n]"

                        if ($confirmNested -eq "y" -or $confirmNested -eq "yes") {
                            Remove-ADGroupMember -Identity "Domain Admins" -Members $member.DistinguishedName -Confirm:$false
                            Write-Host "Removed nested group $($member.Name) from Domain Admins" -ForegroundColor Green

                            $confirmDeleteGroup = Read-Host -Prompt "Delete nested group $($member.Name) too? [y/n]"
                            if ($confirmDeleteGroup -eq "y" -or $confirmDeleteGroup -eq "yes") {
                                Remove-ADGroup -Identity $member.DistinguishedName -Confirm:$false
                                Write-Host "Deleted group $($member.Name)" -ForegroundColor Green
                            }
                        } else {
                            Write-Host "Skipped nested group $($member.Name)" -ForegroundColor Yellow
                        }
                    }
                }
            } catch {
                Write-Host "Failed checking member in $groupName -- $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    } else {
        Write-Host "Group not found, skipping: $groupName" -ForegroundColor Yellow
    }
}

# =========================
# ADD AUTHORIZED ADMINS TO DOMAIN ADMINS
# =========================

Write-Host "`nMaking sure authorized admins are in Domain Admins..." -ForegroundColor Cyan

$currentDomainAdmins = Get-ADGroupMember -Identity "Domain Admins" -ErrorAction SilentlyContinue |
    Where-Object { $_.objectClass -eq "user" } |
    ForEach-Object {
        try {
            (Get-ADUser $_.DistinguishedName -Properties SamAccountName).SamAccountName
        } catch {
            $_.SamAccountName
        }
    }

foreach ($admin in $authorizedADAdmins) {
    if ($admin -notin $currentDomainAdmins) {
        $confirmAdd = Read-Host -Prompt "Authorized admin missing from Domain Admins: $admin. Add them? [y/n]"

        if ($confirmAdd -eq "y" -or $confirmAdd -eq "yes") {
            try {
                Add-ADGroupMember -Identity "Domain Admins" -Members $admin
                Write-Host "Added $admin to Domain Admins." -ForegroundColor Green
            } catch {
                Write-Host "Failed to add $admin to Domain Admins -- $($_.Exception.Message)" -ForegroundColor Red
            }
        } else {
            Write-Host "Skipped adding $admin to Domain Admins." -ForegroundColor Yellow
        }
    }
}

# =========================
# ADMINSDHOLDER / ADMINCOUNT HARDENING
# =========================

Write-Host "`nFixing adminCount settings..." -ForegroundColor Cyan

foreach ($admin in $authorizedADAdmins) {
    if (Get-ADUser -Identity $admin -ErrorAction SilentlyContinue) {
        try {
            Set-ADUser -Identity $admin -Replace @{adminCount = 1}
            Write-Host "Set adminCount=1 for authorized admin: $admin" -ForegroundColor Green
        } catch {
            Write-Host "Failed to set adminCount for $admin -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

$adminCountUsers = Get-ADUser -Filter * -Properties adminCount, SamAccountName |
    Where-Object {
        $_.adminCount -eq 1 -and
        $_.SamAccountName -notin $authorizedADAdmins -and
        $_.SamAccountName -notin $BuiltInAccounts
    }

foreach ($user in $adminCountUsers) {
    $confirm = Read-Host -Prompt "User $($user.SamAccountName) has unauthorized adminCount=1. Clear it? [y/n]"

    if ($confirm -eq "y" -or $confirm -eq "yes") {
        try {
            Set-ADUser -Identity $user.SamAccountName -Clear adminCount
            Write-Host "Cleared adminCount for $($user.SamAccountName)" -ForegroundColor Green
        } catch {
            Write-Host "Failed to clear adminCount for $($user.SamAccountName) -- $($_.Exception.Message)" -ForegroundColor Red
        }
    } else {
        Write-Host "Skipped clearing adminCount for $($user.SamAccountName)" -ForegroundColor Yellow
    }
}

# =========================
# FIX KERBEROASTABLE PRIVILEGED USERS
# =========================

Write-Host "`nChecking privileged users for Service Principal Names..." -ForegroundColor Cyan

foreach ($groupName in $PrivilegedGroups) {
    if (Get-ADGroup -Identity $groupName -ErrorAction SilentlyContinue) {
        $members = Get-ADGroupMember -Identity $groupName -Recursive -ErrorAction SilentlyContinue |
            Where-Object { $_.objectClass -eq "user" }

        foreach ($member in $members) {
            try {
                $user = Get-ADUser -Identity $member.DistinguishedName -Properties SamAccountName, ServicePrincipalName

                if ($user.ServicePrincipalName) {
                    $confirm = Read-Host -Prompt "Privileged user $($user.SamAccountName) has SPNs. Clear ServicePrincipalName? [y/n]"

                    if ($confirm -eq "y" -or $confirm -eq "yes") {
                        Set-ADUser -Identity $user.SamAccountName -Clear ServicePrincipalName
                        Write-Host "Cleared SPNs for privileged user: $($user.SamAccountName)" -ForegroundColor Green
                    } else {
                        Write-Host "Skipped clearing SPNs for $($user.SamAccountName)" -ForegroundColor Yellow
                    }
                }
            } catch {
                Write-Host "Failed checking SPNs in $groupName -- $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    }
}

# =========================
# REMOVE DIRECTORY REPLICATION RIGHTS FROM NORMAL USERS/GROUPS
# =========================

Write-Host "`nChecking for unsafe Directory Replication rights..." -ForegroundColor Cyan

try {
    $RootDSE = Get-ADRootDSE
    $ConfigNC = $RootDSE.configurationNamingContext
    $ExtendedRightsBase = "CN=Extended-Rights,$ConfigNC"

    $ReplicationRightObjects = Get-ADObject `
        -SearchBase $ExtendedRightsBase `
        -LDAPFilter "(|(displayName=Replicating Directory Changes)(displayName=Replicating Directory Changes All)(displayName=Replicating Directory Changes In Filtered Set))" `
        -Properties displayName, rightsGuid

    $ReplicationRightGuids = @{}

    foreach ($right in $ReplicationRightObjects) {
        $guidText = ([Guid]$right.rightsGuid).Guid.ToLower()
        $ReplicationRightGuids[$guidText] = $right.displayName
    }

    $AllowedReplicationPrincipals = @(
        "NT AUTHORITY\SYSTEM",
        "BUILTIN\Administrators",
        "$DomainNetBIOS\Domain Admins",
        "$DomainNetBIOS\Enterprise Admins",
        "$DomainNetBIOS\Domain Controllers",
        "$DomainNetBIOS\Enterprise Domain Controllers",
        "ENTERPRISE DOMAIN CONTROLLERS"
    )

    $DomainAclPath = "AD:\$DomainDN"
    $acl = Get-Acl -Path $DomainAclPath

    $rulesToRemove = @()

    foreach ($rule in $acl.Access) {
        $objectTypeGuid = $rule.ObjectType.Guid.ToLower()
        $identity = $rule.IdentityReference.Value

        $hasReplicationRight = $ReplicationRightGuids.ContainsKey($objectTypeGuid)
        $isExtendedRight = ($rule.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight)
        $isAllowed = $identity -in $AllowedReplicationPrincipals

        if ($hasReplicationRight -and $isExtendedRight -and -not $isAllowed) {
            $rulesToRemove += $rule
        }
    }

    if ($rulesToRemove.Count -eq 0) {
        Write-Host "No unsafe Directory Replication rights found." -ForegroundColor Green
    } else {
        $aclChanged = $false

        foreach ($rule in $rulesToRemove) {
            $rightName = $ReplicationRightGuids[$rule.ObjectType.Guid.ToLower()]
            $identity = $rule.IdentityReference.Value

            $confirm = Read-Host -Prompt "Remove '$rightName' replication right from '$identity'? [y/n]"

            if ($confirm -eq "y" -or $confirm -eq "yes") {
                $acl.RemoveAccessRuleSpecific($rule)
                $aclChanged = $true
                Write-Host "Removed $rightName from $identity" -ForegroundColor Green
            } else {
                Write-Host "Skipped $identity" -ForegroundColor Yellow
            }
        }

        if ($aclChanged) {
            Set-Acl -Path $DomainAclPath -AclObject $acl
            Write-Host "Updated domain ACL replication rights." -ForegroundColor Green
        }
    }
} catch {
    Write-Host "Failed to check/remove Directory Replication rights -- $($_.Exception.Message)" -ForegroundColor Red
}

# =========================
# REMOVE GPO EDIT RIGHTS FROM NON-ADMINS
# =========================

Write-Host "`nChecking Default Domain Policy GPO permissions..." -ForegroundColor Cyan

Import-Module GroupPolicy -ErrorAction SilentlyContinue

$AllowedGpoEditors = @(
    "Domain Admins",
    "Enterprise Admins",
    "SYSTEM",
    "Administrators"
)

try {
    $gpoName = "Default Domain Policy"
    $gpoPerms = Get-GPPermission -Name $gpoName -All -ErrorAction Stop

    foreach ($perm in $gpoPerms) {
        $trusteeName = $perm.Trustee.Name
        $permission = $perm.Permission

        $hasEditRights = $permission -in @(
            "GpoEdit",
            "GpoEditDeleteModifySecurity",
            "GpoCustom"
        )

        $isAllowedEditor = $trusteeName -in $AllowedGpoEditors

        if ($hasEditRights -and -not $isAllowedEditor) {
            $confirm = Read-Host -Prompt "$trusteeName has edit rights on Default Domain Policy. Remove GPO edit rights? [y/n]"

            if ($confirm -eq "y" -or $confirm -eq "yes") {
                try {
                    $targetType = "Group"

                    if ($perm.Trustee.SidType -eq "User") {
                        $targetType = "User"
                    } elseif ($perm.Trustee.SidType -eq "Computer") {
                        $targetType = "Computer"
                    }

                    Set-GPPermission `
                        -Name $gpoName `
                        -TargetName $trusteeName `
                        -TargetType $targetType `
                        -PermissionLevel None

                    Write-Host "Removed GPO edit rights from $trusteeName" -ForegroundColor Green
                } catch {
                    Write-Host "Failed to remove GPO rights from $trusteeName -- $($_.Exception.Message)" -ForegroundColor Red
                }
            } else {
                Write-Host "Skipped removing GPO rights from $trusteeName" -ForegroundColor Yellow
            }
        }
    }
} catch {
    Write-Host "Could not check GPO permissions. GroupPolicy module may be missing. $($_.Exception.Message)" -ForegroundColor Yellow
}

# =========================
# LOGON SCRIPT PERMISSION HARDENING
# =========================

Write-Host "`nChecking user logon script permissions..." -ForegroundColor Cyan

$DomainDnsName = (Get-ADDomain).DNSRoot
$ScriptsPath = "C:\Windows\SYSVOL\sysvol\$DomainDnsName\scripts"

$usersWithScripts = Get-ADUser -Filter * -Properties ScriptPath, SamAccountName |
    Where-Object { $_.ScriptPath -and $_.ScriptPath.Trim() -ne "" }

foreach ($user in $usersWithScripts) {
    if ($user.ScriptPath.StartsWith("\\")) {
        $scriptPath = $user.ScriptPath
    } else {
        $scriptPath = Join-Path $ScriptsPath $user.ScriptPath
    }

    if (Test-Path $scriptPath) {
        Write-Host "Checking logon script for $($user.SamAccountName): $scriptPath" -ForegroundColor Cyan

        try {
            icacls $scriptPath /remove:g Everyone
            icacls $scriptPath /remove:g "Everyone"

            Write-Host "Removed Everyone permissions from logon script: $scriptPath" -ForegroundColor Green
        } catch {
            Write-Host "Failed to fix logon script permissions for $($user.SamAccountName) -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "Logon script listed but file not found for $($user.SamAccountName): $scriptPath" -ForegroundColor Yellow
    }
}

# =========================
# CLEAR MANAGEDBY FROM GROUPS
# =========================

Write-Host "`nClearing ManagedBy from AD groups..." -ForegroundColor Cyan

$groups = Get-ADGroup -Filter * -Properties ManagedBy

foreach ($group in $groups) {
    if ($group.ManagedBy) {
        try {
            Set-ADGroup -Identity $group.DistinguishedName -ManagedBy $null
            Write-Host "Cleared ManagedBy on group: $($group.Name)" -ForegroundColor Green
        } catch {
            Write-Host "Failed to clear ManagedBy on $($group.Name) -- $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

# =========================
# MACHINE ACCOUNT QUOTA HARDENING
# =========================

Write-Host "`nSetting MachineAccountQuota to 0..." -ForegroundColor Cyan

try {
    Set-ADDomain (Get-ADDomain).DistinguishedName -Replace @{"ms-ds-MachineAccountQuota" = "0"}
    Write-Host "Set ms-ds-MachineAccountQuota to 0." -ForegroundColor Green
} catch {
    Write-Host "Failed to set MachineAccountQuota -- $($_.Exception.Message)" -ForegroundColor Red
}

# =========================
# FINAL CHECKS
# =========================

Write-Host "`nFinal AD users:" -ForegroundColor Cyan
Get-ADUser -Filter * -Properties DoesNotRequirePreAuth, TrustedForDelegation, TrustedToAuthForDelegation, AccountNotDelegated, PasswordNeverExpires, adminCount, ServicePrincipalName, ScriptPath |
    Select-Object Name, SamAccountName, Enabled, PasswordNeverExpires, DoesNotRequirePreAuth, TrustedForDelegation, TrustedToAuthForDelegation, AccountNotDelegated, adminCount, ServicePrincipalName, ScriptPath

Write-Host "`nFinal Domain Admins:" -ForegroundColor Cyan
Get-ADGroupMember -Identity "Domain Admins" |
    Select-Object Name, SamAccountName, objectClass

Write-Host "`nPrivileged group check:" -ForegroundColor Cyan
foreach ($groupName in $PrivilegedGroups) {
    if (Get-ADGroup -Identity $groupName -ErrorAction SilentlyContinue) {
        Write-Host "`n${groupName}:" -ForegroundColor Cyan
        Get-ADGroupMember -Identity $groupName -ErrorAction SilentlyContinue |
            Select-Object Name, SamAccountName, objectClass
    }
}

Write-Host "`nManagedBy check:" -ForegroundColor Cyan
Get-ADGroup -Filter * -Properties ManagedBy |
    Where-Object { $_.ManagedBy } |
    Select-Object Name, ManagedBy

Write-Host "`nMachine Account Quota:" -ForegroundColor Cyan
Get-ADDomain | Select-Object DistinguishedName, ms-DS-MachineAccountQuota

Write-Host "`nAD user/admin cleanup and hardening complete." -ForegroundColor Green
