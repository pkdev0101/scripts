#Import Active Directory
Import-Module ActiveDirectory


##USER CONFIG
#Get all the AD Users on the System
$ADUsers = (Get-ADUser -Filter * | Select-Object "Name").Name | Where-Object {!($_ -in @("Administrator","Guest","DefaultAccount", "WDAGUtilityAccount", "krbtgt"))}
#Get all the Authorized Users
$authorizedADUsers = Get-Content Users.txt
#Get all the Authorized Admins
$authorizedADAdmins = Get-Content Admins.txt 
#Remove Users from the other groups
$OtherGroups = (Get-ADGroup -Filter * | Where-Object { $_.Name -notin 'DnsAdmins', 'Domain Admins', 'Domain Users' } | Select-Object Name).Name

#Filter and Remove Users
foreach ($user in $ADUsers){
    # Is the user authorized?
    if ($user -notin $authorizedADUsers){
        # No, try to remove them. Ask for confirmation first
        $confirm = read-host -Prompt "Removing $user. Continue? [y/n]"


        # If the user wants to delete the user, remove them from the system
        if ($confirm -eq "y" -or $confirm -eq "yes") {
            Remove-ADUser $user
        } else {
            Write-host "Doing nothing."
        }
    }
}

#Filter and Add users
foreach ($user in $authorizedADUsers){
    # Is the user on the system?
    if ($user -notin $ADUsers){
        # No, try to add them. Ask for confirmation first
        $confirm = read-host -Prompt "Adding $user. Continue? [y/n]"


        # If the user wants to add the user, create the new user
        if ($confirm -eq "y" -or $confirm -eq "yes") {
            New-ADUser $user
        } else {
            Write-host "Doing nothing."
        }
   
    }
    Set-ADAccountPassword -Identity $user -NewPassword (ConvertTo-SecureString -AsPlainText "CyberPatriot1!" -Force) -Reset
    Set-ADUser -Identity $user -PasswordNeverExpires $false -PasswordNotRequired $false -AllowReversiblePasswordEncryption $false
    #ASREPROASTING PREVENTION
    Set-ADAccountControl $user -DoesNotRequirePreAuth 0
    Set-ADAccountControl -Identity $user -TrustedForDelegation $true
    #KERBEROS PREAUTHENTICATION
    Set-ADUser -Identity $user -UserCannotChangePassword $true
    #Account Not Delegated
    Set-ADAccountControl -Identity $user -AccountNotDelegated $true
    <# Clear personal information
    Set-ADUser -Identity $user -Clear EmailAddress
    Set-ADUser -Identity $user -Clear streetAddress
    Set-ADUser -Identity $user -Clear city
    Set-ADUser -Identity $user -Clear state
    Set-ADUser -Identity $user -Clear postalCode
    Set-ADUser -Identity $user -Clear country
    Set-ADUser -Identity $user -Clear homePhone
    Set-ADUser -Identity $user -Clear mobile
    Set-ADUser -Identity $user -Clear telephoneNumber
    Set-ADUser -Identity $user -Clear fax
    Set-ADUser -Identity $user -Clear title
    Set-ADUser -Identity $user -Clear department
    Set-ADUser -Identity $user -Clear company
    Set-ADUser -Identity $user -Clear manager
    Set-ADUser -Identity $user -Clear employeeID
    Set-ADUser -Identity $user -Clear employeeNumber
    #>
}

#Admins


#Admins
# Determine unauthorized admins. For each admin in Active Directory...
foreach ($admin in $authorizedADAdmins) {
    # Is the admin authorized?
    if ($admin -notin $authorizedADAdmins) {
        # No, ask for confirmation to demote them
        $confirmRemove = Read-Host -Prompt "Demoting $admin. Continue? [y/n]"
        # If confirmed, remove admin privileges
        if ($confirmRemove -eq "y" -or $confirmRemove -eq "yes") {
            Remove-ADGroupMember -Identity "Domain Admins" -Members $admin -Confirm:$false
            Write-Host "$admin demoted from Domain Admins group."
        } else {
            Write-Host "Doing nothing."
        }
    }
}

# Determine users that need admin permissions. For each authorized admin...
foreach ($admin in $authorizedAdmins) {
    # Is the admin authorized?
    if ($admin -notin $authorizedADAdmins) {
        # Yes, but they're not in the group. Ask for confirmation to promote them
        $confirmAdd = Read-Host -Prompt "Promoting $admin. Continue? [y/n]"
        # If confirmed, add admin privileges
        if ($confirmAdd -eq "y" -or $confirmAdd -eq "yes") {
            Add-ADGroupMember -Identity "Domain Admins" -Members $admin
            Write-Host "$admin promoted to Domain Admins group."
        } else {
            Write-Host "Doing nothing."
        }
    }
}

#Make Sure Users Aren't in Special Groups - Works but too many outputs - needs debugging
<#
foreach ($group in $OtherGroups) {
    if ((Get-ADGroupMember -Identity $group -ErrorAction SilentlyContinue | Select-Object Name).Name -ne "") {
        foreach ($user in (Get-ADGroupMember -Identity $group -ErrorAction SilentlyContinue | Select-Object Name).Name) {
            $confirm = read-host -Prompt "Removing $user from $group. Continue? [y/n]"
            # If the user wants to add the user, create the new user
            if ($confirm -eq "y" -or $confirm -eq "yes") {
                Remove-ADGroupMember -Identity $group -Members $user
            } else {
                Write-host "Doing nothing."
            }
        }
    }
}
#>

#Make sure groups are not managed by groups
foreach ($group in $OtherGroups) {
    if ((Get-ADGroup -Identity $group -Properties ManagedBy).ManagedBy -ne "") {
        #Autoconfirm due to lots of flagging by default
        $confirm = "y"
        #Remove the managed by group
        if ($confirm -eq "y" -or $confirm -eq "yes") {
            Set-ADGroup -Identity $group -ManagedBy $null
        } else {
            Write-host "Doing nothing."
        }
    }
}

##OTHER CONFIGS
Set-ADDomain (Get-ADDomain).distinguishedname -Replace @{"ms-ds-MachineAccountQuota"="0"}