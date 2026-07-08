# Users and Groups Script

#Beginning of Code
#Get everything you need
$authorizedUsers = Get-Content users.txt
$users = (Get-WmiObject win32_useraccount -Filter "LocalAccount='True'"| Select-object name).name|Where-Object {!($_ -in @("Administrator","Guest","DefaultAccount", "WDAGUtilityAccount"))}
$Defaultusers = (Get-WmiObject win32_useraccount -Filter "LocalAccount='True'"| Select-object name).name|Where-Object {($_ -in @("Administrator","Guest","DefaultAccount", "WDAGUtilityAccount"))}
# For Degugging: write-host $Defaultusers
foreach ($user in $users){
    # Is the user authorized?
    if ($user -notin $authorizedUsers){
        # No, try to remove them. Ask for confirmation first
        $confirm = read-host -Prompt "Removing $user. Continue? [y/n]"


        # If the user wants to delete the user, remove them from the system
        if ($confirm -eq "y" -or $confirm -eq "yes") {
            Remove-LocalUser $user
        } else {
            Write-host "Doing nothing."
        }
    }
}

foreach ($user in $authorizedUsers){
    # Is the user on the system?
    if ($user -notin $users){
        # No, try to add them. Ask for confirmation first
        $confirm = read-host -Prompt "Adding $user. Continue? [y/n]"


        # If the user wants to add the user, create the new user
        if ($confirm -eq "y" -or $confirm -eq "yes") {
            New-LocalUser $user
        } else {
            Write-host "Doing nothing."
        }
   
    }
    net user $user CyberPatriot1!
    Set-Localuser $user -PasswordNeverExpires $false
    net user $user /active:yes
    Set-Localuser $user -UserMayChangePassword $true

    #Makes sure users don't have special permissions
    foreach ($localGroup in Get-LocalGroup|Where-Object {!($_ -in @("Administrators", "Users"))}) {
        if (Get-LocalGroupMember -Group $localGroup -Member $user -ErrorAction SilentlyContinue) {
            $confirm = read-host -Prompt "Removing $user from $localgroup. Continue? [y/n]"

            if ($confirm -eq "y" -or $confirm -eq "yes") {
                # User wants to demote them
                Remove-LocalGroupMember -Group $localGroup -Member $user
            } else {
                Write-host "Doing nothing."
            }    
    }
}
}
#--------------------------------------------------------------------------------------------------------------------------------------------------------------------------

# Get a list of admins on the system
$admins = get-localgroupmember administrators | where-object {$_ -notmatch "Administrator"}

# Get the hostname of the computer by running the hostname command
$hostname = HOSTNAME.EXE


# For every admin, remove the HOSTNAME\ part of their username:
# sussyo\alex --> alex
$admins = $admins | ForEach-Object {$_ -replace "$hostname\\", ""}


# Get a list of authorized admins
$authorizedAdmins = get-content admins.txt


# Determine unauthorized admins. For every admin on the system...
foreach ($admin in $admins){
    # Is the admin authorized?
    if ($admin -notin $authorizedAdmins){
        # No. Ask to demote them
        $confirm = read-host -Prompt "Demoting $admin. Continue? [y/n]"


        if ($confirm -eq "y" -or $confirm -eq "yes") {
            # User wants to demote them
            Remove-LocalGroupMember -Group "Administrators" -Member $admin
        } else {
            Write-host "Doing nothing."
        }
    }
}


# Determine users that need admin permissions. For every authorized admin...
foreach ($admin in $authorizedAdmins){
    # Is the admin authorized?
    if ($admin -notin $admins){
        # Yes, but they're not in the group. Ask to promote them
        $confirm = read-host -Prompt "Promoting $admin. Continue? [y/n]"


        if ($confirm -eq "y" -or $confirm -eq "yes") {
            # User wants to demote them
            Add-LocalGroupMember -Group "Administrators" -Member $admin
        } else {
            Write-host "Doing nothing."
        }
    
    }
}

foreach ($localuser in $Defaultusers) {
    net user $localuser /active:no
    net user $localuser CyberPatriot1!
    foreach ($localGroup in Get-LocalGroup|Where-Object {!($_ -in @("Administrators", "Users"))}) {
        if (Get-LocalGroupMember -Group $localGroup -Member $localuser -ErrorAction SilentlyContinue) {
            $confirm = read-host -Prompt "Remvong $localuser from $localgroup. Continue? [y/n]"

            if ($confirm -eq "y" -or $confirm -eq "yes") {
                # User wants to demote them
                Remove-LocalGroupMember -Group $localGroup -Member $localuser
            } else {
                Write-host "Doing nothing."
            }    
    }
}
}
