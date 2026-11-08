#!/bin/bash

# Users Script

# Scripting plan
# Know authorized users [check]
# Know authorized admins [check]
# Know human users [check]
# Remove unauthorized users [check]
# Add authorized users [check]
# Demote unauthorized admins [check]
# Premote authorized admins [check]
# Set secure passwords for all users [check]
# Set secure password age settings for all users [check]
# Remove non-human users

touch /var/local/script/deletedusers.txt 

# User manual (preston-proofing) (ty jacob)
read -p "1) Open new terminal, run sudo su [ENTER to continue]"
read -p "2) Make a text file named 'users-conf.txt' in the same directory the script is in [ENTER to continue]"
read -p "3) List the users from the README in this file, with the names being seperated by a line [ENTER to continue]"
read -p "4) Put an '!' (exclamation mark) at the end of each users' name if they are supposed to be an admin [ENTER to continue]"
read -p "5) Password is now: CyberAegis1! [ENTER to start the script]"

# Variables
permitted_users="$(cut -d! -f1 users-conf.txt)"
permitted_admins="$(grep "!" users-conf.txt | cut -d! -f1)"
current_users="$(cut -d: -f1,3 /etc/passwd | grep -E ':[0-9]{4}$' | cut -d: -f1)"
all_users=$(cut -d: -f1 /etc/passwd)

# Functions
is_permitted() {
	for permitted_user in $permitted_users; do
		if [ "$permitted_user" == "$1" ]; then
			return 0
		fi
	done
	return 1
}

is_admin() {
	for permitted_admin in $permitted_admins; do
		if [ "$permitted_admin" == "$1" ]; then
			return 0
		fi
	done
	return 1
}

# Logic

# Remove unauthorized users
for user in $current_users; do
	if ! is_permitted "$user"; then
		"$user" >> /var/local/script/deletedusers.txt 
		sudo userdel -f "$user"
	fi
done

# Add authorized users
for user in $permitted_users; do
	sudo useradd "$user" -pCyberAegis1! 2>/dev/null
done

# Redefine updated variables
permitted_users="$(cut -d! -f1 users-conf.txt)"
permitted_admins="$(grep "!" users-conf.txt | cut -d! -f1)"
current_users="$(cut -d: -f1,3 /etc/passwd | grep -E ':[0-9]{4}$' | cut -d: -f1)"
all_users=$(cut -d: -f1 /etc/passwd)

# Back to logic :)

# Demote unauthorized admins
for user in $current_users; do
	if ! is_admin "$user"; then
		sudo deluser "$user" sudo 2>/dev/null
		sudo deluser "$user" adm 2>/dev/null
	fi
done

# Premote authorized admins
for user in $current_users; do
	if is_admin "$user"; then
		sudo adduser "$user" sudo 2>/dev/null
		sudo adduser "$user" adm 2>/dev/null
	fi
done

# Set secure password
for user in $current_users; do
	echo "$user":CyberAegis1! | sudo chpasswd
done

echo "root":CyberAegis1! | sudo chpasswd

# Set password aging
for user in $current_users; do
	sudo chage -M90 -m7 -W14 "$user" 2>/dev/null
done

# Root Imposters Cleanup Script
uids=$(awk -F: '/0:0/ {print $1}' /etc/passwd | grep -vw root)

for id in $uids; do
    echo "Removing user: $id"
    sed -i "/^$id:/d" /etc/passwd
done


# Unlock
for user in $current_users; do
	sudo passwd -U "$user" 2>/dev/null
done

#shells
for user in $all_users; do
    # Get UID
    uid=$(id -u $user)

    # Check if UID is less than 1000
    if [ $uid -lt 1000 ] && [ $uid -gt 0 ] && [ $uid != 4 ] 
    then
        chsh -s /usr/sbin/nologin $user
    elif [ $uid -gt 1000]
	then
		chsh -s /bin/bash $user
	fi
done
