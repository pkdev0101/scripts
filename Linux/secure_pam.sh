#
# /etc/pam.d/common-password
#

# Enforce strong password quality
password requisite pam_pwquality.so retry=3 minlen=14 difok=4 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1 maxrepeat=2 maxsequence=3 maxclassrepeat=4 reject_username gecoscheck enforce_for_root

# Prevent reuse of the last 5 passwords
password requisite pam_pwhistory.so remember=5 use_authtok enforce_for_root

# Store passwords securely using yescrypt
password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt

# Fail securely if nothing succeeds
password requisite pam_deny.so

# Required PAM success handling
password required pam_permit.so

# GNOME keyring integration
password optional pam_gnome_keyring.so
