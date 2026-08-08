#
# /etc/pam.d/common-auth
#
# Common authentication configuration.
# Normally managed by pam-auth-update.
#

# Check whether the account is already locked.
auth    requisite                       pam_faillock.so preauth silent

# Standard local Unix authentication.
auth    [success=2 default=ignore]      pam_unix.so

# Record failed authentication attempts.
auth    [default=die]                   pam_faillock.so authfail

# Clear/reset failure state after successful authentication.
auth    sufficient                      pam_faillock.so authsucc

# Deny authentication if no authentication module succeeded.
auth    requisite                       pam_deny.so

# PAM stack success handling.
auth    required                        pam_permit.so

# Linux capabilities support.
auth    optional                        pam_cap.so
