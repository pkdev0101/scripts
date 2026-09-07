# Linux Hardening Execution Checklist
**Recommended order for applying security hardening scripts**
**Last updated: Sept 2026 — 34 scripts scanned and verified**

---

## ⚠️ CRITICAL WARNINGS

1. **Test in a VM first** — Some scripts may lock you out or break functionality
2. **Keep SSH session open** — Especially before/after SSH hardening
3. **Backup everything** — All scripts create timestamped backups automatically
4. **Do NOT run all at once** — Test each section, reboot between major changes
5. **Read script comments** — Each script has important notes at the top

---

## 🔧 PHASE 1: FOUNDATION & BOOTLOADER (Pre-reboot)
**Apply once, then reboot for kernel changes to take effect**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 1 | `grub.sh` | GRUB bootloader hardening with kernel boot parameters | 🔴 High | Modifies /etc/default/grub, requires update-grub, validates before restart |
| 2 | `sysctl.sh` | Kernel parameter hardening (80+ settings) | 🟢 Low | **Linux Mint 21+ compatible** — Auto-detects kernel/distro, skips unavailable params, reads from /etc/sysctl.d hierarchy |
| 3 | `tmp.sh` | /tmp /var/tmp /dev/shm hardening (noexec/nosuid/nodev mounts) | 🔴 High | Modifies /etc/fstab, applies execution restrictions on temp storage |

**→ REBOOT HERE** (kernel and fstab changes take effect)

---

## 🔐 PHASE 2: AUTHENTICATION & PASSWORD POLICY (Post-reboot)
**Critical for login security — Apply before SSH hardening**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 4 | `login_defs.sh` | Password aging (MAX_DAYS=60, MIN_DAYS=7), PATH hardening, failed login logging | 🔴 High | Modifies /etc/login.defs, removes /tmp from PATH, affects all users |
| 5 | `secure_pam.sh` | PAM hardening with fail2ban (5 attempts, 30min lockout), password history (5 past), delays | 🔴 High | Validates PAM syntax, sets pwquality + faillock config, drops to shell on error |
| 6 | `sudoers_harden.sh` | Sudoers hardening (use_pty + env_reset enforcement) | 🔴 High | Uses visudo validation, drops to shell on error, validates syntax before changes |
| 7 | `linux-users.sh` | User account enforcement against Users.txt/Admins.txt with password policies | 🔴 High | Creates/locks/deletes accounts, enforces aging 7-90 days, requires Users.txt + Admins.txt files |

**→ Test login with another user before SSH hardening** (verify PAM/sudoers/login_defs work)

---

## 🔒 PHASE 3: REMOTE ACCESS & AUTHENTICATION
**SSH hardening — CRITICAL: keep session open until you can reconnect**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 8 | `ssh.sh` | OpenSSH hardening (disable password auth, key regeneration, config hardening) | 🔴 High | **CRITICAL**: Disables password auth, regenerates host keys (except main user), validates with sshd -t |
| 9 | `firewall.sh` | UFW/nftables firewall complete reset with automatic module detection | 🔴 High | Full firewall reset, backs up config, may break connectivity if SSH not whitelisted, apply carefully |

**→ BEFORE CLOSING SSH**: Test reconnection from another terminal to verify it still works!

---

## 📦 PHASE 4: PACKAGE & SYSTEM MANAGEMENT
**Update system, manage packages, configure logging and services**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 10 | `packages.sh` | APT cache cleanup and automatic update UI configuration | 🟢 Low | Manual UI interaction required, appends apt settings, expects user review |
| 11 | `apt_security.sh` | APT hardening (transport security, unattended-upgrades, key trust) | 🟡 Medium | Installs unattended-upgrades, disables insecure repos, backs up to /var/backups |
| 12 | `logging_hardening.sh` | Comprehensive audit/logging (auditd rules, rsyslog, journald persistence) | 🟡 Medium | Installs auditd if needed, configures disk-full behavior, logrotate integration |
| 13 | `systemd.sh` | Systemd service hardening via drop-in configs (journald, resolved, logind, coredump) | 🟡 Medium | Uses non-destructive drop-in files, backs up configs before changes |

---

## 🖥️ PHASE 5: DESKTOP & DISPLAY MANAGER (GUI systems only)
**Only if desktop/graphical interface installed**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 14 | `gdm.sh` | GNOME Display Manager hardening (login security, PAM bypass prevention, screensaver) | 🔴 High | Modifies PAM files + GDM config, requires reboot, backs up before changes |
| 15 | `lightdm_secure.sh` | LightDM hardening (guest disable, Xvfb/XDMCP security) | 🔴 High | Alternative to GDM, hardens LightDM config, creates timestamped backup |
| 16 | `chrome.sh` | Chromium/Chrome machine-wide security policy enforcement | 🟡 Medium | Requires python3, applies policies to ALL users on system |
| 17 | `firefox.sh` | Firefox hardening via user prefs (finds default profile automatically) | 🟡 Medium | Desktop user-specific, supports snap installations, auto-detects users |

---

## 💻 PHASE 6: SERVICE-SPECIFIC HARDENING
**Only if service is installed — Choose based on your environment**

### Web Servers
| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 18 | `nginx_harden.sh` | Nginx hardening (TLS, security headers, ModSecurity optional) | 🔴 High | Creates global + server-specific configs, validates with nginx -t, modular approach |
| 19 | `apache_secure.sh` | Apache hardening (SSL/TLS, security headers, module configuration) | 🔴 High | Creates timestamped backup, validates config before restart, requires apache2ctl |

### Databases
| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 20 | `mysql_secure.sh` | MySQL/MariaDB hardening (auth, encryption, logging) | 🔴 High | Preserves config structure, backs up before changes, validates restart |
| 21 | `postgres_harden.sh` | PostgreSQL hardening (SCRAM-SHA-256, TLS 1.2+, localhost-only TCP) | 🔴 High | Supports multiple PostgreSQL versions, backs up and validates restart |

### Mail Services
| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 22 | `postfix_dovecot_harden.sh` | Postfix + Dovecot hardening (TLS, SASL, signing enforcement) | 🔴 High | Requires TLS 1.2+, enforces SCRAM-SHA-256, validates with postfix -c |

### FTP/Samba
| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 23 | `vsftpd.sh` | vsftpd hardening (local user chroot, TLS, audit logging) | 🔴 High | Enables local users + chroot, TLS certs, fail2ban integration, UFW rules |
| 24 | `proftpd.sh` | ProFTPD hardening (TLS, chroot, login restrictions) | 🟡 Medium | Removes dangerous DisplayLogin, validates with proftpd -t, backs up config |
| 25 | `samba.sh` | Samba hardening (disables SMB1/NT1, requires signing, SMB3 encryption) | 🔴 High | Hardens /srv/samba perms, validates with testparm, optional UFW config |

### Other Services
| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 26 | `cups_secure.sh` | CUPS printer hardening (access control, encryption, logging) | 🟡 Medium | Backs up before changes, localhost-only default, SSL/TLS encryption |
| 27 | `php_harden.sh` | PHP hardening (disables dangerous functions, hides version) | 🔴 High | Discovers ALL php.ini locations, disables functions, validates before restart |
| 28 | `vnc_secure.sh` | VNC hardening (SSL/TLS, access control, logging) | 🟡 Medium | Enables TLS encryption, restricts access, configures monitoring |
| 29 | `wordpress_harden.sh` | WordPress hardening (permissions, htaccess, plugin controls) | 🔴 High | Apache 2.4 specific, www-data ownership, backs up before changes |

---

## 🔍 PHASE 7: VERIFICATION & AUDIT (Final)
**Run AFTER all hardening — comprehensive verification — READ-ONLY (no modifications)**

| # | Script | Purpose | Risk | Notes |
|---|--------|---------|------|-------|
| 30 | `audit_packages.sh` | Package audit (detect unauthorized/hidden packages via dpkg) | 🟢 Low | Audit-only, no modifications, create baseline first for comparison |
| 31 | `audit_users.sh` | User/group account audit (UID/GID, shells, root access) | 🟢 Low | Audit-only, requires root for shadow file access |
| 32 | `audit_suid_guid.sh` | SUID/SGID file audit with package metadata verification | 🟢 Low | Audit-only, uses --show-allowed option, Debian/Ubuntu dpkg-query required |
| 33 | `audit_cron.sh` | Cron job audit (suspicious permissions, unowned tasks) | 🟢 Low | Audit-only, categorizes findings as CRITICAL/REVIEW/INFO |
| 34 | `audit_systemd.sh` | Systemd unit audit (backdoor persistence detection) | 🟢 Low | Audit-only, detects non-package-backed units and masked security services |
| 35 | `perms.sh` | File permissions audit (SUID, SGID, logs, libraries) | 🟢 Low | **Baseline filtering** — Auto-filters 51 approved findings in `perms-baseline.txt`, only shows NEW issues |

---

## 📋 QUICK START (Essential Only - Linux Mint 21+)

**Minimum set for basic hardening (Phases 1-4 + 7):**

```bash
# Phase 1: Foundation + Bootloader (2-3 min)
sudo bash Linux/grub.sh         # High risk - modifies /etc/default/grub
sudo bash Linux/sysctl.sh       # Low risk - kernel params with Mint 21 compatibility
sudo bash Linux/tmp.sh          # High risk - modifies /etc/fstab
# ← REBOOT (kernel + fstab changes take effect) ←

# Phase 2: Authentication (3-5 min post-reboot)
sudo bash Linux/login_defs.sh           # High risk - password policy
sudo bash Linux/secure_pam.sh           # High risk - PAM + fail2ban
sudo bash Linux/sudoers_harden.sh       # High risk - sudoers validation
# → Test login with another user before SSH changes

# Phase 3: Remote Access (2 min)
sudo bash Linux/ssh.sh          # High risk - CRITICAL: keep SSH open, test reconnect!
sudo bash Linux/firewall.sh     # High risk - UFW firewall reset, may block ports

# Phase 4: Package Management (2 min)
sudo bash Linux/apt_security.sh         # Medium risk - APT + unattended-upgrades

# Phase 7: Verify (3 min - read-only audits only)
sudo bash Linux/audit_packages.sh       # Low risk - audit only
sudo bash Linux/audit_users.sh          # Low risk - audit only
sudo bash Linux/perms.sh                # Low risk - audit with baseline filtering
```

**Time: ~20-25 minutes** (plus reboots + verification)
**Risk Level: HIGH** (20+ scripts with high-risk changes - test in VM first!)

---

## 📊 FULL HARDENING (Comprehensive - All 35 Scripts)

**Complete hardening including optional services:**

```bash
# Phases 1-4 (Foundation, Auth, SSH, Packages) - see QUICK START above

# Phase 5: Desktop (if GUI installed)
sudo bash Linux/gdm.sh              # High risk - GDM + PAM hardening (or use LightDM below)
# sudo bash Linux/lightdm_secure.sh  # High risk - alternative if LightDM instead of GDM
sudo bash Linux/chrome.sh           # Medium risk - machine-wide Chromium policy
sudo bash Linux/firefox.sh          # Medium risk - Firefox hardening for all users

# Phase 6: Web Servers (choose one or both)
# sudo bash Linux/nginx_harden.sh    # High risk - if running Nginx
# sudo bash Linux/apache_secure.sh   # High risk - if running Apache

# Phase 6: Databases (choose as needed)
# sudo bash Linux/mysql_secure.sh    # High risk - if running MySQL/MariaDB
# sudo bash Linux/postgres_harden.sh # High risk - if running PostgreSQL

# Phase 6: Mail Services
# sudo bash Linux/postfix_dovecot_harden.sh  # High risk - if running mail server

# Phase 6: File Sharing (choose as needed)
# sudo bash Linux/vsftpd.sh          # High risk - if running vsftpd FTP
# sudo bash Linux/proftpd.sh         # Medium risk - if running ProFTPD
# sudo bash Linux/samba.sh           # High risk - if running Samba SMB shares

# Phase 6: Other Services (choose as needed)
# sudo bash Linux/cups_secure.sh     # Medium risk - if printing enabled
# sudo bash Linux/php_harden.sh      # High risk - if PHP installed
# sudo bash Linux/vnc_secure.sh      # Medium risk - if VNC enabled
# sudo bash Linux/wordpress_harden.sh # High risk - if running WordPress

# Phase 7: Verification (read-only audits - safe to run)
sudo bash Linux/audit_packages.sh
sudo bash Linux/audit_users.sh
sudo bash Linux/audit_suid_guid.sh
sudo bash Linux/audit_cron.sh
sudo bash Linux/audit_systemd.sh
sudo bash Linux/perms.sh
```

**Script Count:**
- **High Risk**: 20 scripts (core system, auth, major services)
- **Medium Risk**: 8 scripts (specific services, optional)
- **Low Risk**: 6 scripts (audit-only, read-only)
- **Total**: 35 hardening scripts + 1 baseline file

**Time: ~60-90 minutes** (varies by services installed)
**VM Testing: STRONGLY RECOMMENDED** - High-risk changes to critical system areas

---

## ⚡ REBOOT STRATEGY

| When | Why | Required |
|------|-----|----------|
| After Phase 1 (grub + sysctl) | Kernel parameters take effect | **YES** |
| After Phase 2 (PAM/login_defs) | Not strictly required, but recommended | Optional |
| After Phase 3 (SSH) | Test before reboot if possible | Optional |
| After Phase 4-6 (services) | Not required | Optional |
| Final reboot after everything | Comprehensive system test | Recommended |

---

## 🚨 TROUBLESHOOTING

### Locked out of SSH?
1. **Keep session open** — Don't close SSH until you test reconnect
2. **VM snapshot** — Revert to snapshot before ssh.sh
3. **Physical access** — Reboot into recovery mode if available
4. **Restore backup** — SSH backups in `/root/ssh-hardening-backup-*`

### Login not working?
1. **Check PAM syntax** — `sudo sshd -t` validates SSH config
2. **Restore PAM backup** — `sudo cp -a /root/pam-backup-*/pam.d /etc/pam.d`
3. **Use recovery mode** — Boot into single-user mode if available

### Service won't start?
1. **Check script output** — Most scripts validate configs before applying
2. **Review backup** — Restore from timestamp-dated backup directory
3. **Check logs** — `journalctl -xe` shows recent systemd errors

---

## ✅ POST-HARDENING CHECKLIST

After running all scripts:

- [ ] SSH still works (reconnect test)
- [ ] User login works (test with non-root user)
- [ ] Services started correctly (`sudo systemctl status <service>`)
- [ ] Firewall allows required ports (`sudo ufw status`)
- [ ] Logging working (`tail /var/log/auth.log`)
- [ ] Audit scripts pass (`audit_packages.sh`, `audit_users.sh`)
- [ ] No unexpected errors in `dmesg` or `journalctl`
- [ ] Document any custom configurations

---

## 📝 NOTES

- **Always test in VM first** — Configuration errors are easier to fix before production
- **Keep backups** — Each script creates timestamped backups
- **Read script headers** — They contain important setup/verification steps
- **One script at a time** — Don't run multiple scripts simultaneously
- **Test after each phase** — Especially after SSH hardening
- **Document changes** — Keep notes on what you've applied and why

---

## 🔗 Related Documentation

- `MINT21_COMPATIBILITY.md` — Verify scripts work on your distro
- `AUDIT_PACKAGES_README.md` — How to use audit_packages.sh for baseline
- `CROSS_DISTRO_COMPATIBILITY.md` — Script compatibility details

---

## 🆕 RECENT ENHANCEMENTS (Sept 2026)

### Comprehensive Script Audit & Documentation
- ✅ **Scanned all 34 scripts** with detailed analysis
- ✅ **Risk levels assigned** (High/Medium/Low) based on actual impact
- ✅ **Key files documented** for each script
- ✅ **Execution order optimized** for Phases 1-7
- ✅ **Dependencies identified** (e.g., ssh.sh needs open session for testing)

### sysctl.sh - Linux Mint 21 Compatibility
- ✅ Automatic distro/kernel version detection (reads /etc/os-release)
- ✅ Safe parameter checking (validates before setting)
- ✅ **80+ kernel parameters** with version/arch conditionals
- ✅ IPv6 disabling is now optional/commented (Mint-friendly, uses RA restrictions instead)
- ✅ Architecture-aware (x86_64, ARM detection)
- Features:
  - Optional parameters: `tcp_fack` (kernel 5.18+), `mmap_rnd_bits` (x86_64), `deny_new_usb` (kernel 5.2+), `io_uring_disabled` (kernel 5.10+)
  - Displays system info at startup for verification
  - Gracefully skips unavailable parameters with `[SKIP]` messages
  - Validation output at end for debugging

### perms.sh - Baseline Filtering System
- ✅ Loads 51 approved findings from `perms-baseline.txt`
- ✅ Automatically filters known/approved permission issues
- ✅ Only displays NEW findings that differ from baseline
- ✅ Shows count of approved vs new findings: `[ 3 NEW ] SUID files (+ 19 approved in baseline)`
- Baseline Categories:
  - **SUID**: 19 legitimate system binaries (mount, sudo, passwd, etc.)
  - **SGID**: 11 legitimate system binaries (chage, crontab, ssh-agent, etc.)
  - **LIB**: 2 library files with package defaults (thunderbird checks)
  - **LOG**: 19 system/package log files with 644 permissions
- Features:
  - Format: `TYPE|PATH|OWNER:GROUP|MODE`
  - Easy to add new approved findings to baseline
  - Reduces false positives and audit noise

### Git Configuration
- ✅ `core.autocrlf=input` — Auto-converts CRLF→LF on commit
- ✅ `core.safecrlf=false` — Disables safety check for conversions
- ✅ Prevents line-ending-only changes cluttering git history
- ✅ Maintains LF in repository, CRLF in Windows local editors

---

## 🎯 RECOMMENDED FIRST RUN (Linux Mint 21)

```bash
# Foundation - with new compatibility checks
sudo bash Linux/sysctl.sh          # Auto-detects Mint 21, handles parameters
# ← REBOOT ←

# Verify permissions - with baseline filtering
sudo bash Linux/perms.sh           # Only shows NEW issues, filters 51 approved findings
```

Result: Cleaner output, fewer false positives, safer for Mint 21!
