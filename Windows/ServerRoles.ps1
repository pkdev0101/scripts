# ServerRoles.ps1
# Windows Server ROLE/FEATURE audit and reduction (Get-WindowsFeature / Remove-WindowsFeature).
#
# This is a different layer than services.ps1: services.ps1 toggles running SERVICES
# (Get-Service/sc.exe). This script targets installed FEATURES/ROLES (the Server
# Manager / DISM layer) - e.g. AD-Domain-Services, DNS, Web-Server, Print-Server,
# Telnet-Client. A feature can exist without its service running, and removing the
# feature is what actually gets it off disk / out of the attack surface, not just
# stopped. Run this and services.ps1 together, not as substitutes for each other.
#
# CyberPatriot context: unauthorized installed roles/features are a direct, heavily
# scored category. But this script cannot know your competition's README, so it
# only auto-removes a short list of features that are *always* legacy/prohibited
# (plaintext protocols, SMB1, PowerShell v2, etc.) - anything else installed is
# either matched against AuthorizedFeatures.txt (if you provide one) or reported
# for you to decide on, the same pattern Users.ps1 uses for accounts/admins.txt.
#
# Requires: Windows Server (ServerManager module). Run PowerShell as Administrator.

$ErrorActionPreference = "Continue"
$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$reportFile = Join-Path $scriptDirectory "FeatureAudit_$timestamp.txt"
$authorizedFile = Join-Path $scriptDirectory "AuthorizedFeatures.txt"

if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
    Write-Error "Get-WindowsFeature is not available. This script requires Windows Server (ServerManager module). Exiting."
    exit 1
}

"Server feature audit: $(Get-Date)" | Out-File -FilePath $reportFile

# ---------------------------------------------------------------------------
# 1. Always-remove list: legacy/plaintext/prohibited features with essentially
#    no legitimate use case on a hardened server. Existence is checked first,
#    so a name that doesn't match anything on this OS build is a harmless no-op.
# ---------------------------------------------------------------------------
$alwaysRemove = @(
    "Telnet-Client",
    "TFTP-Client",
    "SNMP-Service",
    "SNMP-WMI-Provider",
    "Simple-TCPIP",
    "PNRP",
    "FS-SMB1",
    "PowerShell-V2",
    "PowerShell-V2-Engine",
    "XPS-Viewer",
    "Server-Media-Foundation",
    "Fax",
    "WINS",
    "RPC-over-HTTP-Proxy"
)

Write-Host "`n=== Removing always-prohibited legacy features ===" -ForegroundColor Cyan
foreach ($name in $alwaysRemove) {
    $feature = Get-WindowsFeature -Name $name -ErrorAction SilentlyContinue
    if ($feature -and $feature.Installed) {
        try {
            Remove-WindowsFeature -Name $name -ErrorAction Stop | Out-Null
            Write-Host "Removed: $name" -ForegroundColor Green
            "REMOVED: $name" | Out-File -FilePath $reportFile -Append
        }
        catch {
            Write-Warning "Failed to remove $name`: $($_.Exception.Message)"
            "REMOVE FAILED: $name - $($_.Exception.Message)" | Out-File -FilePath $reportFile -Append
        }
    }
    elseif ($feature) {
        "not installed: $name" | Out-File -FilePath $reportFile -Append
    }
    else {
        "unknown feature name on this build: $name" | Out-File -FilePath $reportFile -Append
    }
}

# ---------------------------------------------------------------------------
# 2. Everything else currently installed, checked against AuthorizedFeatures.txt.
#    Missing file = report-only mode (no removals), matching Users.ps1's
#    fail-safe-if-list-missing behavior.
# ---------------------------------------------------------------------------
$installedFeatures = Get-WindowsFeature | Where-Object { $_.Installed -and $_.Name -notin $alwaysRemove }

if (Test-Path $authorizedFile) {
    $authorizedFeatures = Get-Content $authorizedFile |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne "" -and $_ -notmatch "^#" } |
        Sort-Object -Unique

    Write-Host "`n=== Reviewing installed features against AuthorizedFeatures.txt ===" -ForegroundColor Cyan
    foreach ($feature in $installedFeatures) {
        if ($feature.Name -notin $authorizedFeatures) {
            $confirm = Read-Host "Unauthorized feature '$($feature.Name)' ($($feature.DisplayName)) is installed. Remove it? [y/n]"
            if ($confirm -match "^(y|yes)$") {
                try {
                    Remove-WindowsFeature -Name $feature.Name -ErrorAction Stop | Out-Null
                    Write-Host "Removed: $($feature.Name)" -ForegroundColor Green
                    "REMOVED (unauthorized): $($feature.Name)" | Out-File -FilePath $reportFile -Append
                }
                catch {
                    Write-Warning "Failed to remove $($feature.Name)`: $($_.Exception.Message)"
                    "REMOVE FAILED: $($feature.Name) - $($_.Exception.Message)" | Out-File -FilePath $reportFile -Append
                }
            }
            else {
                "SKIPPED (left installed by choice): $($feature.Name)" | Out-File -FilePath $reportFile -Append
            }
        }
    }
}
else {
    Write-Warning "AuthorizedFeatures.txt not found in $scriptDirectory - running in report-only mode."
    Write-Warning "Create AuthorizedFeatures.txt (one Windows Feature name per line, e.g. 'AD-Domain-Services') and re-run to enable removal prompts."
    "AuthorizedFeatures.txt not found - report-only mode, no removals attempted." | Out-File -FilePath $reportFile -Append
}

# ---------------------------------------------------------------------------
# 3. Full installed-feature inventory, for manual comparison against the README.
# ---------------------------------------------------------------------------
"`n--- Full installed feature inventory ---" | Out-File -FilePath $reportFile -Append
Get-WindowsFeature | Where-Object { $_.Installed } |
    Select-Object Name, DisplayName |
    Format-Table -AutoSize |
    Out-String | Out-File -FilePath $reportFile -Append

# ---------------------------------------------------------------------------
# 4. Supporting CyberPatriot-relevant audit data: local admin membership,
#    listening ports, and non-disabled scheduled tasks. Investigative only -
#    cross-reference against the README, nothing here is auto-remediated.
# ---------------------------------------------------------------------------
"`n--- Local Administrators group membership ---" | Out-File -FilePath $reportFile -Append
Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
    Select-Object Name, ObjectClass |
    Format-Table -AutoSize |
    Out-String | Out-File -FilePath $reportFile -Append

"`n--- Listening TCP ports and owning process ---" | Out-File -FilePath $reportFile -Append
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, @{N = "Process"; E = { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } } |
    Sort-Object LocalPort |
    Format-Table -AutoSize |
    Out-String | Out-File -FilePath $reportFile -Append

"`n--- Enabled scheduled tasks (non-Microsoft, most likely to be planted) ---" | Out-File -FilePath $reportFile -Append
Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.State -ne "Disabled" -and $_.TaskPath -notlike "\Microsoft\*" } |
    Select-Object TaskName, TaskPath, State |
    Format-Table -AutoSize |
    Out-String | Out-File -FilePath $reportFile -Append

"`n--- Local user accounts ---" | Out-File -FilePath $reportFile -Append
Get-LocalUser -ErrorAction SilentlyContinue |
    Select-Object Name, Enabled, PasswordRequired, PasswordExpires |
    Format-Table -AutoSize |
    Out-String | Out-File -FilePath $reportFile -Append

Write-Host "`nFeature reduction and audit complete. Full report: $reportFile" -ForegroundColor Green
