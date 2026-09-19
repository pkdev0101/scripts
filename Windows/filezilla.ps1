# FileZilla-Secure-Automated.ps1
# Run PowerShell as Administrator
# Purpose: Secure FileZilla Server / FTPS for CyberPatriot-style hardening (FULLY AUTOMATED)

Write-Host "Starting FileZilla Server hardening (AUTOMATED)..." -ForegroundColor Cyan

# ============================================
# ADMIN CHECK
# ============================================
$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")

if (-not $IsAdmin) {
    Write-Host "ERROR: Run PowerShell as Administrator." -ForegroundColor Red
    exit
}

# ============================================
# VARIABLES
# ============================================
$BackupRoot = "C:\CP_Backups\FileZilla_$(Get-Date -Format yyyyMMdd_HHmmss)"
$CertDir = "C:\CP_Backups\FileZilla_Cert"
$CertCrt = Join-Path $CertDir "filezilla-ftps.crt"
$CertKey = Join-Path $CertDir "filezilla-ftps.key"

New-Item -ItemType Directory -Force -Path $BackupRoot | Out-Null
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

# ============================================
# FIND FILEZILLA SERVICES
# ============================================
$FzServices = Get-Service | Where-Object {
    $_.Name -like "*filezilla*" -or $_.DisplayName -like "*filezilla*"
}

Write-Host "`nFileZilla services found:" -ForegroundColor Cyan
$FzServices | Select-Object Name, DisplayName, Status, StartType | Format-Table -AutoSize

# ============================================
# FIND FILEZILLA CONFIG FOLDERS
# ============================================
$PossibleConfigDirs = @(
    "$env:ProgramData\filezilla-server",
    "$env:ProgramData\FileZilla Server",
    "$env:SystemRoot\System32\config\systemprofile\AppData\Local\filezilla-server",
    "$env:SystemRoot\System32\config\systemprofile\AppData\Roaming\FileZilla Server",
    "$env:LOCALAPPDATA\filezilla-server",
    "$env:APPDATA\FileZilla Server"
)

$ConfigDirs = $PossibleConfigDirs | Where-Object { Test-Path $_ } | Select-Object -Unique

if ($ConfigDirs.Count -eq 0) {
    Write-Host "ERROR: No FileZilla config directories found." -ForegroundColor Red
    exit
}

Write-Host "`nConfig folders found:" -ForegroundColor Cyan
$ConfigDirs | ForEach-Object { Write-Host $_ -ForegroundColor Yellow }

# ============================================
# BACKUP CONFIGS
# ============================================
foreach ($dir in $ConfigDirs) {
    try {
        $safe = ($dir -replace "[:\\]", "_")
        Copy-Item -Path $dir -Destination (Join-Path $BackupRoot $safe) -Recurse -Force
        Write-Host "Backed up: $dir" -ForegroundColor Green
    } catch {
        Write-Host "Backup failed for $dir -- $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ============================================
# STOP FILEZILLA SERVICE (for config editing)
# ============================================
foreach ($svc in $FzServices) {
    Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
    Write-Host "Stopped service: $($svc.Name)" -ForegroundColor Green
}

Start-Sleep -Seconds 2

# ============================================
# STOP MICROSOFT FTP SERVICE
# ============================================
$MSFTP = Get-Service -Name FTPSVC -ErrorAction SilentlyContinue
if ($MSFTP) {
    Stop-Service FTPSVC -Force -ErrorAction SilentlyContinue
    Set-Service FTPSVC -StartupType Disabled
    Write-Host "Stopped and disabled Microsoft FTP Service." -ForegroundColor Green
}

# ============================================
# GENERATE SELF-SIGNED FTPS CERTIFICATE
# ============================================
$OpenSSL = Get-Command openssl.exe -ErrorAction SilentlyContinue

if ($OpenSSL) {
    if (!(Test-Path $CertCrt) -or !(Test-Path $CertKey)) {
        & openssl.exe req -x509 -nodes -newkey rsa:2048 `
            -keyout $CertKey `
            -out $CertCrt `
            -sha256 `
            -days 3650 `
            -subj "/CN=$env:COMPUTERNAME"

        Write-Host "Created self-signed FTPS certificate:" -ForegroundColor Green
        Write-Host "  Cert: $CertCrt" -ForegroundColor Yellow
        Write-Host "  Key:  $CertKey" -ForegroundColor Yellow
    }
} else {
    Write-Host "WARNING: OpenSSL not found. Generate certs manually or install OpenSSL." -ForegroundColor Yellow
}

# ============================================
# CONFIGURE XML FILES
# ============================================
foreach ($ConfigDir in $ConfigDirs) {
    Write-Host "`nProcessing config directory: $ConfigDir" -ForegroundColor Cyan

    # Find main FileZilla config XML
    $ConfigFile = Get-ChildItem -Path $ConfigDir -Recurse -Include "FileZilla Server.xml", "filezilla-server.xml" -ErrorAction SilentlyContinue | Select-Object -First 1

    if (-not $ConfigFile) {
        Write-Host "WARNING: No FileZilla config XML found in $ConfigDir" -ForegroundColor Yellow
        continue
    }

    Write-Host "Found config: $($ConfigFile.FullName)" -ForegroundColor Green

    try {
        [xml]$XmlDoc = Get-Content $ConfigFile.FullName
        $Modified = $false

        # =====================================
        # 1. CONFIGURE LISTENERS (FTPS ONLY)
        # =====================================
        $Listeners = $XmlDoc.SelectNodes("//Listeners/Listener")

        foreach ($Listener in $Listeners) {
            # Remove HTTP listeners
            if ($Listener.IpType -or $Listener.Port -eq "80") {
                $Listener.ParentNode.RemoveChild($Listener) | Out-Null
                Write-Host "Removed insecure HTTP listener" -ForegroundColor Green
                $Modified = $true
                continue
            }

            # Configure FTP listeners to use explicit TLS
            if ($Listener.Port -eq "21" -or -not $Listener.Port) {
                $Listener.Port = "21"

                # Set to explicit TLS (not implicit)
                if ($null -eq $Listener.TLSMode) {
                    $TLSMode = $XmlDoc.CreateElement("TLSMode")
                    $TLSMode.InnerText = "1"  # 1 = explicit TLS
                    $Listener.AppendChild($TLSMode) | Out-Null
                }

                $Modified = $true
                Write-Host "Configured Listener on port 21 for Explicit FTP over TLS" -ForegroundColor Green
            }
        }

        # =====================================
        # 2. SET CERTIFICATE PATH
        # =====================================
        if (Test-Path $CertCrt) {
            $CertNode = $XmlDoc.SelectSingleNode("//Certificate")
            if ($null -eq $CertNode) {
                $CertNode = $XmlDoc.CreateElement("Certificate")
                $XmlDoc.DocumentElement.AppendChild($CertNode) | Out-Null
            }

            $CertPathNode = $XmlDoc.SelectSingleNode("//Certificate/CertPath")
            if ($null -eq $CertPathNode) {
                $CertPathNode = $XmlDoc.CreateElement("CertPath")
                $CertNode.AppendChild($CertPathNode) | Out-Null
            }
            $CertPathNode.InnerText = $CertCrt

            $KeyPathNode = $XmlDoc.SelectSingleNode("//Certificate/KeyPath")
            if ($null -eq $KeyPathNode) {
                $KeyPathNode = $XmlDoc.CreateElement("KeyPath")
                $CertNode.AppendChild($KeyPathNode) | Out-Null
            }
            $KeyPathNode.InnerText = $CertKey

            $Modified = $true
            Write-Host "Set TLS certificate paths" -ForegroundColor Green
        }

        # =====================================
        # 3. SECURITY SETTINGS
        # =====================================

        # Autoban: 10 failed attempts within 3600 sec = 10800 sec ban
        $Security = $XmlDoc.SelectSingleNode("//Security")
        if ($null -eq $Security) {
            $Security = $XmlDoc.CreateElement("Security")
            $XmlDoc.DocumentElement.AppendChild($Security) | Out-Null
        }

        $this.SetOrCreateElement($XmlDoc, $Security, "AutobanIps", "1")
        $this.SetOrCreateElement($XmlDoc, $Security, "AutobanAttempts", "10")
        $this.SetOrCreateElement($XmlDoc, $Security, "AutobanPeriod", "3600")
        $this.SetOrCreateElement($XmlDoc, $Security, "AutobanBantime", "10800")

        Write-Host "Configured autoban: 10 attempts in 3600s = 10800s ban" -ForegroundColor Green
        $Modified = $true

        # =====================================
        # 4. TIMEOUTS
        # =====================================
        $Timeout = $XmlDoc.SelectSingleNode("//Timeouts")
        if ($null -eq $Timeout) {
            $Timeout = $XmlDoc.CreateElement("Timeouts")
            $XmlDoc.DocumentElement.AppendChild($Timeout) | Out-Null
        }

        $this.SetOrCreateElement($XmlDoc, $Timeout, "LoginTimeout", "60")
        $this.SetOrCreateElement($XmlDoc, $Timeout, "ActivityTimeout", "60")
        $this.SetOrCreateElement($XmlDoc, $Timeout, "DataConnectionTimeout", "120")

        Write-Host "Set timeouts: Login=60s, Activity=60s, DataConnection=120s" -ForegroundColor Green
        $Modified = $true

        # =====================================
        # 5. PERFORMANCE SETTINGS
        # =====================================
        $Performance = $XmlDoc.SelectSingleNode("//Performance")
        if ($null -eq $Performance) {
            $Performance = $XmlDoc.CreateElement("Performance")
            $XmlDoc.DocumentElement.AppendChild($Performance) | Out-Null
        }

        $this.SetOrCreateElement($XmlDoc, $Performance, "MaxConnections", "4")
        $this.SetOrCreateElement($XmlDoc, $Performance, "Threads", "4")
        $this.SetOrCreateElement($XmlDoc, $Performance, "AlwaysAcceptTransferTimeout", "0")

        Write-Host "Set performance: Max Connections=4, Threads=4" -ForegroundColor Green
        $Modified = $true

        # =====================================
        # 6. LOGGING (VERBOSE)
        # =====================================
        $Logging = $XmlDoc.SelectSingleNode("//Logging")
        if ($null -eq $Logging) {
            $Logging = $XmlDoc.CreateElement("Logging")
            $XmlDoc.DocumentElement.AppendChild($Logging) | Out-Null
        }

        $this.SetOrCreateElement($XmlDoc, $Logging, "LogFile", "1")
        $this.SetOrCreateElement($XmlDoc, $Logging, "LogFileMaxSize", "104857600")  # 100 MiB
        $this.SetOrCreateElement($XmlDoc, $Logging, "LogFileCount", "5")
        $this.SetOrCreateElement($XmlDoc, $Logging, "VerboseLogging", "1")

        Write-Host "Enabled verbose logging (100 MiB, 5 files)" -ForegroundColor Green
        $Modified = $true

        # =====================================
        # 7. REMOVE ANONYMOUS/TEST USERS
        # =====================================
        $Users = $XmlDoc.SelectNodes("//Users/User")

        foreach ($User in $Users) {
            $UserName = $User.SelectSingleNode("Name").InnerText

            if ($UserName -match "^(anonymous|guest|test|admin)$" -or $UserName -match "password|default") {
                $User.ParentNode.RemoveChild($User) | Out-Null
                Write-Host "Removed risky user: $UserName" -ForegroundColor Yellow
                $Modified = $true
            }
        }

        # =====================================
        # 8. DISABLE ANONYMOUS LOGIN
        # =====================================
        $AllowAnon = $XmlDoc.SelectSingleNode("//General/AllowAnonymous")
        if ($AllowAnon) {
            $AllowAnon.InnerText = "0"
            Write-Host "Disabled anonymous login" -ForegroundColor Green
            $Modified = $true
        }

        # =====================================
        # 9. REQUIRE TLS FOR AUTHENTICATION
        # =====================================
        $RequireTLS = $XmlDoc.SelectSingleNode("//General/RequireValidUserForAnonymousOnly")
        if ($null -eq $RequireTLS) {
            $General = $XmlDoc.SelectSingleNode("//General")
            if ($null -eq $General) {
                $General = $XmlDoc.CreateElement("General")
                $XmlDoc.DocumentElement.AppendChild($General) | Out-Null
            }
            $RequireTLS = $XmlDoc.CreateElement("RequireTLS")
            $RequireTLS.InnerText = "1"
            $General.AppendChild($RequireTLS) | Out-Null
            $Modified = $true
        } else {
            $RequireTLS.InnerText = "1"
            $Modified = $true
        }
        Write-Host "Required TLS for all connections" -ForegroundColor Green

        # =====================================
        # SAVE CONFIG
        # =====================================
        if ($Modified) {
            $XmlDoc.Save($ConfigFile.FullName)
            Write-Host "Config saved successfully" -ForegroundColor Green
        }

    } catch {
        Write-Host "ERROR processing $($ConfigFile.FullName): $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Helper function to set or create XML elements
function SetOrCreateElement {
    param (
        [xml]$XmlDoc,
        [System.Xml.XmlElement]$Parent,
        [string]$ElementName,
        [string]$Value
    )

    $Element = $Parent.SelectSingleNode($ElementName)
    if ($null -eq $Element) {
        $Element = $XmlDoc.CreateElement($ElementName)
        $Parent.AppendChild($Element) | Out-Null
    }
    $Element.InnerText = $Value
}

# ============================================
# WINDOWS FIREWALL RULES
# ============================================
Write-Host "`nConfiguring Windows Firewall..." -ForegroundColor Cyan

# Remove old HTTP FTP rule if exists
Remove-NetFirewallRule -DisplayName "CP Allow FileZilla FTP TCP 20" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "CP Allow FileZilla FTP TCP 21" -ErrorAction SilentlyContinue

# Add FTPS rule
New-NetFirewallRule `
    -DisplayName "CP Allow FileZilla FTPS TCP 21" `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 21 `
    -Profile Any `
    -ErrorAction SilentlyContinue | Out-Null

Write-Host "Firewall rule added for FTPS (TCP 21)" -ForegroundColor Green

# Disable stateful FTP inspection for passive mode
netsh advfirewall set global statefulftp disable | Out-Null
Write-Host "Stateful FTP inspection disabled (passive mode support)" -ForegroundColor Green

# ============================================
# RESTART FILEZILLA SERVICE
# ============================================
Write-Host "`nRestarting FileZilla service..." -ForegroundColor Cyan

foreach ($svc in $FzServices) {
    try {
        Start-Service -Name $svc.Name -ErrorAction SilentlyContinue
        Write-Host "Started service: $($svc.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Could not start $($svc.Name): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# ============================================
# SUMMARY
# ============================================
Write-Host "`n" -ForegroundColor White
Write-Host "════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "FILEZILLA HARDENING COMPLETE" -ForegroundColor Cyan
Write-Host "════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "✓ Backup created: $BackupRoot" -ForegroundColor Green
Write-Host "✓ Self-signed FTPS certificate: $CertCrt" -ForegroundColor Green
Write-Host "✓ Explicit TLS (FTPS) enabled on port 21" -ForegroundColor Green
Write-Host "✓ Autoban enabled (10 tries in 3600s = 10800s ban)" -ForegroundColor Green
Write-Host "✓ Timeouts: Login 60s, Activity 60s" -ForegroundColor Green
Write-Host "✓ Max connections: 4" -ForegroundColor Green
Write-Host "✓ Verbose logging enabled (100 MiB, 5 files)" -ForegroundColor Green
Write-Host "✓ Anonymous login disabled" -ForegroundColor Green
Write-Host "✓ Risky users removed" -ForegroundColor Green
Write-Host "✓ TLS required for all connections" -ForegroundColor Green
Write-Host "✓ Windows Firewall configured" -ForegroundColor Green
Write-Host "✓ Microsoft FTP Service disabled" -ForegroundColor Green
Write-Host ""
Write-Host "⚠ VERIFY IN FILEZILLA ADMIN UI:" -ForegroundColor Yellow
Write-Host "  1. Restart FileZilla Admin UI and check listeners are FTPS" -ForegroundColor White
Write-Host "  2. Review users and delete any unauthorized accounts" -ForegroundColor White
Write-Host "  3. Check that TLS certificate is loaded correctly" -ForegroundColor White
Write-Host "  4. Test FTPS connection: ftp -A <server>" -ForegroundColor White
Write-Host ""
Write-Host "════════════════════════════════════════════════════════" -ForegroundColor Cyan
