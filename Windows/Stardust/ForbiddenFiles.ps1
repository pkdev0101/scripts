# Predefined directories to scan
$scanDirectories = @("C:\Users", "C:\Temp", "C:\Downloads", "C:\Windows")

# Exclude the current user's desktop
$currentUserDesktop = [System.Environment]::GetFolderPath("Desktop")
$scanDirectories = $scanDirectories | Where-Object { $_ -ne $currentUserDesktop }

# Common extensions to flag (executables, scripts, etc.), excluding .dll
$forbiddenExtensions = @(".exe", ".bat", ".vbs", ".ps1", ".js", ".msi")

# List of known hacking tools (hashes or filenames)
$knownHackingTools = @(
    "mimikatz.exe", "metasploit.exe", "nmap.exe", "hydra.exe", "sqlmap.py",
    "aircrack-ng.exe", "john.exe", "tcpdump.exe", "wireshark.exe"
)

# Patterns to identify malicious content
$maliciousPatterns = @("password\s*=", "privateKey", "exec", "Invoke-WebRequest", "cmd.exe", "powershell.exe")

# Default Windows directories and files to exclude
$windowsDirsToExclude = @("C:\Windows\System32", "C:\Windows\SysWOW64")
$modificationCutoff = (Get-Date).AddDays(-30)  # Only flag files modified in the last 30 days

# Output log file
$logFile = "C:\Logs\ForbiddenFilesLog.txt"
New-Item -ItemType File -Path $logFile -Force | Out-Null

# Function to scan file content
function Scan-FileContent {
    param ([string]$filePath, [string[]]$patterns)

    try {
        $content = Get-Content -Path $filePath -ErrorAction SilentlyContinue
        foreach ($pattern in $patterns) {
            if ($content -match $pattern) {
                return $true
            }
        }
    } catch {
        # Handle file access issues silently
        return $false
    }
    return $false
}

# Scan function
function Scan-Files {
    param (
        [string[]]$directories,
        [string[]]$extensions,
        [string[]]$tools,
        [string[]]$patterns
    )
    Write-Host "Starting scan..."

    foreach ($directory in $directories) {
        try {
            # Get all files recursively, excluding .dll files
            $files = Get-ChildItem -Path $directory -Recurse -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.FullName -notlike "$($currentUserDesktop)*" } | # Exclude user desktop
                     Where-Object { $_.Extension -ne ".dll" } |                       # Exclude .dll files
                     Where-Object { $_.DirectoryName -notin $windowsDirsToExclude -or $_.LastWriteTime -ge $modificationCutoff }

            foreach ($file in $files) {
                # Check for forbidden extensions
                if ($extensions -contains $file.Extension) {
                    Add-Content -Path $logFile -Value "Forbidden extension: $($file.FullName)"
                }

                # Check for known hacking tools by filename
                if ($tools -contains $file.Name) {
                    Add-Content -Path $logFile -Value "Known hacking tool (by name): $($file.FullName)"
                }

                # Check file contents for malicious patterns
                if (Scan-FileContent -filePath $file.FullName -patterns $patterns) {
                    Add-Content -Path $logFile -Value "Malicious content detected: $($file.FullName)"
                }
            }
        } catch {
            Write-Warning "Error accessing $directory: $_"
        }
    }

    Write-Host "Scan complete. Results logged to $logFile."
}

# Run the scan
Scan-Files -directories $scanDirectories -extensions $forbiddenExtensions -tools $knownHackingTools -patterns $maliciousPatterns
