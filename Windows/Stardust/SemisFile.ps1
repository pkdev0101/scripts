# Date to compare file modifications
$targetDate = Get-Date "2026-07-20"

# Directories to scan
$scanDirectories = @("C:\Users", "C:\Temp", "C:\Downloads", "C:\Windows")

# Output log file
$logFile = "C:\Logs\ModifiedFilesLog.txt"
New-Item -ItemType File -Path $logFile -Force | Out-Null

# Function to scan for recently added/modified files
function Scan-RecentFiles {
    param (
        [DateTime]$date,
        [string[]]$directories
    )
    Write-Host "Starting scan for files modified after $date..."

    foreach ($directory in $directories) {
        try {
            # Get all files recursively
            $files = Get-ChildItem -Path $directory -Recurse -File -ErrorAction SilentlyContinue |
                     Where-Object { $_.LastWriteTime -ge $date }

            foreach ($file in $files) {
                Add-Content -Path $logFile -Value "File: $($file.FullName) | Modified: $($file.LastWriteTime)"
            }
        } catch {
            Write-Warning "Error accessing ${directory}: $_"
        }
    }

    Write-Host "Scan complete. Results logged to $logFile."
}

# Run the scan
Scan-RecentFiles -date $targetDate -directories $scanDirectories
