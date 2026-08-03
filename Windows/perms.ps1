# Windows Important Folder Permission Audit
# Run PowerShell as Administrator.
# This script only checks permissions. It does not modify anything.

$OutputFile = "$env:USERPROFILE\Desktop\Folder_Permissions_Audit.txt"

$ImportantFolders = @(
    "C:\",
    "C:\Windows",
    "C:\Windows\System32",
    "C:\Windows\SysWOW64",
    "C:\Windows\System32\drivers",
    "C:\Windows\System32\config",
    "C:\Windows\System32\Tasks",
    "C:\Windows\Tasks",
    "C:\Program Files",
    "C:\Program Files (x86)",
    "C:\ProgramData",
    "C:\Users",
    "C:\Users\Public"
)

# Groups that normally should not have powerful permissions
$UnprivilegedPrincipals = @(
    "Everyone",
    "BUILTIN\Users",
    "Users",
    "NT AUTHORITY\Authenticated Users",
    "Authenticated Users",
    "BUILTIN\Guests",
    "Guests",
    "ANONYMOUS LOGON"
)

# Permissions considered dangerous on protected folders
$DangerousRights = @(
    "FullControl",
    "Modify",
    "Write",
    "WriteData",
    "CreateFiles",
    "CreateDirectories",
    "Delete",
    "DeleteSubdirectoriesAndFiles",
    "ChangePermissions",
    "TakeOwnership"
)

$Results = @()

Write-Host "`nAuditing important Windows folders..." -ForegroundColor Cyan

foreach ($Folder in $ImportantFolders) {
    if (-not (Test-Path -LiteralPath $Folder)) {
        Write-Host "[NOT FOUND] $Folder" -ForegroundColor DarkGray
        continue
    }

    try {
        $Acl = Get-Acl -LiteralPath $Folder -ErrorAction Stop
        $FolderIssueFound = $false

        foreach ($Rule in $Acl.Access) {
            $Identity = $Rule.IdentityReference.Value
            $Rights = $Rule.FileSystemRights.ToString()

            $IsUnprivileged = $false

            foreach ($Principal in $UnprivilegedPrincipals) {
                if (
                    $Identity -eq $Principal -or
                    $Identity.EndsWith("\$Principal")
                ) {
                    $IsUnprivileged = $true
                    break
                }
            }

            $HasDangerousRights = $false

            foreach ($Right in $DangerousRights) {
                if ($Rights -match "(^|,\s*)$([regex]::Escape($Right))($|,\s*)") {
                    $HasDangerousRights = $true
                    break
                }
            }

            if (
                $Rule.AccessControlType -eq "Allow" -and
                $IsUnprivileged -and
                $HasDangerousRights
            ) {
                $FolderIssueFound = $true

                $Results += [PSCustomObject]@{
                    Status       = "REVIEW"
                    Folder       = $Folder
                    Identity     = $Identity
                    Rights       = $Rights
                    Inherited    = $Rule.IsInherited
                    Inheritance  = $Rule.InheritanceFlags
                    Propagation  = $Rule.PropagationFlags
                    Owner        = $Acl.Owner
                }
            }
        }

        if ($FolderIssueFound) {
            Write-Host "[REVIEW] $Folder" -ForegroundColor Yellow
        }
        else {
            Write-Host "[OK]     $Folder" -ForegroundColor Green
        }
    }
    catch {
        Write-Host "[ERROR]  $Folder - $($_.Exception.Message)" -ForegroundColor Red

        $Results += [PSCustomObject]@{
            Status       = "ERROR"
            Folder       = $Folder
            Identity     = ""
            Rights       = $_.Exception.Message
            Inherited    = ""
            Inheritance  = ""
            Propagation  = ""
            Owner        = ""
        }
    }
}

"`r`nWINDOWS FOLDER PERMISSION AUDIT" | Out-File $OutputFile
"Generated: $(Get-Date)" | Out-File $OutputFile -Append
"Computer: $env:COMPUTERNAME" | Out-File $OutputFile -Append
"============================================================" |
    Out-File $OutputFile -Append

if ($Results.Count -eq 0) {
    "No obviously dangerous permissions were detected on the checked folders." |
        Out-File $OutputFile -Append
}
else {
    $Results |
        Format-List |
        Out-String -Width 300 |
        Out-File $OutputFile -Append
}

Write-Host "`nAudit complete." -ForegroundColor Cyan
Write-Host "Report saved to: $OutputFile" -ForegroundColor Cyan

if ($Results.Count -gt 0) {
    Write-Host "`nPotential permission issues:" -ForegroundColor Yellow
    $Results |
        Format-Table Status, Folder, Identity, Rights, Inherited -AutoSize
}
else {
    Write-Host "`nNo obvious dangerous permissions were found." -ForegroundColor Green
}
