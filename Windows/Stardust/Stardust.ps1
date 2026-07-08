Clear-Host
# Set Execution Policy
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process

# Function to display menu
function Show-Menu {
    $spaceColors = @(
        [ConsoleColor]::DarkCyan,
        [ConsoleColor]::DarkMagenta,
        [ConsoleColor]::DarkBlue
    )

    $stardust = @"
	   _____ _______       _____  _____  _    _  _____ _______       _____   _____ __ 
	  / ____|__   __|/\   |  __ \|  __ \| |  | |/ ____|__   __|     |  __ \ / ____/_ |
	 | (___    | |  /  \  | |__) | |  | | |  | | (___    | |        | |__) | (___  | |
	  \___ \   | | / /\ \ |  _  /| |  | | |  | |\___ \   | |        |  ___/ \___ \ | |
	  ____) |  | |/ ____ \| | \ \| |__| | |__| |____) |  | |     _  | |     ____) || |
	 |_____/   |_/_/    \_\_|  \_\_____/ \____/|_____/   |_|    (_) |_|    |_____/ |_|
                                      BY: CyberAegis Stardust                                                

                                                          
                                                                                                    
    
                                                           ..                                       
                                                         ..-.                                       
                                                        .-%=.                                       
                                                      .:*@#:                                        
                                                     .=@@@=.                                        
                      .:=++=..                      :#@@@%-                                         
                   .=#@@@#:.                      .+@@++@+.                                         
                  .+@@@@%.    .+##%%%#+-:...    .-%@#:.@%-                                          
                  .+@@@@%.    .======+++#@@@@@%**@@-..=@#===================:                       
                  ..#@@@@#.    :@@@@@@@@@@@@@@@@@*.. .@@@@@@@@@@@@@@@@@@@#:..                        
                    .*@@@@%-.. .:%@@@+.                       ...-%@@@*.                            
                      .%@@@@*:.  :#@@@*.                    ..-@@@%+.                               
                        .*@@@@%:..:#@@@#.               ..:+@@@@@*:..                                
                          .-*@@@@*-.*@@@%:.           .-*@@@#=-#@@@@*-.                              
                              -*%@@@*%@@@+.        .=#@@@*-.    .=%@@@@+:.                           
                                ..=*@@@@#-.       :#@%+:.          :*@@@@#:                          
                                  .-%@++%@@#*-.  .=@#.               :#@@@@=.                        
                                 :*@#:  ..+@@@@@#*%@-.                .+@@@@#.                       
                               .=@%=. .=%@@@@@*.-+@@@%##=:.            .+@@@@+                       
                              .%@*..+%@@@*-#@@@#:*@=...::--=+**#*+:.   .=@@@@*.                      
                             *@@-*@@@@+:.. .#@@@@@#:                  .-@@@@-.                       
                           -%@@@@@@=..      .*@@@@+.                .+*+:..                          
                        ..+@@@@@=.            +@@%:                                                  
                       .:@@@%-.                =@*.                                                  
                      .#@*-.                   .::            ...............                        
                    .:*:                                             ..   ..                         
                    ..                                                                              
                                                                                                                                               
            [1]Users [2]Shares [3]LGPO [4]System Hardening [5]Defender+Firewall 
                     [6]Services [7]Features [8]Crit Services [Q]Quit                                                                                                 
"@

    foreach ($line in $stardust -split "`n") {
        $critColor = Get-Random -InputObject $spaceColors
        Write-Host $line -ForegroundColor $critColor
    }
    Write-Host "IMPORTANT: PLEASE RUN LGPO BEFORE HARDENING.CMD"
}

function Show-Crit-Menu {
    $critColors = @(
        [ConsoleColor]::DarkCyan

        [ConsoleColor]::DarkMagenta

        [ConsoleColor]::DarkBlue
    )
    $CriticalText =  @"
   ____      _ _     ____                  _               _ 
  / ___|_ __(_) |_  / ___|  ___ _ ____   _(_) ___ ___  ___| |
 | |   | '__| | __| \___ \ / _ \ '__\ \ / / |/ __/ _ \/ __| |
 | |___| |  | | |_   ___) |  __/ |   \ V /| | (_|  __/\__ \_|
  \____|_|  |_|\__| |____/ \___|_|    \_/ |_|\___\___||___(_)
                                                             
   [1]DNS [2]AD [3]IIS10 [4]Chrome [5]Firefox [6]Edge [7]SMB [8]WinRM [Q]Quit                                                                                           
"@

    foreach ($line in $CriticalText -split "`n") {

        $colored = Get-Random -InputObject $critColors

        Write-Host $line -ForegroundColor $colored
    }
}

# Function to handle the LGPO submenu choices
function Handle-Crit-Menu {
    do {
        # Display the LGPO sub-menu
        Show-Crit-Menu
        
        # Prompt user for input
        $lgpoInput = Read-Host "Choose Crit Service Script (1-6, Q to return) "

        # Execute commands based on user input
        switch ($lgpoInput) {
            '1' {
                .\DNS.ps1
                Write-Host "Ran DNS Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
            '2' {
                .\ADUsers.ps1
                Write-Host "Ran Active Directory USERS Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
	    }
            '3' {
                .\IIS10.ps1
                Write-Host "Ran IIS Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
	        '4' {
                .\Chrome.ps1
                Write-Host "Ran Chrome Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
            '5' {
                .\Firefox.ps1
                Write-Host "Ran Firefox Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
            '6' {
                .\Edge.ps1
                Write-Host "Ran Edge Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
            '7' {
                .\SMB.ps1
                Write-Host "Ran SMB Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
            '8' {
                .\WinRM.cmd
                Write-Host "Ran WinRM Script" -ForegroundColor Green
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                # Wait for user input
                $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            }
	    'Q' { 
                Write-Host "Going back to menu" -ForegroundColor Red
                Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

                $null = $Host.UI.RawUI.ReadKey('NoEcho, IncludeKeyDown')
                
                Return
            }
            default {
                Write-Host "Invalid selection dumahh. Please enter 1, 2, 3, 4, 5, 6, or Q."
            }
        
        }
    } while ($lgpoInput -ne 'Q')
}

do {
    # Display the menu
    Show-Menu
    
    # Prompt user for input
    $userInput = Read-Host "Number for script? (1-8, Q to quit) "

    # Execute commands based on user input
    switch ($userInput) {
        '1' {
            .\Users.ps1
            Write-Host "Ran Users script" -ForegroundColor Green
	        Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')

            
        }
        '2' {
            .\FileShares.ps1 
            Write-Host "Ran File Shares script" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')

            
        }
        '3' {
            Start-Process .\LGPO_v1\lgporun.bat
	        Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name "UserAuthentication" -Value 1
            Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "CachedLogonsCount" -Value "0" -Type String
            Write-Host "Ran LGPO" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow
	        $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')


            
        }
        '4' {
            Start-Process -FilePath ".\Hardening.cmd" -Wait
            Write-Host "Ran Hardening.cmd" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
            
        }
        '5' {
            .\Defender+Firewall.ps1
            Write-Host "Ran Defender and Firewall script" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')

            
        }
        '6' {
            .\Services.ps1
            Write-Host "Ran Services script" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')

            
        }
        '7' {
            .\Features.ps1
            Write-Host "Ran Features script" -ForegroundColor Green
	    Write-Host "PRESS ENTER TO GO BACK TO MENU..." -ForegroundColor Yellow

            # Wait for user input
            $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')

            
        }
        '8' {
            
            Handle-Crit-Menu
        }
        'Q' {  
            Write-Host "Exiting..." -ForegroundColor Red
     	    start-sleep -seconds 1
            Exit
        }
        default {
	    
            Write-Host "Type something thats on the list dumahh" -ForegroundColor Red
        }
    }
} while ($true)
