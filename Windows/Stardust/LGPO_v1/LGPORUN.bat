@echo off

Cd %~dp0

Copy LGPO.exe C:\Windows\System32
lgpo.exe /g LGPO_RDP
lgpo.exe /g srv2019_1 /v
lgpo.exe /g srv2019_2 /v
lgpo.exe /g srv2019_3 /v
lgpo.exe /g srv2019_4 /v
lgpo.exe /g mic_def_av /v
lgpo.exe /g win10_1 /v
lgpo.exe /g win10_2 /v
lgpo.exe /g win11_1 /v
lgpo.exe /g win11_2 /v
lgpo.exe /g CHROME_1 /v
lgpo.exe /g CHROME_2 /v
lgpo.exe /g FIREFOX /v


pause
