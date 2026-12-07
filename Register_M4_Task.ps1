# Run only AFTER an attended Start_M4.ps1 -Once -StartTunnel test succeeds
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$script=Join-Path $root 'Start_M4.ps1'
if (!(Test-Path $script)) {throw 'Start_M4.ps1 not found'}
$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -StartTunnel" -WorkingDirectory $root
# AtStartup: runs after a reboot even when nobody signs in. S4U = "run whether user is
# logged on or not" without storing a password; registering it requires an elevated shell.
$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (!$isAdmin) {throw 'Run this script from PowerShell "Run as administrator" (AtStartup task needs elevation).'}
$trigger=New-ScheduledTaskTrigger -AtStartup
$trigger.Delay='PT2M'  # give the network and SSH a moment after boot
$principal=New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName 'SOCV3-M4-Auto' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'SOC V3 M1 polling + M4 correlation + Groq + notify (runs at startup)' -Force | Out-Null
Write-Host 'TASK_CREATED: SOCV3-M4-Auto (runs at Windows startup, 2 min delay; key-based SSH required)'
