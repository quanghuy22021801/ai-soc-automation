# Run only AFTER an attended Start_M4.ps1 -Once -StartTunnel test succeeds
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$script=Join-Path $root 'Start_M4.ps1'
if (!(Test-Path $script)) {throw 'Start_M4.ps1 not found'}
$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -StartTunnel" -WorkingDirectory $root
$trigger=New-ScheduledTaskTrigger -AtLogOn -User $user
$principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName 'SOCV3-M4-Auto' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'SOC V3 M1 polling + M4 multi-source correlation + Groq' -Force | Out-Null
Write-Host 'TASK_CREATED: SOCV3-M4-Auto (runs when this user signs in; key-based SSH required)'
