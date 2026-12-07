param(
    [switch]$Once,
    [switch]$NoAI,
    [switch]$NoCollect,
    [switch]$StartTunnel
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $root '.venv\Scripts\python.exe'
$runner = Join-Path $root 'app\m4_orchestrator.py'
if (!(Test-Path $python)) { throw "Python venv not found: $python" }
if (!(Test-Path $runner)) { throw "Orchestrator not found: $runner" }

function Test-LocalIndexerTunnel {
    try {
        $c = [System.Net.Sockets.TcpClient]::new()
        $r = $c.BeginConnect('127.0.0.1',9201,$null,$null)
        $ok = $r.AsyncWaitHandle.WaitOne(1500)
        if (!$ok) { $c.Close(); return $false }
        $c.EndConnect($r);$c.Close();return $true
    } catch { return $false }
}

if ($StartTunnel -and !(Test-LocalIndexerTunnel)) {
    $ssh = Get-Command ssh.exe -ErrorAction Stop
    $target = if ($env:SOCV3_SSH_TARGET) { $env:SOCV3_SSH_TARGET } else { 'wazuh-user@10.10.10.10' }
    Write-Host "Starting existing SSH port forward using pre-configured SSH key: $target"
    Start-Process -FilePath $ssh.Source -ArgumentList @(
      '-N','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
      '-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=30',
      '-L','127.0.0.1:9201:127.0.0.1:9200',$target
    ) -WindowStyle Hidden
    Start-Sleep -Seconds 3
}
if (!$NoCollect -and !(Test-LocalIndexerTunnel)) {
    throw 'Indexer tunnel 127.0.0.1:9201 unavailable. Start SSH tunnel or configure key-based SSH and -StartTunnel.'
}
$arguments = @('-u',$runner,'run')
if ($Once) { $arguments += '--once' }
if ($NoAI) { $arguments += '--no-ai' }
if ($NoCollect) { $arguments += '--no-collect' }
New-Item -ItemType Directory -Force -Path (Join-Path $root 'logs') | Out-Null
$log = Join-Path $root 'logs\m4_orchestrator.log'
Write-Host "Starting SOC V3 automation, log: $log"
# PowerShell 5.1 promotes native stderr redirected via 2>&1 to
# NativeCommandError when ErrorActionPreference is Stop.  Collector emits
# benign warnings (e.g. scroll cleanup denied with 403) on stderr while
# returning exit code 0.  Do not treat those messages as process failures.
$previousErrorActionPreference = $ErrorActionPreference
$nativePreferenceSupported = ($PSVersionTable.PSVersion.Major -ge 7)
if ($nativePreferenceSupported) {
    $previousNativeCommandPreference = $PSNativeCommandUseErrorActionPreference
}
$pythonExitCode = 1
try {
    $ErrorActionPreference = 'Continue'
    if ($nativePreferenceSupported) {
        $PSNativeCommandUseErrorActionPreference = $false
    }
    # Tee-Object on Windows PowerShell 5.1 appends UTF-16, which garbled the UTF-8 log.
    & $python @arguments 2>&1 |
        ForEach-Object {
            $line = $_.ToString()
            Write-Host $line
            [System.IO.File]::AppendAllText($log, $line + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
        }
    $pythonExitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $previousErrorActionPreference
    if ($nativePreferenceSupported) {
        $PSNativeCommandUseErrorActionPreference = $previousNativeCommandPreference
    }
}
if ($pythonExitCode -ne 0) {
    Write-Host "M4_ORCHESTRATOR_FAILED EXIT_CODE=$pythonExitCode"
    exit $pythonExitCode
}
