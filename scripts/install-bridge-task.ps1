<#
.SYNOPSIS
    Register user-mode logon scheduled task ZapretForge-CRLFBridge (no admin required).
#>
param(
    [string]$PythonwExe = '',
    [string]$ConfigPath = '',
    [int]$Port = 18880,
    [string]$TaskName = 'ZapretForge-CRLFBridge'
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $PythonwExe) {
    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { throw 'pythonw.exe not found in PATH; pass -PythonwExe explicitly.' }
    $PythonwExe = $cmd.Source
}
if (-not $ConfigPath) {
    $live = Join-Path $RepoRoot 'config\forge.json'
    if (Test-Path $live) { $ConfigPath = $live } else { $ConfigPath = Join-Path $RepoRoot 'config\forge.example.json' }
}

$ForgePy = Join-Path $RepoRoot 'forge.py'
$argStr  = "`"$ForgePy`" --config `"$ConfigPath`" bridge --port $Port"

$action   = New-ScheduledTaskAction -Execute $PythonwExe -Argument $argStr -WorkingDirectory $RepoRoot
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Done: $TaskName registered and started on 127.0.0.1:$Port."
