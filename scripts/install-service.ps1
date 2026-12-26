<#
.SYNOPSIS
    Install hardened SYSTEM scheduled task ZapretForge-Watchdog with binary-scoped Defender exclusions
    and safe parent-inherited NTFS ACL hardening (prevents Windows empty-DACL traps).
#>
param(
    [string]$PythonExe = '',
    [string]$ConfigPath = '',
    [string]$TaskName = 'ZapretForge-Watchdog',
    [string]$StopLegacyTask = '',
    [switch]$AllowPlaceholder
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot

if (-not $PythonExe) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $cmd) { throw 'python.exe not found in PATH; pass -PythonExe explicitly.' }
    $PythonExe = $cmd.Source
}
if (-not $ConfigPath) {
    $ConfigPath = Join-Path $RepoRoot 'config\forge.json'
}
if (-not (Test-Path $ConfigPath)) {
    throw "Config not found: $ConfigPath (copy config\forge.example.json to config\forge.json first)."
}

$cfgObj = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$firstHost = ''
if ($cfgObj.canaries -and $cfgObj.canaries.Count -gt 0) {
    $firstHost = [string]$cfgObj.canaries[0].host
}
if (-not $AllowPlaceholder -and ([string]::IsNullOrWhiteSpace($firstHost) -or $firstHost.Trim() -eq '203.0.113.10')) {
    throw "canaries[0].host in $ConfigPath is empty or still uses example placeholder (203.0.113.10). Edit config\forge.json first or pass -AllowPlaceholder."
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw 'Please run this script in an elevated (Administrator) PowerShell session.'
}

$ForgePy    = Join-Path $RepoRoot 'forge.py'
$Winws2Dir  = Join-Path $RepoRoot 'bin\zapret2'
$WinwsDir   = Join-Path $RepoRoot 'bin\zapret'
$ByedpiDir  = Join-Path $RepoRoot 'bin\byedpi'
$SpoofDir   = Join-Path $RepoRoot 'bin\spoofdpi'
$LuaDir     = Join-Path $RepoRoot 'lua'

$hasV2 = (Test-Path (Join-Path $Winws2Dir 'winws2.exe')) -and (Test-Path (Join-Path $Winws2Dir 'lua\zapret-lib.lua'))
$hasV1 = Test-Path (Join-Path $WinwsDir 'winws.exe')
$hasBD = Test-Path (Join-Path $ByedpiDir 'ciadpi.exe')
if (-not $hasV2 -and -not $hasV1 -and -not $hasBD) {
    throw 'No engine binaries found in bin\ (see bin\README.md).'
}

Write-Host '[1/4] Stopping existing tasks and engine processes...'
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not [string]::IsNullOrWhiteSpace($StopLegacyTask)) {
    Write-Host "  Stopping legacy task: $StopLegacyTask"
    Stop-ScheduledTask -TaskName $StopLegacyTask -ErrorAction SilentlyContinue
    Disable-ScheduledTask -TaskName $StopLegacyTask -ErrorAction SilentlyContinue | Out-Null
}
Get-Process -Name 'winws2','winws','ciadpi','spoofdpi' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
& sc.exe stop windivert 2>$null | Out-Null
Start-Sleep -Seconds 1

Write-Host '[2/4] Applying binary-only Defender exclusions...'
$exclusions = @()
foreach ($exe in @(
    (Join-Path $Winws2Dir 'winws2.exe'),
    (Join-Path $WinwsDir 'winws.exe'),
    (Join-Path $ByedpiDir 'ciadpi.exe'),
    (Join-Path $SpoofDir 'spoofdpi.exe')
)) {
    if (Test-Path $exe) { $exclusions += $exe }
}
foreach ($d in @($Winws2Dir, $WinwsDir)) {
    if (Test-Path $d) {
        $exclusions += @(Get-ChildItem -Path $d -Filter '*.sys' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    }
}
if ($exclusions.Count -gt 0) {
    Add-MpPreference -ExclusionPath $exclusions -ErrorAction SilentlyContinue
}

Write-Host '[3/4] Locking NTFS ACLs safely (parent-only (OI)(CI) + child /reset)...'
$curUser = "$env:USERDOMAIN\$env:USERNAME"
foreach ($dirPath in @($Winws2Dir, $WinwsDir, $ByedpiDir, $SpoofDir, $LuaDir)) {
    if (Test-Path $dirPath) {
        & takeown /F $dirPath /A /R /D Y 2>$null | Out-Null
        # Never combine (OI)(CI) with /T on Windows icacls; lock parent only then /reset children.
        & icacls $dirPath /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "${curUser}:(OI)(CI)RX" | Out-Null
        & icacls "$dirPath\*" /reset /T /C 2>$null | Out-Null
    }
}
& icacls $ForgePy /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:F' 'BUILTIN\Administrators:F' "${curUser}:RX" | Out-Null

$LogsDir  = Join-Path $RepoRoot 'logs'
$StateDir = Join-Path $RepoRoot 'state'
New-Item -ItemType Directory -Force -Path $LogsDir  | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

# Restrict private local config, IP sets, snapshots & logs to SYSTEM + Admins + current user only
foreach ($privDir in @($StateDir, $LogsDir)) {
    & icacls $privDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "${curUser}:(OI)(CI)M" | Out-Null
    & icacls "$privDir\*" /reset /T /C 2>$null | Out-Null
}
if (Test-Path $ConfigPath) {
    & icacls $ConfigPath /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:F' 'BUILTIN\Administrators:F' "${curUser}:M" | Out-Null
}

Write-Host "[4/4] Registering SYSTEM scheduled task $TaskName (RestartCount=5)..."
$argStr    = "`"$ForgePy`" --config `"$ConfigPath`" run"
$action    = New-ScheduledTaskAction -Execute $PythonExe -Argument $argStr -WorkingDirectory $RepoRoot
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Done: $TaskName registered and started (winws2=$hasV2, winws=$hasV1, byedpi=$hasBD)."
