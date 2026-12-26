<#
.SYNOPSIS
    Unified PowerShell CLI wrapper for zapret-forge.
.EXAMPLE
    .\scripts\forge.ps1 ui
    .\scripts\forge.ps1 boundary
    .\scripts\forge.ps1 bench
    .\scripts\forge.ps1 status
    .\scripts\forge.ps1 doctor
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'doctor', 'selfcheck', 'privacy-audit', 'ui', 'boundary', 'bench', 'bridge', 'compile', 'strategies', 'rollback', 'start', 'stop', 'install')]
    [string]$Action = 'status',
    [string]$Config = '',
    [string]$TaskName = 'ZapretForge-Watchdog',
    [int]$Port = 17890,
    [string]$SnapshotId = '',
    [switch]$OpenBrowser
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ForgePy  = Join-Path $RepoRoot 'forge.py'
$Python   = (Get-Command python.exe -ErrorAction Stop).Source

if (-not $Config) {
    $live = Join-Path $RepoRoot 'config\forge.json'
    if (Test-Path $live) { $Config = $live } else { $Config = Join-Path $RepoRoot 'config\forge.example.json' }
}

switch ($Action) {
    'status' {
        & $Python $ForgePy --config $Config status
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($task) {
            Write-Host "`nScheduled Task [$TaskName]: State=$($task.State)"
        }
        $tel = Join-Path $RepoRoot 'state\telemetry.json'
        if (Test-Path $tel) {
            Write-Host "`n--- Latest Telemetry ---"
            Get-Content -Path $tel -Raw -Encoding UTF8
        }
    }
    'doctor' {
        & $Python $ForgePy --config $Config doctor
    }
    'selfcheck' {
        & $Python $ForgePy --config $Config selfcheck --save
    }
    'privacy-audit' {
        & $Python $ForgePy --config $Config privacy-audit
    }
    'bridge' {
        & $Python $ForgePy --config $Config bridge --test
    }
    'ui' {
        $extra = @('ui', '--port', "$Port")
        if ($OpenBrowser) { $extra += '--open' }
        & $Python $ForgePy --config $Config @extra
    }
    'boundary' {
        & $Python $ForgePy --config $Config boundary --save
    }
    'bench' {
        & $Python $ForgePy --config $Config bench --save
    }
    'compile' {
        & $Python $ForgePy --config $Config compile --allow-empty
    }
    'strategies' {
        & $Python $ForgePy --config $Config strategies
    }
    'rollback' {
        if ($SnapshotId) {
            & $Python $ForgePy --config $Config rollback $SnapshotId
        } else {
            & $Python $ForgePy --config $Config rollback
        }
    }
    'start' {
        Start-ScheduledTask -TaskName $TaskName
        Write-Host "Started $TaskName."
    }
    'stop' {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Get-Process -Name 'winws2','winws','ciadpi','spoofdpi' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped $TaskName and engine processes."
    }
    'install' {
        & (Join-Path $PSScriptRoot 'install-service.ps1') -ConfigPath $Config -TaskName $TaskName
    }
}
