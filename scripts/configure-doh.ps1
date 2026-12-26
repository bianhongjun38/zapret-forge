<#
.SYNOPSIS
    Enable or revert Windows 11 system-level DNS-over-HTTPS (DoH) on a network interface (defaults to AliDNS).
#>
param(
    [string]$InterfaceAlias = 'WLAN',
    [string[]]$Servers = @('223.5.5.5', '223.6.6.6'),
    [string]$DohTemplate = 'https://223.5.5.5/dns-query',
    [switch]$DisableIPv6Binding,
    [switch]$Revert
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw 'Please run this script in an elevated (Administrator) PowerShell session.'
}

if ($Revert) {
    Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ResetServerAddresses
    Enable-NetAdapterBinding -Name $InterfaceAlias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    Clear-DnsClientCache
    Write-Host "Reverted $InterfaceAlias DNS to DHCP."
    exit 0
}

foreach ($ip in $Servers) {
    $existing = Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue
    if ($existing) {
        Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $DohTemplate -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null
    } else {
        Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $DohTemplate -AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null
    }
}

Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses $Servers
if ($DisableIPv6Binding) {
    Disable-NetAdapterBinding -Name $InterfaceAlias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
}
Clear-DnsClientCache
Write-Host "Configured DoH ($DohTemplate) on $InterfaceAlias -> $($Servers -join ', ')."
