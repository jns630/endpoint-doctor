<#
.SYNOPSIS
    Collect a normalized Windows endpoint health snapshot as JSON on stdout.
#>
[CmdletBinding()]
param(
    [string[]]$Services = @("Spooler", "wuauserv", "WinDefend", "EventLog"),
    [string[]]$NetworkTargets = @("1.1.1.1")
)

$ErrorActionPreference = "SilentlyContinue"

$hostname = $env:COMPUTERNAME
$collectedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$osVersion = if ($osInfo) { "$($osInfo.Caption) ($($osInfo.Version))" } else { "Windows" }

# Services
$svcList = @()
foreach ($name in $Services) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        $status = switch ($svc.Status) {
            "Running" { "running" }
            "Stopped" { "stopped" }
            default   { "unknown" }
        }
        $svcList += [ordered]@{
            name     = $svc.Name
            status   = $status
            critical = $true
        }
    }
}

# Disks
$diskList = @()
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null -and $_.Free -ne $null } | ForEach-Object {
    $totalBytes = $_.Used + $_.Free
    if ($totalBytes -gt 0) {
        $usedPct = [math]::Round(($_.Used / $totalBytes) * 100, 1)
        $diskList += [ordered]@{
            mount    = $_.Root
            used_pct = $usedPct
            total_gb = [math]::Round($totalBytes / 1GB, 2)
            free_gb  = [math]::Round($_.Free / 1GB, 2)
        }
    }
}

# Network reachability
$netList = @()
foreach ($target in $NetworkTargets) {
    $res = Test-NetConnection -ComputerName $target -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue
    $netList += [ordered]@{
        target     = $target
        reachable  = [bool]$res
        latency_ms = $null
        error      = if ($res) { $null } else { "TCP/443 unreachable" }
    }
}

# Event Logs (last 24h Errors & Critical in System log)
$since = (Get-Date).AddHours(-24)
$events = Get-WinEvent -FilterHashtable @{
    LogName   = "System"
    Level     = @(1, 2)
    StartTime = $since
} -MaxEvents 200 -ErrorAction SilentlyContinue

$criticalCount = 0
$errorCount = 0
$topSources = @()
if ($events) {
    $criticalCount = ($events | Where-Object { $_.Level -eq 1 }).Count
    $errorCount = ($events | Where-Object { $_.Level -eq 2 }).Count
    $topSources = $events | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 3 -ExpandProperty Name
}

# Patch / reboot / driver state
$rebootRequired = (
    (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
    (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
)

$lastHotFix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$lastPatchDate = if ($lastHotFix -and $lastHotFix.InstalledOn) {
    $lastHotFix.InstalledOn.ToString("yyyy-MM-dd")
} else {
    $null
}

$driverErrors = @()
$pnpErrors = Get-PnpDevice -Status Error -ErrorAction SilentlyContinue
if ($pnpErrors) {
    $driverErrors = @($pnpErrors | Select-Object -First 10 -ExpandProperty FriendlyName)
}

$payload = [ordered]@{
    hostname     = $hostname
    os_family    = "windows"
    collected_at = $collectedAt
    services     = $svcList
    disks        = $diskList
    network      = $netList
    tls          = @()
    events       = [ordered]@{
        error_count_24h    = [int]$errorCount
        critical_count_24h = [int]$criticalCount
        top_sources        = @($topSources)
    }
    patch_state  = [ordered]@{
        pending_updates = 0
        reboot_required = [bool]$rebootRequired
        driver_errors   = @($driverErrors)
        os_version      = $osVersion
        last_patch_date = $lastPatchDate
    }
}

$payload | ConvertTo-Json -Depth 6
