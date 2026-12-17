# Read only. Emit a local JSON snapshot. Never evaluate paths from the registry.
[CmdletBinding()]
param(
    [string[]]$MatchText = @(),
    [switch]$IncludeTasks
)
$ErrorActionPreference = 'Stop'
$script:problems = @()
function Get-InventorySection {
    param([string]$Label, [scriptblock]$Query)
    try { & $Query }
    catch { $script:problems += "$Label - $($_.Exception.Message)" }
}
function Test-InventoryMatch {
    param([string]$Text)
    if ($MatchText.Count -eq 0) { return $true }
    foreach ($fragment in $MatchText) {
        if ($fragment -and $Text.ToLowerInvariant().Contains($fragment.ToLowerInvariant())) { return $true }
    }
    return $false
}

$apps = foreach ($key in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)) {
    Get-InventorySection $key {
        if (Test-Path -LiteralPath $key) {
            Get-ChildItem -LiteralPath $key | ForEach-Object {
                $row = Get-ItemProperty -LiteralPath $_.PSPath
                if ($row.DisplayName -and (Test-InventoryMatch "$($row.DisplayName) $($row.Publisher) $($row.InstallLocation)")) {
                    $row | Select-Object DisplayName, Publisher, DisplayVersion, InstallDate, InstallLocation, PSChildName
                }
            }
        }
    }
}
$services = @(Get-InventorySection 'services' {
    Get-CimInstance Win32_Service | Where-Object {
        Test-InventoryMatch "$($_.Name) $($_.DisplayName) $($_.PathName)"
    } | Select-Object Name, DisplayName, State, StartMode
})
$drivers = @(Get-InventorySection 'drivers' {
    Get-CimInstance Win32_SystemDriver | Where-Object {
        Test-InventoryMatch "$($_.Name) $($_.DisplayName) $($_.PathName)"
    } | Select-Object Name, DisplayName, State, StartMode, PathName
})
$tasks = @()
if ($IncludeTasks) {
    $tasks = @(Get-InventorySection 'tasks' {
        Get-ScheduledTask | Where-Object {
            Test-InventoryMatch "$($_.TaskName) $($_.TaskPath) $($_.Actions.Execute)"
        } | Select-Object TaskName, TaskPath, State
    })
}
$result = [ordered]@{
    at = Get-Date -Format o
    systemDrive = $env:SystemDrive
    userTemp = $env:TEMP
    os = Get-InventorySection 'OS version' {
        Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
    }
    tools = @(foreach ($name in 'python.exe','node.exe','git.exe') {
        Get-InventorySection $name {
            $cmd = Get-Command -Name $name -CommandType Application | Select-Object -First 1
            $file = Get-Item -LiteralPath $cmd.Source
            $file | Select-Object Name, FullName, @{N='FileVersion';E={$_.VersionInfo.FileVersion}}
        }
    })
    installed = Get-InventorySection 'OS' {
        (Get-CimInstance Win32_OperatingSystem).InstallDate | Get-Date -Format o
    }
    disks = @(Get-InventorySection 'fixed disks' {
        Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
            Select-Object DeviceID, FileSystem, Size, FreeSpace
    })
    core = @(Get-InventorySection 'core services' {
        Get-Service -Name EventLog,RpcSs,Schedule,Winmgmt,BITS,wuauserv |
            Select-Object Name, @{N='state';E={"$($_.Status)"}}, @{N='start';E={"$($_.StartType)"}}
    })
    lastAccessPolicy = Get-InventorySection 'last access policy' {
        $answer = & "$env:SystemRoot\System32\fsutil.exe" behavior query disablelastaccess
        if ($LASTEXITCODE -ne 0) { throw 'policy unknown' }
        $answer -join ' '
    }
    filter = $MatchText
    programs = @($apps)
    processes = @(Get-InventorySection 'processes' {
        Get-Process | Where-Object { Test-InventoryMatch "$($_.ProcessName) $($_.Path)" } |
            Select-Object ProcessName, Path, Id
    })
    services = $services
    drivers = $drivers
    startup = @(Get-InventorySection 'startup' {
        Get-CimInstance Win32_StartupCommand |
            Where-Object { Test-InventoryMatch "$($_.Name) $($_.Command)" } | Select-Object Name, Location
    })
    prefetch = @(Get-InventorySection 'prefetch' {
        Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -File -Filter '*.pf' |
            Where-Object { Test-InventoryMatch $_.Name } | Select-Object Name, LastWriteTimeUtc
    })
    tasksRequested = [bool]$IncludeTasks
    tasks = $tasks
}
$result['errors'] = $script:problems
$result | ConvertTo-Json -Depth 5
