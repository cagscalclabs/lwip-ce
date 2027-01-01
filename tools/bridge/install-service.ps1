# Run from a normal Windows PowerShell session as the intended user.
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [string]$Python = 'python.exe'
)
$ErrorActionPreference = 'Stop'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$name = "lwip-acm-bridge-$($identity.User.Value)"
$directory = Join-Path $env:LOCALAPPDATA 'lwip-acm-bridge'
$bridge = Join-Path $directory 'lwip-acm-bridge.py'
$config = Join-Path $directory 'bridge.conf'
$source = Join-Path $PSScriptRoot 'lwip-acm-bridge.py'
$existing = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if ($Uninstall) {
    if ($existing) {
        Stop-ScheduledTask -InputObject $existing
        Unregister-ScheduledTask -InputObject $existing -Confirm:$false
    }
    if (Test-Path -LiteralPath $bridge) { Remove-Item -LiteralPath $bridge }
    Write-Output "Removed task. Logs remain in $directory"
    return
}

$exe = & $Python -c "import sys; assert sys.version_info >= (3, 10); print(sys.executable)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.10 or newer is required. Specify -Python PATH.' }
$windowless = Join-Path (Split-Path $exe) 'pythonw.exe'
if (!(Test-Path -LiteralPath $windowless)) { throw "Missing $windowless. Install desktop Python." }
& $exe -c "from serial.tools.list_ports import comports; from serial import Serial"
if ($LASTEXITCODE -ne 0) { throw "Install pySerial first with: & '$exe' -m pip install pyserial" }
New-Item -ItemType Directory -Path $directory -Force | Out-Null
if (!(Test-Path -LiteralPath $config)) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lwip-acm-bridge.conf') -Destination $config
}
& $exe $source --config $config --check-config
if ($LASTEXITCODE -ne 0) { throw 'Cannot start the bridge.' }

$action = New-ScheduledTaskAction -Execute $windowless -Argument ('"{0}" --config "{1}"' -f $bridge, $config)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable

if ($existing) { Stop-ScheduledTask -InputObject $existing }
Copy-Item -LiteralPath $source -Destination $bridge -Force
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $name
Write-Output "Settings: $config"
Write-Output "Started $name. Logs in $directory\bridge.log"
