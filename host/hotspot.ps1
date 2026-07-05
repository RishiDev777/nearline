# Nearline hotspot control - Windows Mobile Hotspot via WinRT, no internet required.
#
#   powershell -ExecutionPolicy Bypass -File host\hotspot.ps1 on
#   powershell -ExecutionPolicy Bypass -File host\hotspot.ps1 off
#   powershell -ExecutionPolicy Bypass -File host\hotspot.ps1 status
#
# When the hotspot is on, this laptop is 192.168.137.1 and phones join the
# printed SSID, then scan the QR the Nearline host shows.

param([ValidateSet('on','off','status')][string]$Action = 'status')

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
    Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
                   $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]

function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}

$null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime]

# Off-grid case: GetInternetConnectionProfile() is null when there is no
# internet, so fall back to any available connection profile.
$profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
if ($null -eq $profile) {
    $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles() | Select-Object -First 1
}
if ($null -eq $profile) {
    Write-Host 'No connection profile found. Turn Wi-Fi ON (it does not need internet, the radio just has to be awake), or enable the hotspot manually:'
    Write-Host '  Settings > Network & internet > Mobile hotspot > On'
    exit 1
}

try {
    $mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
} catch {
    Write-Host "This hardware/profile does not support programmatic tethering ($($_.Exception.Message))."
    Write-Host 'Enable it manually: Settings > Network & internet > Mobile hotspot > On'
    exit 1
}

$config = $mgr.GetCurrentAccessPointConfiguration()
Write-Host ("SSID:     " + $config.Ssid)
Write-Host ("Password: " + $config.Passphrase)

switch ($Action) {
    'status' {
        Write-Host ("State:    " + $mgr.TetheringOperationalState)
    }
    'on' {
        if ($mgr.TetheringOperationalState -eq 'On') { Write-Host 'State:    already On'; break }
        $result = Await ($mgr.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        if ($result.Status -eq 'Success') {
            Write-Host 'State:    On - this laptop is now 192.168.137.1'
            Write-Host 'Next:     npm start   (then scan the QR from your phone)'
        } else {
            Write-Host ("Failed:   " + $result.Status)
            Write-Host 'Enable it manually: Settings > Network & internet > Mobile hotspot > On'
        }
    }
    'off' {
        $result = Await ($mgr.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        Write-Host ("State:    " + $(if ($result.Status -eq 'Success') { 'Off' } else { "stop failed: $($result.Status)" }))
    }
}
