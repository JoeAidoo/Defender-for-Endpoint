<#
.SYNOPSIS
    Runs the Microsoft Defender for Endpoint offboarding package on the local device.

.DESCRIPTION
    Executes the MDE offboarding script downloaded from the Microsoft Defender portal.
    After offboarding, the device's sensor is stopped and historical data is retained in
    the portal for 180 days.  Must be run as a local administrator.

.PARAMETER OffboardingPackagePath
    Path to the offboarding package (.cmd or .ps1) downloaded from the MDE portal.

.PARAMETER Force
    Suppresses confirmation prompts.

.EXAMPLE
    Invoke-MDEOffboarding -OffboardingPackagePath "C:\MDEPackage\WindowsDefenderATPOffboardingScript.cmd"

.NOTES
    - This action is irreversible without re-onboarding.
    - Run as a local administrator.
    - Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/offboard-machines
#>
function Invoke-MDEOffboarding {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High")]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path $_ -PathType Leaf })]
        [string] $OffboardingPackagePath,

        [switch] $Force
    )

    # Require elevation
    $currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Invoke-MDEOffboarding must be run as a local Administrator."
    }

    Write-Warning "OFFBOARDING will stop the MDE sensor on this device. " +
                  "The device will no longer report to the Defender portal."

    if ($Force -or $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Run MDE offboarding script")) {
        $ext = [System.IO.Path]::GetExtension($OffboardingPackagePath).ToLower()
        try {
            if ($ext -eq ".cmd") {
                Write-Host "Running MDE offboarding (.cmd) script..."
                $result = Start-Process -FilePath "cmd.exe" `
                    -ArgumentList "/c `"$OffboardingPackagePath`"" `
                    -Wait -PassThru -NoNewWindow
            }
            elseif ($ext -eq ".ps1") {
                Write-Host "Running MDE offboarding (.ps1) script..."
                $result = Start-Process -FilePath "powershell.exe" `
                    -ArgumentList "-ExecutionPolicy Bypass -File `"$OffboardingPackagePath`"" `
                    -Wait -PassThru -NoNewWindow
            }
            else {
                throw "Unsupported offboarding script type: $ext. Expected .cmd or .ps1."
            }

            if ($result.ExitCode -ne 0) {
                Write-Error "Offboarding script exited with code $($result.ExitCode)."
            }
            else {
                Write-Host "Offboarding completed. MDE sensor has been stopped on $env:COMPUTERNAME." `
                           -ForegroundColor Yellow
            }
        }
        catch {
            Write-Error "Offboarding failed: $($_.Exception.Message)"
            throw
        }
    }
}
