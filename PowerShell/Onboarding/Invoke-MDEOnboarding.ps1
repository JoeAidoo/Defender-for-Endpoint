<#
.SYNOPSIS
    Runs the Microsoft Defender for Endpoint onboarding package on the local device.

.DESCRIPTION
    Executes the MDE onboarding script (WindowsDefenderATPOnboardingScript.cmd or
    the PowerShell equivalent) that was downloaded from the Microsoft Defender portal.
    Must be run as a local administrator.

.PARAMETER OnboardingPackagePath
    Path to the onboarding package extracted from the Microsoft Defender portal.
    Can point to a .cmd, .ps1, or directory containing those files.

.PARAMETER Force
    Suppresses confirmation prompts.

.EXAMPLE
    Invoke-MDEOnboarding -OnboardingPackagePath "C:\MDEPackage\WindowsDefenderATPOnboardingScript.cmd"

.NOTES
    - Run as a local administrator.
    - After onboarding, the device will appear in the MDE portal within ~5 minutes.
    - Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/onboard-windows-client-direct
#>
function Invoke-MDEOnboarding {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High")]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path $_ })]
        [string] $OnboardingPackagePath,

        [switch] $Force
    )

    # Require elevation
    $currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Invoke-MDEOnboarding must be run as a local Administrator."
    }

    # Resolve script file if a directory was supplied
    if ((Get-Item $OnboardingPackagePath).PSIsContainer) {
        $scriptFile = Get-ChildItem -Path $OnboardingPackagePath -Filter "*.cmd" | Select-Object -First 1
        if (-not $scriptFile) {
            $scriptFile = Get-ChildItem -Path $OnboardingPackagePath -Filter "*.ps1" | Select-Object -First 1
        }
        if (-not $scriptFile) {
            throw "No onboarding script (.cmd or .ps1) found in '$OnboardingPackagePath'."
        }
        $OnboardingPackagePath = $scriptFile.FullName
    }

    Write-Verbose "Onboarding script: $OnboardingPackagePath"

    if ($Force -or $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Run MDE onboarding script")) {
        $ext = [System.IO.Path]::GetExtension($OnboardingPackagePath).ToLower()
        try {
            if ($ext -eq ".cmd") {
                Write-Host "Running MDE onboarding (.cmd) script..."
                $result = Start-Process -FilePath "cmd.exe" `
                    -ArgumentList "/c `"$OnboardingPackagePath`"" `
                    -Wait -PassThru -NoNewWindow
            }
            elseif ($ext -eq ".ps1") {
                Write-Host "Running MDE onboarding (.ps1) script..."
                $result = Start-Process -FilePath "powershell.exe" `
                    -ArgumentList "-ExecutionPolicy Bypass -File `"$OnboardingPackagePath`"" `
                    -Wait -PassThru -NoNewWindow
            }
            else {
                throw "Unsupported onboarding script type: $ext. Expected .cmd or .ps1."
            }

            if ($result.ExitCode -ne 0) {
                Write-Error "Onboarding script exited with code $($result.ExitCode)."
            }
            else {
                Write-Host "Onboarding completed successfully. " `
                           "The device should appear in the MDE portal within ~5 minutes." `
                           -ForegroundColor Green
            }
        }
        catch {
            Write-Error "Onboarding failed: $($_.Exception.Message)"
            throw
        }
    }
}
