<#
.SYNOPSIS
    Triggers and downloads a forensic investigation package from an MDE device.

.DESCRIPTION
    Initiates the collection of a forensic package (process list, network connections,
    prefetch data, registry hives, etc.) on a remote device via the MDE API, waits for
    collection to complete, and downloads the resulting ZIP archive.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER MachineId
    The MDE machine ID of the target device.

.PARAMETER Comment
    Comment explaining the reason for the investigation package request.

.PARAMETER DownloadPath
    Local directory where the investigation package ZIP will be saved.
    Defaults to the current directory.

.PARAMETER PollIntervalSeconds
    Seconds between status polls while waiting for package collection (default: 15).

.PARAMETER TimeoutMinutes
    Maximum number of minutes to wait for package collection (default: 20).

.OUTPUTS
    System.String  – Full path to the downloaded ZIP file.

.EXAMPLE
    Get-MDEInvestigationPackage -AccessToken $token -MachineId "4e5a7b..." `
        -Comment "Post-incident forensics" -DownloadPath "C:\Forensics"

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/collect-investigation-package
#>
function Get-MDEInvestigationPackage {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $MachineId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Comment,

        [ValidateScript({ Test-Path $_ -PathType Container })]
        [string] $DownloadPath = (Get-Location).Path,

        [ValidateRange(5, 300)]
        [int] $PollIntervalSeconds = 15,

        [ValidateRange(1, 120)]
        [int] $TimeoutMinutes = 20
    )

    $headers = @{
        Authorization  = "Bearer $AccessToken"
        "Content-Type" = "application/json"
    }

    # Step 1 – Request the investigation package
    $collectUri = "https://api.securitycenter.microsoft.com/api/machines/$MachineId/collectInvestigationPackage"
    $body       = @{ Comment = $Comment } | ConvertTo-Json

    try {
        Write-Verbose "Requesting investigation package for machine $MachineId..."
        $action = Invoke-RestMethod -Method Post -Uri $collectUri -Headers $headers -Body $body -ErrorAction Stop
        $actionId = $action.id
        Write-Verbose "Action submitted. MachineAction ID: $actionId"
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Failed to request investigation package (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }

    # Step 2 – Poll until the action is completed
    $deadline    = (Get-Date).AddMinutes($TimeoutMinutes)
    $statusUri   = "https://api.securitycenter.microsoft.com/api/machineactions/$actionId"
    $getHeaders  = @{ Authorization = "Bearer $AccessToken" }

    do {
        Start-Sleep -Seconds $PollIntervalSeconds
        $actionStatus = Invoke-RestMethod -Method Get -Uri $statusUri -Headers $getHeaders
        Write-Verbose "Action $actionId status: $($actionStatus.status)"

        if ((Get-Date) -gt $deadline) {
            Write-Error "Timed out waiting for investigation package (action $actionId)."
            return $null
        }
    } while ($actionStatus.status -notin @("Succeeded", "Failed", "Cancelled"))

    if ($actionStatus.status -ne "Succeeded") {
        Write-Error "Investigation package action ended with status: $($actionStatus.status)"
        return $null
    }

    # Step 3 – Retrieve the download URI and save the file
    $packageUri  = "https://api.securitycenter.microsoft.com/api/machineactions/$actionId/getPackageUri"
    $packageInfo = Invoke-RestMethod -Method Get -Uri $packageUri -Headers $getHeaders

    $timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
    $zipFileName = "InvestigationPackage_${MachineId}_${timestamp}.zip"
    $zipFilePath = Join-Path $DownloadPath $zipFileName

    try {
        Write-Host "Downloading investigation package to '$zipFilePath'..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $packageInfo.value -OutFile $zipFilePath -ErrorAction Stop
        Write-Host "Download complete: $zipFilePath" -ForegroundColor Green
        return $zipFilePath
    }
    catch {
        Write-Error "Failed to download investigation package: $($_.Exception.Message)"
        throw
    }
}
