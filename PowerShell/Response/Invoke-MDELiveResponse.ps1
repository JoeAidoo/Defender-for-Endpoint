<#
.SYNOPSIS
    Submits a live-response script to run on a remote device via the MDE API.

.DESCRIPTION
    Uploads a PowerShell or shell script to MDE Live Response and runs it on the
    specified device.  Results can be retrieved via the returned MachineAction ID.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER MachineId
    The MDE machine ID of the target device.

.PARAMETER ScriptPath
    Local path to the script file to upload and run (PowerShell .ps1 or shell .sh).

.PARAMETER Comment
    Comment explaining the reason for the live-response session.

.OUTPUTS
    PSCustomObject  – The machine-action object.  Use the returned 'id' to poll the
                      action status via the MachineActions API.

.EXAMPLE
    $action = Invoke-MDELiveResponse -AccessToken $token `
        -MachineId "4e5a7b..." `
        -ScriptPath ".\scripts\collect-artifacts.ps1" `
        -Comment "Collecting forensic artifacts post-incident."

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/live-response
#>
function Invoke-MDELiveResponse {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = "Medium")]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $MachineId,

        [Parameter(Mandatory)]
        [ValidateScript({ Test-Path $_ -PathType Leaf })]
        [string] $ScriptPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Comment
    )

    $headers = @{ Authorization = "Bearer $AccessToken" }

    # Step 1 – Upload the script to the MDE library
    $uploadUri   = "https://api.securitycenter.microsoft.com/api/libraryfiles"
    $scriptName  = [System.IO.Path]::GetFileName($ScriptPath)
    $boundary    = [System.Guid]::NewGuid().ToString()
    $scriptBytes = [System.IO.File]::ReadAllBytes($ScriptPath)
    $scriptB64   = [Convert]::ToBase64String($scriptBytes)

    $uploadHeaders = $headers.Clone()
    $uploadHeaders["Content-Type"] = "multipart/form-data; boundary=$boundary"

    $multipartBody = "--$boundary`r`n" +
                     "Content-Disposition: form-data; name=`"file`"; filename=`"$scriptName`"`r`n" +
                     "Content-Type: application/octet-stream`r`n`r`n" +
                     [System.Text.Encoding]::UTF8.GetString($scriptBytes) +
                     "`r`n--$boundary--"

    try {
        Write-Verbose "Uploading script '$scriptName' to MDE library..."
        $uploadResult = Invoke-RestMethod -Method Post -Uri $uploadUri `
                            -Headers $uploadHeaders -Body $multipartBody -ErrorAction Stop
        Write-Verbose "Script uploaded. Library file SHA1: $($uploadResult.sha1)"
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Script upload failed (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }

    # Step 2 – Run the uploaded script via live-response
    $runUri     = "https://api.securitycenter.microsoft.com/api/machines/$MachineId/runscript"
    $runHeaders = $headers.Clone()
    $runHeaders["Content-Type"] = "application/json"

    $runBody = @{
        Comment    = $Comment
        ScriptName = $scriptName
    } | ConvertTo-Json

    if ($PSCmdlet.ShouldProcess($MachineId, "Run live-response script '$scriptName'")) {
        try {
            Write-Verbose "Submitting live-response run action on machine $MachineId..."
            $machineAction = Invoke-RestMethod -Method Post -Uri $runUri `
                                 -Headers $runHeaders -Body $runBody -ErrorAction Stop
            Write-Host "Live-response action submitted. Action ID: $($machineAction.id)" -ForegroundColor Cyan
            return $machineAction
        }
        catch {
            $statusCode = $_.Exception.Response?.StatusCode.value__
            Write-Error "Live-response run failed (HTTP $statusCode): $($_.Exception.Message)"
            throw
        }
    }
}
