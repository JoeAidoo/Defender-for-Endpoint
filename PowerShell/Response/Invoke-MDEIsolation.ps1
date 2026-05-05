<#
.SYNOPSIS
    Isolates or un-isolates a device via the Microsoft Defender for Endpoint API.

.DESCRIPTION
    Network isolation prevents a compromised device from communicating with the rest
    of the network while still allowing communication with the MDE service.
    Use -Unisolate to release a device from isolation.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER MachineId
    The MDE machine ID of the target device.

.PARAMETER IsolationType
    The type of isolation. Accepted values: Full (default), Selective.
    Selective isolation blocks most communications but allows certain tools to function.

.PARAMETER Comment
    Required comment explaining the reason for isolation (mandatory for audit purposes).

.PARAMETER Unisolate
    When specified, releases the device from isolation instead of isolating it.

.OUTPUTS
    PSCustomObject  – The machine-action object returned by the API.

.EXAMPLE
    Invoke-MDEIsolation -AccessToken $token -MachineId "4e5a7b..." `
        -Comment "Ransomware suspected – isolating for investigation."

.EXAMPLE
    Invoke-MDEIsolation -AccessToken $token -MachineId "4e5a7b..." -Unisolate `
        -Comment "Investigation complete – releasing isolation."

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/isolate-machine
#>
function Invoke-MDEIsolation {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High")]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $MachineId,

        [ValidateSet("Full", "Selective")]
        [string] $IsolationType = "Full",

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Comment,

        [switch] $Unisolate
    )

    $action  = if ($Unisolate) { "unisolate" } else { "isolate" }
    $uri     = "https://api.securitycenter.microsoft.com/api/machines/$MachineId/$action"
    $headers = @{
        Authorization  = "Bearer $AccessToken"
        "Content-Type" = "application/json"
    }

    $body = @{ Comment = $Comment }
    if (-not $Unisolate) {
        $body["IsolationType"] = $IsolationType
    }

    $actionDesc = if ($Unisolate) { "Un-isolate" } else { "Isolate ($IsolationType)" }

    if ($PSCmdlet.ShouldProcess($MachineId, "$actionDesc device")) {
        try {
            Write-Verbose "Sending '$action' action to machine $MachineId"
            $machineAction = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers `
                                 -Body ($body | ConvertTo-Json) -ErrorAction Stop
            Write-Verbose "Action submitted. MachineAction ID: $($machineAction.id)"
            return $machineAction
        }
        catch {
            $statusCode = $_.Exception.Response?.StatusCode.value__
            Write-Error "Failed to $action machine $MachineId (HTTP $statusCode): $($_.Exception.Message)"
            throw
        }
    }
}
