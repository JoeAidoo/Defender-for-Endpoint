<#
.SYNOPSIS
    Retrieves detailed information for a single MDE-managed device.

.DESCRIPTION
    Queries the MDE Machines API for a specific device identified by its MDE machine ID
    or by its hostname (computerDnsName).

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER MachineId
    The MDE machine ID (GUID-like string) of the target device.

.PARAMETER ComputerName
    The DNS name (hostname) of the target device.
    When specified, a search is performed to resolve the machine ID.

.OUTPUTS
    PSCustomObject  – A single machine object.

.EXAMPLE
    Get-MDEMachineDetails -AccessToken $token -MachineId "4e5a7b..."

.EXAMPLE
    Get-MDEMachineDetails -AccessToken $token -ComputerName "DESKTOP-ABC123"

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/get-machine-by-id
#>
function Get-MDEMachineDetails {
    [CmdletBinding(DefaultParameterSetName = "ById")]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory, ParameterSetName = "ById")]
        [ValidateNotNullOrEmpty()]
        [string] $MachineId,

        [Parameter(Mandatory, ParameterSetName = "ByName")]
        [ValidateNotNullOrEmpty()]
        [string] $ComputerName
    )

    $headers = @{ Authorization = "Bearer $AccessToken" }

    if ($PSCmdlet.ParameterSetName -eq "ByName") {
        # Resolve hostname to machine ID first
        $searchUri = "https://api.securitycenter.microsoft.com/api/machines" +
                     "?`$filter=computerDnsName eq '$([System.Uri]::EscapeDataString($ComputerName))'&`$top=1"
        try {
            Write-Verbose "Resolving hostname '$ComputerName' to machine ID"
            $searchResult = Invoke-RestMethod -Method Get -Uri $searchUri -Headers $headers -ErrorAction Stop
            if ($searchResult.value.Count -eq 0) {
                Write-Error "No device found with computerDnsName '$ComputerName'."
                return $null
            }
            $MachineId = $searchResult.value[0].id
            Write-Verbose "Resolved '$ComputerName' to machine ID '$MachineId'"
        }
        catch {
            $statusCode = $_.Exception.Response?.StatusCode.value__
            Write-Error "Failed to resolve hostname (HTTP $statusCode): $($_.Exception.Message)"
            throw
        }
    }

    $uri = "https://api.securitycenter.microsoft.com/api/machines/$MachineId"

    try {
        Write-Verbose "Querying machine details: $uri"
        $machine = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -ErrorAction Stop
        return $machine
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Failed to retrieve machine details (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }
}
