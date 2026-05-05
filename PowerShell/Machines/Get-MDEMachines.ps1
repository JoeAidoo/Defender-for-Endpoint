<#
.SYNOPSIS
    Retrieves a list of onboarded devices from Microsoft Defender for Endpoint.

.DESCRIPTION
    Queries the MDE Machines API and returns device objects, with optional filtering
    by health status, risk score, OS platform, and a free-text search string.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER HealthStatus
    Filters machines by health status. Accepted values: Active, Inactive, ImpairedCommunication,
    NoSensorData, NoSensorDataImpairedCommunication, Unknown.

.PARAMETER RiskScore
    Filters machines by risk score. Accepted values: None, Informational, Low, Medium, High.

.PARAMETER OsPlatform
    Filters machines by OS platform (e.g. "WindowsServer2019", "Windows10", "MACos").

.PARAMETER Filter
    An OData $filter expression for advanced filtering (overrides individual filter parameters).

.PARAMETER Limit
    Maximum number of results to return (default: 100).

.OUTPUTS
    PSCustomObject[]  – Array of machine objects.

.EXAMPLE
    $machines = Get-MDEMachines -AccessToken $token -HealthStatus Active -RiskScore High

.EXAMPLE
    $machines = Get-MDEMachines -AccessToken $token -Filter "osPlatform eq 'Windows10'"

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/get-machines
#>
function Get-MDEMachines {
    [CmdletBinding(DefaultParameterSetName = "Simple")]
    [OutputType([PSCustomObject[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(ParameterSetName = "Simple")]
        [ValidateSet("Active", "Inactive", "ImpairedCommunication",
                     "NoSensorData", "NoSensorDataImpairedCommunication", "Unknown")]
        [string] $HealthStatus,

        [Parameter(ParameterSetName = "Simple")]
        [ValidateSet("None", "Informational", "Low", "Medium", "High")]
        [string] $RiskScore,

        [Parameter(ParameterSetName = "Simple")]
        [string] $OsPlatform,

        [Parameter(ParameterSetName = "Advanced")]
        [string] $Filter,

        [ValidateRange(1, 10000)]
        [int] $Limit = 100
    )

    $baseUri = "https://api.securitycenter.microsoft.com/api/machines"
    $headers = @{ Authorization = "Bearer $AccessToken" }

    # Build OData filter string
    if ($PSCmdlet.ParameterSetName -eq "Simple") {
        $filters = @()
        if ($HealthStatus)  { $filters += "healthStatus eq '$HealthStatus'" }
        if ($RiskScore)     { $filters += "riskScore eq '$RiskScore'" }
        if ($OsPlatform)    { $filters += "osPlatform eq '$OsPlatform'" }
        if ($filters.Count -gt 0) {
            $odataFilter = $filters -join " and "
        }
    }
    else {
        $odataFilter = $Filter
    }

    $uri = "${baseUri}?`$top=$Limit"
    if ($odataFilter) {
        $uri += "&`$filter=$([System.Uri]::EscapeDataString($odataFilter))"
    }

    try {
        Write-Verbose "Querying MDE machines: $uri"
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -ErrorAction Stop
        Write-Verbose "Retrieved $($response.value.Count) machine(s)."
        return $response.value
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Failed to retrieve MDE machines (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }
}
