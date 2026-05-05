<#
.SYNOPSIS
    Retrieves alerts from Microsoft Defender for Endpoint.

.DESCRIPTION
    Queries the MDE Alerts API and returns alert objects, with optional filtering
    by severity, status, assigned investigator, and time range.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER Severity
    Filters alerts by severity. Accepted values: Informational, Low, Medium, High.

.PARAMETER Status
    Filters alerts by status. Accepted values: New, InProgress, Resolved.

.PARAMETER AssignedTo
    Filters alerts assigned to a specific user (UPN, e.g. analyst@contoso.com).

.PARAMETER CreatedAfter
    Returns only alerts created on or after this UTC date/time.

.PARAMETER Limit
    Maximum number of results to return (default: 100).

.OUTPUTS
    PSCustomObject[]  – Array of alert objects.

.EXAMPLE
    $alerts = Get-MDEAlerts -AccessToken $token -Severity High -Status New

.EXAMPLE
    $alerts = Get-MDEAlerts -AccessToken $token -CreatedAfter (Get-Date).AddDays(-7)

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/get-alerts
#>
function Get-MDEAlerts {
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [ValidateSet("Informational", "Low", "Medium", "High")]
        [string] $Severity,

        [ValidateSet("New", "InProgress", "Resolved")]
        [string] $Status,

        [string] $AssignedTo,

        [datetime] $CreatedAfter,

        [ValidateRange(1, 10000)]
        [int] $Limit = 100
    )

    $headers = @{ Authorization = "Bearer $AccessToken" }

    $filters = @()
    if ($Severity)     { $filters += "severity eq '$Severity'" }
    if ($Status)       { $filters += "status eq '$Status'" }
    if ($AssignedTo)   { $filters += "assignedTo eq '$AssignedTo'" }
    if ($CreatedAfter) {
        $iso = $CreatedAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $filters += "alertCreationTime ge $iso"
    }

    $uri = "https://api.securitycenter.microsoft.com/api/alerts?`$top=$Limit"
    if ($filters.Count -gt 0) {
        $odataFilter = $filters -join " and "
        $uri += "&`$filter=$([System.Uri]::EscapeDataString($odataFilter))"
    }

    try {
        Write-Verbose "Querying MDE alerts: $uri"
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers $headers -ErrorAction Stop
        Write-Verbose "Retrieved $($response.value.Count) alert(s)."
        return $response.value
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Failed to retrieve MDE alerts (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }
}
