<#
.SYNOPSIS
    Runs a KQL advanced-hunting query against the Microsoft Defender for Endpoint API.

.DESCRIPTION
    Submits a Kusto Query Language (KQL) query to the MDE Advanced Hunting endpoint and
    returns the result rows as structured objects.  Queries can be supplied as a string
    or loaded from a .kql file.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER Query
    A KQL query string to execute.

.PARAMETER QueryFilePath
    Path to a .kql file whose contents will be used as the query.

.OUTPUTS
    PSCustomObject[]  – Array of result rows.

.EXAMPLE
    $results = Invoke-MDEAdvancedHunting -AccessToken $token `
        -Query "DeviceProcessEvents | where FileName =~ 'mimikatz.exe' | take 20"

.EXAMPLE
    $results = Invoke-MDEAdvancedHunting -AccessToken $token `
        -QueryFilePath ".\KQL\ThreatHunting\suspicious-powershell.kql"

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/run-advanced-query-api
#>
function Invoke-MDEAdvancedHunting {
    [CmdletBinding(DefaultParameterSetName = "QueryString")]
    [OutputType([PSCustomObject[]])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory, ParameterSetName = "QueryString")]
        [ValidateNotNullOrEmpty()]
        [string] $Query,

        [Parameter(Mandatory, ParameterSetName = "QueryFile")]
        [ValidateScript({ Test-Path $_ -PathType Leaf })]
        [string] $QueryFilePath
    )

    if ($PSCmdlet.ParameterSetName -eq "QueryFile") {
        $Query = Get-Content -Path $QueryFilePath -Raw
        Write-Verbose "Loaded query from file: $QueryFilePath"
    }

    $uri     = "https://api.securitycenter.microsoft.com/api/advancedqueries/run"
    $headers = @{
        Authorization  = "Bearer $AccessToken"
        "Content-Type" = "application/json"
    }
    $body = @{ Query = $Query } | ConvertTo-Json

    try {
        Write-Verbose "Submitting advanced-hunting query..."
        $response = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -Body $body -ErrorAction Stop
        Write-Verbose "Query returned $($response.Results.Count) row(s)."
        return $response.Results
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Advanced hunting query failed (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }
}
