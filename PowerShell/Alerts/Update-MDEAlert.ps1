<#
.SYNOPSIS
    Updates an existing Microsoft Defender for Endpoint alert.

.DESCRIPTION
    Allows a SOC analyst to update the status, classification, determination,
    and assignment of an MDE alert via the API.

.PARAMETER AccessToken
    A valid bearer token obtained from Connect-MDE.

.PARAMETER AlertId
    The unique ID of the alert to update.

.PARAMETER Status
    New status for the alert. Accepted values: New, InProgress, Resolved.

.PARAMETER Classification
    Alert classification. Accepted values: Unknown, FalsePositive, TruePositive.

.PARAMETER Determination
    Alert determination. Accepted values: NotAvailable, Apt, Malware, SecurityPersonnel,
    SecurityTesting, UnwantedSoftware, Other.

.PARAMETER AssignedTo
    The UPN of the analyst to assign the alert to (e.g. analyst@contoso.com).

.PARAMETER Comment
    A free-text comment to add to the alert.

.OUTPUTS
    PSCustomObject  – The updated alert object.

.EXAMPLE
    Update-MDEAlert -AccessToken $token -AlertId "da637..." `
        -Status Resolved -Classification TruePositive -Determination Malware `
        -Comment "Confirmed malware. Remediated on device."

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/update-alert
#>
function Update-MDEAlert {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AccessToken,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $AlertId,

        [ValidateSet("New", "InProgress", "Resolved")]
        [string] $Status,

        [ValidateSet("Unknown", "FalsePositive", "TruePositive")]
        [string] $Classification,

        [ValidateSet("NotAvailable", "Apt", "Malware", "SecurityPersonnel",
                     "SecurityTesting", "UnwantedSoftware", "Other")]
        [string] $Determination,

        [string] $AssignedTo,

        [string] $Comment
    )

    $uri     = "https://api.securitycenter.microsoft.com/api/alerts/$AlertId"
    $headers = @{
        Authorization  = "Bearer $AccessToken"
        "Content-Type" = "application/json"
    }

    $body = @{}
    if ($Status)         { $body["status"]         = $Status }
    if ($Classification) { $body["classification"] = $Classification }
    if ($Determination)  { $body["determination"]  = $Determination }
    if ($AssignedTo)     { $body["assignedTo"]     = $AssignedTo }
    if ($Comment)        { $body["comment"]        = $Comment }

    if ($body.Count -eq 0) {
        Write-Warning "No update fields specified. Nothing to do."
        return $null
    }

    if ($PSCmdlet.ShouldProcess($AlertId, "Update MDE alert")) {
        try {
            Write-Verbose "Updating alert $AlertId: $($body | ConvertTo-Json -Compress)"
            $updated = Invoke-RestMethod -Method Patch -Uri $uri -Headers $headers `
                           -Body ($body | ConvertTo-Json) -ErrorAction Stop
            Write-Verbose "Alert $AlertId updated successfully."
            return $updated
        }
        catch {
            $statusCode = $_.Exception.Response?.StatusCode.value__
            Write-Error "Failed to update alert $AlertId (HTTP $statusCode): $($_.Exception.Message)"
            throw
        }
    }
}
