<#
.SYNOPSIS
    Acquires an OAuth 2.0 access token for the Microsoft Defender for Endpoint API.

.DESCRIPTION
    Uses the Azure AD client-credentials flow to obtain a bearer token that can be
    passed to all other scripts in this repository.  The token is valid for one hour.

.PARAMETER TenantId
    The Azure AD tenant (directory) ID or verified domain name (e.g. contoso.onmicrosoft.com).

.PARAMETER ClientId
    The application (client) ID of the Azure AD app registration that has been granted
    the required Defender for Endpoint API permissions.

.PARAMETER ClientSecret
    The client secret associated with the app registration.
    Use a SecureString or retrieve from a secrets manager in production.

.OUTPUTS
    System.String  – A bearer access token string.

.EXAMPLE
    $token = Connect-MDE -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" `
                         -ClientId  "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy" `
                         -ClientSecret "your-client-secret"

.NOTES
    Reference: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/exposed-apis-create-app-webapp
#>
function Connect-MDE {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $TenantId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $ClientId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $ClientSecret
    )

    $tokenEndpoint = "https://login.microsoftonline.com/$TenantId/oauth2/token"

    $body = @{
        resource      = "https://api.securitycenter.microsoft.com"
        client_id     = $ClientId
        client_secret = $ClientSecret
        grant_type    = "client_credentials"
    }

    try {
        Write-Verbose "Requesting access token from $tokenEndpoint"
        $response = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $body -ErrorAction Stop
        Write-Verbose "Token acquired successfully. Expires in $($response.expires_in) seconds."
        return $response.access_token
    }
    catch {
        $statusCode = $_.Exception.Response?.StatusCode.value__
        Write-Error "Failed to acquire MDE access token (HTTP $statusCode): $($_.Exception.Message)"
        throw
    }
}
