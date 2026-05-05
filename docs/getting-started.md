# Getting Started with Microsoft Defender for Endpoint

This guide walks you through the prerequisites and initial setup required to use the scripts and tools in this repository.

## Prerequisites

| Item | Minimum Version / Requirement |
|---|---|
| Microsoft Defender for Endpoint license | Plan 1 or Plan 2 |
| Azure Active Directory tenant | With global admin or application admin access |
| PowerShell | 7.0+ (cross-platform) |
| Python | 3.9+ |

---

## Step 1 – Create an Azure AD App Registration

All MDE API calls require an OAuth 2.0 bearer token issued by Azure Active Directory using the **client-credentials flow** (application permissions).

1. Sign in to the [Azure portal](https://portal.azure.com) as a **Global Administrator** or **Application Administrator**.
2. Navigate to **Azure Active Directory → App registrations → New registration**.
3. Set a display name (e.g. `MDE-Automation`), choose **Accounts in this organizational directory only**, and click **Register**.
4. Note the **Application (client) ID** and **Directory (tenant) ID** on the Overview page.

---

## Step 2 – Add API Permissions

1. In your new app registration, go to **API permissions → Add a permission**.
2. Select **APIs my organization uses** and search for **WindowsDefenderATP**.
3. Choose **Application permissions** and add the permissions your use case requires:

| Permission | Required for |
|---|---|
| `Machine.Read.All` | Listing and reading device information |
| `Machine.Isolate` | Isolating / un-isolating devices |
| `Machine.LiveResponse` | Running live-response scripts |
| `Machine.CollectForensics` | Collecting investigation packages |
| `Alert.Read.All` | Reading alerts |
| `Alert.ReadWrite.All` | Updating alerts |
| `AdvancedQuery.Read.All` | Running advanced-hunting KQL queries |

4. Click **Grant admin consent for \<your tenant\>** and confirm.

> **Tip:** Follow the principle of least privilege – only grant the permissions your automation actually needs.

---

## Step 3 – Create a Client Secret

1. In your app registration, go to **Certificates & secrets → New client secret**.
2. Add a description (e.g. `MDE-Automation-Secret`) and choose an expiry period.
3. Copy the **Value** immediately – it will not be shown again.

Store this secret in a secure location such as **Azure Key Vault**, a CI/CD secrets store, or the operating system credential manager.  **Never hard-code secrets in scripts or source control.**

---

## Step 4 – Verify Connectivity

### PowerShell

```powershell
# Dot-source the authentication helper
. .\PowerShell\Authentication\Connect-MDE.ps1

# Acquire a token (replace with your real values or use environment variables)
$token = Connect-MDE `
    -TenantId     $env:MDE_TENANT_ID `
    -ClientId     $env:MDE_CLIENT_ID `
    -ClientSecret $env:MDE_CLIENT_SECRET

# Verify by listing machines
. .\PowerShell\Machines\Get-MDEMachines.ps1
$machines = Get-MDEMachines -AccessToken $token -Limit 5
$machines | Select-Object computerDnsName, healthStatus, riskScore | Format-Table
```

### Python

```bash
# Install dependencies
pip install -r Python/requirements.txt

# Set environment variables (Linux/macOS)
export MDE_TENANT_ID="<your-tenant-id>"
export MDE_CLIENT_ID="<your-client-id>"
export MDE_CLIENT_SECRET="<your-client-secret>"

# Run the examples
python Python/examples.py
```

---

## Step 5 – Configure Environment Variables (Recommended)

Rather than passing credentials directly as parameters, set environment variables in your shell profile or CI/CD pipeline:

| Variable | Description |
|---|---|
| `MDE_TENANT_ID` | Azure AD tenant ID |
| `MDE_CLIENT_ID` | App registration client ID |
| `MDE_CLIENT_SECRET` | App registration client secret |

### Windows (PowerShell)

```powershell
[System.Environment]::SetEnvironmentVariable("MDE_TENANT_ID",     "<value>", "User")
[System.Environment]::SetEnvironmentVariable("MDE_CLIENT_ID",     "<value>", "User")
[System.Environment]::SetEnvironmentVariable("MDE_CLIENT_SECRET", "<value>", "User")
```

### Linux / macOS

```bash
echo 'export MDE_TENANT_ID="<value>"'     >> ~/.bashrc
echo 'export MDE_CLIENT_ID="<value>"'     >> ~/.bashrc
echo 'export MDE_CLIENT_SECRET="<value>"' >> ~/.bashrc
source ~/.bashrc
```

---

## Roles Required in the MDE Portal

For interactive portal access (not needed for API-only automation), the following built-in roles are commonly used:

| Role | Capabilities |
|---|---|
| Security Reader | View alerts, machines, and investigations |
| Security Operator | Perform response actions (isolation, live response) |
| Security Administrator | Manage all MDE settings and configurations |

Assign roles via **Microsoft Defender XDR portal → Settings → Endpoints → Roles**.

---

## Next Steps

- Review [API Reference](api-reference.md) for a full list of endpoints used in this repository.
- Explore the [KQL queries](../KQL/) for threat hunting and custom detections.
- See [Troubleshooting](troubleshooting.md) if you encounter issues.
