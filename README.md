# Microsoft Defender for Endpoint

A collection of PowerShell scripts, KQL queries, and Python utilities to help security teams manage, monitor, and respond to threats using Microsoft Defender for Endpoint (MDE).

## Overview

Microsoft Defender for Endpoint is an enterprise endpoint security platform designed to help enterprise networks prevent, detect, investigate, and respond to advanced threats. This repository provides ready-to-use tooling that integrates with the [MDE API](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/apis-intro) to automate common security operations tasks.

## Repository Structure

```
Defender-for-Endpoint/
├── PowerShell/
│   ├── Authentication/      # Token acquisition helpers
│   ├── Machines/            # Device inventory & management
│   ├── Alerts/              # Alert retrieval & triage
│   ├── Onboarding/          # Device onboarding & offboarding
│   └── Response/            # Live response & isolation actions
├── KQL/
│   ├── ThreatHunting/       # Advanced hunting queries
│   └── Detection/           # Custom detection rules
├── Python/                  # Python API client & examples
└── docs/                    # Extended documentation
```

## Prerequisites

| Requirement | Details |
|---|---|
| **Azure AD App Registration** | An application with the required API permissions (see [docs/getting-started.md](docs/getting-started.md)) |
| **PowerShell** | Version 7.0 or later (cross-platform) |
| **Python** | Version 3.9 or later (for Python scripts) |
| **MDE License** | Microsoft Defender for Endpoint Plan 1 or Plan 2 |

## Quick Start

### 1. Register an Azure AD Application

Follow the steps in [docs/getting-started.md](docs/getting-started.md) to create an Azure AD app registration with the required Defender for Endpoint API permissions.

### 2. Connect with PowerShell

```powershell
# Import the authentication helper
. .\PowerShell\Authentication\Connect-MDE.ps1

# Obtain an access token
$token = Connect-MDE -TenantId "<your-tenant-id>" `
                     -ClientId "<your-client-id>" `
                     -ClientSecret "<your-client-secret>"
```

### 3. List Devices

```powershell
. .\PowerShell\Machines\Get-MDEMachines.ps1

Get-MDEMachines -AccessToken $token
```

### 4. Run a KQL Threat-Hunting Query

```powershell
. .\PowerShell\Machines\Invoke-MDEAdvancedHunting.ps1

Invoke-MDEAdvancedHunting -AccessToken $token `
    -QueryFilePath ".\KQL\ThreatHunting\suspicious-powershell.kql"
```

## PowerShell Scripts

| Script | Description |
|---|---|
| `Authentication/Connect-MDE.ps1` | Acquires an OAuth 2.0 token via the client-credentials flow |
| `Machines/Get-MDEMachines.ps1` | Lists all onboarded devices with optional filters |
| `Machines/Get-MDEMachineDetails.ps1` | Retrieves detailed information for a single device |
| `Machines/Invoke-MDEAdvancedHunting.ps1` | Runs an advanced-hunting KQL query |
| `Alerts/Get-MDEAlerts.ps1` | Retrieves alerts with optional severity/status filters |
| `Alerts/Update-MDEAlert.ps1` | Updates alert status, classification, and assignment |
| `Onboarding/Invoke-MDEOnboarding.ps1` | Runs the MDE onboarding package on a local device |
| `Onboarding/Invoke-MDEOffboarding.ps1` | Runs the MDE offboarding package on a local device |
| `Response/Invoke-MDEIsolation.ps1` | Isolates or un-isolates a device from the network |
| `Response/Invoke-MDELiveResponse.ps1` | Runs a live-response script on a remote device |
| `Response/Get-MDEInvestigationPackage.ps1` | Triggers & downloads a forensic investigation package |

## KQL Queries

| Query | Description |
|---|---|
| `ThreatHunting/suspicious-powershell.kql` | Detects obfuscated or encoded PowerShell execution |
| `ThreatHunting/lateral-movement.kql` | Identifies common lateral-movement techniques (PsExec, WMI, SMB) |
| `ThreatHunting/persistence-mechanisms.kql` | Finds registry run-keys, scheduled tasks, and service installations |
| `ThreatHunting/network-beaconing.kql` | Flags periodic outbound connections that may indicate C2 beaconing |
| `Detection/credential-dumping.kql` | Custom detection rule for LSASS memory-access events |
| `Detection/ransomware-indicators.kql` | Custom detection rule for mass file-rename or shadow-copy deletion |

## Python Client

A lightweight API client is provided in `Python/mde_client.py`:

```python
from mde_client import MDEClient

client = MDEClient(
    tenant_id="<tenant-id>",
    client_id="<client-id>",
    client_secret="<client-secret>",
)

machines = client.get_machines(health_status="Active")
for m in machines:
    print(m["computerDnsName"], m["riskScore"])
```

## API Permissions Reference

The following Microsoft Defender for Endpoint API permissions are used by scripts in this repository:

| Permission | Type | Scripts |
|---|---|---|
| `Machine.Read.All` | Application | `Get-MDEMachines`, `Get-MDEMachineDetails` |
| `Machine.Isolate` | Application | `Invoke-MDEIsolation` |
| `Machine.LiveResponse` | Application | `Invoke-MDELiveResponse` |
| `Machine.CollectForensics` | Application | `Get-MDEInvestigationPackage` |
| `Alert.Read.All` | Application | `Get-MDEAlerts` |
| `Alert.ReadWrite.All` | Application | `Update-MDEAlert` |
| `AdvancedQuery.Read.All` | Application | `Invoke-MDEAdvancedHunting` |

## Documentation

- [Getting Started](docs/getting-started.md) – Azure AD app registration and environment setup
- [API Reference](docs/api-reference.md) – MDE REST API endpoints used in this repository
- [Troubleshooting](docs/troubleshooting.md) – Common errors and fixes

## Contributing

Pull requests are welcome. Please open an issue first to discuss any significant changes.

## License

This project is licensed under the MIT License – see the [LICENSE](LICENSE) file for details.

## Disclaimer

This repository is not affiliated with or endorsed by Microsoft Corporation. Scripts and queries are provided as-is for educational and operational purposes. Always test in a non-production environment before deploying.
