# MDE API Reference

Quick reference for the Microsoft Defender for Endpoint REST API endpoints used by scripts in this repository.

**Base URL:** `https://api.securitycenter.microsoft.com/api`

All requests require the header:
```
Authorization: Bearer <access_token>
```

---

## Machines

### List Machines

```
GET /machines
```

**Query parameters**

| Parameter | Description |
|---|---|
| `$filter` | OData filter expression |
| `$top` | Maximum number of results (default: 100) |
| `$skip` | Number of results to skip (for pagination) |
| `$orderby` | Sorting field and direction |

**Example filters**

```
$filter=healthStatus eq 'Active' and riskScore eq 'High'
$filter=osPlatform eq 'Windows10'
```

---

### Get Machine by ID

```
GET /machines/{machineId}
```

---

### Isolate Machine

```
POST /machines/{machineId}/isolate
```

**Request body**

```json
{
  "Comment": "Reason for isolation",
  "IsolationType": "Full"
}
```

`IsolationType` values: `Full`, `Selective`

---

### Un-isolate Machine

```
POST /machines/{machineId}/unisolate
```

**Request body**

```json
{
  "Comment": "Reason for releasing isolation"
}
```

---

### Collect Investigation Package

```
POST /machines/{machineId}/collectInvestigationPackage
```

**Request body**

```json
{
  "Comment": "Forensic investigation"
}
```

---

### Run Live-Response Script

```
POST /machines/{machineId}/runscript
```

**Request body**

```json
{
  "Comment": "Run collection script",
  "ScriptName": "collect-artifacts.ps1"
}
```

---

## Alerts

### List Alerts

```
GET /alerts
```

**Query parameters**

| Parameter | Description |
|---|---|
| `$filter` | OData filter expression |
| `$top` | Maximum number of results |
| `$orderby` | Sorting field (e.g. `alertCreationTime desc`) |

**Example filters**

```
$filter=severity eq 'High' and status eq 'New'
$filter=alertCreationTime ge 2024-01-01T00:00:00Z
```

---

### Update Alert

```
PATCH /alerts/{alertId}
```

**Request body** (all fields optional)

```json
{
  "status": "Resolved",
  "classification": "TruePositive",
  "determination": "Malware",
  "assignedTo": "analyst@contoso.com",
  "comment": "Confirmed malware. Remediated."
}
```

**Status values:** `New`, `InProgress`, `Resolved`

**Classification values:** `Unknown`, `FalsePositive`, `TruePositive`

**Determination values:** `NotAvailable`, `Apt`, `Malware`, `SecurityPersonnel`, `SecurityTesting`, `UnwantedSoftware`, `Other`

---

## Advanced Hunting

### Run Query

```
POST /advancedqueries/run
```

**Request body**

```json
{
  "Query": "DeviceProcessEvents | where Timestamp > ago(1h) | take 10"
}
```

**Response**

```json
{
  "Schema": [...],
  "Results": [
    { "Timestamp": "...", "DeviceName": "...", ... }
  ]
}
```

---

## Machine Actions

### Get Machine Action Status

```
GET /machineactions/{actionId}
```

**Action status values:** `Pending`, `InProgress`, `Succeeded`, `Failed`, `Cancelled`, `TimeOut`

### Get Investigation Package Download URI

```
GET /machineactions/{actionId}/getPackageUri
```

**Response**

```json
{
  "value": "https://...blob...core.windows.net/.../package.zip?..."
}
```

---

## Library Files (Live Response)

### Upload Script to Library

```
POST /libraryfiles
Content-Type: multipart/form-data
```

Form field: `file` – the script file to upload.

---

## Pagination

All list endpoints support OData pagination via `$top` and `$skip`:

```
GET /machines?$top=50&$skip=100
```

For large datasets, implement a loop that increments `$skip` by `$top` until the response contains fewer results than `$top`.

---

## Rate Limits

| Endpoint group | Limit |
|---|---|
| Machines | 100 calls/minute per application |
| Alerts | 100 calls/minute per application |
| Advanced Hunting | 15 calls/minute per application; max query duration 10 minutes |
| Machine Actions | 30 calls/minute per application |

Exceeding limits returns `HTTP 429 Too Many Requests` with a `Retry-After` header.

---

## Additional Resources

- [MDE API overview](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/apis-intro)
- [Supported MDE APIs](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/exposed-apis-list)
- [Advanced Hunting schema](https://learn.microsoft.com/en-us/microsoft-365/security/defender/advanced-hunting-schema-tables)
