# Troubleshooting

Common errors and their solutions when using scripts in this repository.

---

## Authentication Errors

### `HTTP 401 Unauthorized`

**Cause:** The access token is missing, expired, or invalid.

**Solutions:**
- Ensure you are calling `Connect-MDE` (PowerShell) or instantiating `MDEClient` (Python) before making API calls.
- Check that the token has not expired (tokens are valid for 1 hour).
- Verify `TenantId`, `ClientId`, and `ClientSecret` are correct.

---

### `HTTP 403 Forbidden`

**Cause:** The app registration lacks the required API permission, or admin consent has not been granted.

**Solutions:**
1. In the Azure portal, navigate to your app registration → **API permissions**.
2. Confirm that the required permission is listed and shows a green ✓ under **Status**.
3. If missing, add the permission and click **Grant admin consent**.
4. Wait a few minutes for the permission change to propagate.

---

### `AADSTS70011: The provided request must include a 'scope' input parameter`

**Cause:** Incorrect token request format.

**Solution:** Ensure you are using the v1 token endpoint (`/oauth2/token`) with a `resource` parameter, **not** the v2 endpoint (`/oauth2/v2.0/token`) with a `scope` parameter. The MDE API requires the v1 endpoint.

Correct endpoint:
```
https://login.microsoftonline.com/<tenant-id>/oauth2/token
```

Correct body parameters:
```
resource=https://api.securitycenter.microsoft.com
grant_type=client_credentials
client_id=<client-id>
client_secret=<client-secret>
```

---

## API Errors

### `HTTP 404 Not Found` (machine or alert)

**Cause:** The specified machine ID or alert ID does not exist, or the device is not onboarded.

**Solutions:**
- Verify the machine ID is correct (use `Get-MDEMachines` to list IDs).
- Confirm the device has been successfully onboarded to MDE.
- Check that the alert ID was copied correctly.

---

### `HTTP 429 Too Many Requests`

**Cause:** API rate limit exceeded.

**Solutions:**
- Check the `Retry-After` response header for the number of seconds to wait before retrying.
- Reduce the frequency of API calls in your scripts.
- Implement exponential back-off for retry logic.

Rate limits:
| Endpoint group | Limit |
|---|---|
| Machines | 100 calls/minute |
| Alerts | 100 calls/minute |
| Advanced Hunting | 15 calls/minute |

---

### `HTTP 400 Bad Request` (Advanced Hunting)

**Cause:** Invalid KQL query syntax.

**Solutions:**
- Test your query in the [Microsoft Defender XDR Advanced Hunting](https://security.microsoft.com/v2/advanced-hunting) portal before using it in a script.
- Check for typos in table names, column names, and operators.
- Ensure the query does not exceed the 10-minute execution limit.

---

## Device Onboarding Issues

### Device not appearing in MDE portal after onboarding

**Cause:** Onboarding can take up to 5–10 minutes. Alternatively, the device may have connectivity issues.

**Solutions:**
1. Wait at least 10 minutes and refresh the portal.
2. On the device, verify the MDE service is running:
   ```powershell
   Get-Service -Name "Sense"
   ```
   The service should be in `Running` state.
3. Check WinDefend (Windows Defender Antivirus) service status:
   ```powershell
   Get-Service -Name "WinDefend"
   ```
4. Verify the device has internet access to the required MDE endpoints (see [MDE network requirements](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/configure-environment)).
5. Review the SENSE event log for errors:
   ```powershell
   Get-WinEvent -LogName "Microsoft-Windows-SENSE/Operational" -MaxEvents 20
   ```

---

### Onboarding script fails with exit code

**Cause:** The device may not meet prerequisites, or the onboarding package may have expired.

**Solutions:**
- Download a fresh onboarding package from the MDE portal (packages expire after 30 days).
- Ensure you are running the script as a local administrator.
- Check that Windows Defender Antivirus is not disabled by a third-party AV solution.

---

## PowerShell Script Issues

### `The term 'Connect-MDE' is not recognized`

**Cause:** The script file has not been dot-sourced into the current session.

**Solution:**
```powershell
# Dot-source the file before calling the function
. .\PowerShell\Authentication\Connect-MDE.ps1
$token = Connect-MDE -TenantId "..." -ClientId "..." -ClientSecret "..."
```

---

### `Execution of scripts is disabled on this system`

**Cause:** PowerShell execution policy is set to `Restricted` or `AllSigned`.

**Solutions (choose the appropriate option for your environment):**

```powershell
# Option 1 – Set policy for current user only (least impact)
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned

# Option 2 – Bypass policy for a single session
powershell.exe -ExecutionPolicy Bypass -File .\script.ps1
```

---

## Python Issues

### `ModuleNotFoundError: No module named 'requests'`

**Solution:**
```bash
pip install -r Python/requirements.txt
```

---

### `MDEAuthenticationError: Token acquisition failed (HTTP 400)`

**Cause:** Invalid credentials or incorrect tenant/client IDs.

**Solution:**
- Double-check `MDE_TENANT_ID`, `MDE_CLIENT_ID`, and `MDE_CLIENT_SECRET` environment variables.
- Verify the client secret has not expired in the Azure portal.

---

## Still Need Help?

- [Microsoft Defender for Endpoint documentation](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/)
- [MDE API troubleshooting](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/troubleshoot-onboarding)
- [MDE Tech Community](https://techcommunity.microsoft.com/t5/microsoft-defender-for-endpoint/bd-p/MicrosoftDefenderATP)
