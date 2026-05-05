"""
Microsoft Defender for Endpoint – Python API Client
=====================================================
A lightweight wrapper around the MDE REST API that handles authentication,
request construction, and basic error handling.

Usage
-----
    from mde_client import MDEClient

    client = MDEClient(
        tenant_id="<tenant-id>",
        client_id="<client-id>",
        client_secret="<client-secret>",
    )

    machines = client.get_machines(health_status="Active", risk_score="High")
    for m in machines:
        print(m["computerDnsName"], m["riskScore"])

Dependencies
------------
    pip install requests

References
----------
    https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/apis-intro
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

import requests

MDE_BASE_URL = "https://api.securitycenter.microsoft.com/api"
TOKEN_ENDPOINT = "https://login.microsoftonline.com/{tenant_id}/oauth2/token"
MDE_RESOURCE = "https://api.securitycenter.microsoft.com"


class MDEAuthenticationError(Exception):
    """Raised when token acquisition fails."""


class MDEAPIError(Exception):
    """Raised when an MDE API call returns an error response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class MDEClient:
    """Client for the Microsoft Defender for Endpoint REST API.

    Parameters
    ----------
    tenant_id:
        Azure AD tenant (directory) ID.
    client_id:
        App registration (application) client ID.
    client_secret:
        App registration client secret.
    timeout:
        HTTP request timeout in seconds (default: 30).
    """

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        timeout: int = 30,
    ) -> None:
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._timeout = timeout
        self._access_token: Optional[str] = None
        self._token_expiry: float = 0.0
        self._session = requests.Session()

    # ------------------------------------------------------------------ #
    # Authentication                                                       #
    # ------------------------------------------------------------------ #

    def _ensure_token(self) -> str:
        """Return a valid access token, refreshing if necessary."""
        if self._access_token and time.time() < self._token_expiry - 60:
            return self._access_token

        url = TOKEN_ENDPOINT.format(tenant_id=self._tenant_id)
        payload = {
            "resource": MDE_RESOURCE,
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "grant_type": "client_credentials",
        }

        response = requests.post(url, data=payload, timeout=self._timeout)
        if not response.ok:
            raise MDEAuthenticationError(
                f"Token acquisition failed (HTTP {response.status_code}): {response.text}"
            )

        data = response.json()
        self._access_token = data["access_token"]
        self._token_expiry = time.time() + int(data.get("expires_in", 3600))
        return self._access_token

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._ensure_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    # ------------------------------------------------------------------ #
    # Internal HTTP helpers                                                #
    # ------------------------------------------------------------------ #

    def _get(self, path: str, params: Optional[Dict] = None) -> Any:
        url = f"{MDE_BASE_URL}{path}"
        response = self._session.get(url, headers=self._headers(), params=params, timeout=self._timeout)
        self._raise_for_status(response)
        return response.json()

    def _post(self, path: str, body: Optional[Dict] = None) -> Any:
        url = f"{MDE_BASE_URL}{path}"
        response = self._session.post(url, headers=self._headers(), json=body or {}, timeout=self._timeout)
        self._raise_for_status(response)
        return response.json()

    def _patch(self, path: str, body: Dict) -> Any:
        url = f"{MDE_BASE_URL}{path}"
        response = self._session.patch(url, headers=self._headers(), json=body, timeout=self._timeout)
        self._raise_for_status(response)
        return response.json()

    @staticmethod
    def _raise_for_status(response: requests.Response) -> None:
        if not response.ok:
            raise MDEAPIError(
                f"MDE API error (HTTP {response.status_code}): {response.text}",
                status_code=response.status_code,
            )

    # ------------------------------------------------------------------ #
    # Machines                                                             #
    # ------------------------------------------------------------------ #

    def get_machines(
        self,
        health_status: Optional[str] = None,
        risk_score: Optional[str] = None,
        os_platform: Optional[str] = None,
        odata_filter: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return a list of onboarded devices.

        Parameters
        ----------
        health_status:
            Filter by health status (Active, Inactive, ImpairedCommunication, …).
        risk_score:
            Filter by risk score (None, Informational, Low, Medium, High).
        os_platform:
            Filter by OS platform string (e.g. "Windows10", "MACos").
        odata_filter:
            Raw OData $filter expression (overrides individual filter params).
        limit:
            Maximum number of results to return.
        """
        filters: List[str] = []
        if not odata_filter:
            if health_status:
                filters.append(f"healthStatus eq '{health_status}'")
            if risk_score:
                filters.append(f"riskScore eq '{risk_score}'")
            if os_platform:
                filters.append(f"osPlatform eq '{os_platform}'")
        else:
            filters.append(odata_filter)

        params: Dict[str, Any] = {"$top": limit}
        if filters:
            params["$filter"] = " and ".join(filters)

        data = self._get("/machines", params=params)
        return data.get("value", [])

    def get_machine(self, machine_id: str) -> Dict[str, Any]:
        """Return detailed information for a single device by its MDE machine ID."""
        return self._get(f"/machines/{machine_id}")

    def get_machine_by_hostname(self, hostname: str) -> Optional[Dict[str, Any]]:
        """Return the first device matching the given hostname (computerDnsName)."""
        results = self.get_machines(odata_filter=f"computerDnsName eq '{hostname}'", limit=1)
        return results[0] if results else None

    # ------------------------------------------------------------------ #
    # Alerts                                                               #
    # ------------------------------------------------------------------ #

    def get_alerts(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        created_after: Optional[datetime] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Return a list of alerts with optional filters.

        Parameters
        ----------
        severity:
            Alert severity (Informational, Low, Medium, High).
        status:
            Alert status (New, InProgress, Resolved).
        assigned_to:
            Filter to alerts assigned to a specific analyst UPN.
        created_after:
            Return only alerts created on or after this UTC datetime.
        limit:
            Maximum number of results to return.
        """
        filters: List[str] = []
        if severity:
            filters.append(f"severity eq '{severity}'")
        if status:
            filters.append(f"status eq '{status}'")
        if assigned_to:
            filters.append(f"assignedTo eq '{assigned_to}'")
        if created_after:
            iso = created_after.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            filters.append(f"alertCreationTime ge {iso}")

        params: Dict[str, Any] = {"$top": limit}
        if filters:
            params["$filter"] = " and ".join(filters)

        data = self._get("/alerts", params=params)
        return data.get("value", [])

    def update_alert(
        self,
        alert_id: str,
        status: Optional[str] = None,
        classification: Optional[str] = None,
        determination: Optional[str] = None,
        assigned_to: Optional[str] = None,
        comment: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Update an alert's status, classification, determination, or assignment."""
        body: Dict[str, str] = {}
        if status:
            body["status"] = status
        if classification:
            body["classification"] = classification
        if determination:
            body["determination"] = determination
        if assigned_to:
            body["assignedTo"] = assigned_to
        if comment:
            body["comment"] = comment

        if not body:
            raise ValueError("At least one field must be provided to update an alert.")

        return self._patch(f"/alerts/{alert_id}", body=body)

    # ------------------------------------------------------------------ #
    # Advanced Hunting                                                     #
    # ------------------------------------------------------------------ #

    def run_advanced_hunting(self, query: str) -> List[Dict[str, Any]]:
        """Run a KQL advanced-hunting query and return the result rows.

        Parameters
        ----------
        query:
            A valid KQL query string targeting the MDE advanced-hunting schema.
        """
        result = self._post("/advancedqueries/run", body={"Query": query})
        return result.get("Results", [])

    # ------------------------------------------------------------------ #
    # Response Actions                                                     #
    # ------------------------------------------------------------------ #

    def isolate_machine(
        self,
        machine_id: str,
        comment: str,
        isolation_type: str = "Full",
    ) -> Dict[str, Any]:
        """Isolate a device from the network.

        Parameters
        ----------
        machine_id:
            The MDE machine ID of the target device.
        comment:
            Reason for isolation (required for audit purposes).
        isolation_type:
            "Full" (default) or "Selective".
        """
        return self._post(
            f"/machines/{machine_id}/isolate",
            body={"Comment": comment, "IsolationType": isolation_type},
        )

    def unisolate_machine(self, machine_id: str, comment: str) -> Dict[str, Any]:
        """Release a device from network isolation."""
        return self._post(
            f"/machines/{machine_id}/unisolate",
            body={"Comment": comment},
        )

    def collect_investigation_package(
        self, machine_id: str, comment: str
    ) -> Dict[str, Any]:
        """Trigger collection of a forensic investigation package on a device."""
        return self._post(
            f"/machines/{machine_id}/collectInvestigationPackage",
            body={"Comment": comment},
        )

    def get_machine_action(self, action_id: str) -> Dict[str, Any]:
        """Return the status and details of a machine action by its ID."""
        return self._get(f"/machineactions/{action_id}")
