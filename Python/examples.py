"""
Example scripts demonstrating common use cases for the MDEClient.

Usage
-----
    pip install -r requirements.txt
    python examples.py
"""

import os
from datetime import datetime, timedelta, timezone

from mde_client import MDEClient, MDEAPIError

# ── Credentials (prefer environment variables or a secrets manager) ──────────
TENANT_ID     = os.environ.get("MDE_TENANT_ID",     "<your-tenant-id>")
CLIENT_ID     = os.environ.get("MDE_CLIENT_ID",     "<your-client-id>")
CLIENT_SECRET = os.environ.get("MDE_CLIENT_SECRET", "<your-client-secret>")


def example_list_high_risk_devices(client: MDEClient) -> None:
    print("\n=== High-risk active devices ===")
    machines = client.get_machines(health_status="Active", risk_score="High")
    if not machines:
        print("  No high-risk active devices found.")
        return
    for m in machines:
        print(f"  {m['computerDnsName']:40s}  risk={m['riskScore']}  os={m['osPlatform']}")


def example_list_new_high_alerts(client: MDEClient) -> None:
    print("\n=== New HIGH alerts in the last 24 hours ===")
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    alerts = client.get_alerts(severity="High", status="New", created_after=since)
    if not alerts:
        print("  No new high alerts in the last 24 hours.")
        return
    for a in alerts:
        print(f"  [{a['id'][:12]}]  {a['title'][:60]}  device={a.get('computerDnsName', 'N/A')}")


def example_advanced_hunting(client: MDEClient) -> None:
    print("\n=== Advanced Hunting: Recent PowerShell activity ===")
    query = (
        "DeviceProcessEvents "
        "| where Timestamp > ago(1h) "
        "| where FileName in~ ('powershell.exe', 'pwsh.exe') "
        "| project Timestamp, DeviceName, ProcessCommandLine "
        "| take 5"
    )
    rows = client.run_advanced_hunting(query)
    if not rows:
        print("  No results.")
        return
    for row in rows:
        print(f"  {row['DeviceName']:30s}  {str(row['ProcessCommandLine'])[:60]}")


def example_isolate_device(client: MDEClient, machine_id: str) -> None:
    print(f"\n=== Isolating device {machine_id} ===")
    try:
        action = client.isolate_machine(
            machine_id=machine_id,
            comment="Automated isolation – suspected compromise detected.",
        )
        print(f"  Action ID : {action['id']}")
        print(f"  Status    : {action['status']}")
    except MDEAPIError as exc:
        print(f"  ERROR: {exc}")


if __name__ == "__main__":
    client = MDEClient(
        tenant_id=TENANT_ID,
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
    )

    example_list_high_risk_devices(client)
    example_list_new_high_alerts(client)
    example_advanced_hunting(client)

    # Uncomment and supply a real machine ID to test isolation:
    # example_isolate_device(client, machine_id="<machine-id>")
