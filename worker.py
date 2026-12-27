import json
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlencode

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
INTERVAL_SECONDS = float(os.getenv("INTERVAL_SECONDS", "0.25"))
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "20"))
API_PREFIX = "/api/sentinel/v1"

FINDING_TYPES = [
    "Misconfiguration",
    "Vulnerability",
    "Access Control",
    "Encryption",
    "Information Disclosure",
    "Authentication",
    "Patch Management",
    "Network Security",
]
SEVERITIES = ["Critical", "High", "Medium", "Low"]
ASSET_NAMES = [
    "Jump Host",
    "Secrets Vault",
    "CI Runner",
    "Object Storage",
    "VPN Concentrator",
    "Admin Portal",
]
ASSET_STATUSES = ["healthy", "monitoring", "at_risk", "compromised"]
EVENT_TYPES = [
    "scan_completed",
    "login_anomaly",
    "policy_drift",
    "exposure_detected",
    "patch_applied",
]


def request_json(method: str, path: str, payload: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        f"{API_BASE_URL}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else None
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {path} failed: {error.code} {detail}") from error


def wait_for_api() -> None:
    while True:
        try:
            request_json("GET", "/health")
            print("Forge API is reachable", flush=True)
            return
        except Exception as error:
            print(f"Waiting for Forge API: {error}", flush=True)
            time.sleep(2)


def pick(items):
    if not items:
        raise RuntimeError("No records available for this action")
    return random.choice(items)


def list_findings(status: str, limit: int = 100):
    params = urlencode({"status": status, "limit": limit})
    return request_json("GET", f"{API_PREFIX}/findings?{params}")


def list_assets(limit: int = 200):
    params = urlencode({"limit": limit})
    return request_json("GET", f"{API_PREFIX}/assets?{params}")


def create_finding(asset):
    severity = random.choice(SEVERITIES)
    finding_type = random.choice(FINDING_TYPES)
    finding = request_json("POST", f"{API_PREFIX}/findings", {
        "asset_id": asset["id"],
        "finding_type": finding_type,
        "finding_severity": severity,
        "finding_status": "Open",
        "finding_description": f"Simulated {severity.lower()} {finding_type.lower()} on {asset['hostname']}",
    })
    return finding["id"]


def delete_finding(finding_id: int):
    deleted = request_json("DELETE", f"{API_PREFIX}/findings/{finding_id}")
    return deleted["id"]


def change_severity(finding):
    choices = [severity for severity in SEVERITIES if severity != finding["finding_severity"]]
    severity = pick(choices)
    updated = request_json("PATCH", f"{API_PREFIX}/findings/{finding['id']}", {
        "finding_severity": severity,
    })
    return updated["id"]


def sample(items, count: int):
    if not items:
        return []
    return random.sample(items, min(count, len(items)))


def run_cycle() -> str:
    assets = list_assets()
    created = 0
    for _ in range(BATCH_SIZE):
        create_finding(pick(assets))
        created += 1

    findings = list_findings("Open", limit=200)
    if len(findings) < BATCH_SIZE:
        findings += list_findings("In Progress", limit=200)
    deleted = 0
    for finding in sample(findings, BATCH_SIZE):
        delete_finding(finding["id"])
        deleted += 1

    open_findings = list_findings("Open", limit=200)
    changed = 0
    for finding in sample(open_findings, BATCH_SIZE):
        change_severity(finding)
        changed += 1

    return f"created {created}, deleted {deleted}, changed {changed}"


def register_asset():
    organizations = request_json("GET", f"{API_PREFIX}/organizations")
    organization = pick(organizations)
    suffix = datetime.now(timezone.utc).strftime("%H%M%S")
    name = random.choice(ASSET_NAMES)
    asset = request_json("POST", f"{API_PREFIX}/assets", {
        "organization_id": organization["id"],
        "name": f"{name} {suffix}",
        "hostname": f"org-{organization['id']}-{suffix}.example.com",
        "security_status": "monitoring",
    })
    return f"registered asset {asset['id']} for {organization['name']}"


def update_asset_status():
    asset = pick(list_assets())
    choices = [status for status in ASSET_STATUSES if status != asset["security_status"]]
    status = pick(choices)
    updated = request_json("PATCH", f"{API_PREFIX}/assets/{asset['id']}", {
        "security_status": status,
    })
    return f"updated asset {updated['id']} security status to {status}"


def record_security_event():
    asset = pick(list_assets())
    event_type = random.choice(EVENT_TYPES)
    severity = random.choice(SEVERITIES)
    event = request_json("POST", f"{API_PREFIX}/events", {
        "asset_id": asset["id"],
        "event_type": event_type,
        "event_severity": severity,
        "event_description": f"Simulated {event_type.replace('_', ' ')} on {asset['hostname']}",
    })
    return f"recorded security event {event['id']} ({event_type})"


def main() -> None:
    print(
        f"Sentinel worker started against {API_BASE_URL} targeting {INTERVAL_SECONDS:g}s cycles with batch size {BATCH_SIZE}",
        flush=True,
    )
    wait_for_api()

    while True:
        started = time.monotonic()
        try:
            message = run_cycle()
            print(f"[{datetime.now().isoformat(timespec='milliseconds')}] {message}", flush=True)
        except Exception as error:
            print(f"[{datetime.now().isoformat(timespec='milliseconds')}] cycle failed: {error}", flush=True)
            time.sleep(INTERVAL_SECONDS)
            continue
        time.sleep(max(0.0, INTERVAL_SECONDS - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
