import json
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
INTERVAL_SECONDS = float(os.getenv("INTERVAL_SECONDS", "5"))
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


def create_finding():
    assets = request_json("GET", f"{API_PREFIX}/vulnerabilities/assets?limit=200")
    asset = pick(assets)
    severity = random.choice(SEVERITIES)
    finding_type = random.choice(FINDING_TYPES)
    finding = request_json("POST", f"{API_PREFIX}/vulnerabilities/findings", {
        "asset_id": asset["id"],
        "finding_type": finding_type,
        "finding_severity": severity,
        "finding_status": "Open",
        "finding_description": f"Simulated {severity.lower()} {finding_type.lower()} on {asset['hostname']}",
    })
    return f"created finding {finding['id']} ({severity}) on asset {asset['id']}"


def resolve_finding():
    findings = request_json("GET", f"{API_PREFIX}/vulnerabilities/findings?status=Open&limit=100")
    if not findings:
        findings = request_json("GET", f"{API_PREFIX}/vulnerabilities/findings?status=In Progress&limit=100")
    finding = pick(findings)
    updated = request_json("PATCH", f"{API_PREFIX}/vulnerabilities/findings/{finding['id']}", {
        "finding_status": "Resolved",
    })
    return f"resolved finding {updated['id']}"


def change_severity():
    findings = request_json("GET", f"{API_PREFIX}/vulnerabilities/findings?status=Open&limit=100")
    finding = pick(findings)
    choices = [severity for severity in SEVERITIES if severity != finding["finding_severity"]]
    severity = pick(choices)
    updated = request_json("PATCH", f"{API_PREFIX}/vulnerabilities/findings/{finding['id']}", {
        "finding_severity": severity,
    })
    return f"changed finding {updated['id']} severity to {severity}"


def register_asset():
    organizations = request_json("GET", f"{API_PREFIX}/organizations")
    organization = pick(organizations)
    suffix = datetime.now(timezone.utc).strftime("%H%M%S")
    name = random.choice(ASSET_NAMES)
    asset = request_json("POST", f"{API_PREFIX}/vulnerabilities/assets", {
        "organization_id": organization["id"],
        "name": f"{name} {suffix}",
        "hostname": f"org-{organization['id']}-{suffix}.example.com",
        "security_status": "monitoring",
    })
    return f"registered asset {asset['id']} for {organization['name']}"


def update_asset_status():
    assets = request_json("GET", f"{API_PREFIX}/vulnerabilities/assets?limit=200")
    asset = pick(assets)
    choices = [status for status in ASSET_STATUSES if status != asset["security_status"]]
    status = pick(choices)
    updated = request_json("PATCH", f"{API_PREFIX}/vulnerabilities/assets/{asset['id']}", {
        "security_status": status,
    })
    return f"updated asset {updated['id']} security status to {status}"


def record_security_event():
    assets = request_json("GET", f"{API_PREFIX}/vulnerabilities/assets?limit=200")
    asset = pick(assets)
    event_type = random.choice(EVENT_TYPES)
    severity = random.choice(SEVERITIES)
    event = request_json("POST", f"{API_PREFIX}/vulnerabilities/events", {
        "asset_id": asset["id"],
        "event_type": event_type,
        "event_severity": severity,
        "event_description": f"Simulated {event_type.replace('_', ' ')} on {asset['hostname']}",
    })
    return f"recorded security event {event['id']} ({event_type})"


ACTIONS = [
    create_finding,
    resolve_finding,
    change_severity,
    register_asset,
    update_asset_status,
    record_security_event,
]


def main() -> None:
    print(
        f"Sentinel worker started against {API_BASE_URL} every {INTERVAL_SECONDS:.0f}s",
        flush=True,
    )
    wait_for_api()

    while True:
        action = random.choice(ACTIONS)
        try:
            message = action()
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}", flush=True)
        except Exception as error:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {action.__name__} failed: {error}", flush=True)
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
