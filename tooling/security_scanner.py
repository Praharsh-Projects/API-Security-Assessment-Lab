from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .endpoint_discovery import discover_endpoints
from .severity import score_to_severity


def _auth(client: httpx.Client, username: str, password: str) -> str:
    response = client.post("/auth/login", json={"username": username, "password": password})
    response.raise_for_status()
    token = response.json().get("access_token", "")
    if not token:
        raise RuntimeError("Authentication failed: empty access token")
    return token


def _finding(
    finding_id: str,
    title: str,
    cvss: float,
    category: str,
    endpoint: str,
    evidence: str,
    remediation: str,
) -> dict[str, Any]:
    severity = score_to_severity(cvss)
    return {
        "id": finding_id,
        "title": title,
        "severity": severity.label,
        "cvss": severity.cvss,
        "category": category,
        "endpoint": endpoint,
        "evidence": evidence,
        "remediation": remediation,
    }


def scan_target(base_url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    with httpx.Client(base_url=base_url, timeout=10) as client:
        endpoints = discover_endpoints(base_url)

        alice_token = _auth(client, "alice", "alice123")
        admin_token = _auth(client, "admin", "admin123")

        headers_alice = {"Authorization": f"Bearer {alice_token}"}
        headers_admin = {"Authorization": f"Bearer {admin_token}"}

        idor = client.get("/accounts/2", headers=headers_alice)
        if idor.status_code == 200 and idor.json().get("owner_id") != 1:
            findings.append(
                _finding(
                    "ASL-001",
                    "Insecure Direct Object Reference (IDOR)",
                    8.2,
                    "Broken Access Control",
                    "GET /accounts/{account_id}",
                    "User alice accessed account id=2 owned by another user.",
                    "Enforce account ownership checks and role-based authorization.",
                )
            )

        admin_access = client.get("/admin", headers=headers_alice)
        if admin_access.status_code == 200:
            findings.append(
                _finding(
                    "ASL-002",
                    "Improper access control on admin endpoint",
                    9.1,
                    "Broken Access Control",
                    "GET /admin",
                    "Non-admin account accessed /admin successfully.",
                    "Restrict endpoint to admin role with explicit authorization policy.",
                )
            )

        users_dump = client.get("/users", headers=headers_admin)
        if users_dump.status_code == 200 and users_dump.json() and "password_hash" in users_dump.json()[0]:
            findings.append(
                _finding(
                    "ASL-003",
                    "Sensitive data exposure",
                    7.4,
                    "Cryptographic Failures",
                    "GET /users",
                    "API response includes password_hash/SSN fields.",
                    "Return least-privilege user view and remove sensitive fields.",
                )
            )

        weak_validation = client.post(
            "/transactions",
            headers=headers_alice,
            json={"account_id": 1, "amount": -500, "metadata_filter": "amount < 0"},
        )
        if weak_validation.status_code == 200:
            findings.append(
                _finding(
                    "ASL-004",
                    "Input validation weakness in transaction creation",
                    6.9,
                    "Injection / Input Validation",
                    "POST /transactions",
                    "Negative transaction amount accepted and processed.",
                    "Validate amount boundaries and remove unsafe expression handling.",
                )
            )

        no_rate_limit_hits = 0
        for _ in range(7):
            rate_probe = client.post(
                "/transactions",
                headers=headers_alice,
                json={"account_id": 1, "amount": 1.0, "metadata_filter": "amount > 0"},
            )
            if rate_probe.status_code != 429:
                no_rate_limit_hits += 1

        if no_rate_limit_hits >= 6:
            findings.append(
                _finding(
                    "ASL-005",
                    "Rate limiting gap",
                    5.3,
                    "API Security Misconfiguration",
                    "POST /transactions",
                    "Repeated requests were accepted without throttling.",
                    "Apply per-user and per-endpoint rate limiting with burst controls.",
                )
            )

    summary = {
        "target": base_url,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "endpoint_count": len(endpoints),
        "finding_count": len(findings),
        "findings": findings,
    }
    return summary


def save_scan(scan_result: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(scan_result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    result = scan_target("http://localhost:8100")
    save_scan(result, Path("reports/findings_latest.json"))
    print(json.dumps(result, indent=2))
