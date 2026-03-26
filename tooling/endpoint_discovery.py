from __future__ import annotations

import httpx


def discover_endpoints(base_url: str) -> list[dict]:
    response = httpx.get(f"{base_url}/openapi.json", timeout=10)
    response.raise_for_status()
    schema = response.json()

    discovered: list[dict] = []
    for path, methods in schema.get("paths", {}).items():
        for method, operation in methods.items():
            discovered.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "summary": operation.get("summary", ""),
                }
            )
    return discovered
