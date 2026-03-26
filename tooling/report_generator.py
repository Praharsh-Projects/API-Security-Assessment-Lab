from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def _render_markdown(scan: dict) -> str:
    findings = scan.get("findings", [])
    severity_counts = Counter(item.get("severity", "Unknown") for item in findings)

    lines = [
        "# API Security Assessment Report",
        "",
        f"- Target: `{scan.get('target', 'unknown')}`",
        f"- Scan timestamp (UTC): `{scan.get('timestamp_utc', '')}`",
        f"- Endpoints discovered: `{scan.get('endpoint_count', 0)}`",
        f"- Findings: `{scan.get('finding_count', 0)}`",
        "",
        "## Severity Summary",
        "",
    ]

    for level in ["Critical", "High", "Medium", "Low"]:
        lines.append(f"- {level}: {severity_counts.get(level, 0)}")

    lines.extend(["", "## Findings", ""])

    if not findings:
        lines.append("No findings detected.")
        return "\n".join(lines)

    for finding in findings:
        lines.extend(
            [
                f"### {finding['id']} - {finding['title']}",
                f"- Severity: **{finding['severity']}** (CVSS {finding['cvss']})",
                f"- Category: {finding['category']}",
                f"- Endpoint: `{finding['endpoint']}`",
                f"- Evidence: {finding['evidence']}",
                f"- Remediation: {finding['remediation']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Ethical Scope",
            "",
            "This lab is an educational environment with intentionally vulnerable services.",
            "Do not use these techniques against systems without explicit authorization.",
        ]
    )

    return "\n".join(lines)


def _render_html(scan: dict) -> str:
    findings = scan.get("findings", [])
    rows = "".join(
        f"<tr><td>{f['id']}</td><td>{f['title']}</td><td>{f['severity']}</td><td>{f['cvss']}</td><td>{f['endpoint']}</td></tr>"
        for f in findings
    )

    return f"""<!doctype html>
<html>
<head>
  <meta charset='utf-8'>
  <title>API Security Assessment Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
    th {{ background: #f4f4f4; }}
  </style>
</head>
<body>
  <h1>API Security Assessment Report</h1>
  <p><strong>Target:</strong> {scan.get('target', 'unknown')}</p>
  <p><strong>Generated:</strong> {datetime.now(timezone.utc).isoformat()}</p>
  <p><strong>Total findings:</strong> {scan.get('finding_count', 0)}</p>
  <table>
    <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Endpoint</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>
"""


def generate_report(input_json: Path, md_out: Path, html_out: Path) -> None:
    scan = json.loads(input_json.read_text(encoding="utf-8"))
    md_out.write_text(_render_markdown(scan), encoding="utf-8")
    html_out.write_text(_render_html(scan), encoding="utf-8")


if __name__ == "__main__":
    in_path = Path("reports/findings_latest.json")
    generate_report(in_path, Path("reports/assessment_report.md"), Path("reports/assessment_report.html"))
