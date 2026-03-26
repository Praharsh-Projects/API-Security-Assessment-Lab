from __future__ import annotations

import json
from pathlib import Path

from .security_scanner import save_scan, scan_target


def compare(vuln_result: dict, fixed_result: dict) -> str:
    before = vuln_result.get("finding_count", 0)
    after = fixed_result.get("finding_count", 0)
    reduction = round(((before - after) / before) * 100, 2) if before else 0.0

    lines = [
        "# Retest Comparison",
        "",
        f"- Vulnerable target findings: **{before}**",
        f"- Fixed target findings: **{after}**",
        f"- Reduction: **{reduction}%**",
        "",
        "## Fixed Target Findings",
        "",
    ]

    for item in fixed_result.get("findings", []):
        lines.append(f"- {item['id']} | {item['severity']} | {item['title']}")

    if not fixed_result.get("findings"):
        lines.append("- No high-risk findings remained in automated checks.")

    return "\n".join(lines)


if __name__ == "__main__":
    vuln = scan_target("http://localhost:8100")
    fixed = scan_target("http://localhost:8101")

    save_scan(vuln, Path("reports/findings_vuln.json"))
    save_scan(fixed, Path("reports/findings_fixed.json"))

    Path("reports/retest_comparison.md").write_text(compare(vuln, fixed), encoding="utf-8")
    Path("reports/retest_comparison.json").write_text(
        json.dumps({"vulnerable": vuln, "fixed": fixed}, indent=2),
        encoding="utf-8",
    )
