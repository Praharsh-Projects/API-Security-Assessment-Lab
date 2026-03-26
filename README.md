# API Security Assessment Lab

A hands-on web and API security lab for authenticated API testing, exploit validation, and remediation reporting against OWASP-style vulnerability classes.

## Security Disclaimer

This repository is an educational lab and **not** a production penetration test.
It does not represent client systems or real financial infrastructure.
Use only in explicitly authorized and controlled environments.

## Problem

Many entry-level security portfolios show scanners but not end-to-end API assessment reasoning.
This project demonstrates the complete workflow: recon, exploit validation, risk scoring, remediation, and retest.

## Threat Model

See [docs/threat_model.md](docs/threat_model.md).

## Architecture

```mermaid
flowchart LR
  A[Recon and Enumeration] --> B[Auth and Access Mapping]
  B --> C[Test Execution Engine]
  C --> D[Exploit Validation]
  D --> E[Evidence Store]
  E --> F[Severity Scoring]
  F --> G[Report Generation]
  G --> H[Retest Workflow Against Fixed App]
```

## Repository Structure

```text
api-security-assessment-lab/
├── app-vuln/
├── app-fixed/
├── tests/
├── tooling/
├── reports/
├── screenshots/
├── docs/
├── docker-compose.yml
└── README.md
```

## Vulnerabilities Implemented

- Broken auth/token handling weaknesses (vulnerable variant)
- IDOR / improper object-level authorization
- Broken function-level authorization (`/admin`)
- Input validation weaknesses in transaction processing
- Sensitive data exposure in user APIs
- Rate-limiting gaps

## Testing Workflow

1. Start vulnerable and fixed services.
2. Run automated scanner against vulnerable app.
3. Generate markdown/html assessment reports.
4. Run retest comparison against fixed app.
5. Execute regression tests.

## How To Run

```bash
docker compose up --build
```

- Vulnerable API: `http://localhost:8100`
- Fixed API: `http://localhost:8101`
- Swagger docs: `/docs` on both services

### Run automated scan

```bash
python -m tooling.security_scanner
python -m tooling.report_generator
```

### Run retest comparison

```bash
python -m tooling.retest
```

### Run tests

```bash
pytest -q
```

## Sample Findings

See:

- [reports/sample_findings.json](reports/sample_findings.json)
- [reports/sample_assessment_report.md](reports/sample_assessment_report.md)
- [reports/sample_retest_comparison.md](reports/sample_retest_comparison.md)

## Remediation Steps

- Apply signed/expiring JWT validation.
- Enforce ownership and role-based controls.
- Remove sensitive fields from API responses.
- Reject malformed/unsafe inputs with strict validation.
- Add rate limiting and abuse logging.

## Retest Results

Retest methodology and outputs:

- [tooling/retest.py](tooling/retest.py)
- [docs/manual_verification_checklist.md](docs/manual_verification_checklist.md)

## Screenshots / Evidence

The repository includes 8 evidence image placeholders for demo/report wiring:

- `screenshots/evidence_1.svg` ... `screenshots/evidence_8.svg`

## Findings Methodology

See [docs/methodology.md](docs/methodology.md).

## Limitations

- Lab data is synthetic and intentionally simplified.
- Scanner checks are targeted and not full DAST coverage.
- No claim is made of production-grade offensive testing.

## Issue List / Roadmap

See [docs/roadmap.md](docs/roadmap.md).

## 5-Minute Demo Script

See [docs/demo_script.md](docs/demo_script.md).

## Resume-ready Bullets

- Built a hands-on API security assessment lab to test authentication, access control, input validation, and rate-limiting weaknesses across vulnerable and remediated service versions.
- Developed Python-based security test workflows and structured remediation reports with exploit evidence, severity ratings, and retest outcomes.
- Mapped findings to common OWASP-style risk categories and documented secure implementation fixes for developer-facing follow-up.
