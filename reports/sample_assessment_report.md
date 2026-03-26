# Sample Assessment Report

## Executive Summary

The vulnerable API implementation exposed five exploitable weaknesses across access control, sensitive data handling, input validation, and abuse protection.

- Critical: 1
- High: 2
- Medium: 2
- Low: 0

## Key Findings

1. `ASL-002` Improper access control on `/admin` (Critical)
2. `ASL-001` IDOR on `/accounts/{account_id}` (High)
3. `ASL-003` Sensitive data exposure on `/users` (High)
4. `ASL-004` Validation weaknesses in transaction flow (Medium)
5. `ASL-005` Missing rate limiting controls (Medium)

## Recommended Remediation Priority

1. Enforce role and ownership checks.
2. Remove sensitive fields from all user-facing API responses.
3. Add strict request validation and reject unsafe input.
4. Apply endpoint-level throttling and monitoring.

## Retest Expectation

After remediation, all critical/high findings should be closed and medium findings should be reduced with compensating controls.
