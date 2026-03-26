# Threat Model and Scope

## In Scope

- Authenticated API endpoints (`/auth`, `/users`, `/accounts`, `/transactions`, `/admin`, `/reporting`)
- Access control, token handling, input validation, and data exposure risk

## Out of Scope

- Real payment systems
- Third-party cloud services
- Social engineering
- Denial-of-service beyond controlled rate-limit checks

## Adversary Model

- Authenticated low-privilege user attempting unauthorized data access
- Opportunistic attacker abusing weak validation and missing controls

## Security Objectives

- Enforce least privilege
- Protect sensitive user data
- Prevent insecure transaction operations
- Maintain auditable remediation and retest evidence
