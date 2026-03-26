# Manual Verification Checklist

- [ ] Verify token issuance and expiry behavior.
- [ ] Validate horizontal access controls for `/accounts/{id}`.
- [ ] Validate role checks for `/admin` and `/reporting`.
- [ ] Confirm no sensitive fields exposed in `/users` responses.
- [ ] Confirm transaction input validation enforces safe ranges.
- [ ] Confirm rate limiting returns HTTP 429 on burst traffic.
- [ ] Confirm report generation captures endpoint, evidence, and remediation.
