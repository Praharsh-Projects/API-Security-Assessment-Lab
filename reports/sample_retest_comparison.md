# Sample Retest Comparison

- Vulnerable app findings: **5**
- Fixed app findings: **0**
- Reduction: **100%**

## Notes

Automated regression checks confirmed:

- IDOR controls now enforce ownership.
- `/admin` endpoint requires admin role.
- Sensitive fields are removed from API responses.
- Invalid transaction payloads are rejected.
- Rate limiting returns HTTP 429 for abusive request patterns.
