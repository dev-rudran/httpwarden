# Changelog

## 0.1.0

Initial release.

- `httpwarden scan` for single URLs and `--file` for batches.
- Header checks: CSP, HSTS, X-Content-Type-Options, clickjacking protection
  (X-Frame-Options / CSP frame-ancestors), Referrer-Policy,
  Permissions-Policy, Server/X-Powered-By disclosure, cookie flags.
- TLS checks: protocol version, certificate expiry.
- Weighted scoring with A-F letter grades.
- Console, JSON, and SARIF 2.1.0 output formats.
- `--fail-on` for CI gating by grade or numeric score.
