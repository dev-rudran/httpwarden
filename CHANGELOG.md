# Changelog

## Unreleased

- New Cross-Origin-Opener-Policy check (low severity). Passes for
  `same-origin`, `same-origin-allow-popups` and `noopener-allow-popups`.
  131 tests.
- Referrer-Policy check now handles comma-separated fallback lists and
  evaluates the last recognised token, as browsers do. Previously a value
  like `no-referrer, unsafe-url` passed. Unknown-only values are flagged.
  125 tests.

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
