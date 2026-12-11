# httpwarden

A passive HTTP security header and TLS configuration auditor. It sends only
safe GET requests, checks the response against well-known header and cookie
controls, runs a few basic TLS checks with the standard library `ssl` module,
and reports a weighted score and letter grade.

httpwarden does not send exploit payloads, injection strings, or anything
beyond a normal GET/HEAD request. It is safe to point at third-party sites
you do not control, in the same spirit as tools like Mozilla's HTTP
Observatory or SSL Labs.

## What it checks

- `Content-Security-Policy`: present, and not relying on `unsafe-inline`,
  `unsafe-eval`, or wildcard sources on `default-src`/`script-src`/`style-src`.
- `Strict-Transport-Security`: present on HTTPS targets, `max-age` of at
  least 180 days, and `includeSubDomains`.
- `X-Content-Type-Options: nosniff`.
- Clickjacking protection via `X-Frame-Options` (`DENY`/`SAMEORIGIN`) or a
  CSP `frame-ancestors` directive.
- `Referrer-Policy`, flagging missing or `unsafe-url` values.
- `Permissions-Policy` presence.
- `Cross-Origin-Opener-Policy` (fails when missing, `unsafe-none`, or an
  unrecognised value; parameters like `report-to` are ignored).
- `Server`/`X-Powered-By` disclosure of version strings.
- `Set-Cookie` flags: `Secure`, `HttpOnly`, `SameSite` (including the
  `SameSite=None` requires `Secure` rule), checked per-cookie across
  repeated `Set-Cookie` headers.
- TLS: negotiated protocol version (flags TLS 1.0/1.1/SSL) and certificate
  expiry.

Checks are based on the [OWASP Secure Headers
Project](https://owasp.org/www-project-secure-headers/) and the scoring
philosophy of the [Mozilla HTTP
Observatory](https://github.com/mdn/mdn-http-observatory). References are
cited on every finding.

## Install

```console
pip install -e .
```

This installs the `httpwarden` command.

## Usage

```console
httpwarden scan https://example.com
httpwarden scan --file urls.txt --format json
httpwarden scan https://example.com --format sarif > results.sarif
httpwarden scan https://example.com --fail-on B
```

`--fail-on` accepts either a letter grade (`A`-`F`, the scan must meet or
beat it) or a numeric score threshold. The process exits `1` if the gate
fails, `2` if any target could not be reached, `0` otherwise.

### Sample output

```
Target: https://example.com
  Status: 200
  Score: 53.0/100  Grade: F

  [FAIL] Content-Security-Policy (high)
        No Content-Security-Policy header was sent.
  [FAIL] Strict-Transport-Security (high)
        No Strict-Transport-Security header was sent over HTTPS.
  [PASS] TLS protocol version (critical)
        Negotiated protocol TLSv1.3 is modern and acceptable.
  [PASS] Certificate validity (critical)
        Certificate is valid for 75 more day(s).
```

## Scoring

Every target starts at 100 and loses points for each failed check,
weighted by severity (critical 25, high 15, medium 8, low 3, info 0),
floored at 0. Scores map to letter grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60,
otherwise F.

## Limitations and ethics

- This is a passive auditor, not a vulnerability scanner. It never sends
  exploit payloads, fuzzing input, or authentication attempts.
- It checks header presence and shape, not whether a policy is actually
  enforced correctly by the application.
- TLS checks rely on Python's `ssl` module and a standard handshake; they do
  not replace a full TLS configuration scan (cipher suite enumeration,
  OCSP, etc).
- Treat findings as a starting point for a manual review, not a final
  verdict.

## License

MIT, see [LICENSE](LICENSE).
