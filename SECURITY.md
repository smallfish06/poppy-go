# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest minor release (`v0.5.x`) | ✅ |
| Older releases | ❌ |

## Reporting a Vulnerability

If you discover a security vulnerability in `poppy-go` (for example in JWS signature verification, delegated-key validation, SSRF protections, replay handling, Browser Session Join, or conversation ownership), please report it privately via [GitHub Security Advisories](https://github.com/smallfish06/poppy-go/security/advisories/new) rather than opening a public issue.

Please include:

- Affected package and version
- Minimal reproduction or proof-of-concept test case
- Expected vs actual behavior according to the Personal Agent Protocol 1.0 specification

## Security Notes

- In production, keep `identity.NewSafeTransport(false)` (the default) enabled and never pass `-allow-private-ips` on `examples/company-server`.
- Multi-replica deployments should replace the default in-memory stores (`identity.ReplayStore`, `session.Store`, `webjoin.Store`, `conversations.Store`, `operations.Store`) with shared Redis/Postgres implementations, and configure a shared secret on `operations.NewRevisionSigner`.
