# Contributing to poppy-go

Pull requests and issues are welcome!

## Development Setup

- Go `1.27+`
- Optional linter for local verification:
  ```bash
  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
  ```

## Guidelines

1. **Zero external dependencies**: All packages (`poppy`, `discovery`, `identity`, `session`, `dpop`, `webjoin`, `conversations`, `tasks`, `agent`) rely solely on the Go standard library.
2. **Spec-first**: Align changes with the official [Personal Agent Protocol 1.0 specification](https://personalagentprotocol.org/docs/1.0/spec) and JSON schemas.
3. **Adversarial tests**: Security-sensitive changes (JWS, SSRF, replay, ownership, SSE, browser join) must include both positive and negative test cases.
4. **Commit messages**: Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `ci:`, `chore:`).

## Before Opening a PR

```bash
make fmt
make check
```

(`make check` runs `go vet ./...`, `go fix -diff ./...`, `go test -race ./...`, and `golangci-lint`.)

To validate end-to-end against the official Personal Agent Protocol 1.0 Company Validator locally, run these from the repository root with Node 22.18 or later, where `$PAP` is a clone of [personal-agent-protocol](https://github.com/personal-agent-protocol/personal-agent-protocol):

```bash
# 1. Create the validator's test Personal Agent in .poppy/ (git-ignored).
node "$PAP/kit/company/validate/index.ts" keygen --base-url https://127.0.0.1:18443/poppy-test

# 2. Serve the example Company with the test Personal Agent under /poppy-test/, and write its self-signed certificate.
go run ./examples/company-server -addr 127.0.0.1:18443 -allow-private-ips -cert-out local-cert.pem -test-agent-dir .poppy

# 3. In a second terminal, from the same directory: run every milestone.
NODE_EXTRA_CA_CERTS=local-cert.pem node "$PAP/kit/company/validate/index.ts" check https://127.0.0.1:18443 --milestone all --allow-private-addresses
```

`-allow-private-ips` (local testing only) lets the example server fetch the test Personal Agent's `client_id` and `jwks_uri` from `127.0.0.1` and accept its self-signed certificate. Without it, most Session, client assertion, and Interfaces checks end inconclusive or skipped.

## Issues & Conduct

- Report bugs or propose features via [GitHub Issues](https://github.com/smallfish06/poppy-go/issues).
- Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).
- Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
