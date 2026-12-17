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

To validate end-to-end against the official Personal Agent Protocol 1.0 Company Validator locally:

```bash
go run ./examples/company-server -addr 127.0.0.1:18443 -allow-private-ips -cert-out local-cert.pem -test-agent-dir .poppy
```

## Issues & Conduct

- Report bugs or propose features via [GitHub Issues](https://github.com/smallfish06/poppy-go/issues).
- Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).
- Participation is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
