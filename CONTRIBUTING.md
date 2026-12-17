# Contributing to poppy-go

Thank you for your interest in contributing to `poppy-go`.

## Guidelines

1. **Keep the core dependency-free**: all core packages (`poppy`, `discovery`, `identity`, `session`, `dpop`, `agent`) use only the Go standard library.
2. **Spec-first**: align changes with the official [Personal Agent Protocol specification](https://personalagentprotocol.org/) and schemas.
3. **Adversarial tests**: security-sensitive checks must include both positive and negative test cases.
4. **Verify before PR**:
   ```bash
   gofmt -s -w .
   go vet ./...
   go test -race ./...
   ```
