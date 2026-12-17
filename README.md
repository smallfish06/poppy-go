# poppy-go

[![CI](https://github.com/smallfish06/poppy-go/actions/workflows/ci.yml/badge.svg)](https://github.com/smallfish06/poppy-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/smallfish06/poppy-go.svg)](https://pkg.go.dev/github.com/smallfish06/poppy-go)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Zero-dependency Go SDK for the **[Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/)** covering both the **Company (server)** side and the **Personal Agent (client)** side.

Built exclusively on the Go standard library (`go 1.24+`) with no third-party JWT or HTTP framework dependencies. Works seamlessly with `net/http` as well as **Fiber v3**, **Gin**, **Echo**, or custom gateways via framework-neutral `poppy.RequestInput`.

## Packages

| Package | Role | What it covers |
| --- | --- | --- |
| [`poppy`](poppy.go) | Core primitives | Protocol constants (`1.0`), Poppy JSON errors (`invalid_session`, `session_ended`, `version_unsupported`, `extension_required`), `WWW-Authenticate` challenges, version compatibility (§3.4), RFC 9651 `Poppy-Extensions` parser, RFC 9449 `NormalizeHTU`, `AccessTokenHash`, `RequestInput` |
| [`discovery`](discovery/discovery.go) | Company discovery | Build, strictly validate (`poppy.schema.json` + §3/§6 MUST rules), and serve `/.well-known/poppy.json`, RFC 9728 `/.well-known/oauth-protected-resource`, and RFC 8414 `/.well-known/oauth-authorization-server` (with `protected_resources`) |
| [`identity`](identity/identity.go) | Agent identity & OAuth | SSRF-safe CIMD & JWKS fetcher (HTTPS-only, public-IP dialer, no redirects on `client_id`, same-domain `jwks_uri`/`redirect_uris`, TTL cache), RFC 7523 `private_key_jwt` client assertion verifier (`ES256` & `PS384`, exact single-string `aud == issuer`, `<= 5m` lifetime), pluggable `ReplayStore` |
| [`session`](session/session.go) | Session verification | Full §5.2–§5.5 `Poppy-Session` (`poppy-session+jwt`, `ES256`) & `poppy_dlg` (`poppy-delegation+jwt`, `ES256`/`PS384`, `<= 24h`) verifier, RFC 7638 thumbprint check, `htm`/`htu`/`ath`/`iat`/`jti`, delegated-key single-user enforcement, pluggable `Store` (Redis-ready), `net/http` middleware |
| [`dpop`](dpop/dpop.go) | RFC 9449 DPoP | DPoP proof (`dpop+jwt`, `ES256`/`PS384`) verifier and signer with `jkt` thumbprint binding, `htm`/`htu`, `ath`, `nonce`, and `jti` replay protection |
| [`agent`](agent/agent.go) | Personal Agent client | Full §3/§3.2 Company `DiscoveryClient` (`poppy.json` → RFC 9728 → RFC 8414 → `protected_resources`), CIMD/JWKS self-hosting handlers, delegated key generation & rotation, per-request `Poppy-Session` signing, and `private_key_jwt` assertion signing |

## Install

```bash
go get github.com/smallfish06/poppy-go
```

## Quickstart

### 1. Serve `/.well-known/poppy.json` (Signed-Out or OAuth)

```go
doc := &discovery.Document{
	ProtocolVersion: poppy.ProtocolVersion,
	Organization: discovery.Organization{
		Name:    "Example Financial",
		Domain:  "example.com",
		LogoURI: "https://example.com/logo.png",
	},
	APIs: []discovery.API{
		{
			Type:        discovery.APITypeMCP,
			URL:         "https://agent.example.com/mcp",
			Description: "Remote Streamable HTTP MCP server",
		},
		{
			Type:        discovery.APITypeOpenAPI,
			URL:         "https://agent.example.com/openapi.json",
			Description: "REST OpenAPI 3.1 API",
		},
	},
}

h, err := discovery.Handler(doc, discovery.WithMaxAge(5*time.Minute))
if err != nil {
	log.Fatal(err) // fails fast on any schema or spec violation
}
mux.Handle(poppy.WellKnownPoppyPath, h)
```

For OAuth-enabled deployments, mount `poppy.json`, RFC 9728 Protected Resource Metadata, and RFC 8414 Authorization Server Metadata together with `discovery.Register(mux, doc, prm, asm)`.

### 2. Verify `Poppy-Session` (`net/http` Middleware or Fiber v3)

Standard `net/http`:

```go
verifier := &session.Verifier{
	Audience:          "https://example.com", // OAuth issuer, or https://{domain} when issuerless
	SupportedVersions: []string{poppy.ProtocolVersion},
	PublicBaseURL:     "https://api.example.com",
	Fetcher:           identity.NewHTTPFetcher(),
	Store:             session.NewMemoryStore(),     // plug Redis Store for multi-replica
	Replay:            identity.NewMemoryReplayStore(),
}

mux.Handle("/v1/orders", verifier.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	sess, _ := session.FromContext(r.Context())
	// sess.ClientID, sess.UserID (pairwise), sess.SessionID, sess.AccessToken
	_ = sess
})))
```

Framework-neutral (e.g., **Fiber v3**, Gin, Echo — no `*http.Request` conversion):

```go
res, perr := verifier.Verify(ctx, poppy.RequestInput{
	Method:              c.Method(),
	URL:                 "https://agent.example.com" + c.Path(),
	SessionHeader:       c.Get(poppy.HeaderSession),
	VersionHeader:       c.Get(poppy.HeaderVersion),
	ExtensionsHeader:    c.Get(poppy.HeaderExtensions),
	AuthorizationHeader: c.Get(poppy.HeaderAuthorization),
})
if perr != nil {
	return c.Status(perr.StatusCode()).JSON(perr)
}
```

### 3. Verify `private_key_jwt` Client Assertions at `/oauth/token`

```go
assertVerifier := &identity.AssertionVerifier{
	Issuer:  "https://example.com", // exact single-string aud check (§4.1, §10.4)
	Fetcher: identity.NewHTTPFetcher(),
	Replay:  identity.NewMemoryReplayStore(),
}

verified, perr := assertVerifier.VerifyFormRequest(r.Context(), r.PostForm)
if perr != nil {
	perr.WriteJSON(w) // HTTP 401 {"error":"invalid_client",...}
	return
}
// verified.ClientID is cryptographically authenticated via ES256 or PS384.
```

### 4. Personal Agent Client Discovery & Request Signing

```go
// Discover a Company following Poppy §3 & §3.2 rules.
dc := agent.NewDiscoveryClient()
company, err := dc.Discover(ctx, "example.com")
if err != nil {
	log.Fatal(err)
}

// Create a Personal Agent identity and start a Session.
ag, err := agent.New(agent.Config{
	ClientID:     "https://my-agent.example/agent.json",
	ClientName:   "My Personal Agent",
	JWKSURI:      "https://my-agent.example/jwks.json",
	RedirectURIs: []string{"https://my-agent.example/oauth/callback"},
})
if err != nil {
	log.Fatal(err)
}

sess, err := ag.NewSession(company.Audience, "usr_pairwise_9f8a")
if err != nil {
	log.Fatal(err)
}

req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/v1/items", nil)
if err := sess.SignRequest(req); err != nil { // attaches Poppy-Session + Poppy-Version (+ ath if Bearer/DPoP set)
	log.Fatal(err)
}
```

## Conformance Validation

Tested with both Go `-race` unit/adversarial tests and the official **[Personal Agent Protocol 1.0 Company Validator](https://github.com/personal-agent-protocol/personal-agent-protocol/tree/main/kit/company/validate)** against [`examples/company-server`](examples/company-server/main.go):

- **Foundation milestone**: **58 passed, 0 failed, 0 warnings** (`discovery.*`, `metadata.*`, `session.*` including `ES256` + `PS384` delegations, `assertion.*` including `PS384` + `aud` array/endpoint rejection + `jti` replay, `token.invented`, `token.in-url`)
- **Interfaces milestone (OpenAPI + MCP)**: **6 passed, 0 failed, 0 warnings** (`openapi.loads`, `openapi.version`, `mcp.metadata`, `mcp.authorization-servers`, `mcp.no-token`, `mcp.invalid-token`)

Run locally:

```bash
go vet ./...
go test -race -cover ./...
```

## Security Design

- **Zero third-party dependencies**: pure Go `crypto/ecdsa`, `crypto/ecdh`, `crypto/rsa`, `crypto/sha256`, `crypto/sha512`, and `net/http`.
- **Strict JWS enforcement**: accepts only `ES256` (P-256) for `poppy-session+jwt`, and `ES256` / `PS384` (RSA 2048–4096 bits, PSS salt length 48) for delegations, client assertions, and DPoP proofs. Rejects `alg: none`, symmetric `HS*`, `RS256`, `jku`/`x5u`/`x5c`, private JWK fields, and array `aud`.
- **SSRF protection by default**: `identity.NewSafeTransport(false)` validates resolved IPs at dial time and refuses loopback, RFC 1918 private, CGNAT, link-local, multicast, and unspecified destinations. `client_id` metadata fetches never follow redirects (§4.1).
- **Distributed-ready interfaces**: swap `identity.ReplayStore` and `session.Store` with Redis/Valkey implementations for multi-replica production deployments.

## Scope & Roadmap

- **v0.1 (current)**: Core protocol types/errors, `discovery` (`poppy.json` + RFC 9728 + RFC 8414), `identity` (CIMD + JWKS + RFC 7523 `private_key_jwt`), `session` (`Poppy-Session` + `poppy_dlg` + middleware), `dpop` (RFC 9449), and `agent` (discovery client + signer).
- **Planned (v0.2+)**: Optional packages for Tasks/Skills/Feedback (§9), Browser Session Join (§6), and Conversations (§8).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
