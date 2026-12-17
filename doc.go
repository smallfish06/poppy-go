// Package poppy provides a zero-dependency Go SDK for the Personal Agent
// Protocol (Poppy 1.0).
//
// Specification: https://personalagentprotocol.org/docs/1.0/spec
//
// The root package contains protocol constants, Poppy JSON error types,
// RFC 6750/9449/9728 WWW-Authenticate challenges, version compatibility
// helpers (§3.4), RFC 9651 Poppy-Extensions parsing, HTU normalization,
// access token hashing, and the framework-neutral [RequestInput]: build it
// with [RequestInputFromHTTP] for net/http, or fill it in directly from
// Fiber, Gin, Echo, or a custom gateway (the SDK has no dependency on them).
//
// Protocol layers are organized into focused sub-packages:
//
//   - [github.com/smallfish06/poppy-go/discovery] — /.well-known/poppy.json, RFC 9728, and RFC 8414 metadata (§3, §7)
//   - [github.com/smallfish06/poppy-go/identity] — SSRF-safe CIMD/JWKS fetching, RFC 7523 private_key_jwt assertions, and replay stores (§4.1)
//   - [github.com/smallfish06/poppy-go/session] — Poppy-Session and poppy_dlg verification, session continuity, and HTTP middleware (§5)
//   - [github.com/smallfish06/poppy-go/dpop] — RFC 9449 DPoP proof verification and signing (§4.4–§4.5)
//   - [github.com/smallfish06/poppy-go/webjoin] — 3-step Browser Session Join with __Host- cookies (§6)
//   - [github.com/smallfish06/poppy-go/conversations] — Company Agent Conversations with long-polling and SSE (§8)
//   - [github.com/smallfish06/poppy-go/tasks] — Excluded tasks, alternatives, skills index, and feedback (§9)
//   - [github.com/smallfish06/poppy-go/operations] — Operations v3 approval extension across APIs, MCP, Conversations, and Websites
//   - [github.com/smallfish06/poppy-go/agent] — Personal Agent discovery client and request/assertion signer (§3–§5)
package poppy
