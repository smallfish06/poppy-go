package agent_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
	"github.com/smallfish06/poppy-go/session"
)

const (
	testClientID = "https://agent.example/agent.json"
	testJWKSURI  = "https://agent.example/jwks.json"
)

// clock is a settable time source for agent.Config.Now.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func testConfig(rootKey crypto.Signer, now func() time.Time) agent.Config {
	return agent.Config{
		ClientID:   testClientID,
		ClientName: "Test Agent",
		JWKSURI:    testJWKSURI,
		RootKey:    rootKey,
		Now:        now,
	}
}

func newTestAgent(t *testing.T, cfg agent.Config) *agent.Agent {
	t.Helper()
	ag, err := agent.New(cfg)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	return ag
}

// parseToken parses a compact JWS and decodes its payload into claims.
func parseToken(t *testing.T, raw string, claims any) *jws.Token {
	t.Helper()
	tok, err := jws.ParseCompact(raw)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := json.Unmarshal(tok.RawPayload, claims); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return tok
}

func rootPublicKey(t *testing.T, ag *agent.Agent) crypto.PublicKey {
	t.Helper()
	keys := ag.JWKS().Keys
	if len(keys) != 1 {
		t.Fatalf("JWKS has %d keys, want 1", len(keys))
	}
	pub, err := keys[0].PublicKey()
	if err != nil {
		t.Fatalf("root JWK: %v", err)
	}
	return pub
}

func TestNew(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	smallRSAKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		cfg     func(agent.Config) agent.Config
		wantKty string
		wantAlg string
		wantKid string // empty: the RFC 7638 thumbprint
		wantErr string
	}{
		{name: "generated P-256 root key", cfg: func(c agent.Config) agent.Config { c.RootKey = nil; return c },
			wantKty: "EC", wantAlg: jws.AlgES256},
		{name: "P-256 root key", wantKty: "EC", wantAlg: jws.AlgES256},
		{name: "RSA root key", cfg: func(c agent.Config) agent.Config { c.RootKey = rsaKey; return c },
			wantKty: "RSA", wantAlg: jws.AlgPS384},
		{name: "explicit kid", cfg: func(c agent.Config) agent.Config { c.RootKid = "root-1"; return c },
			wantKty: "EC", wantAlg: jws.AlgES256, wantKid: "root-1"},
		{name: "Ed25519 root key", cfg: func(c agent.Config) agent.Config { c.RootKey = edKey; return c },
			wantErr: "unsupported root key type"},
		{name: "1024-bit RSA root key", cfg: func(c agent.Config) agent.Config { c.RootKey = smallRSAKey; return c },
			wantErr: "outside allowed range"},
		{name: "client_id must be https", cfg: func(c agent.Config) agent.Config { c.ClientID = "http://agent.example/agent.json"; return c },
			wantErr: "invalid agent config"},
		{name: "jwks_uri on another host", cfg: func(c agent.Config) agent.Config { c.JWKSURI = "https://other.example/jwks.json"; return c },
			wantErr: "invalid agent config"},
		{name: "client_name required", cfg: func(c agent.Config) agent.Config { c.ClientName = " "; return c },
			wantErr: "invalid agent config"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(ecKey, nil)
			if tc.cfg != nil {
				cfg = tc.cfg(cfg)
			}
			ag, err := agent.New(cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("New error = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			keys := ag.JWKS().Keys
			if len(keys) != 1 {
				t.Fatalf("JWKS has %d keys, want 1", len(keys))
			}
			k := keys[0]
			if k.Kty != tc.wantKty || k.Alg != tc.wantAlg || k.Use != "sig" || k.HasPrivateMaterial() {
				t.Fatalf("root JWK = %+v, want kty %s alg %s use sig and no private fields", k, tc.wantKty, tc.wantAlg)
			}
			wantKid := tc.wantKid
			if wantKid == "" {
				if wantKid, err = jws.Thumbprint(&k); err != nil {
					t.Fatal(err)
				}
			}
			if ag.RootKid() != wantKid || k.Kid != wantKid {
				t.Fatalf("RootKid() = %q, JWK kid = %q, want %q", ag.RootKid(), k.Kid, wantKid)
			}
			meta := ag.ClientMetadata()
			if meta.ClientID != testClientID || meta.JWKSURI != testJWKSURI ||
				meta.TokenEndpointAuthMethod != "private_key_jwt" || meta.RedirectURIs == nil {
				t.Fatalf("ClientMetadata() = %+v", meta)
			}
		})
	}
}

func TestMetadataAndJWKSHandlers(t *testing.T) {
	ag := newTestAgent(t, testConfig(nil, nil))

	rec := httptest.NewRecorder()
	ag.MetadataHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, testClientID, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("metadata response = %d %v", rec.Code, rec.Header())
	}
	// redirect_uris is required by client-metadata.schema.json, so a nil
	// Config.RedirectURIs must still be published as [].
	if !strings.Contains(rec.Body.String(), `"redirect_uris":[]`) {
		t.Errorf("metadata body %s lacks \"redirect_uris\":[]", rec.Body)
	}
	var meta identity.ClientMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if err := meta.Validate(testClientID); err != nil {
		t.Fatalf("served metadata does not validate: %v", err)
	}

	rec = httptest.NewRecorder()
	ag.JWKSHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, testJWKSURI, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("JWKS response = %d %v", rec.Code, rec.Header())
	}
	var set identity.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0].Kid != ag.RootKid() || set.Keys[0].HasPrivateMaterial() {
		t.Fatalf("served JWKS = %+v", set)
	}
	if _, err := set.Keys[0].PublicKey(); err != nil {
		t.Fatalf("served JWK: %v", err)
	}
}

type delegationClaims struct {
	Iss string `json:"iss"`
	Cnf struct {
		JWK identity.JWK `json:"jwk"`
	} `json:"cnf"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	JTI string `json:"jti"`
}

func TestNewDelegatedKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		name    string
		ttl     time.Duration
		wantTTL time.Duration
		wantErr bool
	}{
		{"default ttl", 0, agent.DefaultDelegationTTL, false},
		{"negative ttl uses the default", -time.Minute, agent.DefaultDelegationTTL, false},
		{"24 hours", 24 * time.Hour, 24 * time.Hour, false},
		{"over 24 hours", 24*time.Hour + time.Second, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ag := newTestAgent(t, testConfig(nil, func() time.Time { return now }))
			dk, err := ag.NewDelegatedKey(tc.ttl)
			if tc.wantErr {
				if err == nil {
					t.Fatal("NewDelegatedKey accepted a ttl over 24 hours")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !dk.ExpiresAt.Equal(now.Add(tc.wantTTL)) {
				t.Fatalf("ExpiresAt = %v, want %v", dk.ExpiresAt, now.Add(tc.wantTTL))
			}

			var claims delegationClaims
			tok := parseToken(t, dk.Delegation, &claims)
			if tok.Header.Typ != poppy.TypDelegationJWT || tok.Header.Alg != jws.AlgES256 || tok.Header.Kid != ag.RootKid() {
				t.Fatalf("delegation header = %+v", tok.Header)
			}
			if err := jws.VerifySignature(tok, rootPublicKey(t, ag), jws.AlgES256); err != nil {
				t.Fatalf("delegation signature: %v", err)
			}
			if claims.Iss != testClientID || claims.Iat != now.Unix() || claims.Exp != now.Add(tc.wantTTL).Unix() || len(claims.JTI) < 22 {
				t.Fatalf("delegation claims = %+v", claims)
			}
			// cnf.jwk is the minimal public key, and dk.Thumbprint is its RFC 7638 thumbprint.
			cnf := claims.Cnf.JWK
			pj := dk.PublicJWK
			if cnf.Kid != "" || cnf.Use != "" || cnf.Alg != "" || len(cnf.KeyOps) != 0 || cnf.HasPrivateMaterial() ||
				cnf.Kty != "EC" || cnf.Crv != "P-256" || cnf.Kty != pj.Kty || cnf.Crv != pj.Crv || cnf.X != pj.X || cnf.Y != pj.Y {
				t.Fatalf("cnf.jwk = %+v, want the minimal public JWK %+v", cnf, dk.PublicJWK)
			}
			if tp, err := jws.Thumbprint(&cnf); err != nil || tp != dk.Thumbprint {
				t.Fatalf("cnf.jwk thumbprint = %q (%v), want %q", tp, err, dk.Thumbprint)
			}
			cnfPub, err := cnf.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			if !dk.PrivateKey.PublicKey.Equal(cnfPub) {
				t.Fatal("cnf.jwk is not the delegated private key's public key")
			}
		})
	}
}

func TestSignClientAssertion(t *testing.T) {
	const issuer = "https://company.example"
	ag := newTestAgent(t, testConfig(nil, nil))
	fetcher := identity.NewStaticFetcher()
	meta := ag.ClientMetadata()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): rootPublicKey(t, ag)})
	verifier := &identity.AssertionVerifier{Issuer: issuer, Fetcher: fetcher}

	for _, tc := range []struct {
		name    string
		issuer  string
		ttl     time.Duration
		wantTTL time.Duration
		wantErr string
	}{
		{name: "default ttl", issuer: issuer, wantTTL: agent.DefaultAssertionTTL},
		{name: "5 minutes", issuer: issuer, ttl: 5 * time.Minute, wantTTL: 5 * time.Minute},
		{name: "over 5 minutes", issuer: issuer, ttl: 5*time.Minute + time.Second, wantErr: "exceeds 5 minute maximum"},
		{name: "empty issuer", issuer: " ", wantErr: "companyIssuer is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := ag.SignClientAssertion(tc.issuer, tc.ttl)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("SignClientAssertion error = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			va, err := verifier.Verify(t.Context(), raw)
			if err != nil {
				t.Fatalf("AssertionVerifier.Verify: %v", err)
			}
			if va.ClientID != testClientID || va.Subject != testClientID || va.Audience != issuer ||
				va.Kid != ag.RootKid() || va.Expiry.Sub(va.IssuedAt) != tc.wantTTL {
				t.Fatalf("verified assertion = %+v", va)
			}
			if tok, _ := jws.ParseCompact(raw); tok.Header.Typ != "client-authentication+jwt" {
				t.Fatalf("assertion typ = %q", tok.Header.Typ)
			}
		})
	}
}

type sessionClaims struct {
	Iss     string `json:"iss"`
	Aud     string `json:"aud"`
	SID     string `json:"sid"`
	Sub     string `json:"sub"`
	AgentID string `json:"agent_id"`
	HTM     string `json:"htm"`
	HTU     string `json:"htu"`
	Iat     int64  `json:"iat"`
	JTI     string `json:"jti"`
	Ath     string `json:"ath"`
}

// verifySessionJWT checks the Poppy-Session JWT signature against the delegated key
// in its poppy_dlg and returns its claims and delegated key thumbprint.
func verifySessionJWT(t *testing.T, raw string) (sessionClaims, string) {
	t.Helper()
	var claims sessionClaims
	tok := parseToken(t, raw, &claims)
	if tok.Header.Typ != poppy.TypSessionJWT || tok.Header.Alg != jws.AlgES256 || tok.Header.PoppyDlg == "" {
		t.Fatalf("session JWT header = %+v", tok.Header)
	}
	var dlg delegationClaims
	parseToken(t, tok.Header.PoppyDlg, &dlg)
	pub, err := dlg.Cnf.JWK.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := jws.VerifySignature(tok, pub, jws.AlgES256); err != nil {
		t.Fatalf("session JWT signature: %v", err)
	}
	if tp, _ := jws.Thumbprint(&dlg.Cnf.JWK); tp != tok.Header.Kid {
		t.Fatalf("session JWT kid %q is not the delegated key thumbprint %q", tok.Header.Kid, tp)
	}
	return claims, tok.Header.Kid
}

func TestSessionSignRequest(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ag := newTestAgent(t, testConfig(nil, func() time.Time { return now }))

	if _, err := ag.NewSession(" ", "usr_1"); err == nil {
		t.Error("NewSession accepted an empty audience")
	}
	if _, err := ag.NewSession("https://company.example", ""); err == nil {
		t.Error("NewSession accepted an empty userID")
	}

	const sid = "sid_0123456789abcdefghijk"
	sess, err := ag.NewSession("https://company.example", "usr_1",
		agent.WithSessionID(sid),
		agent.WithAgentID("agt_1"),
		agent.WithProtocolVersion("1.1"),
		agent.WithExtensions(poppy.ExtensionDeclaration{Name: "operations", Version: "1"}),
		nil, // ignored
	)
	if err != nil {
		t.Fatal(err)
	}
	if sess.SessionID() != sid {
		t.Fatalf("SessionID() = %q, want %q", sess.SessionID(), sid)
	}

	for _, tc := range []struct {
		name    string
		method  string
		url     string
		authz   string
		wantHTU string
		wantAth string
		wantHTM string
	}{
		{name: "bearer token is bound with ath", method: http.MethodPost, url: "https://api.company.example/v1/items?q=1#frag",
			authz: "Bearer tok-123", wantHTM: "POST", wantHTU: "https://api.company.example/v1/items", wantAth: poppy.AccessTokenHash("tok-123")},
		{name: "DPoP token is bound with ath", method: http.MethodGet, url: "https://api.company.example/v1/items",
			authz: "DPoP tok-456", wantHTM: "GET", wantHTU: "https://api.company.example/v1/items", wantAth: poppy.AccessTokenHash("tok-456")},
		{name: "no access token, no ath", method: http.MethodPatch, url: "https://api.company.example/v1/items/1",
			wantHTM: "PATCH", wantHTU: "https://api.company.example/v1/items/1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.authz != "" {
				req.Header.Set(poppy.HeaderAuthorization, tc.authz)
			}
			if err := sess.SignRequest(req); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}
			if req.Header.Get(poppy.HeaderVersion) != "1.1" || req.Header.Get(poppy.HeaderExtensions) == "" {
				t.Fatalf("request headers = %v", req.Header)
			}
			claims, _ := verifySessionJWT(t, req.Header.Get(poppy.HeaderSession))
			want := sessionClaims{
				Iss: testClientID, Aud: "https://company.example", SID: sid, Sub: "usr_1", AgentID: "agt_1",
				HTM: tc.wantHTM, HTU: tc.wantHTU, Iat: now.Unix(), JTI: claims.JTI, Ath: tc.wantAth,
			}
			if claims != want || len(claims.JTI) < 22 {
				t.Fatalf("session claims = %+v, want %+v", claims, want)
			}
		})
	}

	if err := sess.SignRequest(nil); err == nil {
		t.Error("SignRequest(nil) succeeded")
	}
	if _, err := sess.SignSessionJWT(http.MethodGet, "ftp://api.company.example/", ""); err == nil {
		t.Error("SignSessionJWT accepted an ftp target")
	}

	// Without options: a random sid of at least 128 bits and no agent_id or Poppy-Extensions.
	plain, err := ag.NewSession("https://company.example", "usr_2")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
	if err := plain.SignRequest(req); err != nil {
		t.Fatal(err)
	}
	claims, _ := verifySessionJWT(t, req.Header.Get(poppy.HeaderSession))
	if len(plain.SessionID()) < 22 || claims.SID != plain.SessionID() || claims.AgentID != "" ||
		req.Header.Get(poppy.HeaderVersion) != poppy.ProtocolVersion || req.Header.Get(poppy.HeaderExtensions) != "" {
		t.Fatalf("default session: sid %q, claims %+v, headers %v", plain.SessionID(), claims, req.Header)
	}
}

// newSessionVerifier returns a session.Verifier for "https://company.example" that
// knows ag's root key, as a Company that resolved ag's client_id would.
func newSessionVerifier(t *testing.T, ag *agent.Agent, now time.Time) *session.Verifier {
	t.Helper()
	fetcher := identity.NewStaticFetcher()
	meta := ag.ClientMetadata()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): rootPublicKey(t, ag)})
	return &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}
}

// The JWTs SignRequest makes for the standard methods are accepted by the SDK's
// own session.Verifier for that request.
func TestSessionSignRequestVerifies(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ag := newTestAgent(t, testConfig(nil, func() time.Time { return now }))
	v := newSessionVerifier(t, ag, now)
	sess, err := ag.NewSession("https://company.example", "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		req := httptest.NewRequest(m, "https://api.company.example/v1/items/1", nil)
		if err := sess.SignRequest(req); err != nil {
			t.Fatalf("SignRequest(%s): %v", m, err)
		}
		res, err := v.VerifyRequest(req)
		if err != nil {
			t.Fatalf("session.Verifier rejected a %s request signed for it: %v", m, err)
		}
		if res.UserID != "usr_1" || res.SessionID != sess.SessionID() {
			t.Fatalf("%s: verified result = %+v", m, res)
		}
	}
}

// A Session JWT's htm is the request method upper-cased, and session-jwt.schema.json
// allows only upper-case ASCII letters (^[A-Z]+$), as session.Verifier does. A method
// of ASCII letters in any case is signed and verifies; any other method is refused
// when signing instead of producing a JWT that every Company rejects.
func TestSessionSignMethod(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ag := newTestAgent(t, testConfig(nil, func() time.Time { return now }))
	v := newSessionVerifier(t, ag, now)
	sess, err := ag.NewSession("https://company.example", "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://api.company.example/v1/items/1"

	for _, m := range []string{"patch", "Get", "PROPFIND"} {
		req := httptest.NewRequest(m, target, nil)
		if err := sess.SignRequest(req); err != nil {
			t.Fatalf("SignRequest(%q): %v", m, err)
		}
		claims, _ := verifySessionJWT(t, req.Header.Get(poppy.HeaderSession))
		if want := strings.ToUpper(m); claims.HTM != want {
			t.Fatalf("SignRequest(%q): htm = %q, want %q", m, claims.HTM, want)
		}
		if _, err := v.VerifyRequest(req); err != nil {
			t.Fatalf("session.Verifier rejected a %q request signed for it: %v", m, err)
		}
	}

	for _, m := range []string{
		"", " ", "GE T", "GET ", "GET\r\n", "GET\x00", "(GET)", "GET1",
		"M-SEARCH", "VERSION-CONTROL", // RFC 9110 tokens, but not htm
		"G\u00c9T",  // a non-ASCII letter
		"po\u017ft", // upper-cases to "POST" (U+017F LATIN SMALL LETTER LONG S)
	} {
		if _, err := sess.SignSessionJWT(m, target, ""); err == nil {
			t.Errorf("SignSessionJWT(%q) signed a JWT, want an error", m)
		}
	}

	// SignRequest returns that error and sets no header.
	req := httptest.NewRequest("M-SEARCH", target, nil)
	if err := sess.SignRequest(req); err == nil {
		t.Error(`SignRequest("M-SEARCH") succeeded, want an error`)
	}
	if len(req.Header) != 0 {
		t.Errorf(`SignRequest("M-SEARCH") set headers %v`, req.Header)
	}
}

// SignRequest takes a hand-built *http.Request as net/http does: an empty Method
// means GET (a Session JWT with an empty htm is refused by every Company), and a
// nil Header is allowed.
func TestSessionSignRequestZeroValueFields(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ag := newTestAgent(t, testConfig(nil, func() time.Time { return now }))
	v := newSessionVerifier(t, ag, now)
	sess, err := ag.NewSession("https://company.example", "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://api.company.example/v1/items"
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"empty Method is GET", &http.Request{URL: u, Header: make(http.Header)}},
		{"nil Header", &http.Request{Method: http.MethodGet, URL: u}},
		{"empty Method and nil Header", &http.Request{URL: u}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := sess.SignRequest(tc.req); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}
			claims, _ := verifySessionJWT(t, tc.req.Header.Get(poppy.HeaderSession))
			if claims.HTM != http.MethodGet {
				t.Fatalf("htm = %q, want %q", claims.HTM, http.MethodGet)
			}
			// The Company sees the GET request the client sends.
			received := httptest.NewRequest(http.MethodGet, target, nil)
			received.Header = tc.req.Header.Clone()
			if _, err := v.VerifyRequest(received); err != nil {
				t.Fatalf("session.Verifier rejected the request: %v", err)
			}
		})
	}
}

func TestSessionRotatesDelegatedKey(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	clk := &clock{now: start}
	ag := newTestAgent(t, testConfig(nil, clk.Now))
	sess, err := ag.NewSession("https://company.example", "usr_1", agent.WithDelegationTTL(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	kidAt := func(at time.Time) string {
		t.Helper()
		clk.Set(at)
		raw, err := sess.SignSessionJWT(http.MethodGet, "https://api.company.example/", "")
		if err != nil {
			t.Fatal(err)
		}
		_, kid := verifySessionJWT(t, raw)
		return kid
	}

	first := kidAt(start)
	// The delegated key is replaced once it is within a minute of expiring.
	if got := kidAt(start.Add(9*time.Minute - time.Second)); got != first {
		t.Fatalf("delegated key rotated %v before expiry, want it kept until 1m before", time.Minute+time.Second)
	}
	second := kidAt(start.Add(9 * time.Minute))
	if second == first {
		t.Fatal("delegated key not rotated 1m before expiry")
	}
	if got := kidAt(start.Add(9 * time.Minute)); got != second {
		t.Fatal("fresh delegated key rotated again")
	}

	if err := sess.RotateDelegatedKey(); err != nil {
		t.Fatal(err)
	}
	if third := kidAt(start.Add(9 * time.Minute)); third == second || third == first {
		t.Fatal("RotateDelegatedKey did not replace the delegated key")
	}
}

// TestSessionConcurrentSigning signs and rotates from several goroutines; run with -race.
func TestSessionConcurrentSigning(t *testing.T) {
	ag := newTestAgent(t, testConfig(nil, nil))
	sess, err := ag.NewSession("https://company.example", "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 8 {
		wg.Go(func() {
			if i%4 == 0 {
				errs <- sess.RotateDelegatedKey()
				return
			}
			req := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
			errs <- sess.SignRequest(req)
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
