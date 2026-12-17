package identity_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
)

func TestIsPublicIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "fe80::1",
		// IANA special-purpose IPv4 ranges.
		"0.1.2.3",         // 0.0.0.0/8 "this network"
		"192.0.0.1",       // IETF protocol assignments
		"192.0.2.1",       // TEST-NET-1
		"192.88.99.1",     // 6to4 relay anycast
		"198.18.0.1",      // benchmarking
		"198.51.100.1",    // TEST-NET-2
		"203.0.113.1",     // TEST-NET-3
		"240.0.0.1",       // reserved
		"255.255.255.255", // limited broadcast
		"224.0.0.1",       // multicast
		// IPv4-mapped / IPv4-embedding IPv6 forms of internal destinations.
		"::ffff:10.0.0.1", // IPv4-mapped
		"::ffff:169.254.169.254",
		"::10.0.0.1",              // IPv4-compatible (deprecated)
		"64:ff9b::a9fe:a9fe",      // NAT64 -> 169.254.169.254
		"64:ff9b::a00:1",          // NAT64 -> 10.0.0.1
		"64:ff9b::7f00:1",         // NAT64 -> 127.0.0.1
		"64:ff9b::1:808:808",      // outside the NAT64 /96
		"64:ff9b:1::a00:1",        // local-use NAT64
		"2002:a00:1::1",           // 6to4 -> 10.0.0.1
		"2001:0:4136:e378::1",     // Teredo
		"2001:db8::1",             // documentation
		"3fff::1",                 // documentation (RFC 9637)
		"100::1",                  // discard-only
		"5f00::1",                 // SRv6 SIDs
		"fc00::1", "fd12:3456::1", // ULA
		"ff02::1",      // multicast
		"fe80::1%eth0", // zoned
		"2606:4700:4700::1111%eth0",
		"::ffff:8.8.8.8%eth0",
		"64:ff9b::808:808%eth0",
	}
	for _, s := range blocked {
		if identity.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicIP(%s) = true, want false", s)
		}
	}
	allowed := []string{
		"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8",
		"64:ff9b::808:808", // NAT64 -> 8.8.8.8 (DNS64 on IPv6-only networks)
		// Just outside each special-purpose range.
		"1.0.0.1", "100.128.0.1", "192.0.1.1", "192.0.3.1", "192.88.100.1", "198.17.255.254",
		"198.20.0.1", "198.51.101.1", "203.0.114.1", "223.255.255.254",
		"2001:200::1", "2001:db9::1", "2003::1", "3fff:1000::1",
	}
	for _, s := range allowed {
		if !identity.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("IsPublicIP(%s) = false, want true", s)
		}
	}
	if identity.IsPublicIP(netip.Addr{}) {
		t.Error("IsPublicIP(zero Addr) = true, want false")
	}
}

func TestSafeTransportIgnoresProxyEnvironment(t *testing.T) {
	// With a proxy, DialContext would vet the proxy's address instead of the
	// agent-supplied destination, so the safe transport must never use one.
	t.Setenv("HTTPS_PROXY", "http://203.0.113.10:3128")
	t.Setenv("HTTP_PROXY", "http://203.0.113.10:3128")
	for _, allowPrivate := range []bool{false, true} {
		if tr := identity.NewSafeTransport(allowPrivate); tr.Proxy != nil {
			t.Errorf("NewSafeTransport(%v).Proxy is set; want nil", allowPrivate)
		}
	}
}

func TestSafeTransportRefusesNonPublicDial(t *testing.T) {
	tr := identity.NewSafeTransport(false)
	for _, addr := range []string{"127.0.0.1:443", "[64:ff9b::a9fe:a9fe]:443", "[::ffff:10.0.0.1]:443", "[fe80::1%eth0]:443"} {
		conn, err := tr.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			t.Errorf("DialContext(%s) succeeded; want refusal", addr)
			continue
		}
		if !strings.Contains(err.Error(), "non-public IP") {
			t.Errorf("DialContext(%s) error = %v; want the non-public IP refusal", addr, err)
		}
	}

	// A host name is refused when it resolves to a non-public address.
	if ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip", "localhost"); err != nil || len(ips) == 0 {
		t.Log("localhost does not resolve here; skipping the host name case")
		return
	}
	conn, err := tr.DialContext(t.Context(), "tcp", "localhost:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialContext(localhost:443) succeeded; want refusal")
	}
	if !strings.Contains(err.Error(), "resolved to non-public IP") {
		t.Errorf("DialContext(localhost:443) error = %v; want the non-public IP refusal", err)
	}
}

func TestAssertionVerifierES256AndPS384AndNegativeCases(t *testing.T) {
	now := time.Unix(1790900000, 0)

	// Start TLS server hosting Personal Agent CIMD and JWKS.
	var ag *agent.Agent
	mux := http.NewServeMux()
	mux.HandleFunc("/agent.json", func(w http.ResponseWriter, r *http.Request) { ag.MetadataHandler().ServeHTTP(w, r) })
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) { ag.JWKSHandler().ServeHTTP(w, r) })
	mux.HandleFunc("/redirect-agent.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/agent.json", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		key  any
	}{
		{"ES256", nil},
		{"PS384", rsaKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := agent.Config{
				ClientID:     srv.URL + "/agent.json",
				ClientName:   "Test Personal Agent",
				JWKSURI:      srv.URL + "/jwks.json",
				RedirectURIs: []string{srv.URL + "/callback", "http://127.0.0.1:8080/cb"},
				Now:          func() time.Time { return now },
			}
			if k, ok := tc.key.(*rsa.PrivateKey); ok {
				cfg.RootKey = k
			}
			var err error
			ag, err = agent.New(cfg)
			if err != nil {
				t.Fatal(err)
			}

			fetcher := identity.NewHTTPFetcher(
				identity.WithHTTPClient(srv.Client()),
				identity.WithCacheTTL(0),
			)
			replay := identity.NewMemoryReplayStore()
			replay.Now = func() time.Time { return now }
			v := &identity.AssertionVerifier{
				Issuer:  "https://auth.company.example",
				Fetcher: fetcher,
				Replay:  replay,
				Now:     func() time.Time { return now },
			}

			assertion, err := ag.SignClientAssertion("https://auth.company.example", 3*time.Minute)
			if err != nil {
				t.Fatal(err)
			}

			// Valid form request passes.
			form := url.Values{
				"client_id":             {cfg.ClientID},
				"client_assertion_type": {poppy.ClientAssertionTypeJWTBearer},
				"client_assertion":      {assertion},
			}
			verified, perr := v.VerifyFormRequest(t.Context(), form)
			if perr != nil {
				t.Fatalf("VerifyFormRequest failed: %v", perr)
			}
			if verified.ClientID != cfg.ClientID || verified.Audience != "https://auth.company.example" {
				t.Fatalf("unexpected verified assertion: %+v", verified)
			}

			// Replay of identical jti must be rejected.
			if _, err := v.Verify(t.Context(), assertion); err == nil {
				t.Fatal("expected invalid_client on replay, got nil")
			} else if pe, ok := errors.AsType[*poppy.Error](err); !ok || pe.Code != poppy.CodeInvalidClient {
				t.Fatalf("expected invalid_client on replay, got %v", err)
			}

			// Redirecting client_id must be rejected by fetcher (§4.1).
			if _, err := fetcher.FetchMetadata(t.Context(), srv.URL+"/redirect-agent.json"); err == nil {
				t.Fatal("expected redirecting client_id to be rejected")
			}

			// Wrong aud (token endpoint URL instead of issuer) must be rejected (§10.4).
			badAud, err := ag.SignClientAssertion("https://auth.company.example/oauth/token", 2*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if _, perr := v.Verify(t.Context(), badAud); perr == nil {
				t.Fatal("expected token endpoint aud to be rejected")
			}
		})
	}

	// Adversarial raw assertions: array aud, >5m lifetime, wrong key, disallowed typ.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ag, _ = agent.New(agent.Config{
		ClientID:     srv.URL + "/agent.json",
		ClientName:   "Test Agent",
		JWKSURI:      srv.URL + "/jwks.json",
		RedirectURIs: []string{srv.URL + "/cb"},
		RootKey:      ecKey,
		Now:          func() time.Time { return now },
	})
	v := &identity.AssertionVerifier{
		Issuer:  "https://auth.company.example",
		Fetcher: identity.NewHTTPFetcher(identity.WithHTTPClient(srv.Client()), identity.WithCacheTTL(0)),
		Now:     func() time.Time { return now },
	}

	// aud as array
	arrTok, _ := jws.Sign(
		map[string]any{"alg": "ES256", "typ": "JWT", "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "sub": ag.ClientMetadata().ClientID, "aud": []string{"https://auth.company.example"}, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": "jti-1234567890123456789012"},
		ecKey,
	)
	if _, perr := v.Verify(t.Context(), arrTok); perr == nil {
		t.Fatal("expected array aud to be rejected")
	}

	// lifetime > 5 minutes
	longTok, _ := jws.Sign(
		map[string]any{"alg": "ES256", "typ": "JWT", "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "sub": ag.ClientMetadata().ClientID, "aud": "https://auth.company.example", "iat": now.Unix(), "exp": now.Add(6 * time.Minute).Unix(), "jti": "jti-1234567890123456789013"},
		ecKey,
	)
	if _, perr := v.Verify(t.Context(), longTok); perr == nil {
		t.Fatal("expected >5m client assertion to be rejected")
	}

	// poppy-session+jwt cross-type confusion must be rejected
	wrongTyp, _ := jws.Sign(
		map[string]any{"alg": "ES256", "typ": poppy.TypSessionJWT, "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "sub": ag.ClientMetadata().ClientID, "aud": "https://auth.company.example", "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": "jti-1234567890123456789014"},
		ecKey,
	)
	if _, err := v.Verify(t.Context(), wrongTyp); err == nil {
		t.Fatal("expected poppy-session+jwt typ to be rejected as client assertion")
	}
}

func TestDefaultFetcherIsShared(t *testing.T) {
	f1 := identity.DefaultFetcher()
	f2 := identity.DefaultFetcher()
	if f1 == nil || f1 != f2 {
		t.Fatalf("DefaultFetcher() did not return a shared non-nil singleton: %p vs %p", f1, f2)
	}
}

func TestAssertionVerifierUntypedNilErrorAndDefaultReplay(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, err := agent.New(agent.Config{
		ClientID:     "https://agent.example/agent.json",
		ClientName:   "Replay Agent",
		JWKSURI:      "https://agent.example/jwks.json",
		RedirectURIs: []string{"https://agent.example/cb"},
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	meta := ag.ClientMetadata()
	pub, err := ag.JWKS().Keys[0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	fetcher := identity.NewStaticFetcher()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})

	assertion, err := ag.SignClientAssertion("https://auth.company.example", 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Replay is nil -> replay protection must be ON by default, and Verify returns untyped nil error on success.
	v := &identity.AssertionVerifier{
		Issuer:  "https://auth.company.example",
		Fetcher: fetcher,
		Now:     func() time.Time { return now },
	}
	var verifyErr error
	if _, verifyErr = v.Verify(t.Context(), assertion); verifyErr != nil {
		t.Fatalf("first Verify returned unexpected error: %v", verifyErr)
	}
	if _, err := v.Verify(t.Context(), assertion); err == nil {
		t.Fatal("expected default-on replay protection to reject replayed assertion")
	}

	// NoopReplayStore explicitly opts out.
	vNoop := &identity.AssertionVerifier{
		Issuer:  "https://auth.company.example",
		Fetcher: fetcher,
		Replay:  identity.NoopReplayStore,
		Now:     func() time.Time { return now },
	}
	for i := range 2 {
		if _, err := vNoop.Verify(t.Context(), assertion); err != nil {
			t.Fatalf("NoopReplayStore attempt %d failed: %v", i+1, err)
		}
	}
}

func TestMemoryReplayStoreTTLPruning(t *testing.T) {
	cur := time.Unix(1790900000, 0)
	st := identity.NewMemoryReplayStore()
	st.Now = func() time.Time { return cur }

	if replayed, err := st.CheckAndRemember(t.Context(), "ns", "jti-1", 30*time.Second); err != nil || replayed {
		t.Fatalf("first CheckAndRemember = (%v, %v), want (false, nil)", replayed, err)
	}
	if removed := st.Prune(); removed != 0 {
		t.Fatalf("Prune before expiry removed %d, want 0", removed)
	}
	cur = cur.Add(time.Minute)
	if removed := st.Prune(); removed != 1 {
		t.Fatalf("Prune after expiry removed %d, want 1", removed)
	}
	// After expiry, same JTI is accepted again.
	if replayed, err := st.CheckAndRemember(t.Context(), "ns", "jti-1", 30*time.Second); err != nil || replayed {
		t.Fatalf("post-expiry CheckAndRemember = (%v, %v), want (false, nil)", replayed, err)
	}
}
