package session_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
	"github.com/smallfish06/poppy-go/session"
)

func setupStaticAgent(t *testing.T, rootKey any, now time.Time) (*agent.Agent, *identity.StaticFetcher) {
	t.Helper()
	cfg := agent.Config{
		ClientID:     "https://agent.example/agent.json",
		ClientName:   "Personal Agent",
		JWKSURI:      "https://agent.example/jwks.json",
		RedirectURIs: []string{"https://agent.example/cb"},
		Now:          func() time.Time { return now },
	}
	switch k := rootKey.(type) {
	case *ecdsa.PrivateKey:
		cfg.RootKey = k
	case *rsa.PrivateKey:
		cfg.RootKey = k
	}
	ag, err := agent.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	meta := ag.ClientMetadata()
	jwks := ag.JWKS()
	pub, err := jwks.Keys[0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	fetcher := identity.NewStaticFetcher()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})
	return ag, fetcher
}

func TestSessionLifecycleES256AndPS384(t *testing.T) {
	now := time.Unix(1790900000, 0)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		rootKey any
		wantAlg string
	}{
		{"ES256-root", nil, "ES256"},
		{"PS384-root", rsaKey, "PS384"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ag, fetcher := setupStaticAgent(t, tc.rootKey, now)
			store := session.NewMemoryStore()
			store.Now = func() time.Time { return now }
			replay := identity.NewMemoryReplayStore()
			replay.Now = func() time.Time { return now }

			v := &session.Verifier{
				Audience:          "https://company.example",
				SupportedVersions: []string{"1.0"},
				PublicBaseURL:     "https://api.company.example",
				Fetcher:           fetcher,
				Store:             store,
				Replay:            replay,
				Now:               func() time.Time { return now },
			}

			sess, err := ag.NewSession(
				"https://company.example",
				"usr_pairwise_1",
				agent.WithAgentID("agt_1"),
				agent.WithExtensions(poppy.ExtensionDeclaration{Name: "operations", Version: "1"}),
			)
			if err != nil {
				t.Fatal(err)
			}

			// 1. Start signed-out session.
			req1 := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items?limit=10", nil)
			if err := sess.SignRequest(req1); err != nil {
				t.Fatal(err)
			}
			res1, perr := v.VerifyRequest(req1)
			if perr != nil {
				t.Fatalf("start session failed: %v", perr)
			}
			if !res1.NewSession || res1.UserID != "usr_pairwise_1" || res1.AgentID != "agt_1" || res1.DelegationAlg != tc.wantAlg {
				t.Fatalf("unexpected res1: %+v", res1)
			}
			if len(res1.Extensions) != 1 || res1.Extensions[0].Name != "operations" {
				t.Fatalf("unexpected extensions: %+v", res1.Extensions)
			}

			// 2. Continue same session with fresh JWT.
			req2 := httptest.NewRequest(http.MethodPost, "https://api.company.example/v1/items", nil)
			if err := sess.SignRequest(req2); err != nil {
				t.Fatal(err)
			}
			res2, perr := v.VerifyRequest(req2)
			if perr != nil {
				t.Fatalf("continue session failed: %v", perr)
			}
			if res2.NewSession || res2.SessionID != res1.SessionID {
				t.Fatalf("expected continued session, got %+v", res2)
			}

			// 3. Rotate delegated key on same session + attach Bearer access token (ath bound).
			if err := sess.RotateDelegatedKey(); err != nil {
				t.Fatal(err)
			}
			req3 := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
			req3.Header.Set(poppy.HeaderAuthorization, "Bearer access_tok_xyz")
			if err := sess.SignRequest(req3); err != nil {
				t.Fatal(err)
			}
			res3, perr := v.VerifyRequest(req3)
			if perr != nil {
				t.Fatalf("rotated key + Bearer token failed: %v", perr)
			}
			if res3.DelegatedKeyKid == res1.DelegatedKeyKid {
				t.Fatal("expected rotated delegated key kid")
			}
			if res3.AccessToken != "access_tok_xyz" || res3.AuthScheme != "Bearer" {
				t.Fatalf("unexpected access token extraction: %+v", res3)
			}

			// 4. Replay of exact req3 Session JWT must fail.
			if _, err := v.VerifyRequest(req3); err == nil {
				t.Fatal("expected invalid_session on replay, got nil")
			} else if pe, ok := errors.AsType[*poppy.Error](err); !ok || pe.Code != poppy.CodeInvalidSession {
				t.Fatalf("expected invalid_session on replay, got %v", err)
			}

			// 5. Ending session causes subsequent request to fail with session_ended.
			if err := store.End(t.Context(), res1.ClientID, res1.SessionID); err != nil {
				t.Fatal(err)
			}
			req4 := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
			if err := sess.SignRequest(req4); err != nil {
				t.Fatal(err)
			}
			if _, err := v.VerifyRequest(req4); err == nil {
				t.Fatal("expected session_ended, got nil")
			} else if pe, ok := errors.AsType[*poppy.Error](err); !ok || pe.Code != poppy.CodeSessionEnded {
				t.Fatalf("expected session_ended, got %v", err)
			}
		})
	}
}

func TestSessionAdversarialNegativeCases(t *testing.T) {
	now := time.Unix(1790900000, 0)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	strangerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ag, fetcher := setupStaticAgent(t, rootKey, now)

	dk, err := ag.NewDelegatedKey(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	validSID := "sid_1234567890123456789012"
	baseURL := "https://api.company.example/v1/orders"

	signCustom := func(hdr map[string]any, payload map[string]any, key *ecdsa.PrivateKey) string {
		tok, err := jws.Sign(hdr, payload, key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	baseHeader := func() map[string]any {
		return map[string]any{
			"typ":       poppy.TypSessionJWT,
			"alg":       "ES256",
			"kid":       dk.Thumbprint,
			"poppy_dlg": dk.Delegation,
		}
	}
	basePayload := func() map[string]any {
		return map[string]any{
			"iss": ag.ClientMetadata().ClientID,
			"aud": "https://company.example",
			"sid": validSID,
			"sub": "usr_1",
			"htm": "GET",
			"htu": baseURL,
			"iat": now.Unix(),
			"jti": "jti_1234567890123456789012",
		}
	}

	makeVerifier := func() *session.Verifier {
		st := session.NewMemoryStore()
		st.Now = func() time.Time { return now }
		return &session.Verifier{
			Audience:          "https://company.example",
			SupportedVersions: []string{"1.0"},
			Fetcher:           fetcher,
			Store:             st,
			Now:               func() time.Time { return now },
		}
	}

	// Build adversarial delegations.
	expiredDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": poppy.TypDelegationJWT, "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix(), "jti": "dlg_1234567890123456789012"},
		rootKey,
	)
	over24hDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": poppy.TypDelegationJWT, "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Unix(), "exp": now.Add(25 * time.Hour).Unix(), "jti": "dlg_1234567890123456789013"},
		rootKey,
	)
	wrongTypDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": "JWT", "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "dlg_1234567890123456789014"},
		rootKey,
	)
	wrongIssDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": poppy.TypDelegationJWT, "kid": ag.RootKid()},
		map[string]any{"iss": "https://other.example/agent.json", "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "dlg_1234567890123456789015"},
		rootKey,
	)
	strangerSignedDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": poppy.TypDelegationJWT, "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "dlg_1234567890123456789016"},
		strangerKey,
	)
	withSubDlg := signCustom(
		map[string]any{"alg": "ES256", "typ": poppy.TypDelegationJWT, "kid": ag.RootKid()},
		map[string]any{"iss": ag.ClientMetadata().ClientID, "sub": "usr_1", "cnf": map[string]any{"jwk": dk.PublicJWK}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jti": "dlg_1234567890123456789017"},
		rootKey,
	)

	cases := []struct {
		name     string
		build    func() poppy.RequestInput
		wantCode string
	}{
		{
			name: "missing session header",
			build: func() poppy.RequestInput {
				return poppy.RequestInput{Method: "GET", URL: baseURL}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "missing version header",
			build: func() poppy.RequestInput {
				return poppy.RequestInput{Method: "GET", URL: baseURL, SessionHeader: signCustom(baseHeader(), basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeVersionUnsupported,
		},
		{
			name: "unsupported version header",
			build: func() poppy.RequestInput {
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "0.0", SessionHeader: signCustom(baseHeader(), basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeVersionUnsupported,
		},
		{
			name: "wrong typ",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["typ"] = "JWT"
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "signed with stranger key",
			build: func() poppy.RequestInput {
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), basePayload(), strangerKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "kid thumbprint mismatch",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["kid"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "without delegation signed by root key",
			build: func() poppy.RequestInput {
				h := baseHeader()
				delete(h, "poppy_dlg")
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), rootKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation expired",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = expiredDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation lifetime > 24h",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = over24hDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation wrong typ",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = wrongTypDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation wrong iss",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = wrongIssDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation signed by stranger",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = strangerSignedDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "delegation has forbidden sub claim",
			build: func() poppy.RequestInput {
				h := baseHeader()
				h["poppy_dlg"] = withSubDlg
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(h, basePayload(), dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "missing sub",
			build: func() poppy.RequestInput {
				p := basePayload()
				delete(p, "sub")
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "wrong aud",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["aud"] = "https://other.example"
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "array aud",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["aud"] = []string{"https://company.example"}
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "htm mismatch",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["htm"] = "POST"
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "htu mismatch",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["htu"] = "https://api.company.example/v1/other"
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "stale iat",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["iat"] = now.Add(-time.Hour).Unix()
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "ath present without access token",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["ath"] = poppy.AccessTokenHash("unused")
				return poppy.RequestInput{Method: "GET", URL: baseURL, VersionHeader: "1.0", SessionHeader: signCustom(baseHeader(), p, dk.PrivateKey)}
			},
			wantCode: poppy.CodeInvalidSession,
		},
		{
			name: "access token with wrong ath",
			build: func() poppy.RequestInput {
				p := basePayload()
				p["ath"] = poppy.AccessTokenHash("other-token")
				return poppy.RequestInput{
					Method:              "GET",
					URL:                 baseURL,
					VersionHeader:       "1.0",
					AuthorizationHeader: "Bearer real-token",
					SessionHeader:       signCustom(baseHeader(), p, dk.PrivateKey),
				}
			},
			wantCode: poppy.CodeInvalidSession,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := makeVerifier()
			_, err := v.Verify(t.Context(), tc.build())
			if err == nil {
				t.Fatalf("expected error %s, got nil", tc.wantCode)
			}
			pe, ok := errors.AsType[*poppy.Error](err)
			if !ok {
				t.Fatalf("expected *poppy.Error, got %T: %v", err, err)
			}
			if pe.Code != tc.wantCode {
				t.Fatalf("got code %q (%s), want %q", pe.Code, pe.Description, tc.wantCode)
			}
		})
	}

	// Same delegated key must NOT be allowed to sign for a second User ID (§5.2).
	v := makeVerifier()
	p1 := basePayload()
	if _, err := v.Verify(t.Context(), poppy.RequestInput{
		Method: "GET", URL: baseURL, VersionHeader: "1.0",
		SessionHeader: signCustom(baseHeader(), p1, dk.PrivateKey),
	}); err != nil {
		t.Fatalf("first user failed: %v", err)
	}
	p2 := basePayload()
	p2["sid"] = "sid_different_1234567890123456"
	p2["sub"] = "usr_2"
	p2["jti"] = "jti_different_1234567890123456"
	if _, err := v.Verify(t.Context(), poppy.RequestInput{
		Method: "GET", URL: baseURL, VersionHeader: "1.0",
		SessionHeader: signCustom(baseHeader(), p2, dk.PrivateKey),
	}); err == nil {
		t.Fatal("expected delegated key cross-user rejection, got nil")
	} else if pe, ok := errors.AsType[*poppy.Error](err); !ok || pe.Code != poppy.CodeInvalidSession {
		t.Fatalf("expected delegated key cross-user rejection, got %v", err)
	}
}

func TestSessionMiddlewareRequiredAndOptional(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, fetcher := setupStaticAgent(t, nil, now)
	v := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if res, ok := session.FromContext(r.Context()); ok {
			w.Header().Set("X-User", res.UserID)
		}
		w.WriteHeader(http.StatusOK)
	})

	// Optional mode lets non-Poppy requests through.
	optWrapped := v.Middleware(session.WithOptional(true))(handler)
	rec := httptest.NewRecorder()
	optWrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/public", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-User") != "" {
		t.Fatalf("optional pass-through failed: status=%d user=%q", rec.Code, rec.Header().Get("X-User"))
	}

	// Required mode rejects missing session with 400 invalid_session.
	reqWrapped := v.Middleware()(handler)
	rec2 := httptest.NewRecorder()
	reqWrapped.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/private", nil))
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("required missing header status=%d, want 400", rec2.Code)
	}

	// Required mode succeeds with signed Poppy request.
	sess, _ := ag.NewSession("https://company.example", "usr_mw")
	r := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/private", nil)
	if err := sess.SignRequest(r); err != nil {
		t.Fatal(err)
	}
	rec3 := httptest.NewRecorder()
	reqWrapped.ServeHTTP(rec3, r)
	if rec3.Code != http.StatusOK || rec3.Header().Get("X-User") != "usr_mw" {
		t.Fatalf("middleware signed request failed: status=%d user=%q", rec3.Code, rec3.Header().Get("X-User"))
	}
}

func TestSessionVerifierUntypedNilErrorAndDefaultReplay(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, fetcher := setupStaticAgent(t, nil, now)
	sess, err := ag.NewSession("https://company.example", "usr_replay_default")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
	if err := sess.SignRequest(req); err != nil {
		t.Fatal(err)
	}

	// Replay is nil -> replay protection is ON by default, and VerifyRequest returns untyped nil error.
	v := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Now:           func() time.Time { return now },
	}
	var verifyErr error
	if _, verifyErr = v.VerifyRequest(req); verifyErr != nil {
		t.Fatalf("first VerifyRequest returned error: %v", verifyErr)
	}
	if _, err := v.VerifyRequest(req); err == nil {
		t.Fatal("expected default-on replay protection to reject replayed Session JWT")
	}

	// NoopReplayStore explicitly opts out.
	vNoop := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Replay:        identity.NoopReplayStore,
		Now:           func() time.Time { return now },
	}
	for i := range 2 {
		if _, err := vNoop.VerifyRequest(req); err != nil {
			t.Fatalf("NoopReplayStore attempt %d failed: %v", i+1, err)
		}
	}
}

func TestSessionMemoryStoreTTLPruning(t *testing.T) {
	cur := time.Unix(1790900000, 0)
	st := session.NewMemoryStore()
	st.SessionTTL = 2 * time.Minute
	st.Now = func() time.Time { return cur }

	key := session.Key{ClientID: "https://agent.example/agent.json", SID: "sid_ttl_1234567890123456", UserID: "usr_ttl"}
	if _, created, err := st.LookupOrCreate(t.Context(), key, ""); err != nil || !created {
		t.Fatalf("first LookupOrCreate = (%v, %v), want (true, nil)", created, err)
	}
	if conflict, err := st.BindDelegatedKey(t.Context(), key.ClientID, "tp_1", key.UserID, cur.Add(time.Minute)); err != nil || conflict {
		t.Fatalf("BindDelegatedKey = (%v, %v), want (false, nil)", conflict, err)
	}
	if removed := st.Prune(); removed != 0 {
		t.Fatalf("Prune before expiry removed %d, want 0", removed)
	}

	// Advance past both delegated key expiry (1m) and SessionTTL (2m).
	cur = cur.Add(3 * time.Minute)
	if removed := st.Prune(); removed != 2 {
		t.Fatalf("Prune after expiry removed %d, want 2 (1 session + 1 delegated key)", removed)
	}
	// Session is treated as new again after TTL expiry.
	if _, created, err := st.LookupOrCreate(t.Context(), key, ""); err != nil || !created {
		t.Fatalf("LookupOrCreate after TTL expiry = (%v, %v), want (true, nil)", created, err)
	}
}

type countingFetcher struct {
	identity.Fetcher
	keyFetches int
}

func (c *countingFetcher) FetchKey(ctx context.Context, clientID, kid string) (crypto.PublicKey, *identity.ClientMetadata, error) {
	c.keyFetches++
	return c.Fetcher.FetchKey(ctx, clientID, kid)
}

// A Session JWT names its own iss, and resolving that iss means fetching a URL
// the caller chose. Claims that can be refused without a key must be refused
// before that fetch, so a request that could never be accepted costs no
// outbound I/O.
func TestSessionClaimsRejectedBeforeKeyFetch(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, static := setupStaticAgent(t, nil, now)
	sess, err := ag.NewSession("https://company.example", "usr_prefetch")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
	if err := sess.SignRequest(req); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		verifier *session.Verifier
		wantMsg  string
	}{
		{
			name:     "audience of another company",
			verifier: &session.Verifier{Audience: "https://other.example", PublicBaseURL: "https://api.company.example", Now: func() time.Time { return now }},
			wantMsg:  "aud does not match",
		},
		{
			name:     "request URL the Session JWT is not bound to",
			verifier: &session.Verifier{Audience: "https://company.example", PublicBaseURL: "https://elsewhere.company.example", Now: func() time.Time { return now }},
			wantMsg:  "htu does not match",
		},
		{
			name:     "stale iat",
			verifier: &session.Verifier{Audience: "https://company.example", PublicBaseURL: "https://api.company.example", Now: func() time.Time { return now.Add(time.Hour) }},
			wantMsg:  "iat is too old",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fetcher := &countingFetcher{Fetcher: static}
			v := tc.verifier
			v.Fetcher = fetcher
			v.Replay = identity.NoopReplayStore
			_, err := v.VerifyRequest(req)
			if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("want error containing %q, got %v", tc.wantMsg, err)
			}
			if fetcher.keyFetches != 0 {
				t.Fatalf("key fetched %d times for a Session JWT refusable without a key", fetcher.keyFetches)
			}
		})
	}

	// Control: the same request, verified as intended, does reach the fetcher.
	fetcher := &countingFetcher{Fetcher: static}
	v := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Replay:        identity.NoopReplayStore,
		Now:           func() time.Time { return now },
	}
	if _, err := v.VerifyRequest(req); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	if fetcher.keyFetches != 1 {
		t.Fatalf("want 1 key fetch for a valid request, got %d", fetcher.keyFetches)
	}
}

// A Bearer or DPoP Authorization header the verifier cannot read is refused, not
// treated as "no access token": the application may read it differently and use
// a token that the Session JWT's ath was never checked against.
func TestSessionRejectsMalformedTokenAuthorization(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, fetcher := setupStaticAgent(t, nil, now)
	const aud = "https://co.example"
	v := &session.Verifier{Audience: aud, Fetcher: fetcher, Now: func() time.Time { return now }}
	sess, err := ag.NewSession(aud, "usr_1")
	if err != nil {
		t.Fatal(err)
	}
	for h, wantOK := range map[string]bool{
		"":                 true,
		"Basic dXNlcjpw":   true,
		"Bearer\ttok":      false,
		"Bearer tok extra": false,
		"DPoP":             false,
	} {
		tok, err := sess.SignSessionJWT(http.MethodGet, aud+"/x", "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(context.Background(), poppy.RequestInput{
			Method: http.MethodGet, URL: aud + "/x",
			SessionHeader: tok, VersionHeader: poppy.ProtocolVersion,
			AuthorizationHeader: h,
		})
		if (err == nil) != wantOK {
			t.Errorf("Authorization %q: err = %v, want accepted = %v", h, err, wantOK)
		}
	}

	// The same request path with an encoded "?" is a different htu.
	tok, err := sess.SignSessionJWT(http.MethodGet, aud+"/items/1", "")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/items/1%3Fadmin=1", nil)
	r.Header.Set(poppy.HeaderSession, tok)
	r.Header.Set(poppy.HeaderVersion, poppy.ProtocolVersion)
	v.PublicBaseURL = aud
	if _, err := v.VerifyRequest(r); err == nil {
		t.Error("Session JWT for /items/1 must not verify a request for /items/1%3Fadmin=1")
	}
}
