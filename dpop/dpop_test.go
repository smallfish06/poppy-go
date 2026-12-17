package dpop_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/dpop"
	"github.com/smallfish06/poppy-go/identity"
)

func TestDPoPSignVerifyAndChecks(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dpop.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSigner, _ := dpop.NewSigner(otherPriv)

	v := &dpop.Verifier{
		Replay: identity.NewMemoryReplayStore(),
	}

	target := "https://api.company.example/v1/orders?page=2"
	proof, err := signer.Sign(http.MethodGet, target, "tok_abc", "srv-nonce-1")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set(poppy.HeaderDPoP, proof)

	verified, err := v.VerifyRequest(req, "https://api.company.example", dpop.VerifyOptions{
		AccessToken:   "tok_abc",
		ExpectedJKT:   signer.Thumbprint(),
		ExpectedNonce: "srv-nonce-1",
	})
	if err != nil {
		t.Fatalf("VerifyRequest failed: %v", err)
	}
	if verified.JKT != signer.Thumbprint() || verified.HTU != "https://api.company.example/v1/orders" {
		t.Fatalf("unexpected verified proof: %+v", verified)
	}

	// Replay must fail.
	if _, err := v.VerifyRequest(req, "https://api.company.example", dpop.VerifyOptions{AccessToken: "tok_abc"}); err == nil {
		t.Fatal("expected DPoP replay to fail")
	}

	// Wrong expected JKT (e.g. refresh token bound to another DPoP key) must fail.
	freshProof, _ := signer.Sign(http.MethodPost, "https://auth.company.example/oauth/token", "", "")
	if _, err := v.Verify(t.Context(), freshProof, http.MethodPost, "https://auth.company.example/oauth/token", dpop.VerifyOptions{
		ExpectedJKT: otherSigner.Thumbprint(),
	}); err == nil {
		t.Fatal("expected mismatched ExpectedJKT to fail")
	}

	// Wrong access token ath must fail.
	resProof, _ := signer.Sign(http.MethodGet, target, "wrong_tok", "")
	if _, err := v.Verify(t.Context(), resProof, http.MethodGet, target, dpop.VerifyOptions{
		AccessToken: "tok_abc",
	}); err == nil {
		t.Fatal("expected mismatched ath to fail")
	}

	// Clock skew / stale proof test.
	staleVerifier := &dpop.Verifier{
		Now: func() time.Time { return time.Now().Add(5 * time.Minute) },
	}
	if _, err := staleVerifier.Verify(t.Context(), resProof, http.MethodGet, target, dpop.VerifyOptions{}); err == nil {
		t.Fatal("expected stale DPoP proof to fail")
	}
}

func TestDPoPDefaultReplayAndNoopOptOut(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dpop.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	target := "https://api.company.example/v1/items"
	proof, err := signer.Sign(http.MethodGet, target, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Default verifier (Replay == nil) rejects replayed DPoP proofs.
	v := &dpop.Verifier{}
	if _, err := v.Verify(t.Context(), proof, http.MethodGet, target, dpop.VerifyOptions{}); err != nil {
		t.Fatalf("first Verify failed: %v", err)
	}
	if _, err := v.Verify(t.Context(), proof, http.MethodGet, target, dpop.VerifyOptions{}); err == nil {
		t.Fatal("expected default-on replay protection to reject replayed DPoP proof")
	}

	// NoopReplayStore explicitly opts out.
	vNoop := &dpop.Verifier{Replay: identity.NoopReplayStore}
	for i := range 2 {
		if _, err := vNoop.Verify(t.Context(), proof, http.MethodGet, target, dpop.VerifyOptions{}); err != nil {
			t.Fatalf("NoopReplayStore attempt %d failed: %v", i+1, err)
		}
	}
}

// A proof's htm is the method upper-cased, and Verifier refuses an empty htm.
// Sign signs any RFC 9110 method token, which Verifier accepts for that method,
// and refuses any other method instead of signing a proof no Verifier accepts.
func TestSignerMethod(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dpop.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://api.company.example/v1/items"
	v := &dpop.Verifier{Replay: identity.NoopReplayStore}
	for _, m := range []string{"GET", "patch", "M-SEARCH", "VERSION-CONTROL", "X_1.0~!#$%&'*+^`|"} {
		proof, err := signer.Sign(m, target, "", "")
		if err != nil {
			t.Errorf("Sign(%q): %v", m, err)
			continue
		}
		verified, err := v.Verify(t.Context(), proof, m, target, dpop.VerifyOptions{})
		if err != nil {
			t.Errorf("Verifier refused a proof signed for %q: %v", m, err)
		} else if want := strings.ToUpper(m); verified.HTM != want {
			t.Errorf("Sign(%q): htm = %q, want %q", m, verified.HTM, want)
		}
	}
	for _, m := range []string{
		"", " ", "GE T", "GET ", "GET\r\n", "GET\x00", "(GET)", "GET/", `"GET"`, "GET,POST",
		"G\u00c9T",  // a non-ASCII letter
		"po\u017ft", // upper-cases to "POST" (U+017F LATIN SMALL LETTER LONG S)
	} {
		if _, err := signer.Sign(m, target, "", ""); err == nil {
			t.Errorf("Sign(%q) signed a proof, want an error", m)
		}
	}
}
