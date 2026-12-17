package dpop_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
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
	if _, err := v.Verify(context.Background(), freshProof, http.MethodPost, "https://auth.company.example/oauth/token", dpop.VerifyOptions{
		ExpectedJKT: otherSigner.Thumbprint(),
	}); err == nil {
		t.Fatal("expected mismatched ExpectedJKT to fail")
	}

	// Wrong access token ath must fail.
	resProof, _ := signer.Sign(http.MethodGet, target, "wrong_tok", "")
	if _, err := v.Verify(context.Background(), resProof, http.MethodGet, target, dpop.VerifyOptions{
		AccessToken: "tok_abc",
	}); err == nil {
		t.Fatal("expected mismatched ath to fail")
	}

	// Clock skew / stale proof test.
	staleVerifier := &dpop.Verifier{
		Now: func() time.Time { return time.Now().Add(5 * time.Minute) },
	}
	if _, err := staleVerifier.Verify(context.Background(), resProof, http.MethodGet, target, dpop.VerifyOptions{}); err == nil {
		t.Fatal("expected stale DPoP proof to fail")
	}
}
