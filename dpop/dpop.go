// Package dpop implements RFC 9449 Demonstrating Proof-of-Possession (DPoP)
// proof verification and signing for Poppy 1.0 OAuth token endpoints and
// DPoP-bound API resources (§4.4, §4.5).
package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
)

const (
	// DefaultMaxAge is the default iat acceptance window for DPoP proofs.
	DefaultMaxAge = time.Minute

	// DefaultClockSkew is the default future-iat tolerance.
	DefaultClockSkew = 30 * time.Second
)

// Proof represents a verified RFC 9449 DPoP proof.
type Proof struct {
	JKT      string
	Alg      string
	JWK      identity.JWK
	HTM      string
	HTU      string
	IssuedAt time.Time
	JTI      string
	Ath      string
	Nonce    string
}

// VerifyOptions specifies optional per-request constraints for DPoP verification.
type VerifyOptions struct {
	// AccessToken requires the proof's `ath` claim to match SHA-256(AccessToken).
	// Set on resource endpoints for DPoP-bound access tokens; leave empty on token endpoints.
	AccessToken string

	// ExpectedJKT requires the proof's key thumbprint to match a previously bound key
	// (e.g. refresh token cnf.jkt per Poppy §4.4 or access token cnf.jkt per §4.5).
	ExpectedJKT string

	// ExpectedNonce requires the proof's `nonce` claim to match the server-issued DPoP nonce.
	ExpectedNonce string
}

// Verifier verifies RFC 9449 DPoP proofs (ES256 and PS384).
// Use by pointer only (holds internal synchronization state).
type Verifier struct {
	// Replay rejects reused DPoP proof jti values within the iat acceptance window.
	// Defaults to an in-memory identity.MemoryReplayStore; set to identity.NoopReplayStore to disable.
	Replay identity.ReplayStore
	// MaxAge sets how old a DPoP proof's iat may be. Defaults to 1 minute.
	MaxAge time.Duration
	// ClockSkew sets future-iat tolerance. Defaults to 30 seconds.
	ClockSkew time.Duration
	// Now overrides time.Now for deterministic testing.
	Now func() time.Time

	replayOnce sync.Once
}

func (v *Verifier) replayStore() identity.ReplayStore {
	v.replayOnce.Do(func() {
		if v.Replay == nil {
			store := identity.NewMemoryReplayStore()
			if v.Now != nil {
				store.Now = v.Now
			}
			v.Replay = store
		}
	})
	return v.Replay
}

type dpopPayload struct {
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	Iat   *int64 `json:"iat"`
	JTI   string `json:"jti"`
	Ath   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// Verify validates a DPoP proof JWT against method, rawURL, and opts.
func (v *Verifier) Verify(ctx context.Context, rawProof, method, rawURL string, opts VerifyOptions) (*Proof, error) {
	if strings.TrimSpace(rawProof) == "" {
		return nil, errors.New("missing DPoP proof")
	}
	tok, err := jws.ParseCompact(rawProof)
	if err != nil {
		return nil, fmt.Errorf("malformed DPoP proof: %w", err)
	}
	if tok.Header.Typ != poppy.TypDPoPJWT {
		return nil, fmt.Errorf("DPoP typ must be %s, got %q", poppy.TypDPoPJWT, tok.Header.Typ)
	}
	if tok.Header.Alg != jws.AlgES256 && tok.Header.Alg != jws.AlgPS384 {
		return nil, fmt.Errorf("unsupported DPoP alg %q", tok.Header.Alg)
	}
	if len(tok.Header.JWK) == 0 {
		return nil, errors.New("DPoP header missing embedded jwk")
	}

	var embeddedJWK jws.JWK
	if err := json.Unmarshal(tok.Header.JWK, &embeddedJWK); err != nil {
		return nil, fmt.Errorf("invalid DPoP jwk: %w", err)
	}
	pub, err := embeddedJWK.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("invalid DPoP public key: %w", err)
	}
	if err := jws.VerifySignature(tok, pub, jws.AlgES256, jws.AlgPS384); err != nil {
		return nil, fmt.Errorf("DPoP signature verification failed: %w", err)
	}
	jkt, err := jws.Thumbprint(&embeddedJWK)
	if err != nil {
		return nil, fmt.Errorf("compute DPoP jkt: %w", err)
	}
	if opts.ExpectedJKT != "" && subtle.ConstantTimeCompare([]byte(jkt), []byte(opts.ExpectedJKT)) != 1 {
		return nil, errors.New("DPoP key thumbprint does not match bound jkt")
	}

	var claims dpopPayload
	if err := json.Unmarshal(tok.RawPayload, &claims); err != nil {
		return nil, fmt.Errorf("invalid DPoP payload: %w", err)
	}
	if !strings.EqualFold(claims.HTM, method) || claims.HTM == "" {
		return nil, fmt.Errorf("DPoP htm %q does not match method %q", claims.HTM, method)
	}
	if strings.ContainsAny(claims.HTU, "?#") {
		return nil, errors.New("DPoP htu must not contain query or fragment")
	}
	expectedHTU, err := poppy.NormalizeHTU(rawURL)
	if err != nil {
		return nil, fmt.Errorf("normalize request URL: %w", err)
	}
	claimHTU, err := poppy.NormalizeHTU(claims.HTU)
	if err != nil || claimHTU != expectedHTU {
		return nil, fmt.Errorf("DPoP htu %q does not match request URL %q", claims.HTU, expectedHTU)
	}
	if claims.Iat == nil {
		return nil, errors.New("DPoP missing iat")
	}
	if strings.TrimSpace(claims.JTI) == "" {
		return nil, errors.New("DPoP missing jti")
	}

	nowFn := time.Now
	var maxAge, skew time.Duration
	var replay identity.ReplayStore
	if v != nil {
		if v.Now != nil {
			nowFn = v.Now
		}
		maxAge = v.MaxAge
		skew = v.ClockSkew
		replay = v.replayStore()
	}
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	now := nowFn()
	iat := time.Unix(*claims.Iat, 0)
	if now.Sub(iat) > maxAge+skew {
		return nil, errors.New("DPoP proof iat is too old")
	}
	if iat.After(now.Add(skew)) {
		return nil, errors.New("DPoP proof iat is in the future")
	}

	if opts.AccessToken != "" {
		expectedAth := poppy.AccessTokenHash(opts.AccessToken)
		if subtle.ConstantTimeCompare([]byte(claims.Ath), []byte(expectedAth)) != 1 {
			return nil, errors.New("DPoP ath does not match access token")
		}
	}
	if opts.ExpectedNonce != "" && subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(opts.ExpectedNonce)) != 1 {
		return nil, errors.New("DPoP nonce mismatch")
	}

	if replay != nil {
		replayed, err := replay.CheckAndRemember(ctx, "dpop:"+jkt, claims.JTI, maxAge+2*skew)
		if err != nil {
			return nil, fmt.Errorf("DPoP replay check failed: %w", err)
		}
		if replayed {
			return nil, errors.New("DPoP proof jti replayed")
		}
	}

	return &Proof{
		JKT:      jkt,
		Alg:      tok.Header.Alg,
		JWK:      embeddedJWK,
		HTM:      claims.HTM,
		HTU:      claimHTU,
		IssuedAt: iat,
		JTI:      claims.JTI,
		Ath:      claims.Ath,
		Nonce:    claims.Nonce,
	}, nil
}

// VerifyRequest validates the DPoP header on a standard *http.Request.
func (v *Verifier) VerifyRequest(r *http.Request, publicBaseURL string, opts VerifyOptions) (*Proof, error) {
	in := poppy.RequestInputFromHTTP(r, publicBaseURL)
	return v.Verify(r.Context(), in.DPoPHeader, in.Method, in.URL, opts)
}

// Signer creates RFC 9449 DPoP proof JWTs using an ECDSA P-256 or RSA (2048-4096) key.
type Signer struct {
	key crypto.Signer
	jwk identity.JWK
	jkt string
	alg string
	now func() time.Time
}

// NewSigner creates a DPoP Signer from an *ecdsa.PrivateKey (P-256) or *rsa.PrivateKey (2048-4096).
func NewSigner(key crypto.Signer) (*Signer, error) {
	var alg string
	switch key.(type) {
	case *ecdsa.PrivateKey:
		alg = jws.AlgES256
	case *rsa.PrivateKey:
		alg = jws.AlgPS384
	default:
		return nil, fmt.Errorf("unsupported DPoP signing key %T", key)
	}
	pubJWK, err := jws.FromPublicKey(key.Public(), "")
	if err != nil {
		return nil, err
	}
	jkt, err := jws.Thumbprint(&pubJWK)
	if err != nil {
		return nil, err
	}
	// Strip optional metadata from embedded DPoP header JWK to keep header minimal per RFC 9449 §4.2.
	minimalJWK := identity.JWK{
		Kty: pubJWK.Kty,
		Crv: pubJWK.Crv,
		X:   pubJWK.X,
		Y:   pubJWK.Y,
		N:   pubJWK.N,
		E:   pubJWK.E,
	}
	return &Signer{
		key: key,
		jwk: minimalJWK,
		jkt: jkt,
		alg: alg,
		now: time.Now,
	}, nil
}

// Thumbprint returns the RFC 7638 JWK thumbprint (jkt) of this DPoP key.
func (s *Signer) Thumbprint() string {
	return s.jkt
}

// Sign creates a fresh DPoP proof JWT for method, targetURL, optional accessToken, and optional nonce.
//
// The proof's htm is method upper-cased. method must be an HTTP method token
// (RFC 9110 §9.1), such as "GET" or "M-SEARCH": an empty method, or one with a
// space, a control character or a non-ASCII byte, returns an error instead of
// a proof that Verifier refuses. Pass "GET" for a request whose Method is empty.
func (s *Signer) Sign(method, targetURL, accessToken, nonce string) (string, error) {
	if !isToken(method) {
		return "", fmt.Errorf("invalid DPoP method %q: htm must be an HTTP method token (RFC 9110 §9.1)", method)
	}
	htu, err := poppy.NormalizeHTU(targetURL)
	if err != nil {
		return "", err
	}
	jti, err := randomID(16)
	if err != nil {
		return "", err
	}
	header := struct {
		Typ string       `json:"typ"`
		Alg string       `json:"alg"`
		JWK identity.JWK `json:"jwk"`
	}{
		Typ: poppy.TypDPoPJWT,
		Alg: s.alg,
		JWK: s.jwk,
	}
	payload := struct {
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		Iat   int64  `json:"iat"`
		JTI   string `json:"jti"`
		Ath   string `json:"ath,omitempty"`
		Nonce string `json:"nonce,omitempty"`
	}{
		HTM:   strings.ToUpper(method),
		HTU:   htu,
		Iat:   s.now().Unix(),
		JTI:   jti,
		Nonce: nonce,
	}
	if accessToken != "" {
		payload.Ath = poppy.AccessTokenHash(accessToken)
	}
	return jws.Sign(header, payload, s.key)
}

// isToken reports whether s is an RFC 9110 §5.6.2 token: one or more tchar.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

func randomID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
