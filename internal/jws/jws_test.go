package jws

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestES256SignVerifyAndThumbprint(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := FromPublicKey(&priv.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	tp, err := Thumbprint(&jwk)
	if err != nil || len(tp) != 43 {
		t.Fatalf("Thumbprint = (%q, %v), want 43 chars", tp, err)
	}
	if jwk.Kid != tp {
		t.Fatalf("default kid %q != thumbprint %q", jwk.Kid, tp)
	}

	raw, err := Sign(map[string]any{"alg": AlgES256, "typ": "JWT", "kid": tp}, map[string]any{"sub": "u1"}, priv)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(tok, pub, AlgES256); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}
	if err := VerifySignature(tok, pub, AlgPS384); err == nil {
		t.Fatal("expected error when ES256 not in allowed algs")
	}

	// Tampered payload must fail verification.
	parts := strings.Split(raw, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u2"}`)) + "." + parts[2]
	tok2, err := ParseCompact(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(tok2, pub, AlgES256); err == nil {
		t.Fatal("expected tampered payload to fail verification")
	}
}

func TestPS384SignVerifyAndKeyBounds(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := FromPublicKey(&priv.PublicKey, "rsa-1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Sign(map[string]any{"alg": AlgPS384, "typ": "JWT", "kid": "rsa-1"}, map[string]any{"ok": true}, priv)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(tok, pub, AlgES256, AlgPS384); err != nil {
		t.Fatalf("PS384 VerifySignature failed: %v", err)
	}

	// Reject private key fields in public JWK.
	jwkWithPrivate := jwk
	jwkWithPrivate.D = json.RawMessage(`"secret"`)
	if _, err := jwkWithPrivate.PublicKey(); err == nil {
		t.Fatal("expected JWK with private field d to be rejected")
	}

	// Reject undersized RSA key (< 2048 bits).
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromPublicKey(&small.PublicKey, "small"); err == nil {
		t.Fatal("expected 1024-bit RSA key to be rejected")
	}
}

func TestRejectDisallowedHeadersAndAudArray(t *testing.T) {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	s := base64.RawURLEncoding.EncodeToString([]byte(`sig`))
	if _, err := ParseCompact(h + "." + p + "." + s); err == nil {
		t.Fatal("alg:none must be rejected")
	}

	hJKU := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","jku":"https://evil.example/jwks.json"}`))
	if _, err := ParseCompact(hJKU + "." + p + "." + s); err == nil {
		t.Fatal("jku header must be rejected")
	}

	if _, err := ParseSingleAudience(json.RawMessage(`["https://a.example"]`)); err == nil {
		t.Fatal("array aud must be rejected")
	}
	aud, err := ParseSingleAudience(json.RawMessage(`"https://a.example"`))
	if err != nil || aud != "https://a.example" {
		t.Fatalf("ParseSingleAudience = (%q, %v)", aud, err)
	}
}

func TestCanonicalRSAThumbprint(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := FromPublicKey(&rsaKey.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	wantTP, err := Thumbprint(&canonical)
	if err != nil {
		t.Fatal(err)
	}

	// Non-canonical RSA JWK with leading 0x00 octets in n and e (e.g. signed BigInteger)
	// must produce the exact same RFC 7638 thumbprint.
	nWithZero := append([]byte{0x00}, rsaKey.N.Bytes()...)
	eWithZero := []byte{0x00, 0x01, 0x00, 0x01} // 65537 with leading zero
	padded := JWK{
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(nWithZero),
		E:   base64.RawURLEncoding.EncodeToString(eWithZero),
	}
	gotTP, err := Thumbprint(&padded)
	if err != nil {
		t.Fatalf("Thumbprint(padded RSA) error: %v", err)
	}
	if gotTP != wantTP {
		t.Fatalf("padded RSA thumbprint = %q, want canonical %q", gotTP, wantTP)
	}

	// Excessively zero-padded modulus must be rejected.
	hugeN := make([]byte, 600)
	copy(hugeN[len(hugeN)-len(rsaKey.N.Bytes()):], rsaKey.N.Bytes())
	oversized := JWK{
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString(hugeN),
		E:   canonical.E,
	}
	if _, err := oversized.PublicKey(); err == nil {
		t.Fatal("expected oversized zero-padded RSA modulus to be rejected")
	}
}
