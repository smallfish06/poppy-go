package jws

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"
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

// TestRSAJWKEncodingsAndIdentity pins which RSA n/e encodings PublicKey accepts and
// that every accepted encoding of one key has the canonical RFC 7638 thumbprint, so
// anything keyed by thumbprint (DPoP jkt, delegated key kid) sees one identity.
func TestRSAJWKEncodingsAndIdentity(t *testing.T) {
	// A 2048-bit odd modulus. PublicKey checks size and exponent, not primality.
	nb := bytes.Repeat([]byte{0xC3}, 256)
	b64 := base64.RawURLEncoding.EncodeToString
	pad := func(b []byte, zeros int) []byte { return append(make([]byte, zeros), b...) }
	thumbprintOf := func(t *testing.T, k JWK) string {
		t.Helper()
		tp, err := Thumbprint(&k)
		if err != nil {
			t.Fatalf("Thumbprint(minimal) error: %v", err)
		}
		return tp
	}
	e65537 := thumbprintOf(t, JWK{Kty: "RSA", N: b64(nb), E: "AQAB"})
	e3 := thumbprintOf(t, JWK{Kty: "RSA", N: b64(nb), E: "Aw"})

	accepted := []struct {
		name   string
		n, e   string
		wantTP string
		wantE  int
	}{
		{"minimal", b64(nb), "AQAB", e65537, 65537},
		{"n with one leading zero octet", b64(pad(nb, 1)), "AQAB", e65537, 65537},
		{"n with two leading zero octets", b64(pad(nb, 2)), "AQAB", e65537, 65537},
		{"n padded to 513 octets", b64(pad(nb, 257)), "AQAB", e65537, 65537},
		{"e with a leading zero octet", b64(nb), b64([]byte{0, 1, 0, 1}), e65537, 65537},
		{"e 3 in four octets", b64(nb), b64([]byte{0, 0, 0, 3}), e3, 3},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			k := JWK{Kty: "RSA", N: tc.n, E: tc.e}
			pub, err := k.PublicKey()
			if err != nil {
				t.Fatalf("PublicKey error: %v", err)
			}
			rsaPub, ok := pub.(*rsa.PublicKey)
			if !ok || !bytes.Equal(rsaPub.N.Bytes(), nb) || rsaPub.E != tc.wantE {
				t.Fatalf("PublicKey = %#v, want n = the minimal modulus and e = %d", pub, tc.wantE)
			}
			if tp, err := Thumbprint(&k); err != nil || tp != tc.wantTP {
				t.Fatalf("Thumbprint = (%q, %v), want %q", tp, err, tc.wantTP)
			}
			// FromPublicKey emits the minimal encoding of the same key.
			emitted, err := FromPublicKey(pub, "")
			if err != nil {
				t.Fatal(err)
			}
			if emitted.N != b64(nb) || emitted.Kid != tc.wantTP {
				t.Fatalf("FromPublicKey = n=%.12s... e=%s kid=%s, want the minimal n and kid %s",
					emitted.N, emitted.E, emitted.Kid, tc.wantTP)
			}
		})
	}

	rejected := []struct {
		name string
		n, e string
	}{
		{"n padded to 514 octets", b64(pad(nb, 258)), "AQAB"},
		{"n below 2048 bits", b64(nb[1:]), "AQAB"},
		{"n over 4096 bits", b64(bytes.Repeat([]byte{0xC3}, 513)), "AQAB"},
		{"n empty", "", "AQAB"},
		{"e empty", b64(nb), ""},
		{"e zero", b64(nb), "AA"},
		{"e one", b64(nb), "AQ"},
		{"e even", b64(nb), b64([]byte{1, 0, 0})},
		{"e longer than 4 octets", b64(nb), b64([]byte{0, 1, 0, 0, 1})},
		{"n not base64url", b64(nb)[:100] + "+" + b64(nb)[101:], "AQAB"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			k := JWK{Kty: "RSA", N: tc.n, E: tc.e}
			if pub, err := k.PublicKey(); err == nil {
				t.Fatalf("PublicKey accepted the key as %T", pub)
			}
			if tp, err := Thumbprint(&k); err == nil {
				t.Fatalf("Thumbprint accepted the key (thumbprint %s)", tp)
			}
		})
	}
}

// TestECJWKRequiresCanonicalCoordinates checks that x and y must be exactly 32 octets
// (RFC 7518 §6.2.1.2, §6.2.1.3), reduced mod p and on the curve, so a P-256 key has
// one encoding and so one thumbprint.
func TestECJWKRequiresCanonicalCoordinates(t *testing.T) {
	// Find a point with a small x, so that x+p still fits in 32 octets.
	params := elliptic.P256().Params()
	var x, y *big.Int
	for i := int64(1); i < 100 && y == nil; i++ {
		x = big.NewInt(i)
		rhs := new(big.Int).Exp(x, big.NewInt(3), params.P)
		rhs.Sub(rhs, new(big.Int).Mul(x, big.NewInt(3)))
		rhs.Add(rhs, params.B)
		rhs.Mod(rhs, params.P)
		y = new(big.Int).ModSqrt(rhs, params.P)
	}
	if y == nil {
		t.Fatal("no P-256 point with small x found")
	}
	fixed := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }
	b64 := base64.RawURLEncoding.EncodeToString
	xb, yb := fixed(x), fixed(y)

	valid := JWK{Kty: "EC", Crv: "P-256", X: b64(xb), Y: b64(yb)}
	if _, err := valid.PublicKey(); err != nil {
		t.Fatalf("PublicKey(valid point) error: %v", err)
	}
	if _, err := Thumbprint(&valid); err != nil {
		t.Fatalf("Thumbprint(valid point) error: %v", err)
	}

	tests := []struct {
		name string
		x, y string
	}{
		{"x with leading zero octet (33 octets)", b64(append([]byte{0}, xb...)), b64(yb)},
		{"y with leading zero octet (33 octets)", b64(xb), b64(append([]byte{0}, yb...))},
		{"x without leading zero octets (31 octets)", b64(xb[1:]), b64(yb)},
		// The first 32 octets are the valid coordinate: only the length check refuses these.
		{"x with a trailing extra octet (33 octets)", b64(append(slices.Clone(xb), 0)), b64(yb)},
		{"y with a trailing extra octet (33 octets)", b64(xb), b64(append(slices.Clone(yb), 0))},
		{"x not reduced mod p", b64(fixed(new(big.Int).Add(x, params.P))), b64(yb)},
		{"point not on the curve", b64(xb), b64(fixed(new(big.Int).Add(y, big.NewInt(1))))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k := JWK{Kty: "EC", Crv: "P-256", X: tc.x, Y: tc.y}
			if _, err := k.PublicKey(); err == nil {
				t.Fatal("PublicKey accepted a non-canonical or invalid EC point")
			}
			if _, err := Thumbprint(&k); err == nil {
				t.Fatal("Thumbprint accepted a non-canonical or invalid EC point")
			}
		})
	}
}

// RFC 7515 §4.1.11: a JWS whose crit names an extension the recipient does not
// understand is invalid, and this package understands none.
func TestRejectCritHeader(t *testing.T) {
	p := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	s := base64.RawURLEncoding.EncodeToString([]byte(`sig`))
	for _, hdr := range []string{
		`{"alg":"ES256","crit":["x-ext"],"x-ext":true}`,
		`{"alg":"ES256","crit":[]}`,
		`{"alg":"ES256","CRIT":["b64"]}`,
	} {
		h := base64.RawURLEncoding.EncodeToString([]byte(hdr))
		if _, err := ParseCompact(h + "." + p + "." + s); err == nil {
			t.Errorf("header %s must be rejected", hdr)
		}
	}
}
