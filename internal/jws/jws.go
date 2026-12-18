// Package jws implements strict, dependency-free JWS signing/verification,
// JWK parsing/validation, and RFC 7638 thumbprints for Poppy 1.0 (ES256 and PS384).
package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

const (
	AlgES256 = "ES256"
	AlgPS384 = "PS384"

	// MaxCompactTokenBytes bounds JWS compact serialization length to avoid memory DoS.
	MaxCompactTokenBytes = 32 * 1024

	minRSABits = 2048
	maxRSABits = 4096
)

// JWK represents a public JSON Web Key supported by Poppy (EC P-256 or RSA 2048-4096).
// Private/symmetric key fields are explicitly captured so public JWK parsing can reject them.
type JWK struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv,omitempty"`
	X      string   `json:"x,omitempty"`
	Y      string   `json:"y,omitempty"`
	N      string   `json:"n,omitempty"`
	E      string   `json:"e,omitempty"`
	Kid    string   `json:"kid,omitempty"`
	Use    string   `json:"use,omitempty"`
	Alg    string   `json:"alg,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`

	// Private / symmetric fields forbidden in public JWKs (delegation.schema.json / RFC 7517).
	D   json.RawMessage `json:"d,omitempty"`
	P   json.RawMessage `json:"p,omitempty"`
	Q   json.RawMessage `json:"q,omitempty"`
	DP  json.RawMessage `json:"dp,omitempty"`
	DQ  json.RawMessage `json:"dq,omitempty"`
	QI  json.RawMessage `json:"qi,omitempty"`
	K   json.RawMessage `json:"k,omitempty"`
	Oth json.RawMessage `json:"oth,omitempty"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// Header represents the protected JWS header fields relevant to Poppy & RFC 9449.
type Header struct {
	Alg      string          `json:"alg"`
	Typ      string          `json:"typ,omitempty"`
	Kid      string          `json:"kid,omitempty"`
	PoppyDlg string          `json:"poppy_dlg,omitempty"`
	JWK      json.RawMessage `json:"jwk,omitempty"`

	// Disallowed remote/embedded key headers (Poppy Guides: ignore/reject jku, x5u, x5c).
	JKU json.RawMessage `json:"jku,omitempty"`
	X5U json.RawMessage `json:"x5u,omitempty"`
	X5C json.RawMessage `json:"x5c,omitempty"`

	// Crit lists header extensions the recipient must understand (RFC 7515 §4.1.11).
	// This package understands none, so a JWS with crit is refused.
	Crit json.RawMessage `json:"crit,omitempty"`
}

// Token holds a parsed 3-segment JWS compact serialization before verification.
type Token struct {
	Raw          string
	SigningInput string
	Header       Header
	RawHeader    []byte
	RawPayload   []byte
	Signature    []byte
}

// HasPrivateMaterial reports whether the JWK includes any private or symmetric key field.
func (k *JWK) HasPrivateMaterial() bool {
	return len(k.D) > 0 || len(k.P) > 0 || len(k.Q) > 0 ||
		len(k.DP) > 0 || len(k.DQ) > 0 || len(k.QI) > 0 ||
		len(k.K) > 0 || len(k.Oth) > 0
}

// PublicKey validates the JWK as a public key (rejecting private fields) and converts it
// to *ecdsa.PublicKey (P-256) or *rsa.PublicKey (2048-4096 bits).
func (k *JWK) PublicKey() (crypto.PublicKey, error) {
	if k == nil {
		return nil, errors.New("nil JWK")
	}
	if k.HasPrivateMaterial() {
		return nil, errors.New("JWK contains private or symmetric key material")
	}
	if k.Use != "" && k.Use != "sig" {
		return nil, fmt.Errorf("unsupported JWK use %q", k.Use)
	}
	if len(k.KeyOps) > 0 {
		hasVerify := slices.Contains(k.KeyOps, "verify")
		if !hasVerify {
			return nil, errors.New("JWK key_ops does not allow verify")
		}
	}
	switch k.Kty {
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q (only P-256 supported)", k.Crv)
		}
		xb, err := decodeB64URL(k.X)
		if err != nil || len(xb) != 32 {
			return nil, errors.New("invalid EC P-256 x coordinate")
		}
		yb, err := decodeB64URL(k.Y)
		if err != nil || len(yb) != 32 {
			return nil, errors.New("invalid EC P-256 y coordinate")
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xb)
		copy(uncompressed[33:65], yb)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
		if err != nil {
			return nil, fmt.Errorf("invalid EC P-256 public key: %w", err)
		}
		return pub, nil

	case "RSA":
		nb, err := decodeB64URL(k.N)
		if err != nil || len(nb) == 0 || len(nb) > maxRSABits/8+1 {
			return nil, errors.New("invalid RSA modulus n")
		}
		eb, err := decodeB64URL(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 4 {
			return nil, errors.New("invalid RSA exponent e")
		}
		n := new(big.Int).SetBytes(nb)
		bits := n.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return nil, fmt.Errorf("RSA key size %d bits outside allowed range [%d, %d]", bits, minRSABits, maxRSABits)
		}
		eBig := new(big.Int).SetBytes(eb)
		if !eBig.IsInt64() {
			return nil, errors.New("RSA exponent overflow")
		}
		e := int(eBig.Int64())
		if e < 3 || e%2 == 0 {
			return nil, fmt.Errorf("invalid RSA exponent %d", e)
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

// FromPublicKey builds a public JWK from an *ecdsa.PublicKey (P-256) or *rsa.PublicKey (2048-4096 bits).
func FromPublicKey(pub crypto.PublicKey, kid string) (JWK, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return JWK{}, errors.New("only ECDSA P-256 keys are supported")
		}
		raw, err := k.Bytes()
		if err != nil {
			return JWK{}, fmt.Errorf("encode ECDSA P-256 public key: %w", err)
		}
		if len(raw) != 65 || raw[0] != 0x04 {
			return JWK{}, errors.New("unexpected ECDSA P-256 public key encoding")
		}
		jwk := JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(raw[1:33]),
			Y:   base64.RawURLEncoding.EncodeToString(raw[33:65]),
			Use: "sig",
			Alg: AlgES256,
			Kid: kid,
		}
		if jwk.Kid == "" {
			tp, err := Thumbprint(&jwk)
			if err != nil {
				return JWK{}, err
			}
			jwk.Kid = tp
		}
		return jwk, nil

	case *rsa.PublicKey:
		if k == nil {
			return JWK{}, errors.New("nil RSA public key")
		}
		bits := k.N.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return JWK{}, fmt.Errorf("RSA key size %d bits outside allowed range [%d, %d]", bits, minRSABits, maxRSABits)
		}
		eBytes := big.NewInt(int64(k.E)).Bytes()
		jwk := JWK{
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
			Use: "sig",
			Alg: AlgPS384,
			Kid: kid,
		}
		if jwk.Kid == "" {
			tp, err := Thumbprint(&jwk)
			if err != nil {
				return JWK{}, err
			}
			jwk.Kid = tp
		}
		return jwk, nil

	default:
		return JWK{}, fmt.Errorf("unsupported public key type %T", pub)
	}
}

// Thumbprint computes the canonical RFC 7638 SHA-256 JWK thumbprint (base64url, 43 chars).
// EC coordinates and RSA Base64urlUInt values (n, e) are re-encoded from the validated
// public key so non-canonical representations (e.g. leading zero octets in RSA n or e)
// always yield the same thumbprint.
func Thumbprint(k *JWK) (string, error) {
	pub, err := k.PublicKey()
	if err != nil {
		return "", err
	}
	var canonical string
	switch pk := pub.(type) {
	case *ecdsa.PublicKey:
		raw, err := pk.Bytes()
		if err != nil || len(raw) != 65 || raw[0] != 0x04 {
			return "", errors.New("invalid ECDSA P-256 public key")
		}
		x := base64.RawURLEncoding.EncodeToString(raw[1:33])
		y := base64.RawURLEncoding.EncodeToString(raw[33:65])
		canonical = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, x, y)
	case *rsa.PublicKey:
		n := base64.RawURLEncoding.EncodeToString(pk.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pk.E)).Bytes())
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	default:
		return "", fmt.Errorf("unsupported public key type %T for thumbprint", pub)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ParseCompact parses a JWS compact serialization without verifying its signature.
func ParseCompact(raw string) (*Token, error) {
	if len(raw) == 0 || len(raw) > MaxCompactTokenBytes {
		return nil, errors.New("invalid JWT length")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("JWT contains whitespace")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("JWT must have 3 non-empty dot-separated parts")
	}
	rawHeader, err := decodeB64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header encoding: %w", err)
	}
	rawPayload, err := decodeB64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload encoding: %w", err)
	}
	sig, err := decodeB64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT signature encoding: %w", err)
	}

	var hdr Header
	if err := json.Unmarshal(rawHeader, &hdr); err != nil {
		return nil, fmt.Errorf("invalid JWT header JSON: %w", err)
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return nil, errors.New("JWT alg missing or none")
	}
	if len(hdr.JKU) > 0 || len(hdr.X5U) > 0 || len(hdr.X5C) > 0 {
		return nil, errors.New("JWT header contains disallowed key reference (jku/x5u/x5c)")
	}
	if len(hdr.Crit) > 0 {
		return nil, errors.New("JWT header contains crit, and no critical extension is supported")
	}
	return &Token{
		Raw:          raw,
		SigningInput: parts[0] + "." + parts[1],
		Header:       hdr,
		RawHeader:    rawHeader,
		RawPayload:   rawPayload,
		Signature:    sig,
	}, nil
}

// VerifySignature verifies the token signature against pub using the algorithm in token.Header.Alg.
// allowedAlgs restricts accepted algorithms (e.g. AlgES256 only, or AlgES256 + AlgPS384).
func VerifySignature(tok *Token, pub crypto.PublicKey, allowedAlgs ...string) error {
	if tok == nil {
		return errors.New("nil token")
	}
	allowed := slices.Contains(allowedAlgs, tok.Header.Alg)
	if !allowed {
		return fmt.Errorf("disallowed JWT alg %q", tok.Header.Alg)
	}
	switch tok.Header.Alg {
	case AlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub == nil || ecPub.Curve != elliptic.P256() {
			return errors.New("ES256 requires ECDSA P-256 public key")
		}
		if len(tok.Signature) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(tok.Signature[:32])
		s := new(big.Int).SetBytes(tok.Signature[32:])
		digest := sha256.Sum256([]byte(tok.SigningInput))
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return errors.New("ES256 signature verification failed")
		}
		return nil

	case AlgPS384:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub == nil {
			return errors.New("PS384 requires RSA public key")
		}
		bits := rsaPub.N.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return fmt.Errorf("RSA key size %d bits outside allowed range [%d, %d]", bits, minRSABits, maxRSABits)
		}
		digest := sha512.Sum384([]byte(tok.SigningInput))
		opts := &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA384,
		}
		if err := rsa.VerifyPSS(rsaPub, crypto.SHA384, digest[:], tok.Signature, opts); err != nil {
			return fmt.Errorf("PS384 signature verification failed: %w", err)
		}
		return nil

	default:
		return fmt.Errorf("unsupported JWT alg %q", tok.Header.Alg)
	}
}

// Sign signs header and payload as a compact JWS using an *ecdsa.PrivateKey (ES256)
// or *rsa.PrivateKey (PS384).
func Sign(header any, payload any, key crypto.Signer) (string, error) {
	if key == nil {
		return "", errors.New("nil signing key")
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal JWT payload: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)

	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return "", errors.New("ES256 requires P-256 private key")
		}
		digest := sha256.Sum256([]byte(signingInput))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return "", fmt.Errorf("ES256 sign: %w", err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])

	case *rsa.PrivateKey:
		bits := k.N.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return "", fmt.Errorf("RSA key size %d bits outside allowed range [%d, %d]", bits, minRSABits, maxRSABits)
		}
		digest := sha512.Sum384([]byte(signingInput))
		sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA384, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA384,
		})
		if err != nil {
			return "", fmt.Errorf("PS384 sign: %w", err)
		}

	default:
		return "", fmt.Errorf("unsupported signing key type %T", key)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseSingleAudience parses a JWT `aud` claim and requires it to be a single JSON string
// (never an array), per Poppy §4.1, §5.2, and §10.4.
func ParseSingleAudience(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, `"`) {
		return "", errors.New("aud must be a single JSON string")
	}
	var aud string
	if err := json.Unmarshal(raw, &aud); err != nil {
		return "", fmt.Errorf("invalid aud string: %w", err)
	}
	if aud == "" {
		return "", errors.New("aud must not be empty")
	}
	return aud, nil
}

func decodeB64URL(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "=+/ \t\r\n") {
		return nil, errors.New("invalid base64url encoding")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
