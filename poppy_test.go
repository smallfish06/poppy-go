package poppy_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smallfish06/poppy-go"
)

func TestVersionCompatibility(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.0", "1.0", true},
		{"1.1", "1.0", true},
		{"1.0", "1.5", true},
		{"2.0", "1.0", false},
		{"0.4", "0.4", true},
		{"0.4", "0.3", false},
		{"0.4", "1.0", false},
		{"1", "1.0", false},
		{"v1.0", "1.0", false},
		{"", "1.0", false},
	}
	for _, tc := range cases {
		if got := poppy.CompatibleVersion(tc.a, tc.b); got != tc.want {
			t.Errorf("CompatibleVersion(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}

	best, ok := poppy.SelectVersion([]string{"1.0", "0.4"}, []string{"0.3", "0.4", "1.0", "1.2", "2.0"})
	if !ok || best != "1.2" {
		t.Fatalf("SelectVersion = (%q, %v), want (1.2, true)", best, ok)
	}
	if _, ok := poppy.SelectVersion([]string{"2.0"}, []string{"1.0", "1.1"}); ok {
		t.Fatal("SelectVersion should fail when no major version matches")
	}
}

func TestExtensionsHeaderParsing(t *testing.T) {
	raw := `"operations";v="1", "example.com/gift-wrap";v="2";foo=bar`
	decls := poppy.ParseExtensionsHeader(raw)
	if len(decls) != 2 {
		t.Fatalf("got %d decls, want 2: %+v", len(decls), decls)
	}
	if decls[0].Name != "operations" || decls[0].Version != "1" {
		t.Fatalf("unexpected decl[0]: %+v", decls[0])
	}
	if decls[1].Name != "example.com/gift-wrap" || decls[1].Version != "2" {
		t.Fatalf("unexpected decl[1]: %+v", decls[1])
	}

	formatted := poppy.FormatExtensionsHeader(decls)
	roundtrip := poppy.ParseExtensionsHeader(formatted)
	if len(roundtrip) != 2 || roundtrip[0] != decls[0] || roundtrip[1] != decls[1] {
		t.Fatalf("roundtrip mismatch: %q -> %+v", formatted, roundtrip)
	}

	// RFC 9651 §4.2: malformed header declares no extensions.
	for _, bad := range []string{
		"",
		`operations;v="1"`,
		`"operations";v="1",`,
		`"unterminated;v="1"`,
		`"bad";=1`,
	} {
		if got := poppy.ParseExtensionsHeader(bad); len(got) != 0 {
			t.Errorf("ParseExtensionsHeader(%q) = %+v, want nil/empty", bad, got)
		}
	}
}

func TestNormalizeHTUAndAuthHelpers(t *testing.T) {
	htu, err := poppy.NormalizeHTU("HTTPS://API.Example.COM:443/v1/orders?foo=1#frag")
	if err != nil {
		t.Fatalf("NormalizeHTU: %v", err)
	}
	if htu != "https://api.example.com/v1/orders" {
		t.Fatalf("got %q", htu)
	}

	htuPort, err := poppy.NormalizeHTU("https://Example.COM:8443")
	if err != nil || htuPort != "https://example.com:8443/" {
		t.Fatalf("got (%q, %v)", htuPort, err)
	}

	scheme, tok, ok := poppy.ExtractAuthorizationToken("bearer abc.def.ghi")
	if !ok || scheme != "Bearer" || tok != "abc.def.ghi" {
		t.Fatalf("ExtractAuthorizationToken bearer = (%q, %q, %v)", scheme, tok, ok)
	}
	scheme, tok, ok = poppy.ExtractAuthorizationToken("DPoP tok123")
	if !ok || scheme != "DPoP" || tok != "tok123" {
		t.Fatalf("ExtractAuthorizationToken dpop = (%q, %q, %v)", scheme, tok, ok)
	}
	if _, _, ok := poppy.ExtractAuthorizationToken("Basic dXNlcjpwYXNz"); ok {
		t.Fatal("Basic auth should not be extracted as OAuth access token")
	}

	if !poppy.HasURLSecret("https://example.com/api?access_token=abc", "") {
		t.Fatal("expected HasURLSecret true for access_token")
	}
	if poppy.HasURLSecret("https://example.com/api?symbol=NVDA", "") {
		t.Fatal("expected HasURLSecret false for benign query")
	}
}

func TestErrorAndChallengeWrite(t *testing.T) {
	rec := httptest.NewRecorder()
	poppy.ExtensionRequired("operations", "needs operations v1").WriteJSON(rec)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != poppy.CodeExtensionRequired || body["extension"] != "operations" {
		t.Fatalf("unexpected body: %+v", body)
	}

	rec2 := httptest.NewRecorder()
	poppy.WriteWWWAuthenticate(rec2, http.StatusUnauthorized, poppy.Challenge{
		Scheme:           "Bearer",
		Error:            poppy.CodeInvalidToken,
		ResourceMetadata: "https://agent.example.com/.well-known/oauth-protected-resource/mcp",
	})
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec2.Code)
	}
	want := `Bearer error="invalid_token", resource_metadata="https://agent.example.com/.well-known/oauth-protected-resource/mcp"`
	if got := rec2.Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
}

// A request path with an encoded "?" or "#" must stay a path: RequestInputFromHTTP
// used to write the decoded path into the URL, so /items/1%3Fx was verified as a
// request for /items/1.
func TestRequestInputKeepsEncodedPathDelimiters(t *testing.T) {
	for _, tc := range []struct{ target, wantHTU string }{
		{"/items/1", "https://co.example/items/1"},
		{"/items/1%3Fadmin=1", "https://co.example/items/1%3Fadmin=1"},
		{"/items/1%23frag", "https://co.example/items/1%23frag"},
		{"/items/1%2Fx", "https://co.example/items/1%2Fx"},
		{"/items/a%20b?q=1", "https://co.example/items/a%20b"},
	} {
		for _, base := range []string{"https://co.example", ""} {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			r.Host = "co.example"
			r.Header.Set("X-Forwarded-Proto", "https")
			in := poppy.RequestInputFromHTTP(r, base)
			got, err := poppy.NormalizeHTU(in.URL)
			if err != nil || got != tc.wantHTU {
				t.Errorf("target %q base %q: htu = (%q, %v), want %q", tc.target, base, got, err, tc.wantHTU)
			}
		}
	}
}

func TestIsMalformedTokenAuthorization(t *testing.T) {
	for h, want := range map[string]bool{
		"":                 false,
		"Bearer tok":       false,
		"bearer   tok":     false,
		"DPoP tok":         false,
		"Basic dXNlcjpw":   false,
		"Negotiate a b":    false,
		"Bearer":           true,
		"Bearer ":          true,
		"Bearer\ttok":      true,
		"BEARER\ttok":      true,
		"Bearer tok extra": true,
		"dpop tok\textra":  true,
	} {
		if got := poppy.IsMalformedTokenAuthorization(h); got != want {
			t.Errorf("IsMalformedTokenAuthorization(%q) = %v, want %v", h, got, want)
		}
	}
}
