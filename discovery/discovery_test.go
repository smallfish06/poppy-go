package discovery_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/discovery"
)

func TestDocumentValidationAndHandler(t *testing.T) {
	valid := &discovery.Document{
		ProtocolVersion: poppy.ProtocolVersion,
		Organization: discovery.Organization{
			Name:    "GoInsider",
			Domain:  "goinsider.kr",
			LogoURI: "https://goinsider.kr/android-icon-192x192.png",
		},
		APIs: []discovery.API{
			{
				Type:        discovery.APITypeMCP,
				URL:         "https://agent.goinsider.kr/mcp",
				Description: "KR/US/JP financial filings and insider activity MCP server",
			},
			{
				Type:        discovery.APITypeOpenAPI,
				URL:         "https://agent.goinsider.kr/openapi.json",
				Description: "REST OpenAPI 3.1 specification",
			},
		},
		Extensions: map[string][]discovery.ExtensionEntry{
			"operations":              {{Version: "1"}},
			"goinsider.kr/x402-quote": {{Version: "1", Endpoint: "https://agent.goinsider.kr/.well-known/x402"}},
		},
	}

	h, err := discovery.Handler(valid, discovery.WithMaxAge(10*time.Minute))
	if err != nil {
		t.Fatalf("Handler returned error for valid document: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, poppy.WellKnownPoppyPath, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=600" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var decoded discovery.Document
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Organization.Domain != "goinsider.kr" || len(decoded.APIs) != 2 {
		t.Fatalf("unexpected decoded document: %+v", decoded)
	}

	// OPTIONS preflight
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, httptest.NewRequest(http.MethodOptions, poppy.WellKnownPoppyPath, nil))
	if optRec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", optRec.Code)
	}

	// POST rejected with 405
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, poppy.WellKnownPoppyPath, nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", postRec.Code)
	}
}

func TestDocumentValidationFailures(t *testing.T) {
	baseOrg := discovery.Organization{Name: "Acme", Domain: "acme.example"}
	baseAPI := []discovery.API{{Type: discovery.APITypeMCP, URL: "https://api.acme.example/mcp", Description: "MCP"}}

	cases := []struct {
		name string
		doc  *discovery.Document
	}{
		{
			name: "missing interfaces",
			doc:  &discovery.Document{ProtocolVersion: "1.0", Organization: baseOrg},
		},
		{
			name: "non-https api url",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            []discovery.API{{Type: "mcp", URL: "http://api.acme.example/mcp", Description: "x"}},
			},
		},
		{
			name: "web.disabled with browser_session_endpoint",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            baseAPI,
				Web:             &discovery.Web{Disabled: true, BrowserSessionEndpoint: "https://acme.example/join"},
			},
		},
		{
			name: "web.disabled without agent or apis",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				Web:             &discovery.Web{Disabled: true},
			},
		},
		{
			name: "web.unscoped without browser_session_endpoint",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            baseAPI,
				Web:             &discovery.Web{Unscoped: true},
			},
		},
		{
			name: "auth.disabled with signed_in access",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				Auth:            &discovery.Auth{Disabled: true},
				Agent: &discovery.Agent{Protocols: []discovery.AgentProtocol{{
					Type:        "poppy",
					Endpoint:    "https://api.acme.example/conv",
					Description: "Support",
					Access:      "signed_in",
				}}},
			},
		},
		{
			name: "unreserved plain extension name",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            baseAPI,
				Extensions:      map[string][]discovery.ExtensionEntry{"custom-ext": {{Version: "1"}}},
			},
		},
		{
			name: "supported_versions on different host",
			doc: &discovery.Document{
				ProtocolVersion:   "1.0",
				SupportedVersions: map[string]string{"0.4": "https://other.example/poppy-0.4.json"},
				Organization:      baseOrg,
				APIs:              baseAPI,
			},
		},
		{
			name: "operations endpoint without web.browser_session_endpoint",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            baseAPI,
				Extensions: map[string][]discovery.ExtensionEntry{
					"operations": {{Version: "3", Endpoint: "https://acme.example/poppy/operations"}},
				},
			},
		},
		{
			name: "mediated-sign-in forbidden field name",
			doc: &discovery.Document{
				ProtocolVersion: "1.0",
				Organization:    baseOrg,
				APIs:            baseAPI,
				Extensions: map[string][]discovery.ExtensionEntry{
					"mediated-sign-in": {{
						Version: "1",
						Fields:  []discovery.MediatedField{{Name: "client_secret", Label: "Secret", Secret: true}},
						Scopes:  []string{"read"},
					}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.doc.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestOAuthMetadataValidation(t *testing.T) {
	prm := &discovery.ProtectedResourceMetadata{
		Resource:             "https://acme.example",
		AuthorizationServers: []string{"https://auth.acme.example"},
		ScopesSupported:      []string{"mcp:read"},
	}
	if err := prm.Validate(); err != nil {
		t.Fatalf("valid PRM failed: %v", err)
	}

	asm := &discovery.AuthorizationServerMetadata{
		Issuer:                "https://auth.acme.example",
		AuthorizationEndpoint: "https://auth.acme.example/oauth/authorize",
		TokenEndpoint:         "https://auth.acme.example/oauth/token",
		RevocationEndpoint:    "https://auth.acme.example/oauth/revoke",
		GrantTypesSupported:   []string{discovery.GrantAuthorizationCode, discovery.GrantRefreshToken},
		TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256", "PS384"},
		ProtectedResources:                         []string{"https://acme.example"},
	}
	if err := asm.Validate(); err != nil {
		t.Fatalf("valid ASM failed: %v", err)
	}

	// Missing protected_resources must fail.
	badASM := *asm
	badASM.ProtectedResources = nil
	if err := badASM.Validate(); err == nil {
		t.Fatal("expected missing protected_resources to fail")
	}

	// Missing PS384 must fail when signing algs advertised.
	badAlgs := *asm
	badAlgs.TokenEndpointAuthSigningAlgValuesSupported = []string{"ES256"}
	if err := badAlgs.Validate(); err == nil {
		t.Fatal("expected missing PS384 to fail")
	}
}
