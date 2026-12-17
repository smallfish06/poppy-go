package agent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/discovery"
)

func TestDiscoverIssuerlessCompany(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc(poppy.WellKnownPoppyPath, func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(srv.URL)
		doc := &discovery.Document{
			ProtocolVersion: poppy.ProtocolVersion,
			Organization:    discovery.Organization{Name: "GoInsider", Domain: u.Host},
			APIs: []discovery.API{
				{Type: discovery.APITypeMCP, URL: srv.URL + "/mcp", Description: "Public MCP"},
			},
		}
		h, err := discovery.Handler(doc)
		if err != nil {
			t.Fatal(err)
		}
		h.ServeHTTP(w, r)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	client := agent.NewDiscoveryClient(agent.WithHTTPClient(srv.Client()))
	company, err := client.Discover(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if company.Issuer != "" || company.SignInEnabled() {
		t.Fatalf("expected issuerless company, got issuer=%q signIn=%v", company.Issuer, company.SignInEnabled())
	}
	if company.Audience != srv.URL {
		t.Fatalf("Audience = %q, want %q", company.Audience, srv.URL)
	}
}

func TestDiscoverCompanyWithOAuthIssuer(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc(poppy.WellKnownPoppyPath, func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(srv.URL)
		doc := &discovery.Document{
			ProtocolVersion: poppy.ProtocolVersion,
			Organization:    discovery.Organization{Name: "Acme", Domain: u.Host},
			Auth: &discovery.Auth{
				Scopes: map[string]string{"mcp:read": "Read market intelligence"},
			},
			APIs: []discovery.API{
				{Type: discovery.APITypeMCP, URL: srv.URL + "/mcp", Description: "MCP"},
			},
		}
		h, _ := discovery.Handler(doc)
		h.ServeHTTP(w, r)
	})
	mux.HandleFunc(poppy.WellKnownProtectedResourcePath, func(w http.ResponseWriter, r *http.Request) {
		h, _ := discovery.ProtectedResourceHandler(&discovery.ProtectedResourceMetadata{
			Resource:             srv.URL,
			AuthorizationServers: []string{srv.URL},
			ScopesSupported:      []string{"mcp:read"},
		})
		h.ServeHTTP(w, r)
	})
	mux.HandleFunc(poppy.WellKnownAuthorizationServerPath, func(w http.ResponseWriter, r *http.Request) {
		h, _ := discovery.AuthorizationServerHandler(&discovery.AuthorizationServerMetadata{
			Issuer:                srv.URL,
			AuthorizationEndpoint: srv.URL + "/oauth/authorize",
			TokenEndpoint:         srv.URL + "/oauth/token",
			RevocationEndpoint:    srv.URL + "/oauth/revoke",
			GrantTypesSupported:   []string{discovery.GrantAuthorizationCode, discovery.GrantRefreshToken},
			TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256", "PS384"},
			ScopesSupported:    []string{"mcp:read"},
			ProtectedResources: []string{srv.URL},
		})
		h.ServeHTTP(w, r)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	client := agent.NewDiscoveryClient(agent.WithHTTPClient(srv.Client()))
	company, err := client.Discover(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if !company.SignInEnabled() || company.Issuer != srv.URL || company.Audience != srv.URL {
		t.Fatalf("unexpected discovered company: %+v", company)
	}
}

func TestDiscoverRejectsUnclaimedProtectedResources(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc(poppy.WellKnownPoppyPath, func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(srv.URL)
		h, _ := discovery.Handler(&discovery.Document{
			ProtocolVersion: poppy.ProtocolVersion,
			Organization:    discovery.Organization{Name: "Spoof", Domain: u.Host},
			APIs:            []discovery.API{{Type: discovery.APITypeMCP, URL: srv.URL + "/mcp", Description: "MCP"}},
		})
		h.ServeHTTP(w, r)
	})
	mux.HandleFunc(poppy.WellKnownProtectedResourcePath, func(w http.ResponseWriter, r *http.Request) {
		h, _ := discovery.ProtectedResourceHandler(&discovery.ProtectedResourceMetadata{
			Resource:             srv.URL,
			AuthorizationServers: []string{srv.URL},
		})
		h.ServeHTTP(w, r)
	})
	mux.HandleFunc(poppy.WellKnownAuthorizationServerPath, func(w http.ResponseWriter, r *http.Request) {
		h, _ := discovery.AuthorizationServerHandler(&discovery.AuthorizationServerMetadata{
			Issuer:              srv.URL,
			TokenEndpoint:       srv.URL + "/oauth/token",
			RevocationEndpoint:  srv.URL + "/oauth/revoke",
			GrantTypesSupported: []string{discovery.GrantRefreshToken},
			ProtectedResources:  []string{"https://different.example"},
		})
		h.ServeHTTP(w, r)
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	client := agent.NewDiscoveryClient(agent.WithHTTPClient(srv.Client()))
	if _, err := client.Discover(context.Background(), srv.URL); err == nil {
		t.Fatal("expected discovery to reject issuer whose protected_resources omits domain")
	}
}
