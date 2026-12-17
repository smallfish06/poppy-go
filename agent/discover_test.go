package agent_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/discovery"
)

const (
	poppyPath = poppy.WellKnownPoppyPath
	prmPath   = poppy.WellKnownProtectedResourcePath
	asmPath   = poppy.WellKnownAuthorizationServerPath

	origin = "https://example.com"
)

// fakeWeb is one httptest TLS server standing in for every host a test names. The
// httptest certificate is valid for example.com and *.example.com, and the client from
// fakeWeb.client dials the server whatever host and port a URL names, so tests can use
// real-looking host names, including the default HTTPS port.
type fakeWeb struct {
	srv *httptest.Server

	mu       sync.Mutex
	routes   map[string]http.Handler // routeKey(host, path) -> handler
	requests []string                // routeKey of every request, in order
}

func newFakeWeb(t *testing.T, routes map[string]http.Handler) *fakeWeb {
	t.Helper()
	fw := &fakeWeb{routes: make(map[string]http.Handler, len(routes))}
	for hostPath, h := range routes {
		host, path, _ := strings.Cut(hostPath, "/")
		fw.routes[routeKey(host, "/"+path)] = h
	}
	fw.srv = httptest.NewTLSServer(http.HandlerFunc(fw.serve))
	t.Cleanup(fw.srv.Close)
	return fw
}

// routeKey identifies a request by host and path. The host is lower-cased and drops
// the default port, as a Host header may carry ":443" when the URL does.
func routeKey(host, path string) string {
	return strings.TrimSuffix(strings.ToLower(host), ":443") + path
}

func (fw *fakeWeb) serve(w http.ResponseWriter, r *http.Request) {
	key := routeKey(r.Host, r.URL.Path)
	fw.mu.Lock()
	fw.requests = append(fw.requests, key)
	h := fw.routes[key]
	fw.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

func (fw *fakeWeb) requested() []string {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return slices.Clone(fw.requests)
}

func (fw *fakeWeb) transport() *http.Transport {
	tr := fw.srv.Client().Transport.(*http.Transport).Clone()
	addr := fw.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	return tr
}

func (fw *fakeWeb) client() *http.Client {
	return &http.Client{Transport: fw.transport()}
}

func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func jsonBody(status int, v any) http.Handler {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return rawBody(status, string(b))
}

func rawBody(status int, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
}

// paddedJSON marshals v and pads it with trailing whitespace (still valid JSON) to size bytes.
func paddedJSON(status int, v any, size int64) http.Handler {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return rawBody(status, string(b)+strings.Repeat(" ", int(size)-len(b)))
}

func redirectTo(location string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, location, http.StatusFound)
	})
}

func poppyDoc(domain string, opts ...func(*discovery.Document)) *discovery.Document {
	d := &discovery.Document{
		ProtocolVersion: poppy.ProtocolVersion,
		Organization:    discovery.Organization{Name: "Example", Domain: domain},
		APIs:            []discovery.API{{Type: discovery.APITypeMCP, URL: "https://" + domain + "/mcp", Description: "MCP"}},
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

func withAuth(a discovery.Auth) func(*discovery.Document) {
	return func(d *discovery.Document) { d.Auth = &a }
}

func prm(resource string, authorizationServers ...string) *discovery.ProtectedResourceMetadata {
	return &discovery.ProtectedResourceMetadata{Resource: resource, AuthorizationServers: authorizationServers}
}

func asm(issuer string, protectedResources ...string) *discovery.AuthorizationServerMetadata {
	return &discovery.AuthorizationServerMetadata{
		Issuer:                issuer,
		AuthorizationEndpoint: issuer + "/authorize",
		TokenEndpoint:         issuer + "/token",
		RevocationEndpoint:    issuer + "/revoke",
		GrantTypesSupported:   []string{discovery.GrantAuthorizationCode, discovery.GrantRefreshToken},
		ProtectedResources:    protectedResources,
	}
}

// signInSite is a Company on example.com whose OAuth issuer is https://example.com.
func signInSite(docOpts ...func(*discovery.Document)) map[string]http.Handler {
	return map[string]http.Handler{
		"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com", docOpts...)),
		"example.com" + prmPath:   jsonBody(http.StatusOK, prm(origin, origin)),
		"example.com" + asmPath:   jsonBody(http.StatusOK, asm(origin, origin)),
	}
}

// issuerlessSite is a Company on example.com without protected resource metadata (404).
func issuerlessSite(docOpts ...func(*discovery.Document)) map[string]http.Handler {
	return map[string]http.Handler{
		"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com", docOpts...)),
	}
}

// with sets routes[hostPath] = h and returns routes.
func with(routes map[string]http.Handler, hostPath string, h http.Handler) map[string]http.Handler {
	routes[hostPath] = h
	return routes
}

type wantCompany struct {
	finalURL string
	domain   string
	issuer   string
	audience string
	signIn   bool
	hasPRM   bool
}

func TestDiscover(t *testing.T) {
	const limit = agent.DefaultDiscoveryMaxBodyBytes
	signedIn := func(d *discovery.Document) {
		d.Agent = &discovery.Agent{Protocols: []discovery.AgentProtocol{{
			Type: discovery.AgentProtocolPoppy, Endpoint: origin + "/conversations", Description: "Support", Access: "signed_in",
		}}}
	}
	mediatedSignIn := func(d *discovery.Document) {
		d.Extensions = map[string][]discovery.ExtensionEntry{"mediated-sign-in": {{
			Version: "1",
			Fields:  []discovery.MediatedField{{Name: "username", Label: "Username"}},
			Scopes:  []string{"read"},
		}}}
	}
	issuerless := wantCompany{finalURL: origin + poppyPath, domain: "example.com", audience: origin}
	signIn := wantCompany{finalURL: origin + poppyPath, domain: "example.com", issuer: origin, audience: origin, signIn: true, hasPRM: true}

	allowPorts := []agent.DiscoverOption{agent.WithAllowNonDefaultPorts(true)}
	port8443Site := func() map[string]http.Handler {
		return map[string]http.Handler{
			"example.com:8443" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com:8443")),
			"example.com:8443" + prmPath:   jsonBody(http.StatusOK, prm("https://example.com:8443", "https://example.com:8443")),
			"example.com:8443" + asmPath: jsonBody(http.StatusOK,
				asm("https://example.com:8443", "https://example.com:8443")),
		}
	}
	port8443 := wantCompany{
		finalURL: "https://example.com:8443" + poppyPath, domain: "example.com:8443",
		issuer: "https://example.com:8443", audience: "https://example.com:8443", signIn: true, hasPRM: true,
	}

	tests := []struct {
		name   string
		input  string                 // defaults to "example.com"
		opts   []agent.DiscoverOption // after WithHTTPClient
		routes map[string]http.Handler
		// Exactly one of want and wantErr is set; wantErr is a substring of the error.
		want    *wantCompany
		wantErr string
		// wantRequests, when non-nil, is the exact list of requests the server saw.
		wantRequests []string
	}{
		// Issuerless Companies (§3.2).
		{
			name:         "issuerless when protected resource metadata is 404",
			routes:       issuerlessSite(),
			want:         &issuerless,
			wantRequests: []string{"example.com" + poppyPath, "example.com" + prmPath},
		},
		{
			name:   "issuerless when authorization_servers is empty",
			routes: with(issuerlessSite(), "example.com"+prmPath, jsonBody(http.StatusOK, prm(origin))),
			want:   &wantCompany{finalURL: origin + poppyPath, domain: "example.com", audience: origin, hasPRM: true},
		},
		{
			// §3.2: a 404 means no issuer, whatever its body.
			name: "issuerless when the 404 body is over the size limit",
			routes: with(issuerlessSite(), "example.com"+prmPath,
				rawBody(http.StatusNotFound, strings.Repeat("x", int(limit)+1))),
			want: &issuerless,
		},
		{
			name:    "issuerless refused when poppy.json sets auth.issuer",
			routes:  issuerlessSite(withAuth(discovery.Auth{Issuer: origin})),
			wantErr: "sets auth.issuer but domain has no OAuth issuer",
		},
		{
			name: "empty authorization_servers refused when poppy.json sets auth.issuer",
			routes: with(issuerlessSite(withAuth(discovery.Auth{Issuer: origin})),
				"example.com"+prmPath, jsonBody(http.StatusOK, prm(origin))),
			wantErr: "sets auth.issuer but domain has no OAuth issuer",
		},
		{
			name:    "issuerless refused for a signed_in Company Agent",
			routes:  issuerlessSite(signedIn),
			wantErr: "requires signed_in access",
		},
		{
			name:    "issuerless refused with mediated-sign-in",
			routes:  issuerlessSite(mediatedSignIn),
			wantErr: "advertises mediated-sign-in",
		},

		// Companies with an OAuth issuer (§3.2, RFC 9728, RFC 8414).
		{
			name:   "issuer on the Company domain",
			routes: signInSite(),
			want:   &signIn,
			wantRequests: []string{
				"example.com" + poppyPath, "example.com" + prmPath, "example.com" + asmPath,
			},
		},
		{
			name: "issuer path goes after the RFC 8414 well-known prefix",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:              jsonBody(http.StatusOK, poppyDoc("example.com")),
				"example.com" + prmPath:                jsonBody(http.StatusOK, prm(origin, "https://as.example.com/tenant")),
				"as.example.com" + asmPath + "/tenant": jsonBody(http.StatusOK, asm("https://as.example.com/tenant", origin)),
			},
			want: &wantCompany{
				finalURL: origin + poppyPath, domain: "example.com", issuer: "https://as.example.com/tenant",
				audience: "https://as.example.com/tenant", signIn: true, hasPRM: true,
			},
		},
		{
			name: "auth.issuer picks one of several authorization servers",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com",
					withAuth(discovery.Auth{Issuer: "https://as2.example.com"}))),
				"example.com" + prmPath: jsonBody(http.StatusOK,
					prm(origin, "https://as1.example.com", "https://as2.example.com")),
				"as2.example.com" + asmPath: jsonBody(http.StatusOK, asm("https://as2.example.com", origin)),
			},
			want: &wantCompany{
				finalURL: origin + poppyPath, domain: "example.com", issuer: "https://as2.example.com",
				audience: "https://as2.example.com", signIn: true, hasPRM: true,
			},
		},
		{
			name:   "auth.issuer equal to the only authorization server",
			routes: signInSite(withAuth(discovery.Auth{Issuer: origin})),
			want:   &signIn,
		},
		{
			name:   "auth.disabled keeps the issuer but turns sign-in off",
			routes: signInSite(withAuth(discovery.Auth{Disabled: true})),
			want:   &wantCompany{finalURL: origin + poppyPath, domain: "example.com", issuer: origin, audience: origin, hasPRM: true},
		},
		{
			name: "several authorization servers need auth.issuer",
			routes: with(signInSite(), "example.com"+prmPath,
				jsonBody(http.StatusOK, prm(origin, origin, "https://as2.example.com"))),
			wantErr: "auth.issuer is required",
		},
		{
			name: "auth.issuer must be one of the authorization servers",
			routes: with(signInSite(withAuth(discovery.Auth{Issuer: "https://as3.example.com"})), "example.com"+prmPath,
				jsonBody(http.StatusOK, prm(origin, origin, "https://as2.example.com"))),
			wantErr: "is not listed in authorization_servers",
		},
		{
			name:    "auth.issuer must match the only authorization server",
			routes:  signInSite(withAuth(discovery.Auth{Issuer: "https://as2.example.com"})),
			wantErr: "does not match protected resource authorization_servers",
		},

		// Protected resource metadata failures: no fallback to issuerless (§3.2).
		{
			name:    "protected resource metadata server error",
			routes:  with(signInSite(), "example.com"+prmPath, rawBody(http.StatusInternalServerError, "{}")),
			wantErr: "domain protected resource metadata returned HTTP 500",
		},
		{
			name:    "protected resource metadata is not JSON",
			routes:  with(signInSite(), "example.com"+prmPath, rawBody(http.StatusOK, "<html>")),
			wantErr: "decode protected resource metadata",
		},
		{
			name:    "protected resource metadata is invalid",
			routes:  with(signInSite(), "example.com"+prmPath, jsonBody(http.StatusOK, prm("http://example.com", origin))),
			wantErr: "invalid protected resource metadata",
		},
		{
			name: "protected resource metadata names another resource",
			routes: with(signInSite(), "example.com"+prmPath,
				jsonBody(http.StatusOK, prm("https://other.example.com", origin))),
			wantErr: `resource "https://other.example.com" does not match "https://example.com"`,
		},
		{
			name: "protected resource metadata follows HTTPS redirects",
			routes: with(with(signInSite(), "example.com"+prmPath, redirectTo("https://meta.example.com/prm.json")),
				"meta.example.com/prm.json", jsonBody(http.StatusOK, prm(origin, origin))),
			want: &signIn,
		},
		{
			name:    "protected resource metadata redirect to plain HTTP",
			routes:  with(signInSite(), "example.com"+prmPath, redirectTo("http://meta.example.com/prm.json")),
			wantErr: "non-HTTPS redirect rejected",
		},
		{
			name:    "protected resource metadata over the size limit",
			routes:  with(signInSite(), "example.com"+prmPath, paddedJSON(http.StatusOK, prm(origin, origin), limit+1)),
			wantErr: "response exceeds",
		},

		// Authorization server metadata failures (§3.2, RFC 8414).
		{
			name:    "authorization server metadata missing",
			routes:  with(signInSite(), "example.com"+asmPath, rawBody(http.StatusNotFound, "")),
			wantErr: "returned HTTP 404",
		},
		{
			name:    "authorization server metadata is not JSON",
			routes:  with(signInSite(), "example.com"+asmPath, rawBody(http.StatusOK, "<html>")),
			wantErr: "decode authorization server metadata",
		},
		{
			name: "authorization server metadata is invalid",
			routes: with(signInSite(), "example.com"+asmPath, jsonBody(http.StatusOK, func() any {
				m := asm(origin, origin)
				m.GrantTypesSupported = []string{discovery.GrantAuthorizationCode} // refresh_token is required
				return m
			}())),
			wantErr: "invalid authorization server metadata",
		},
		{
			name:    "authorization server issuer must match character for character",
			routes:  with(signInSite(), "example.com"+asmPath, jsonBody(http.StatusOK, asm(origin+"/", origin))),
			wantErr: `authorization server issuer "https://example.com/" does not match expected "https://example.com"`,
		},
		{
			name: "authorization server protected_resources must list the domain",
			routes: with(signInSite(), "example.com"+asmPath,
				jsonBody(http.StatusOK, asm(origin, "https://other.example.com"))),
			wantErr: `protected_resources does not include "https://example.com"`,
		},
		{
			name:    "authorization server metadata redirect to plain HTTP",
			routes:  with(signInSite(), "example.com"+asmPath, redirectTo("http://example.com"+asmPath)),
			wantErr: "non-HTTPS redirect rejected",
		},

		// poppy.json location, input forms and redirects (§3).
		{
			name:   "https URL with path and query",
			input:  "https://example.com/some/page?x=1",
			routes: issuerlessSite(),
			want:   &issuerless,
		},
		{
			name:   "upper-case scheme and host with surrounding spaces",
			input:  "  HTTPS://EXAMPLE.COM  ",
			routes: issuerlessSite(),
			want:   &wantCompany{finalURL: "https://EXAMPLE.COM" + poppyPath, domain: "example.com", audience: origin},
		},
		// §3.1: Personal Agents use a Company on another port only when configured to
		// on purpose; organization.domain then carries the port.
		{
			name:         "non-default port refused by default",
			input:        "example.com:8443",
			routes:       port8443Site(),
			wantErr:      `refusing Company "example.com:8443" on port 8443`,
			wantRequests: []string{},
		},
		{
			name:         "non-default port refused with WithAllowNonDefaultPorts(false)",
			input:        "https://example.com:8443/",
			opts:         []agent.DiscoverOption{agent.WithAllowNonDefaultPorts(false)},
			routes:       port8443Site(),
			wantErr:      `refusing Company "example.com:8443" on port 8443`,
			wantRequests: []string{},
		},
		{
			name:         "redirect to a non-default port refused by default",
			routes:       with(port8443Site(), "example.com"+poppyPath, redirectTo("https://example.com:8443"+poppyPath)),
			wantErr:      `refusing Company "example.com:8443" on port 8443`,
			wantRequests: []string{"example.com" + poppyPath},
		},
		{
			name: "redirect through a non-default port refused by default",
			routes: with(with(issuerlessSite(), "example.com"+poppyPath, redirectTo("https://example.com:8443/hop")),
				"example.com:8443/hop", redirectTo("https://www.example.com"+poppyPath)),
			wantErr:      `refusing Company "example.com:8443" on port 8443`,
			wantRequests: []string{"example.com" + poppyPath},
		},
		{
			// The protected resource metadata is the Company's own, so its 404 there
			// would decide that the Company has no issuer (§3.2).
			name:         "protected resource metadata redirect to a non-default port refused by default",
			routes:       with(issuerlessSite(), "example.com"+prmPath, redirectTo("https://example.com:8443"+prmPath)),
			wantErr:      `refusing Company "example.com:8443" on port 8443`,
			wantRequests: []string{"example.com" + poppyPath, "example.com" + prmPath},
		},
		{
			name: "protected resource metadata redirect to a non-default port with WithAllowNonDefaultPorts",
			opts: allowPorts,
			routes: with(with(signInSite(), "example.com"+prmPath, redirectTo("https://example.com:8443"+prmPath)),
				"example.com:8443"+prmPath, jsonBody(http.StatusOK, prm(origin, origin))),
			want: &signIn,
		},
		{
			name:   "non-default port is part of organization.domain",
			input:  "example.com:8443",
			opts:   allowPorts,
			routes: port8443Site(),
			want:   &port8443,
		},
		{
			name:   "redirect to a non-default port with WithAllowNonDefaultPorts",
			opts:   allowPorts,
			routes: with(port8443Site(), "example.com"+poppyPath, redirectTo("https://example.com:8443"+poppyPath)),
			want:   &port8443,
		},
		{
			// §3.1: organization.domain carries the port only when it isn't 443.
			name:   "explicit default port in the input",
			input:  "https://example.com:443",
			routes: issuerlessSite(),
			want:   &wantCompany{finalURL: "https://example.com:443" + poppyPath, domain: "example.com", audience: origin},
		},
		{
			name: "redirect to an explicit default port",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:     redirectTo("https://www.example.com:443" + poppyPath),
				"www.example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("www.example.com")),
			},
			want: &wantCompany{
				finalURL: "https://www.example.com:443" + poppyPath, domain: "www.example.com", audience: "https://www.example.com",
			},
		},
		{
			name: "redirect to another host that speaks for itself",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:     redirectTo("https://www.example.com" + poppyPath),
				"www.example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("www.example.com")),
			},
			want: &wantCompany{
				finalURL: "https://www.example.com" + poppyPath, domain: "www.example.com", audience: "https://www.example.com",
			},
			wantRequests: []string{"example.com" + poppyPath, "www.example.com" + poppyPath, "www.example.com" + prmPath},
		},
		{
			name: "four redirects",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:   redirectTo("https://a.example.com" + poppyPath),
				"a.example.com" + poppyPath: redirectTo("https://b.example.com" + poppyPath),
				"b.example.com" + poppyPath: redirectTo("https://c.example.com" + poppyPath),
				"c.example.com" + poppyPath: redirectTo("https://d.example.com" + poppyPath),
				"d.example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("d.example.com")),
			},
			want: &wantCompany{
				finalURL: "https://d.example.com" + poppyPath, domain: "d.example.com", audience: "https://d.example.com",
			},
		},
		{
			name:    "redirect loop",
			routes:  map[string]http.Handler{"example.com" + poppyPath: redirectTo(origin + poppyPath)},
			wantErr: "too many redirects",
		},
		{
			name: "redirect to plain HTTP",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: redirectTo("http://www.example.com" + poppyPath),
			},
			wantErr:      "non-HTTPS redirect rejected",
			wantRequests: []string{"example.com" + poppyPath},
		},
		{
			name: "redirect that ends at another path",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:         redirectTo("https://www.example.com/poppy.json"),
				"www.example.com" + "/poppy.json": jsonBody(http.StatusOK, poppyDoc("www.example.com")),
			},
			wantErr: "redirect ended at invalid URL",
		},
		{
			name: "redirect that ends with a query string",
			routes: map[string]http.Handler{
				"example.com" + poppyPath:     redirectTo("https://www.example.com" + poppyPath + "?v=1"),
				"www.example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("www.example.com")),
			},
			wantErr: "redirect ended at invalid URL",
		},
		{
			name: "organization.domain names another host",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("other.example.com")),
			},
			wantErr: `organization.domain "other.example.com" does not match serving host "example.com"`,
		},
		{
			name: "organization.domain must not name the default port",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com:443")),
			},
			wantErr: "does not match serving host",
		},
		{
			name:  "organization.domain must not name the default port, even when the URL does",
			input: "https://example.com:443",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: jsonBody(http.StatusOK, poppyDoc("example.com:443")),
			},
			wantErr: `organization.domain "example.com:443" does not match serving host "example.com"`,
		},
		{
			name:    "poppy.json missing",
			routes:  map[string]http.Handler{},
			wantErr: "HTTP 404",
		},
		{
			name:    "poppy.json server error",
			routes:  map[string]http.Handler{"example.com" + poppyPath: rawBody(http.StatusInternalServerError, "{}")},
			wantErr: "HTTP 500",
		},
		{
			name:    "poppy.json is not JSON",
			routes:  map[string]http.Handler{"example.com" + poppyPath: rawBody(http.StatusOK, "<html>")},
			wantErr: "decode poppy.json",
		},
		{
			name: "poppy.json is invalid",
			routes: map[string]http.Handler{"example.com" + poppyPath: jsonBody(http.StatusOK,
				poppyDoc("example.com", func(d *discovery.Document) { d.Organization.Name = "" }))},
			wantErr: "invalid poppy.json",
		},
		{
			name: "poppy.json at the size limit",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: paddedJSON(http.StatusOK, poppyDoc("example.com"), limit),
			},
			want: &issuerless,
		},
		{
			name: "poppy.json over the size limit",
			routes: map[string]http.Handler{
				"example.com" + poppyPath: paddedJSON(http.StatusOK, poppyDoc("example.com"), limit+1),
			},
			wantErr: "response exceeds",
		},

		// Input validation happens before any request.
		{name: "empty input", input: "   ", wantErr: "empty", wantRequests: []string{}},
		{name: "http URL", input: "http://example.com", wantErr: "must be a domain or https URL", wantRequests: []string{}},
		{name: "other scheme", input: "ftp://example.com", wantErr: "must be a domain or https URL", wantRequests: []string{}},
		{name: "https URL without host", input: "https://", wantErr: "must be a domain or https URL", wantRequests: []string{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.want == nil) == (tc.wantErr == "") {
				t.Fatal("test case must set exactly one of want and wantErr")
			}
			fw := newFakeWeb(t, tc.routes)
			input := tc.input
			if input == "" {
				input = "example.com"
			}
			client := agent.NewDiscoveryClient(append([]agent.DiscoverOption{agent.WithHTTPClient(fw.client())}, tc.opts...)...)
			got, err := client.Discover(t.Context(), input)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Discover(%q) error = %v, want it to contain %q", input, err, tc.wantErr)
				}
				if got != nil {
					t.Errorf("Discover(%q) returned %+v with its error", input, got)
				}
			} else {
				if err != nil {
					t.Fatalf("Discover(%q) error: %v (requests: %q)", input, err, fw.requested())
				}
				w := tc.want
				if got.FinalURL != w.finalURL || got.Domain != w.domain || got.Issuer != w.issuer ||
					got.Audience != w.audience || got.SignInEnabled() != w.signIn || (got.ProtectedResource != nil) != w.hasPRM {
					t.Fatalf("Discover(%q) = {FinalURL:%q Domain:%q Issuer:%q Audience:%q SignIn:%v PRM:%v}, want %+v",
						input, got.FinalURL, got.Domain, got.Issuer, got.Audience, got.SignInEnabled(), got.ProtectedResource != nil, *w)
				}
				if got.Document == nil || got.Document.Organization.Domain != w.domain {
					t.Errorf("Document = %+v, want organization.domain %q", got.Document, w.domain)
				}
				if (got.AuthServer != nil) != (w.issuer != "") {
					t.Errorf("AuthServer = %+v, want it set iff there is an issuer (%q)", got.AuthServer, w.issuer)
				}
				if got.AuthServer != nil && got.AuthServer.Issuer != w.issuer {
					t.Errorf("AuthServer.Issuer = %q, want %q", got.AuthServer.Issuer, w.issuer)
				}
			}
			if tc.wantRequests != nil {
				if reqs := fw.requested(); !slices.Equal(reqs, tc.wantRequests) {
					t.Errorf("requests = %q, want %q", reqs, tc.wantRequests)
				}
			}
		})
	}
}

// TestDiscoverDefaultTransportRefusesPrivateIPs checks that, without WithHTTPClient,
// Discover dials through identity.NewSafeTransport and never connects to a loopback
// Company (§3), and that WithAllowPrivateIPs lifts only that check. The httptest
// server is not on port 443, so every client here also sets WithAllowNonDefaultPorts.
func TestDiscoverDefaultTransportRefusesPrivateIPs(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	srv.Config.ErrorLog = discardLogger() // the TLS handshake failure below is expected
	srv.StartTLS()
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		input string
		opts  []agent.DiscoverOption
	}{
		{"IP literal", srv.URL, nil},
		{"host name resolving to loopback", "localhost:" + port, nil},
		{"nil HTTP client keeps the safe transport", srv.URL, []agent.DiscoverOption{agent.WithHTTPClient(nil)}},
		{"WithAllowPrivateIPs(false)", srv.URL, []agent.DiscoverOption{agent.WithAllowPrivateIPs(false)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]agent.DiscoverOption{agent.WithAllowNonDefaultPorts(true)}, tc.opts...)
			_, err := agent.NewDiscoveryClient(opts...).Discover(t.Context(), tc.input)
			if err == nil || !strings.Contains(err.Error(), "non-public IP") {
				t.Fatalf("Discover(%q) error = %v, want a non-public IP refusal", tc.input, err)
			}
		})
	}

	// With private IPs allowed, the connection is made and TLS verification (system
	// roots, which do not include the httptest certificate) is what fails.
	_, err = agent.NewDiscoveryClient(agent.WithAllowPrivateIPs(true), agent.WithAllowNonDefaultPorts(true)).Discover(t.Context(), srv.URL)
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok {
		t.Fatalf("Discover with WithAllowPrivateIPs(true) error = %v, want a certificate verification error", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server handled %d requests, want 0", n)
	}
}

func TestDiscoverSendsHeaders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []agent.DiscoverOption
		wantUA string
	}{
		{"default User-Agent", nil, "poppy-go/1.0"},
		{"WithUserAgent", []agent.DiscoverOption{agent.WithUserAgent("acme-agent/2.0")}, "acme-agent/2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			record := func(h http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					seen = append(seen, r.URL.Path+" UA="+r.UserAgent()+" Accept="+r.Header.Get("Accept"))
					mu.Unlock()
					h.ServeHTTP(w, r)
				})
			}
			routes := signInSite()
			for k, h := range routes {
				routes[k] = record(h)
			}
			fw := newFakeWeb(t, routes)
			opts := append([]agent.DiscoverOption{agent.WithHTTPClient(fw.client())}, tc.opts...)
			if _, err := agent.NewDiscoveryClient(opts...).Discover(t.Context(), "example.com"); err != nil {
				t.Fatal(err)
			}
			suffix := " UA=" + tc.wantUA + " Accept=application/json"
			want := []string{poppyPath + suffix, prmPath + suffix, asmPath + suffix}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(seen, want) {
				t.Fatalf("requests = %q, want %q", seen, want)
			}
		})
	}
}

// blockingSite serves a poppy.json that never answers: the handler reports that the
// request arrived on started, waits until the client gives up and then drops the
// connection. Returning instead would send an empty 200, which net/http may still
// hand to a client whose request was just canceled.
func blockingSite(started chan<- struct{}) map[string]http.Handler {
	return map[string]http.Handler{
		"example.com" + poppyPath: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			started <- struct{}{}
			<-r.Context().Done()
			panic(http.ErrAbortHandler)
		}),
	}
}

func TestDiscoverStopsWhenContextIsCanceled(t *testing.T) {
	started := make(chan struct{}, 1)
	fw := newFakeWeb(t, blockingSite(started))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		<-started
		cancel()
	}()
	_, err := agent.NewDiscoveryClient(agent.WithHTTPClient(fw.client())).Discover(ctx, "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Discover error = %v, want context.Canceled", err)
	}
}

func TestDiscoverUsesHTTPClientTimeout(t *testing.T) {
	started := make(chan struct{}, 1)
	fw := newFakeWeb(t, blockingSite(started))
	// The test context outlives the client timeout by far: if WithHTTPClient dropped
	// the timeout, Discover would fail with the context deadline instead.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := agent.NewDiscoveryClient(agent.WithHTTPClient(&http.Client{
		Transport: fw.transport(),
		Timeout:   50 * time.Millisecond,
	}))
	_, err := client.Discover(ctx, "example.com")
	if err == nil || !strings.Contains(err.Error(), "Client.Timeout exceeded") {
		t.Fatalf("Discover error = %v, want the http.Client timeout", err)
	}
}

func TestSignInEnabled(t *testing.T) {
	var nilCompany *agent.DiscoveredCompany
	if nilCompany.SignInEnabled() {
		t.Error("nil DiscoveredCompany reports sign-in enabled")
	}
	authServer := &discovery.AuthorizationServerMetadata{Issuer: origin}
	for _, tc := range []struct {
		name string
		c    agent.DiscoveredCompany
		want bool
	}{
		{"issuer and metadata", agent.DiscoveredCompany{Issuer: origin, AuthServer: authServer}, true},
		{"no issuer", agent.DiscoveredCompany{AuthServer: authServer}, false},
		{"no metadata", agent.DiscoveredCompany{Issuer: origin}, false},
		{"auth.disabled", agent.DiscoveredCompany{
			Issuer: origin, AuthServer: authServer,
			Document: &discovery.Document{Auth: &discovery.Auth{Disabled: true}},
		}, false},
		{"auth without disabled", agent.DiscoveredCompany{
			Issuer: origin, AuthServer: authServer,
			Document: &discovery.Document{Auth: &discovery.Auth{}},
		}, true},
	} {
		if got := tc.c.SignInEnabled(); got != tc.want {
			t.Errorf("%s: SignInEnabled() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
