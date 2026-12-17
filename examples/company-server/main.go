// Command company-server runs a full-featured reference Poppy 1.0 Company server
// demonstrating every protocol layer in poppy-go:
//   - /.well-known/poppy.json, RFC 9728, RFC 8414 metadata (discovery)
//   - RFC 7523 private_key_jwt token endpoint (identity)
//   - Poppy-Session verification & OpenAPI/MCP resources (session, discovery)
//   - Tasks, Excluded Tasks, Skills Index, and Feedback (tasks)
//   - Browser Session Join (webjoin)
//   - Conversations with long-poll wait and SSE streaming (conversations)
//   - Operations v3 extension approval flow (operations)
//
// It can be validated end-to-end with the official Personal Agent Protocol 1.0
// Node conformance validator (personal-agent-protocol/kit/company/validate).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/discovery"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/operations"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/tasks"
	"github.com/smallfish06/poppy-go/webjoin"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "HTTPS listen address")
	domain := flag.String("domain", "", "Public host:port (defaults to -addr)")
	allowPrivate := flag.Bool("allow-private-ips", false, "Allow loopback/private agent client_id URLs and self-signed TLS (local testing only)")
	certOut := flag.String("cert-out", "", "Optional path to write the generated self-signed TLS cert PEM")
	testAgentDir := flag.String("test-agent-dir", "", "Optional directory containing validator agent.json and jwks.json to serve at /poppy-test/")
	flag.Parse()

	host := *domain
	if host == "" {
		host = *addr
	}
	origin := "https://" + host

	tlsCert, certPEM, err := generateSelfSignedCert(host)
	if err != nil {
		log.Fatalf("generate cert: %v", err)
	}
	if *certOut != "" {
		if err := os.WriteFile(*certOut, certPEM, 0o600); err != nil {
			log.Fatalf("write cert: %v", err)
		}
	}

	var fetcher *identity.HTTPFetcher
	if *allowPrivate {
		// Local test harness only: disable public-IP restriction and accept self-signed TLS
		// while still keeping NewSafeTransport's proxy-free configuration.
		tr := identity.NewSafeTransport(true)
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit -allow-private-ips local test mode only
		fetcher = identity.NewHTTPFetcher(
			identity.WithAllowPrivateIPs(true),
			identity.WithHTTPClient(&http.Client{Timeout: 5 * time.Second, Transport: tr}),
		)
	} else {
		fetcher = identity.NewHTTPFetcher()
	}
	replay := identity.NewMemoryReplayStore()
	sessStore := session.NewMemoryStore()

	sessVerifier := &session.Verifier{
		Audience:          origin,
		SupportedVersions: []string{poppy.ProtocolVersion},
		PublicBaseURL:     origin,
		Fetcher:           fetcher,
		Store:             sessStore,
		Replay:            replay,
	}
	assertVerifier := &identity.AssertionVerifier{
		Issuer:  origin,
		Fetcher: fetcher,
		Replay:  replay,
	}

	doc := &discovery.Document{
		ProtocolVersion: poppy.ProtocolVersion,
		Organization: discovery.Organization{
			Name:   "Poppy Go Example Company",
			Domain: host,
		},
		Auth: &discovery.Auth{
			Scopes: map[string]string{
				"items:read":               "Read catalog items and session state",
				webjoin.ScopeBrowserSignIn: "Use the website signed in with your approved access",
			},
			ScopeHints: map[string]discovery.ScopeHint{
				"items:read": {Changes: discovery.ChangesNone, PersonalData: false},
			},
		},
		Agent: &discovery.Agent{
			Protocols: []discovery.AgentProtocol{
				{
					Type:        discovery.AgentProtocolPoppy,
					Endpoint:    origin + "/poppy/conversations",
					Description: "Example Company conversational support agent",
				},
			},
		},
		Tasks: &discovery.Tasks{
			Endpoint: origin + "/poppy/tasks",
		},
		Web: &discovery.Web{
			BrowserSessionEndpoint: origin + "/poppy/browser-session",
		},
		APIs: []discovery.API{
			{
				Type:        discovery.APITypeOpenAPI,
				URL:         origin + "/openapi.json",
				Description: "Example catalog and session probe API",
			},
			{
				Type:        discovery.APITypeMCP,
				URL:         origin + "/mcp",
				Description: "Example Streamable HTTP MCP endpoint",
			},
		},
		Extensions: map[string][]discovery.ExtensionEntry{
			operations.ExtensionName: {
				{
					Version:  operations.ExtensionVersion,
					Endpoint: origin + "/poppy/operations",
				},
			},
		},
	}
	prm := &discovery.ProtectedResourceMetadata{
		Resource:             origin,
		AuthorizationServers: []string{origin},
		ScopesSupported:      []string{"items:read", webjoin.ScopeBrowserSignIn},
	}
	asm := &discovery.AuthorizationServerMetadata{
		Issuer:                                     origin,
		AuthorizationEndpoint:                      origin + "/oauth/authorize",
		TokenEndpoint:                              origin + "/oauth/token",
		RevocationEndpoint:                         origin + "/oauth/revoke",
		GrantTypesSupported:                        []string{discovery.GrantAuthorizationCode, discovery.GrantRefreshToken},
		ResponseTypesSupported:                     []string{"code"},
		CodeChallengeMethodsSupported:              []string{"S256"},
		TokenEndpointAuthMethodsSupported:          []string{"private_key_jwt"},
		TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256", "PS384"},
		ScopesSupported:                            []string{"items:read", webjoin.ScopeBrowserSignIn},
		ProtectedResources:                         []string{origin},
		ClientIDMetadataDocumentSupported:          true,
	}

	mux := http.NewServeMux()
	if err := discovery.Register(mux, doc, prm, asm); err != nil {
		log.Fatalf("register discovery: %v", err)
	}

	// Optional static serving for local Poppy validator test identity.
	if *testAgentDir != "" {
		serveFile := func(name string) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				http.ServeFile(w, r, filepath.Join(*testAgentDir, name))
			}
		}
		mux.HandleFunc("/poppy-test/agent.json", serveFile("agent.json"))
		mux.HandleFunc("/poppy-test/jwks.json", serveFile("jwks.json"))
	}

	// §7 OpenAPI 3.1
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"openapi": "3.1.0",
			"info":    map[string]any{"title": "Poppy Go Example API", "version": "1.0.0"},
			"servers": []map[string]any{{"url": origin}},
			"paths": map[string]any{
				"/api/items": map[string]any{
					"get": map[string]any{
						"operationId": "listItems",
						"summary":     "Session-verified probe endpoint",
						"responses":   map[string]any{"200": map[string]any{"description": "OK"}},
					},
				},
			},
		})
	})

	// §7 MCP + RFC 9728 protected resource metadata
	mcpPRM, err := discovery.ProtectedResourceHandler(&discovery.ProtectedResourceMetadata{
		Resource:               origin + "/mcp",
		AuthorizationServers:   []string{origin},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{"items:read"},
	})
	if err != nil {
		log.Fatalf("mcp prm: %v", err)
	}
	mux.Handle(poppy.WellKnownProtectedResourcePath+"/mcp", mcpPRM)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		mcpMetaURL := origin + poppy.WellKnownProtectedResourcePath + "/mcp"
		if _, tok, hasTok := poppy.ExtractAuthorizationToken(r.Header.Get(poppy.HeaderAuthorization)); hasTok && tok != "" {
			poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
				Scheme:           "Bearer",
				Error:            poppy.CodeInvalidToken,
				ResourceMetadata: mcpMetaURL,
			})
			return
		}
		poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
			Scheme:           "Bearer",
			ResourceMetadata: mcpMetaURL,
		})
	})

	// §5 Session-verified REST resource
	itemsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := session.FromContext(r.Context())
		if res.AccessToken != "" {
			poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
				Scheme: "Bearer",
				Error:  poppy.CodeInvalidToken,
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":   res.ClientID,
			"user_id":     res.UserID,
			"session_id":  res.SessionID,
			"new_session": res.NewSession,
		})
	})
	mux.Handle("/api/items", sessVerifier.Middleware()(itemsHandler))

	// §9 Tasks, Excluded Tasks, Skills Index, and Feedback
	skillContent := "# Example Skill\n\nUse `listItems` on OpenAPI or `items.search` on MCP.\n"
	skillDigest := sha256.Sum256([]byte(skillContent))
	mux.HandleFunc("/skills/catalog/SKILL.md", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte(skillContent))
	})

	tasksResp := &tasks.Response{
		ExcludedTasks: []tasks.ExcludedTask{
			{
				Task: "Delete company account permanently",
				Alternative: &tasks.Alternative{
					Instructions: "Use the account settings page or inspect items first via the catalog API.",
					References: []tasks.Reference{
						{Type: tasks.ReferenceTypeWeb, URL: origin + "/settings"},
						{Type: tasks.ReferenceTypeOpenAPI, URL: origin + "/openapi.json", OperationID: "listItems"},
						{Type: tasks.ReferenceTypeMCP, URL: origin + "/mcp", Tool: "items.search"},
					},
				},
			},
		},
		SkillIndex: &tasks.SkillIndex{
			Schema: tasks.SkillIndexSchemaV020,
			Skills: []tasks.Skill{
				{
					Name:        "catalog-guide",
					Description: "How to search the example catalog",
					Type:        tasks.SkillTypeMarkdown,
					URL:         "/skills/catalog/SKILL.md",
					Digest:      "sha256:" + hex.EncodeToString(skillDigest[:]),
				},
			},
		},
		Feedback: &tasks.FeedbackConfig{
			Endpoint: origin + "/poppy/feedback",
		},
	}
	if err := tasksResp.ValidateReferencesAgainstAPIs(doc.APIs); err != nil {
		log.Fatalf("tasks reference mismatch: %v", err)
	}
	tasksProv, err := tasks.StaticProvider(tasksResp)
	if err != nil {
		log.Fatalf("tasks provider: %v", err)
	}
	mux.Handle("/poppy/tasks", tasks.Handler(sessVerifier, tasksProv))
	mux.Handle("/poppy/feedback", tasks.FeedbackHandler(sessVerifier, func(_ context.Context, _ *session.Result, _ tasks.FeedbackReport) (*tasks.Alternative, error) {
		return &tasks.Alternative{
			Instructions: "Try searching items with the MCP server.",
			References: []tasks.Reference{
				{Type: tasks.ReferenceTypeMCP, URL: origin + "/mcp", Tool: "items.search"},
			},
		}, nil
	}))

	// §6 Browser Session Join
	joinHandler := &webjoin.Handler{
		Verifier: sessVerifier,
		Store:    webjoin.NewMemoryStore(),
	}
	joinHandler.Register(mux, "/poppy/browser-session")

	// Operations v3 extension: website approval endpoint + guarded REST action example
	opsStore := operations.NewMemoryStore()
	opsGuard := &operations.Guard{Store: opsStore}
	mux.Handle("/poppy/operations", &operations.EndpointHandler{
		Verifier: sessVerifier,
		Store:    opsStore,
	})
	mux.Handle("/api/exchanges", sessVerifier.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		res, _ := session.FromContext(r.Context())
		var ap *operations.Approval
		if raw := strings.TrimSpace(r.Header.Get(poppy.HeaderApproval)); raw != "" {
			parsed, err := operations.ParseApprovalHeader(raw)
			if err != nil {
				poppy.InvalidRequest(err.Error()).WriteJSON(w)
				return
			}
			ap = parsed
		}
		terms, _ := operations.MarshalTerms(map[string]any{
			"order_id":         "ord_7Hk2",
			"replacement_sku":  "stormline-insulated-m",
			"price_difference": map[string]string{"amount": "70.00", "currency": "USD"},
		})
		dec, err := opsGuard.Execute(r.Context(), operations.GuardInput{
			Session:  res,
			Owner:    operations.Owner{ClientID: res.ClientID, UserID: res.UserID},
			Channel:  operations.ChannelAPI,
			Approval: ap,
			Proposal: operations.Proposal{
				IDPrefix: "exc_",
				Summary:  "Exchange jacket on order ord_7Hk2 for Stormline Insulated (M) for $70.00 more.",
				Terms:    terms,
			},
		}, func(_ context.Context, approved operations.Approval) (operations.StoredOutcome, error) {
			body, _ := json.Marshal(map[string]any{"status": "exchanged", "operation_id": approved.OperationID})
			return operations.StoredOutcome{StatusCode: http.StatusOK, ContentType: "application/json", Body: body}, nil
		})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		switch dec.Kind {
		case operations.DecisionExtensionRequired:
			operations.ExtensionRequiredError(`Poppy-Extensions must declare "operations";v="3"`).WriteJSON(w)
		case operations.DecisionApprovalRequired:
			operations.WriteApprovalRequired(w, *dec.Operation)
		case operations.DecisionApprovalDeclined:
			operations.WriteApprovalDeclined(w, *dec.Declined)
		case operations.DecisionPerforming:
			operations.WritePerforming(w, dec.RetryAfter)
		case operations.DecisionPerformed:
			dec.Outcome.WriteTo(w)
		}
	})))

	// §8 Conversations
	convHandler := &conversations.Handler{
		Verifier: sessVerifier,
		Store:    conversations.NewMemoryStore(),
		AccountChallenges: []poppy.Challenge{
			{
				Scheme:           "Bearer",
				Scope:            "items:read",
				ResourceMetadata: origin + poppy.WellKnownProtectedResourcePath,
			},
		},
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, userMsg conversations.Message, reply conversations.ReplyFunc) {
			_ = reply(ctx, conversations.Message{
				AsOfRequest: userMsg.ID,
				Author: conversations.Author{
					Type: conversations.AuthorTypeAgent,
					Name: "Example Support Agent",
				},
				Text: new("Received your message."),
			})
		},
	}
	convHandler.Register(mux, "/poppy/conversations")

	// §4.1 OAuth Token endpoint verifying RFC 7523 private_key_jwt client assertions
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		if _, err := assertVerifier.VerifyFormRequest(r.Context(), r.PostForm); err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
			} else {
				http.Error(w, "invalid client", http.StatusUnauthorized)
			}
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "Unknown or expired grant",
		})
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
	}
	log.Printf("Poppy 1.0 example server listening on %s (probe: %s/api/items)", origin, origin)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func generateSelfSignedCert(hostPort string) (tls.Certificate, []byte, error) {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tlsCert, certPEM, nil
}
