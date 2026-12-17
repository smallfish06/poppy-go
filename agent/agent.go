// Package agent implements the Personal Agent (client) side of Poppy 1.0:
// Company discovery (§3, §3.2), CIMD & JWKS self-hosting (§4.1), delegated key
// rotation and poppy_dlg issuance (§5.2), per-request Poppy-Session JWT signing,
// and RFC 7523 private_key_jwt client assertion signing.
package agent

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/discovery"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
)

const (
	// DefaultDelegationTTL is the default lifetime for poppy_dlg delegations (1 hour, <= 24h max).
	DefaultDelegationTTL = time.Hour

	// DefaultAssertionTTL is the default lifetime for client assertions (2 minutes, <= 5m max).
	DefaultAssertionTTL = 2 * time.Minute

	// DefaultDiscoveryMaxBodyBytes bounds discovery HTTP response bodies.
	DefaultDiscoveryMaxBodyBytes int64 = 256 * 1024
)

// methodRE matches a method that upper-cases to session-jwt.schema.json's htm
// pattern ^[A-Z]+$. It is checked before upper-casing, because strings.ToUpper
// maps some non-ASCII letters to ASCII ones ("ſ" to "S").
var methodRE = regexp.MustCompile(`^[A-Za-z]+$`)

// DiscoveredCompany holds the verified result of discovering a Company per Poppy 1.0 §3 & §3.2.
type DiscoveredCompany struct {
	FinalURL          string
	Domain            string
	Document          *discovery.Document
	ProtectedResource *discovery.ProtectedResourceMetadata
	AuthServer        *discovery.AuthorizationServerMetadata

	// Issuer is the Company's verified OAuth issuer URL, or empty if the Company is issuerless.
	Issuer string
	// Audience is the Company's identifier (§3.2): Issuer when present, otherwise "https://{domain}".
	Audience string
}

// SignInEnabled reports whether the Company supports Personal Agent OAuth sign-in (§3.2).
func (c *DiscoveredCompany) SignInEnabled() bool {
	if c == nil || c.Issuer == "" || c.AuthServer == nil {
		return false
	}
	if c.Document != nil && c.Document.Auth != nil && c.Document.Auth.Disabled {
		return false
	}
	return true
}

// DiscoverOption configures DiscoveryClient.
type DiscoverOption func(*DiscoveryClient)

// WithHTTPClient supplies a custom *http.Client transport/timeout for DiscoveryClient.
// When c.Transport is non-nil it replaces identity.NewSafeTransport, so
// WithAllowPrivateIPs has no effect and the caller owns any SSRF / proxy protections.
func WithHTTPClient(c *http.Client) DiscoverOption {
	return func(d *DiscoveryClient) {
		if c != nil {
			d.transport = c.Transport
			if c.Timeout > 0 {
				d.timeout = c.Timeout
			}
		}
	}
}

// WithAllowPrivateIPs allows connecting to loopback/private IPs during local tests.
// The default transport ignores HTTP_PROXY / HTTPS_PROXY either way (see
// identity.NewSafeTransport); supply your own with WithHTTPClient to use a proxy.
func WithAllowPrivateIPs(allow bool) DiscoverOption {
	return func(d *DiscoveryClient) {
		d.allowPrivateIPs = allow
	}
}

// WithAllowNonDefaultPorts lets Discover use a Company on a port other than 443,
// whether domainOrURL names the port or a redirect of its poppy.json or protected
// resource metadata leads to it. Personal Agents use a Company on another port only
// when configured to on purpose, such as for testing (§3.1), so by default Discover
// refuses such a Company before sending it any request. The OAuth issuer, and its
// metadata, may be on any port.
func WithAllowNonDefaultPorts(allow bool) DiscoverOption {
	return func(d *DiscoveryClient) {
		d.allowNonDefaultPorts = allow
	}
}

// WithUserAgent sets the User-Agent header sent during Company discovery.
func WithUserAgent(ua string) DiscoverOption {
	return func(d *DiscoveryClient) {
		d.userAgent = ua
	}
}

// DiscoveryClient discovers and verifies a Company's poppy.json, RFC 9728 Protected
// Resource Metadata, and RFC 8414 OAuth Authorization Server Metadata (§3, §3.2).
type DiscoveryClient struct {
	transport            http.RoundTripper
	timeout              time.Duration
	maxBodyBytes         int64
	allowPrivateIPs      bool
	allowNonDefaultPorts bool
	userAgent            string
}

// NewDiscoveryClient constructs an SSRF-safe Poppy 1.0 discovery client.
func NewDiscoveryClient(opts ...DiscoverOption) *DiscoveryClient {
	d := &DiscoveryClient{
		timeout:      10 * time.Second,
		maxBodyBytes: DefaultDiscoveryMaxBodyBytes,
		userAgent:    "poppy-go/1.0",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	if d.transport == nil {
		d.transport = identity.NewSafeTransport(d.allowPrivateIPs)
	}
	return d
}

// Discover resolves and validates a Company from a domain (e.g. "goinsider.kr") or HTTPS URL.
// The Company must be on port 443 unless WithAllowNonDefaultPorts is set (§3.1).
func (d *DiscoveryClient) Discover(ctx context.Context, domainOrURL string) (*DiscoveredCompany, error) {
	targetURL, err := wellKnownPoppyURL(domainOrURL)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(targetURL); err != nil {
		return nil, err
	} else if err := d.checkCompanyPort(u); err != nil {
		return nil, err
	}
	// The port check also runs on every redirect, so a poppy.json that redirects
	// to another port is refused before any request is sent there.
	httpClient := d.httpsRedirectClient(5, d.checkCompanyPort)
	body, finalURL, status, err := d.doGet(ctx, httpClient, targetURL)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", finalURL.String(), status)
	}
	// §3: Final URL path MUST be /.well-known/poppy.json with no query string.
	if finalURL.Path != poppy.WellKnownPoppyPath || finalURL.RawQuery != "" {
		return nil, fmt.Errorf("poppy.json redirect ended at invalid URL %q", finalURL.String())
	}

	var doc discovery.Document
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode poppy.json: %w", err)
	}
	if err := doc.Validate(); err != nil {
		return nil, fmt.Errorf("invalid poppy.json: %w", err)
	}
	// §3.1: organization.domain is the host that served the document after redirects,
	// with its port only when that isn't 443.
	servingHost := finalURL.Host
	if finalURL.Port() == "443" {
		servingHost = strings.TrimSuffix(servingHost, ":443")
	}
	if !strings.EqualFold(doc.Organization.Domain, servingHost) {
		return nil, fmt.Errorf("organization.domain %q does not match serving host %q", doc.Organization.Domain, servingHost)
	}

	domainResource := "https://" + strings.ToLower(doc.Organization.Domain)
	res := &DiscoveredCompany{
		FinalURL: finalURL.String(),
		Domain:   doc.Organization.Domain,
		Document: &doc,
		Audience: domainResource,
	}

	// §3.2: Discover OAuth issuer from https://{organization.domain}/.well-known/oauth-protected-resource.
	prmURL := domainResource + poppy.WellKnownProtectedResourcePath
	// It is the Company's own metadata, so its redirects get the same port check.
	prmBody, _, prmStatus, err := d.doGet(ctx, d.httpsRedirectClient(3, d.checkCompanyPort), prmURL)
	if err != nil {
		return nil, fmt.Errorf("fetch domain protected resource metadata %s: %w", prmURL, err)
	}
	if prmStatus == http.StatusNotFound {
		if err := ensureIssuerlessAllowed(&doc); err != nil {
			return nil, err
		}
		return res, nil
	}
	if prmStatus != http.StatusOK {
		return nil, fmt.Errorf("domain protected resource metadata returned HTTP %d", prmStatus)
	}

	var prm discovery.ProtectedResourceMetadata
	if err := json.Unmarshal(prmBody, &prm); err != nil {
		return nil, fmt.Errorf("decode protected resource metadata: %w", err)
	}
	if err := prm.Validate(); err != nil {
		return nil, fmt.Errorf("invalid protected resource metadata: %w", err)
	}
	if !strings.EqualFold(prm.Resource, domainResource) {
		return nil, fmt.Errorf("protected resource metadata resource %q does not match %q", prm.Resource, domainResource)
	}
	res.ProtectedResource = &prm

	if len(prm.AuthorizationServers) == 0 {
		if err := ensureIssuerlessAllowed(&doc); err != nil {
			return nil, err
		}
		return res, nil
	}

	issuer, err := selectIssuer(&doc, prm.AuthorizationServers)
	if err != nil {
		return nil, err
	}

	// Fetch RFC 8414 Authorization Server Metadata and verify issuer + protected_resources (§3.2).
	asmURL, err := rfc8414MetadataURL(issuer)
	if err != nil {
		return nil, err
	}
	asmBody, _, asmStatus, err := d.doGet(ctx, d.httpsRedirectClient(3, nil), asmURL)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata %s: %w", asmURL, err)
	}
	if asmStatus != http.StatusOK {
		return nil, fmt.Errorf("authorization server metadata %s returned HTTP %d", asmURL, asmStatus)
	}
	var asm discovery.AuthorizationServerMetadata
	if err := json.Unmarshal(asmBody, &asm); err != nil {
		return nil, fmt.Errorf("decode authorization server metadata: %w", err)
	}
	if err := asm.Validate(); err != nil {
		return nil, fmt.Errorf("invalid authorization server metadata: %w", err)
	}
	if asm.Issuer != issuer {
		return nil, fmt.Errorf("authorization server issuer %q does not match expected %q", asm.Issuer, issuer)
	}
	hasDomain := slices.ContainsFunc(asm.ProtectedResources, func(pr string) bool {
		return strings.EqualFold(pr, domainResource)
	})
	if !hasDomain {
		return nil, fmt.Errorf("authorization server protected_resources does not include %q", domainResource)
	}

	res.Issuer = issuer
	res.Audience = issuer
	res.AuthServer = &asm
	return res, nil
}

func ensureIssuerlessAllowed(doc *discovery.Document) error {
	if doc.Auth != nil && doc.Auth.Issuer != "" {
		return errors.New("poppy.json sets auth.issuer but domain has no OAuth issuer")
	}
	if doc.Agent != nil {
		for _, p := range doc.Agent.Protocols {
			if p.Type == discovery.AgentProtocolPoppy && p.Access == "signed_in" {
				return errors.New("poppy.json requires signed_in access but domain has no OAuth issuer")
			}
		}
	}
	if _, hasMediated := doc.Extensions["mediated-sign-in"]; hasMediated {
		return errors.New("poppy.json advertises mediated-sign-in but domain has no OAuth issuer")
	}
	return nil
}

func selectIssuer(doc *discovery.Document, servers []string) (string, error) {
	chosen := ""
	if doc.Auth != nil {
		chosen = doc.Auth.Issuer
	}
	if len(servers) == 1 {
		if chosen != "" && chosen != servers[0] {
			return "", fmt.Errorf("auth.issuer %q does not match protected resource authorization_servers %v", chosen, servers)
		}
		return servers[0], nil
	}
	if chosen == "" {
		return "", errors.New("protected resource lists multiple authorization_servers; auth.issuer is required in poppy.json")
	}
	if !slices.Contains(servers, chosen) {
		return "", fmt.Errorf("auth.issuer %q is not listed in authorization_servers %v", chosen, servers)
	}
	return chosen, nil
}

func wellKnownPoppyURL(domainOrURL string) (string, error) {
	raw := strings.TrimSpace(domainOrURL)
	if raw == "" {
		return "", errors.New("domain or URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", domainOrURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", fmt.Errorf("target %q must be a domain or https URL", domainOrURL)
	}
	return "https://" + u.Host + poppy.WellKnownPoppyPath, nil
}

func rfc8414MetadataURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", fmt.Errorf("invalid issuer %q", issuer)
	}
	path := strings.TrimRight(u.Path, "/")
	return "https://" + u.Host + poppy.WellKnownAuthorizationServerPath + path, nil
}

// checkCompanyPort refuses a Company URL on a port other than 443 unless
// WithAllowNonDefaultPorts is set (§3.1).
func (d *DiscoveryClient) checkCompanyPort(u *url.URL) error {
	if d.allowNonDefaultPorts {
		return nil
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("refusing Company %q on port %s: Personal Agents use a Company on a port other than 443 only when configured to (§3.1, WithAllowNonDefaultPorts)", u.Host, port)
	}
	return nil
}

// httpsRedirectClient follows at most maxRedirects HTTPS redirects, each of which
// must also pass check when it is not nil.
func (d *DiscoveryClient) httpsRedirectClient(maxRedirects int, check func(*url.URL) error) *http.Client {
	return &http.Client{
		Transport: d.transport,
		Timeout:   d.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("non-HTTPS redirect rejected")
			}
			if check != nil {
				return check(req.URL)
			}
			return nil
		},
	}
}

func (d *DiscoveryClient) doGet(ctx context.Context, client *http.Client, target string) ([]byte, *url.URL, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if d.userAgent != "" {
		req.Header.Set("User-Agent", d.userAgent)
	}
	resp, err := client.Do(req) //nolint:gosec // SSRF mitigated by NewSafeTransport public-IP dialer
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// Callers use only the status of other responses: a protected resource
		// metadata 404 means "no issuer" (§3.2) whatever its body, so its size
		// must not turn that into an error.
		return nil, resp.Request.URL, resp.StatusCode, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, d.maxBodyBytes+1))
	if err != nil {
		return nil, resp.Request.URL, resp.StatusCode, err
	}
	if int64(len(body)) > d.maxBodyBytes {
		return nil, resp.Request.URL, resp.StatusCode, fmt.Errorf("response exceeds %d bytes", d.maxBodyBytes)
	}
	return body, resp.Request.URL, resp.StatusCode, nil
}

// Config configures a Personal Agent identity and signer.
type Config struct {
	ClientID     string
	ClientName   string
	LogoURI      string
	JWKSURI      string
	RedirectURIs []string
	RootKey      crypto.Signer // *ecdsa.PrivateKey (P-256) or *rsa.PrivateKey (2048-4096)
	RootKid      string
	Now          func() time.Time
}

// Agent represents a Poppy 1.0 Personal Agent capable of publishing CIMD/JWKS,
// issuing delegated keys (poppy_dlg), signing Poppy-Session JWTs, and signing
// RFC 7523 private_key_jwt client assertions.
type Agent struct {
	meta    identity.ClientMetadata
	rootKey crypto.Signer
	rootJWK identity.JWK
	rootAlg string
	now     func() time.Time
}

// New creates a Personal Agent identity and signer from cfg.
// If cfg.RootKey is nil, a fresh ECDSA P-256 root key is generated.
func New(cfg Config) (*Agent, error) {
	rootKey := cfg.RootKey
	if rootKey == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate P-256 root key: %w", err)
		}
		rootKey = k
	}
	var rootAlg string
	switch rootKey.(type) {
	case *ecdsa.PrivateKey:
		rootAlg = jws.AlgES256
	case *rsa.PrivateKey:
		rootAlg = jws.AlgPS384
	default:
		return nil, fmt.Errorf("unsupported root key type %T (must be *ecdsa.PrivateKey or *rsa.PrivateKey)", rootKey)
	}

	rootJWK, err := jws.FromPublicKey(rootKey.Public(), cfg.RootKid)
	if err != nil {
		return nil, err
	}
	redirects := cfg.RedirectURIs
	if redirects == nil {
		redirects = []string{}
	}
	meta := identity.ClientMetadata{ //nolint:gosec // TokenEndpointAuthMethod is an OAuth method name, not a credential
		ClientID:                cfg.ClientID,
		ClientName:              cfg.ClientName,
		LogoURI:                 cfg.LogoURI,
		JWKSURI:                 cfg.JWKSURI,
		RedirectURIs:            redirects,
		TokenEndpointAuthMethod: "private_key_jwt",
	}
	if err := meta.Validate(cfg.ClientID); err != nil {
		return nil, fmt.Errorf("invalid agent config: %w", err)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Agent{
		meta:    meta,
		rootKey: rootKey,
		rootJWK: rootJWK,
		rootAlg: rootAlg,
		now:     nowFn,
	}, nil
}

// ClientMetadata returns the agent's CIMD document (client-metadata.schema.json).
func (a *Agent) ClientMetadata() identity.ClientMetadata {
	return a.meta
}

// JWKS returns the agent's public JWKS document containing its root signing key.
func (a *Agent) JWKS() identity.JWKS {
	return identity.JWKS{Keys: []identity.JWK{a.rootJWK}}
}

// RootKid returns the key ID of the agent's root key.
func (a *Agent) RootKid() string {
	return a.rootJWK.Kid
}

// MetadataHandler returns an http.Handler serving the agent's CIMD JSON document.
func (a *Agent) MetadataHandler() http.Handler {
	body, _ := json.Marshal(a.meta)
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// JWKSHandler returns an http.Handler serving the agent's public JWKS document.
func (a *Agent) JWKSHandler() http.Handler {
	body, _ := json.Marshal(a.JWKS())
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// DelegatedKey holds a per-user ES256 delegated key and its signed poppy-delegation+jwt.
type DelegatedKey struct {
	PrivateKey *ecdsa.PrivateKey
	PublicJWK  identity.JWK
	Thumbprint string
	Delegation string
	ExpiresAt  time.Time
}

// NewDelegatedKey generates a fresh P-256 delegated key and signs a poppy-delegation+jwt
// vouching for it (§5.2). ttl must be > 0 and <= 24 hours (defaults to 1 hour).
func (a *Agent) NewDelegatedKey(ttl time.Duration) (*DelegatedKey, error) {
	if ttl <= 0 {
		ttl = DefaultDelegationTTL
	}
	if ttl > 24*time.Hour {
		return nil, errors.New("delegation ttl exceeds 24 hour maximum")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate delegated key: %w", err)
	}
	pubJWK, err := jws.FromPublicKey(&priv.PublicKey, "")
	if err != nil {
		return nil, err
	}
	tp, err := jws.Thumbprint(&pubJWK)
	if err != nil {
		return nil, err
	}
	// Minimal public EC JWK inside cnf.jwk (no private fields).
	cnfJWK := identity.JWK{
		Kty: pubJWK.Kty,
		Crv: pubJWK.Crv,
		X:   pubJWK.X,
		Y:   pubJWK.Y,
	}
	now := a.now()
	exp := now.Add(ttl)
	jti, err := randomID(18)
	if err != nil {
		return nil, err
	}
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{
		Alg: a.rootAlg,
		Typ: poppy.TypDelegationJWT,
		Kid: a.rootJWK.Kid,
	}
	payload := struct {
		Iss string `json:"iss"`
		Cnf struct {
			JWK identity.JWK `json:"jwk"`
		} `json:"cnf"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		JTI string `json:"jti"`
	}{
		Iss: a.meta.ClientID,
		Iat: now.Unix(),
		Exp: exp.Unix(),
		JTI: jti,
	}
	payload.Cnf.JWK = cnfJWK

	dlgJWT, err := jws.Sign(header, payload, a.rootKey)
	if err != nil {
		return nil, fmt.Errorf("sign delegation: %w", err)
	}
	return &DelegatedKey{
		PrivateKey: priv,
		PublicJWK:  cnfJWK,
		Thumbprint: tp,
		Delegation: dlgJWT,
		ExpiresAt:  exp,
	}, nil
}

// SignClientAssertion creates a signed RFC 7523 private_key_jwt client assertion addressed
// to companyIssuer (§4.1). ttl defaults to 2 minutes and must be <= 5 minutes.
func (a *Agent) SignClientAssertion(companyIssuer string, ttl time.Duration) (string, error) {
	if strings.TrimSpace(companyIssuer) == "" {
		return "", errors.New("companyIssuer is required")
	}
	if ttl <= 0 {
		ttl = DefaultAssertionTTL
	}
	if ttl > 5*time.Minute {
		return "", errors.New("client assertion ttl exceeds 5 minute maximum")
	}
	now := a.now()
	jti, err := randomID(18)
	if err != nil {
		return "", err
	}
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{
		Alg: a.rootAlg,
		Typ: "client-authentication+jwt",
		Kid: a.rootJWK.Kid,
	}
	payload := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		JTI string `json:"jti"`
	}{
		Iss: a.meta.ClientID,
		Sub: a.meta.ClientID,
		Aud: companyIssuer,
		Iat: now.Unix(),
		Exp: now.Add(ttl).Unix(),
		JTI: jti,
	}
	return jws.Sign(header, payload, a.rootKey)
}

// SessionOption customizes a new Personal Agent Session.
type SessionOption func(*Session)

// WithAgentID sets the optional agent_id claim sent on every request in the Session (§5.1).
func WithAgentID(agentID string) SessionOption {
	return func(s *Session) {
		s.agentID = agentID
	}
}

// WithSessionID sets an explicit sid instead of generating a random 128-bit+ sid.
func WithSessionID(sid string) SessionOption {
	return func(s *Session) {
		s.sid = sid
	}
}

// WithProtocolVersion sets the Poppy-Version header value (defaults to "1.0").
func WithProtocolVersion(version string) SessionOption {
	return func(s *Session) {
		s.version = version
	}
}

// WithExtensions declares Poppy-Extensions sent on every request in the Session (§3.4).
func WithExtensions(decls ...poppy.ExtensionDeclaration) SessionOption {
	return func(s *Session) {
		s.extensions = slices.Clone(decls)
	}
}

// WithDelegationTTL sets the lifetime for automatically issued/rotated delegated keys.
func WithDelegationTTL(ttl time.Duration) SessionOption {
	return func(s *Session) {
		if ttl > 0 {
			s.delegationTTL = ttl
		}
	}
}

// Session represents an active Personal Agent Session with one Company (§5).
// It automatically signs per-request Poppy-Session JWTs and rotates expiring delegated keys.
type Session struct {
	agent         *Agent
	audience      string
	userID        string
	sid           string
	agentID       string
	version       string
	extensions    []poppy.ExtensionDeclaration
	delegationTTL time.Duration

	mu        sync.Mutex
	delegated *DelegatedKey
}

// NewSession starts a new Poppy Session for (audience, userID) with a freshly
// generated random sid and delegated key (§5.2).
func (a *Agent) NewSession(audience, userID string, opts ...SessionOption) (*Session, error) {
	if strings.TrimSpace(audience) == "" {
		return nil, errors.New("audience is required")
	}
	if strings.TrimSpace(userID) == "" {
		return nil, errors.New("userID is required")
	}
	s := &Session{
		agent:         a,
		audience:      audience,
		userID:        userID,
		version:       poppy.ProtocolVersion,
		delegationTTL: DefaultDelegationTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.sid == "" {
		sid, err := randomID(18) // 24 base64url chars >= 22 minimum
		if err != nil {
			return nil, err
		}
		s.sid = sid
	}
	dk, err := a.NewDelegatedKey(s.delegationTTL)
	if err != nil {
		return nil, err
	}
	s.delegated = dk
	return s, nil
}

// SessionID returns this Session's sid.
func (s *Session) SessionID() string {
	return s.sid
}

// RotateDelegatedKey replaces the Session's delegated key with a fresh key and delegation (§5.2).
func (s *Session) RotateDelegatedKey() error {
	dk, err := s.agent.NewDelegatedKey(s.delegationTTL)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.delegated = dk
	s.mu.Unlock()
	return nil
}

// SignSessionJWT signs a single-request Poppy-Session JWT for (method, targetURL, optional accessToken).
//
// The JWT's htm is method upper-cased. session-jwt.schema.json allows only
// upper-case ASCII letters in htm, so an empty method, or one with any other
// character such as "M-SEARCH" or "GE T", returns an error instead of a JWT that
// Companies refuse.
func (s *Session) SignSessionJWT(method, targetURL, accessToken string) (string, error) {
	if !methodRE.MatchString(method) {
		return "", fmt.Errorf("invalid Session JWT method %q: htm must be ASCII letters (session-jwt.schema.json)", method)
	}
	htu, err := poppy.NormalizeHTU(targetURL)
	if err != nil {
		return "", err
	}
	now := s.agent.now()

	s.mu.Lock()
	dk := s.delegated
	if dk == nil || !now.Add(time.Minute).Before(dk.ExpiresAt) {
		fresh, err := s.agent.NewDelegatedKey(s.delegationTTL)
		if err != nil {
			s.mu.Unlock()
			return "", err
		}
		s.delegated = fresh
		dk = fresh
	}
	s.mu.Unlock()

	jti, err := randomID(18)
	if err != nil {
		return "", err
	}
	header := struct {
		Typ      string `json:"typ"`
		Alg      string `json:"alg"`
		Kid      string `json:"kid"`
		PoppyDlg string `json:"poppy_dlg"`
	}{
		Typ:      poppy.TypSessionJWT,
		Alg:      jws.AlgES256,
		Kid:      dk.Thumbprint,
		PoppyDlg: dk.Delegation,
	}
	payload := struct {
		Iss     string `json:"iss"`
		Aud     string `json:"aud"`
		SID     string `json:"sid"`
		Sub     string `json:"sub"`
		AgentID string `json:"agent_id,omitempty"`
		HTM     string `json:"htm"`
		HTU     string `json:"htu"`
		Iat     int64  `json:"iat"`
		JTI     string `json:"jti"`
		Ath     string `json:"ath,omitempty"`
	}{
		Iss:     s.agent.meta.ClientID,
		Aud:     s.audience,
		SID:     s.sid,
		Sub:     s.userID,
		AgentID: s.agentID,
		HTM:     strings.ToUpper(method),
		HTU:     htu,
		Iat:     now.Unix(),
		JTI:     jti,
	}
	if accessToken != "" {
		payload.Ath = poppy.AccessTokenHash(accessToken)
	}
	return jws.Sign(header, payload, dk.PrivateKey)
}

// SignRequest attaches Poppy-Session, Poppy-Version, and (if configured) Poppy-Extensions
// headers onto req. If req already carries an Authorization Bearer or DPoP token, `ath`
// is automatically bound to that token.
func (s *Session) SignRequest(req *http.Request) error {
	if req == nil || req.URL == nil {
		return errors.New("nil request or URL")
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet // net/http sends an empty Method as GET
	}
	_, accessToken, _ := poppy.ExtractAuthorizationToken(req.Header.Get(poppy.HeaderAuthorization))
	tok, err := s.SignSessionJWT(method, req.URL.String(), accessToken)
	if err != nil {
		return err
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(poppy.HeaderSession, tok)
	req.Header.Set(poppy.HeaderVersion, s.version)
	if ext := poppy.FormatExtensionsHeader(s.extensions); ext != "" {
		req.Header.Set(poppy.HeaderExtensions, ext)
	}
	return nil
}

func randomID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
