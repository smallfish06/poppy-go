// Package identity implements Poppy 1.0 Personal Agent identity resolution
// (Client ID Metadata Documents / CIMD and JWKS with SSRF protections),
// RFC 7523 private_key_jwt client assertion verification, and pluggable JTI
// replay protection.
package identity

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/internal/jws"
)

const (
	// DefaultCacheTTL is the default cache duration for CIMD and JWKS documents.
	DefaultCacheTTL = 5 * time.Minute

	// DefaultMaxBodyBytes bounds fetched client metadata and JWKS documents.
	DefaultMaxBodyBytes int64 = 64 * 1024

	// DefaultHTTPTimeout is the default timeout for agent metadata fetches.
	DefaultHTTPTimeout = 5 * time.Second

	// DefaultMaxAssertionLifetime is Poppy §4.1's maximum client assertion lifetime (5 minutes).
	DefaultMaxAssertionLifetime = 5 * time.Minute

	// DefaultClockSkew is the default clock skew allowance for iat/exp checks.
	DefaultClockSkew = 30 * time.Second

	// DefaultMinRefreshInterval throttles forced JWKS refreshes on unknown kid.
	DefaultMinRefreshInterval = 15 * time.Second
)

// JWK is a public JSON Web Key (EC P-256 or RSA 2048-4096).
type JWK = jws.JWK

// JWKS is a JSON Web Key Set.
type JWKS = jws.JWKS

// Thumbprint computes the RFC 7638 SHA-256 thumbprint of a public JWK.
func Thumbprint(k *JWK) (string, error) {
	return jws.Thumbprint(k)
}

// JWKFromPublicKey builds a public JWK from an *ecdsa.PublicKey (P-256) or *rsa.PublicKey (2048-4096).
func JWKFromPublicKey(pub crypto.PublicKey, kid string) (JWK, error) {
	return jws.FromPublicKey(pub, kid)
}

// ClientMetadata represents a Personal Agent's CIMD document (client-metadata.schema.json, Poppy §4.1).
type ClientMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	JWKSURI                 string   `json:"jwks_uri"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

var loopbackRedirectRE = regexp.MustCompile(`^http://(127\.0\.0\.1|\[::1\])(:[0-9]+)?([/?#]|$)`)

// Validate verifies the client metadata document against Poppy §4.1 and client-metadata.schema.json.
func (m *ClientMetadata) Validate(expectedClientID string) error {
	if m == nil {
		return errors.New("client metadata is nil")
	}
	if m.ClientID == "" || m.ClientID != expectedClientID {
		return fmt.Errorf("client_id %q does not match fetched URL %q", m.ClientID, expectedClientID)
	}
	cidURL, err := parseStrictHTTPSURL(m.ClientID)
	if err != nil {
		return fmt.Errorf("client_id: %w", err)
	}
	if strings.TrimSpace(m.ClientName) == "" {
		return errors.New("client_name is required")
	}
	if m.TokenEndpointAuthMethod != "private_key_jwt" {
		return fmt.Errorf("token_endpoint_auth_method must be private_key_jwt, got %q", m.TokenEndpointAuthMethod)
	}
	if m.LogoURI != "" {
		if _, err := parseStrictHTTPSURL(m.LogoURI); err != nil {
			return fmt.Errorf("logo_uri: %w", err)
		}
	}
	jwksURL, err := parseStrictHTTPSURL(m.JWKSURI)
	if err != nil {
		return fmt.Errorf("jwks_uri: %w", err)
	}
	if !strings.EqualFold(jwksURL.Host, cidURL.Host) {
		return fmt.Errorf("jwks_uri host %q must match client_id host %q", jwksURL.Host, cidURL.Host)
	}
	if m.RedirectURIs == nil {
		return errors.New("redirect_uris is required")
	}
	for i, ru := range m.RedirectURIs {
		if loopbackRedirectRE.MatchString(ru) {
			continue
		}
		parsed, err := parseStrictHTTPSURL(ru)
		if err != nil {
			return fmt.Errorf("redirect_uris[%d]: %w", i, err)
		}
		if !strings.EqualFold(parsed.Host, cidURL.Host) {
			return fmt.Errorf("redirect_uris[%d] host %q must match client_id host %q", i, parsed.Host, cidURL.Host)
		}
	}
	return nil
}

// Fetcher resolves a Personal Agent's ClientMetadata and signing public keys.
type Fetcher interface {
	FetchMetadata(ctx context.Context, clientID string) (*ClientMetadata, error)
	FetchKey(ctx context.Context, clientID, kid string) (crypto.PublicKey, *ClientMetadata, error)
}

// FetcherOption configures HTTPFetcher.
type FetcherOption func(*HTTPFetcher)

// WithHTTPClient supplies a custom *http.Client for fetching CIMD and JWKS documents.
// When c.Transport is non-nil it replaces NewSafeTransport, so WithAllowPrivateIPs has
// no effect and the caller owns any SSRF / proxy protections. Redirect checking is
// still enforced per request.
func WithHTTPClient(c *http.Client) FetcherOption {
	return func(f *HTTPFetcher) {
		if c != nil {
			f.transport = c.Transport
			if c.Timeout > 0 {
				f.timeout = c.Timeout
			}
		}
	}
}

// WithCacheTTL sets the cache TTL for fetched CIMD and JWKS documents.
func WithCacheTTL(ttl time.Duration) FetcherOption {
	return func(f *HTTPFetcher) {
		if ttl >= 0 {
			f.cacheTTL = ttl
		}
	}
}

// WithAllowPrivateIPs allows connecting to loopback, private, and link-local IP addresses.
// Intended ONLY for local integration tests (Poppy §3 forbids private destinations in production).
// The fetcher ignores HTTP_PROXY / HTTPS_PROXY either way (see NewSafeTransport); supply
// your own transport with WithHTTPClient to go through a proxy.
func WithAllowPrivateIPs(allow bool) FetcherOption {
	return func(f *HTTPFetcher) {
		f.allowPrivateIPs = allow
	}
}

// WithMaxBodyBytes limits response body size for metadata and JWKS fetches.
func WithMaxBodyBytes(n int64) FetcherOption {
	return func(f *HTTPFetcher) {
		if n > 0 {
			f.maxBodyBytes = n
		}
	}
}

// WithUserAgent sets the User-Agent header sent when fetching agent metadata.
func WithUserAgent(ua string) FetcherOption {
	return func(f *HTTPFetcher) {
		f.userAgent = ua
	}
}

type cachedMetadata struct {
	meta      *ClientMetadata
	expiresAt time.Time
}

type cachedJWKS struct {
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
	expiresAt time.Time
	// unusable maps a kid whose JWK was skipped to the reason, so that a lookup of
	// a kid with no usable key can say why rather than "not found".
	unusable map[string]error
}

// maxCacheEntries bounds each of HTTPFetcher's CIMD and JWKS caches. Both are
// keyed by URLs the Personal Agent chooses, so without a bound any host serving
// valid CIMDs could grow them without limit.
const maxCacheEntries = 1024

// maxUnusableKids bounds how many skipped kids a cached JWKS keeps a reason for,
// besides the kid looked up when it was fetched. A JWKS may list thousands of
// JWKs, and a reason per kid would make each cached document cost far more
// memory than its usable keys.
const maxUnusableKids = 16

// HTTPFetcher resolves and caches Personal Agent CIMD documents and JWKS key sets
// with SSRF-safe public-IP dialing and strict HTTPS/redirect rules (Poppy §3, §4.1).
// Each cache holds at most 1024 documents: storing one into a cache full of
// unexpired documents evicts an arbitrary one. The bound counts documents, not
// bytes: a cached JWKS keeps every usable key it lists, so its size grows with
// the body limit (DefaultMaxBodyBytes, or WithMaxBodyBytes).
type HTTPFetcher struct {
	transport          http.RoundTripper
	timeout            time.Duration
	cacheTTL           time.Duration
	maxBodyBytes       int64
	allowPrivateIPs    bool
	userAgent          string
	minRefreshInterval time.Duration
	now                func() time.Time

	mu            sync.RWMutex
	metaCache     map[string]cachedMetadata
	jwksCache     map[string]cachedJWKS
	lastMetaPrune time.Time
	lastJWKSPrune time.Time
}

var defaultHTTPFetcher = sync.OnceValue(func() *HTTPFetcher {
	return NewHTTPFetcher()
})

// DefaultFetcher returns the process-wide default production-safe HTTPFetcher
// shared by verifiers whose Fetcher field is left nil.
func DefaultFetcher() *HTTPFetcher {
	return defaultHTTPFetcher()
}

// NewHTTPFetcher constructs a production-safe CIMD & JWKS fetcher.
func NewHTTPFetcher(opts ...FetcherOption) *HTTPFetcher {
	f := &HTTPFetcher{
		timeout:            DefaultHTTPTimeout,
		cacheTTL:           DefaultCacheTTL,
		maxBodyBytes:       DefaultMaxBodyBytes,
		userAgent:          "poppy-go/1.0",
		minRefreshInterval: DefaultMinRefreshInterval,
		now:                time.Now,
		metaCache:          make(map[string]cachedMetadata),
		jwksCache:          make(map[string]cachedJWKS),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	if f.transport == nil {
		f.transport = NewSafeTransport(f.allowPrivateIPs)
	}
	return f
}

// NewSafeTransport returns an *http.Transport whose DialContext verifies that every
// resolved IP address is globally routable (see IsPublicIP; per Poppy §3) unless
// allowPrivateIPs is true.
//
// The transport never uses HTTP_PROXY / HTTPS_PROXY, whatever allowPrivateIPs is:
// through a proxy, DialContext would only see the proxy's address, and the proxy
// would then reach the agent-supplied destination without any IP check. Callers
// that must go through a proxy supply their own transport and own that check.
func NewSafeTransport(allowPrivateIPs bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if allowPrivateIPs {
		tr.DialContext = dialer.DialContext
		return tr
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if !IsPublicIP(ip) {
				return nil, fmt.Errorf("refusing connection to non-public IP %s", ip)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		var lastErr error
		for _, ip := range ips {
			if !IsPublicIP(ip) {
				return nil, fmt.Errorf("host %q resolved to non-public IP %s", host, ip)
			}
		}
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return tr
}

// nonPublicIPv4Prefixes lists IANA special-purpose IPv4 ranges (RFC 6890 and
// successors) that the netip.Addr predicates in IsPublicIP do not already cover.
var nonPublicIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791); 0.0.0.0 reaches the local host on Linux
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space / CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, incl. limited broadcast 255.255.255.255 (RFC 1112, RFC 919)
}

// ipv6GlobalUnicast is the only IPv6 range that holds publicly routable unicast
// addresses (RFC 4291). Everything outside it is refused except the NAT64
// well-known prefix (see nat64WellKnown), including local-use NAT64 64:ff9b:1::/48,
// IPv4-compatible ::/96, discard-only 100::/64, SRv6 5f00::/16, ULA fc00::/7,
// link-local fe80::/10, and multicast ff00::/8.
var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// nat64WellKnown is the NAT64 well-known prefix (RFC 6052). On IPv6-only networks
// with DNS64, every IPv4-only host resolves into it, so it is accepted when the
// IPv4 address in its last 32 bits is public, and refused otherwise (e.g.
// 64:ff9b::a9fe:a9fe translates to 169.254.169.254).
var nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")

// nonPublicIPv6Prefixes lists special-purpose ranges inside 2000::/3.
var nonPublicIPv6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("2001::/23"),     // IETF protocol assignments, incl. Teredo 2001::/32 (embeds IPv4) and ORCHID
	netip.MustParsePrefix("2001:db8::/32"), // documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),     // 6to4: embeds an arbitrary IPv4 address, private ranges included (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),     // documentation (RFC 9637)
}

// IsPublicIP reports whether ip is a publicly routable unicast address. It refuses
// loopback, private (RFC 1918, ULA), CGNAT, link-local, multicast, unspecified,
// documentation, benchmarking and reserved ranges, and the IPv6 transition ranges
// 6to4, Teredo and local-use NAT64. IPv4-mapped IPv6 addresses and addresses in the
// NAT64 well-known prefix 64:ff9b::/96 are checked as the IPv4 address they embed.
// Addresses with a zone are refused.
func IsPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.Is4() {
		for _, p := range nonPublicIPv4Prefixes {
			if p.Contains(ip) {
				return false
			}
		}
		return true
	}
	if nat64WellKnown.Contains(ip) {
		b := ip.As16()
		return IsPublicIP(netip.AddrFrom4([4]byte(b[12:])))
	}
	if !ipv6GlobalUnicast.Contains(ip) {
		return false
	}
	for _, p := range nonPublicIPv6Prefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// FetchMetadata fetches and validates the Personal Agent's CIMD document without following redirects (§4.1).
func (f *HTTPFetcher) FetchMetadata(ctx context.Context, clientID string) (*ClientMetadata, error) {
	if _, err := parseStrictHTTPSURL(clientID); err != nil {
		return nil, fmt.Errorf("invalid client_id: %w", err)
	}
	now := f.now()
	if f.cacheTTL > 0 {
		f.mu.RLock()
		entry, ok := f.metaCache[clientID]
		f.mu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			return entry.meta, nil
		}
	}

	client := &http.Client{
		Transport: f.transport,
		Timeout:   f.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("client_id metadata document must not redirect")
		},
	}
	body, err := f.doGet(ctx, client, clientID)
	if err != nil {
		return nil, fmt.Errorf("fetch client metadata %q: %w", clientID, err)
	}
	var meta ClientMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("decode client metadata %q: %w", clientID, err)
	}
	if err := meta.Validate(clientID); err != nil {
		return nil, fmt.Errorf("validate client metadata %q: %w", clientID, err)
	}
	if f.cacheTTL > 0 {
		f.mu.Lock()
		if len(f.metaCache) >= maxCacheEntries || now.Sub(f.lastMetaPrune) >= f.cacheTTL {
			for k, e := range f.metaCache {
				if !now.Before(e.expiresAt) {
					delete(f.metaCache, k)
				}
			}
			f.lastMetaPrune = now
		}
		if _, cached := f.metaCache[clientID]; !cached && len(f.metaCache) >= maxCacheEntries {
			evictOne(f.metaCache)
		}
		f.metaCache[clientID] = cachedMetadata{meta: &meta, expiresAt: now.Add(f.cacheTTL)}
		f.mu.Unlock()
	}
	return &meta, nil
}

// FetchKey resolves the public key identified by kid from the Personal Agent's verified jwks_uri.
// If kid is absent from a cached JWKS, it performs a rate-limited refresh once.
func (f *HTTPFetcher) FetchKey(ctx context.Context, clientID, kid string) (crypto.PublicKey, *ClientMetadata, error) {
	if strings.TrimSpace(kid) == "" {
		return nil, nil, errors.New("kid is required")
	}
	meta, err := f.FetchMetadata(ctx, clientID)
	if err != nil {
		return nil, nil, err
	}
	key, err := f.lookupJWKSKey(ctx, meta.JWKSURI, kid, false)
	if err == nil {
		return key, meta, nil
	}
	// Key rotation: retry once with forced refresh if outside refresh throttle window.
	key, refreshErr := f.lookupJWKSKey(ctx, meta.JWKSURI, kid, true)
	if refreshErr != nil {
		return nil, meta, err
	}
	return key, meta, nil
}

func (f *HTTPFetcher) lookupJWKSKey(ctx context.Context, jwksURI, kid string, forceRefresh bool) (crypto.PublicKey, error) {
	now := f.now()
	f.mu.RLock()
	entry, ok := f.jwksCache[jwksURI]
	f.mu.RUnlock()

	if ok && !forceRefresh && now.Before(entry.expiresAt) {
		if k, found := entry.keys[kid]; found {
			return k, nil
		}
		return nil, kidNotFoundError(kid, entry.unusable, "")
	}
	if ok && forceRefresh && now.Sub(entry.fetchedAt) < f.minRefreshInterval {
		if k, found := entry.keys[kid]; found {
			return k, nil
		}
		return nil, kidNotFoundError(kid, entry.unusable, " (refresh throttled)")
	}

	client := &http.Client{
		Transport: f.transport,
		Timeout:   f.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects fetching jwks_uri")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("jwks_uri redirect must use https")
			}
			return nil
		},
	}
	body, err := f.doGet(ctx, client, jwksURI)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS %q: %w", jwksURI, err)
	}
	var set JWKS
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("decode JWKS %q: %w", jwksURI, err)
	}
	// The maps are not sized by len(set.Keys): the cache keeps them, and the
	// document, which the Personal Agent chooses, may list thousands of JWKs.
	keys := make(map[string]crypto.PublicKey)
	var unusable map[string]error
	for i := range set.Keys {
		jwk := &set.Keys[i]
		if jwk.Kid == "" {
			continue
		}
		pub, err := jwk.PublicKey()
		if err != nil {
			// Skip unsupported or non-signing keys (e.g. encryption keys) safely,
			// keeping the first reason per kid for the error if that kid is looked
			// up: always for kid, and for at most maxUnusableKids other kids.
			if _, seen := unusable[jwk.Kid]; !seen && (jwk.Kid == kid || len(unusable) < maxUnusableKids) {
				if unusable == nil {
					unusable = make(map[string]error)
				}
				unusable[jwk.Kid] = err
			}
			continue
		}
		keys[jwk.Kid] = pub
	}
	if f.cacheTTL > 0 {
		f.mu.Lock()
		if len(f.jwksCache) >= maxCacheEntries || now.Sub(f.lastJWKSPrune) >= f.cacheTTL {
			for k, e := range f.jwksCache {
				if !now.Before(e.expiresAt) {
					delete(f.jwksCache, k)
				}
			}
			f.lastJWKSPrune = now
		}
		if _, cached := f.jwksCache[jwksURI]; !cached && len(f.jwksCache) >= maxCacheEntries {
			evictOne(f.jwksCache)
		}
		f.jwksCache[jwksURI] = cachedJWKS{
			keys:      keys,
			fetchedAt: now,
			expiresAt: now.Add(f.cacheTTL),
			unusable:  unusable,
		}
		f.mu.Unlock()
	}
	if k, found := keys[kid]; found {
		return k, nil
	}
	return nil, kidNotFoundError(kid, unusable, "")
}

// kidNotFoundError reports that a JWKS has no usable key for kid. If the JWKS
// lists kid but its key was skipped (for example an encryption key, an RSA key
// under 2048 bits, or a curve other than P-256), the error says so and wraps the
// reason, rather than claiming the kid is missing.
func kidNotFoundError(kid string, unusable map[string]error, note string) error {
	if reason, ok := unusable[kid]; ok {
		return fmt.Errorf("kid %q is in JWKS but unusable%s: %w", kid, note, reason)
	}
	return fmt.Errorf("kid %q not found in JWKS%s", kid, note)
}

// evictOne deletes an arbitrary entry from cache, which is full of unexpired entries.
func evictOne[V any](cache map[string]V) {
	for k := range cache {
		delete(cache, k)
		return
	}
}

func (f *HTTPFetcher) doGet(ctx context.Context, client *http.Client, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if f.userAgent != "" {
		req.Header.Set("User-Agent", f.userAgent)
	}
	resp, err := client.Do(req) //nolint:gosec // SSRF mitigated by NewSafeTransport public-IP dialer
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, f.maxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > f.maxBodyBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", f.maxBodyBytes)
	}
	return body, nil
}

// StaticFetcher is an in-memory Fetcher useful for unit tests or closed allowlists.
type StaticFetcher struct {
	mu      sync.RWMutex
	clients map[string]*ClientMetadata
	keys    map[string]map[string]crypto.PublicKey
}

// NewStaticFetcher returns an empty in-memory Fetcher.
func NewStaticFetcher() *StaticFetcher {
	return &StaticFetcher{
		clients: make(map[string]*ClientMetadata),
		keys:    make(map[string]map[string]crypto.PublicKey),
	}
}

// Register registers a client metadata document and its public keys by kid.
func (s *StaticFetcher) Register(meta *ClientMetadata, keys map[string]crypto.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[meta.ClientID] = meta
	s.keys[meta.ClientID] = maps.Clone(keys)
}

// FetchMetadata returns the registered metadata for clientID.
func (s *StaticFetcher) FetchMetadata(_ context.Context, clientID string) (*ClientMetadata, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	meta, ok := s.clients[clientID]
	if !ok {
		return nil, fmt.Errorf("unknown client_id %q", clientID)
	}
	return meta, nil
}

// FetchKey returns the registered public key for (clientID, kid).
func (s *StaticFetcher) FetchKey(_ context.Context, clientID, kid string) (crypto.PublicKey, *ClientMetadata, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	meta, ok := s.clients[clientID]
	if !ok {
		return nil, nil, fmt.Errorf("unknown client_id %q", clientID)
	}
	pub, ok := s.keys[clientID][kid]
	if !ok {
		return nil, meta, fmt.Errorf("unknown kid %q for client_id %q", kid, clientID)
	}
	return pub, meta, nil
}

// ReplayStore records seen JWT IDs (jti) until expiration to prevent replay attacks.
// Implement this interface with Redis/Valkey for multi-replica deployments.
//
// Both namespace and jti come from the client: the namespace carries its client_id
// (or DPoP key thumbprint), and the jti may be as long as the token allows. Storing a
// fixed-size digest of the pair, as MemoryReplayStore does, keeps every entry small.
type ReplayStore interface {
	// CheckAndRemember atomically checks whether (namespace, jti) was already seen.
	// If unseen, it records the entry for ttl and returns (false, nil).
	// If already seen, it returns (true, nil).
	CheckAndRemember(ctx context.Context, namespace, jti string, ttl time.Duration) (replayed bool, err error)
}

// NoopReplayStore is a ReplayStore that disables replay tracking. Pass it to a
// verifier's Replay field to explicitly opt out of default in-memory replay protection
// (for example, on Session endpoints where HTTP clients may transparently retry an
// idempotent request with the same Session JWT on a reused connection; §5.3 makes
// Session jti replay rejection optional).
var NoopReplayStore ReplayStore = noopReplayStore{}

type noopReplayStore struct{}

func (noopReplayStore) CheckAndRemember(context.Context, string, string, time.Duration) (bool, error) {
	return false, nil
}

// MemoryReplayStore is a concurrency-safe in-memory ReplayStore with periodic and threshold-based expiry pruning.
// It keys entries by a SHA-256 digest of (namespace, jti), so each takes the same memory whatever their length.
type MemoryReplayStore struct {
	Now func() time.Time

	mu        sync.Mutex
	entries   map[[sha256.Size]byte]time.Time
	lastPrune time.Time
	// prunedLen is len(entries) after the latest prune. The next threshold-triggered
	// prune waits until entries has doubled since, so pruning costs O(1) per insert.
	prunedLen int
}

// NewMemoryReplayStore creates an in-memory ReplayStore.
func NewMemoryReplayStore() *MemoryReplayStore {
	return &MemoryReplayStore{
		Now:     time.Now,
		entries: make(map[[sha256.Size]byte]time.Time),
	}
}

// replayKey digests (namespace, jti) with the namespace's length first, so that no
// two pairs share a key (as "a\x00"+"bc" and "a"+"\x00bc" would if simply joined).
func replayKey(namespace, jti string) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(namespace))))
	_, _ = h.Write([]byte(namespace))
	_, _ = h.Write([]byte(jti))
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

func (m *MemoryReplayStore) nowTime() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *MemoryReplayStore) pruneLocked(now time.Time) int {
	removed := 0
	for k, exp := range m.entries {
		if !now.Before(exp) {
			delete(m.entries, k)
			removed++
		}
	}
	m.lastPrune = now
	m.prunedLen = len(m.entries)
	return removed
}

// Prune removes all expired JTI entries and returns the number of entries removed.
func (m *MemoryReplayStore) Prune() int {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneLocked(now)
}

// CheckAndRemember implements ReplayStore in memory with periodic and threshold-based expiry pruning.
func (m *MemoryReplayStore) CheckAndRemember(_ context.Context, namespace, jti string, ttl time.Duration) (bool, error) {
	now := m.nowTime()
	key := replayKey(namespace, jti)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) > max(4096, 2*m.prunedLen) || (!m.lastPrune.IsZero() && now.Sub(m.lastPrune) >= time.Minute) {
		m.pruneLocked(now)
	} else if m.lastPrune.IsZero() {
		m.lastPrune = now
	}
	if exp, exists := m.entries[key]; exists && now.Before(exp) {
		return true, nil
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	m.entries[key] = now.Add(ttl)
	return false, nil
}

// VerifiedAssertion holds the verified claims of an RFC 7523 private_key_jwt client assertion.
type VerifiedAssertion struct {
	ClientID string
	Subject  string
	Audience string
	JTI      string
	IssuedAt time.Time
	Expiry   time.Time
	Alg      string
	Kid      string
	Metadata *ClientMetadata
}

// AssertionVerifier verifies Poppy 1.0 RFC 7523 private_key_jwt client assertions (§4.1, §10.4).
// Use by pointer only (holds internal synchronization state).
type AssertionVerifier struct {
	// Issuer is the Company's OAuth issuer identifier. Client assertion `aud` MUST equal this exactly.
	Issuer string
	// Fetcher resolves the Personal Agent's CIMD and jwks_uri. Defaults to DefaultFetcher().
	Fetcher Fetcher
	// Replay rejects reused jti per client_id until exp (recommended by RFC 7523 §3 & Poppy Guides).
	// Defaults to an in-memory MemoryReplayStore; set to NoopReplayStore to disable.
	Replay ReplayStore
	// MaxLifetime caps exp - iat. Defaults to 5 minutes; MUST NOT be set below 5 minutes per §4.1.
	MaxLifetime time.Duration
	// ClockSkew is the clock skew tolerance for iat/exp. Defaults to 30 seconds.
	ClockSkew time.Duration
	// AllowClient optionally approves or rejects a Personal Agent client_id by policy (§4.1).
	AllowClient func(ctx context.Context, clientID string) error
	// Now overrides time.Now for deterministic testing.
	Now func() time.Time

	replayOnce sync.Once
}

func (v *AssertionVerifier) replayStore() ReplayStore {
	v.replayOnce.Do(func() {
		if v.Replay == nil {
			store := NewMemoryReplayStore()
			if v.Now != nil {
				store.Now = v.Now
			}
			v.Replay = store
		}
	})
	return v.Replay
}

type assertionPayload struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Iat *int64          `json:"iat"`
	Exp *int64          `json:"exp"`
	JTI string          `json:"jti"`
}

// Verify validates a Personal Agent's private_key_jwt client assertion.
// On failure it returns a *poppy.Error (extractable via errors.AsType[*poppy.Error]) with code invalid_client.
func (v *AssertionVerifier) Verify(ctx context.Context, rawAssertion string) (*VerifiedAssertion, error) {
	if v == nil || strings.TrimSpace(v.Issuer) == "" {
		return nil, invalidClient("assertion verifier missing issuer", nil)
	}
	tok, err := jws.ParseCompact(rawAssertion)
	if err != nil {
		return nil, invalidClient("malformed client assertion", err)
	}
	if len(tok.Header.JWK) > 0 {
		return nil, invalidClient("client assertion must not embed jwk", nil)
	}
	switch strings.ToLower(tok.Header.Typ) {
	case "", "jwt", "client-authentication+jwt":
	default:
		return nil, invalidClient(fmt.Sprintf("disallowed client assertion typ %q", tok.Header.Typ), nil)
	}
	if tok.Header.Alg != jws.AlgES256 && tok.Header.Alg != jws.AlgPS384 {
		return nil, invalidClient(fmt.Sprintf("unsupported client assertion alg %q", tok.Header.Alg), nil)
	}
	if strings.TrimSpace(tok.Header.Kid) == "" {
		return nil, invalidClient("client assertion missing kid", nil)
	}

	var claims assertionPayload
	if err := json.Unmarshal(tok.RawPayload, &claims); err != nil {
		return nil, invalidClient("invalid client assertion payload", err)
	}
	if claims.Iss == "" || claims.Sub == "" || claims.Iss != claims.Sub {
		return nil, invalidClient("client assertion iss and sub must match and be non-empty", nil)
	}
	if _, err := parseStrictHTTPSURL(claims.Iss); err != nil {
		return nil, invalidClient("client assertion iss must be an https URL", err)
	}
	aud, err := jws.ParseSingleAudience(claims.Aud)
	if err != nil || aud != v.Issuer {
		return nil, invalidClient("client assertion aud must equal issuer as a single string", err)
	}
	if claims.Iat == nil || claims.Exp == nil {
		return nil, invalidClient("client assertion must include iat and exp", nil)
	}
	if strings.TrimSpace(claims.JTI) == "" {
		return nil, invalidClient("client assertion missing jti", nil)
	}

	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	skew := v.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	maxLife := max(v.MaxLifetime, DefaultMaxAssertionLifetime)

	iat := time.Unix(*claims.Iat, 0)
	exp := time.Unix(*claims.Exp, 0)
	if !exp.After(iat) {
		return nil, invalidClient("client assertion exp must be after iat", nil)
	}
	if exp.Sub(iat) > maxLife {
		return nil, invalidClient("client assertion lifetime exceeds 5 minutes", nil)
	}
	if now.After(exp.Add(skew)) {
		return nil, invalidClient("client assertion expired", nil)
	}
	if iat.After(now.Add(skew)) {
		return nil, invalidClient("client assertion iat is in the future", nil)
	}

	if v.AllowClient != nil {
		if err := v.AllowClient(ctx, claims.Iss); err != nil {
			return nil, invalidClient("client refused by policy", err)
		}
	}

	fetcher := v.Fetcher
	if fetcher == nil {
		fetcher = DefaultFetcher()
	}
	pub, meta, err := fetcher.FetchKey(ctx, claims.Iss, tok.Header.Kid)
	if err != nil {
		return nil, invalidClient("failed to resolve client public key", err)
	}
	if err := jws.VerifySignature(tok, pub, jws.AlgES256, jws.AlgPS384); err != nil {
		return nil, invalidClient("client assertion signature invalid", err)
	}

	if replay := v.replayStore(); replay != nil {
		ttl := max(exp.Add(skew).Sub(now), skew)
		replayed, err := replay.CheckAndRemember(ctx, "assertion:"+claims.Iss, claims.JTI, ttl)
		if err != nil {
			return nil, invalidClient("replay check failed", err)
		}
		if replayed {
			return nil, invalidClient("client assertion jti replayed", nil)
		}
	}

	return &VerifiedAssertion{
		ClientID: claims.Iss,
		Subject:  claims.Sub,
		Audience: aud,
		JTI:      claims.JTI,
		IssuedAt: iat,
		Expiry:   exp,
		Alg:      tok.Header.Alg,
		Kid:      tok.Header.Kid,
		Metadata: meta,
	}, nil
}

// VerifyFormRequest validates RFC 7523 private_key_jwt parameters from an OAuth token/revocation form request.
// Checks client_assertion_type, optional client_id match, and client_assertion signature/claims.
func (v *AssertionVerifier) VerifyFormRequest(ctx context.Context, values url.Values) (*VerifiedAssertion, error) {
	if values.Get("client_assertion_type") != poppy.ClientAssertionTypeJWTBearer {
		return nil, invalidClient("client_assertion_type must be urn:ietf:params:oauth:client-assertion-type:jwt-bearer", nil)
	}
	rawAssertion := values.Get("client_assertion")
	if rawAssertion == "" {
		return nil, invalidClient("missing client_assertion", nil)
	}
	verified, err := v.Verify(ctx, rawAssertion)
	if err != nil {
		return nil, err
	}
	if cid := values.Get("client_id"); cid != "" && cid != verified.ClientID {
		return nil, invalidClient("client_id does not match client_assertion iss", nil)
	}
	return verified, nil
}

func invalidClient(desc string, cause error) *poppy.Error {
	return &poppy.Error{
		Code:        poppy.CodeInvalidClient,
		Description: desc,
		HTTPStatus:  http.StatusUnauthorized,
		Cause:       cause,
	}
}

func parseStrictHTTPSURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("URL is empty or contains whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("URL %q must be an https URL with host", raw)
	}
	if u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("URL %q must not include userinfo or fragment", raw)
	}
	return u, nil
}
