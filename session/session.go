// Package session implements Poppy 1.0 §5.2–§5.5 Poppy-Session header and
// poppy_dlg delegated-key verification, distributed-ready session storage,
// and net/http middleware.
package session

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/internal/jws"
)

const (
	// MaxDelegationLifetime is the maximum lifetime of a poppy-delegation+jwt (24 hours, §5.2).
	MaxDelegationLifetime = 24 * time.Hour

	// DefaultMaxAge is the default iat acceptance window for per-request Session JWTs (§5.3).
	DefaultMaxAge = time.Minute

	// DefaultClockSkew is the default clock skew allowance for iat/exp checks.
	DefaultClockSkew = 30 * time.Second

	// DefaultSessionTTL is the default idle retention duration for MemoryStore session records.
	DefaultSessionTTL = 24 * time.Hour
)

var (
	// RFC 7638 SHA-256 base64url thumbprint is always 43 characters (session-jwt.schema.json).
	thumbprintRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// Session ID format per session-jwt.schema.json (22..256 URL-safe base64 chars).
	sidRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22,256}$`)
	// HTTP method uppercase ASCII letters.
	htmRE = regexp.MustCompile(`^[A-Z]+$`)
)

// Key uniquely identifies a Poppy Session (client_id + sid + pairwise user_id, §5.3).
type Key struct {
	ClientID string
	SID      string
	UserID   string
}

// Record stores continuity metadata for an active or ended Poppy Session.
type Record struct {
	Key       Key
	AgentID   string
	CreatedAt time.Time
	UpdatedAt time.Time
	Ended     bool
}

// Store persists Poppy Session continuity, ended state, and delegated-key-to-user
// bindings (§5.2, §5.3, §5.5). Implement with Redis/Valkey for multi-replica gateways.
type Store interface {
	// LookupOrCreate returns the existing session for (clientID, sid) or creates a new one.
	// If a session already exists for (clientID, sid) with a different UserID or AgentID,
	// implementations MUST return an error (or mismatched record so Verifier rejects with invalid_session).
	LookupOrCreate(ctx context.Context, key Key, agentID string) (Record, bool, error)

	// End marks a Session as ended (§5.5). Subsequent requests on that sid get session_ended.
	End(ctx context.Context, clientID, sid string) error

	// BindDelegatedKey ensures a delegated key thumbprint is used for at most one UserID
	// while its delegation is valid (§5.2). Returns conflict=true if already bound to a different UserID.
	BindDelegatedKey(ctx context.Context, clientID, keyThumbprint, userID string, exp time.Time) (conflict bool, err error)
}

type delegatedBinding struct {
	userID string
	exp    time.Time
}

// MemoryStore is a concurrency-safe in-memory Store with TTL pruning for both
// session records and delegated-key bindings.
type MemoryStore struct {
	// SessionTTL controls how long idle or ended session records are retained
	// before lazy or explicit pruning. Zero defaults to DefaultSessionTTL (24h);
	// a negative value disables session pruning.
	SessionTTL time.Duration

	Now func() time.Time

	mu           sync.Mutex
	sessions     map[string]Record
	delegatedKey map[string]delegatedBinding
	lastPrune    time.Time
	// prunedSessions and prunedBindings are the map sizes after the latest prune.
	// The next threshold-triggered prune waits until a map has doubled since, so
	// pruning costs O(1) per call rather than a scan of both maps on every request.
	prunedSessions int
	prunedBindings int
}

// NewMemoryStore creates an in-memory Session Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		SessionTTL:   DefaultSessionTTL,
		Now:          time.Now,
		sessions:     make(map[string]Record),
		delegatedKey: make(map[string]delegatedBinding),
	}
}

func (m *MemoryStore) nowTime() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *MemoryStore) sessionTTL() time.Duration {
	if m.SessionTTL == 0 {
		return DefaultSessionTTL
	}
	return m.SessionTTL
}

func (m *MemoryStore) pruneLocked(now time.Time) int {
	removed := 0
	if ttl := m.sessionTTL(); ttl > 0 {
		for k, rec := range m.sessions {
			if now.Sub(rec.UpdatedAt) >= ttl {
				delete(m.sessions, k)
				removed++
			}
		}
	}
	for k, b := range m.delegatedKey {
		if !now.Before(b.exp) {
			delete(m.delegatedKey, k)
			removed++
		}
	}
	m.lastPrune = now
	m.prunedSessions = len(m.sessions)
	m.prunedBindings = len(m.delegatedKey)
	return removed
}

// pruneInterval is how long after a prune the next one comes due whatever the
// map sizes: a quarter of the shorter entry lifetime (SessionTTL for records,
// MaxDelegationLifetime for bindings), and at least a minute. A periodic prune
// then visits an entry about four times while it lives, instead of once a
// minute for a day under the lock every verification needs.
func (m *MemoryStore) pruneInterval() time.Duration {
	life := MaxDelegationLifetime
	if ttl := m.sessionTTL(); ttl > 0 {
		life = min(life, ttl)
	}
	return max(time.Minute, life/4)
}

func (m *MemoryStore) maybePruneLocked(now time.Time) {
	if len(m.sessions) > max(4096, 2*m.prunedSessions) || len(m.delegatedKey) > max(4096, 2*m.prunedBindings) ||
		(!m.lastPrune.IsZero() && now.Sub(m.lastPrune) >= m.pruneInterval()) {
		m.pruneLocked(now)
	} else if m.lastPrune.IsZero() {
		m.lastPrune = now
	}
}

// Prune removes expired session records and delegated-key bindings and returns the count removed.
func (m *MemoryStore) Prune() int {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneLocked(now)
}

// LookupOrCreate implements Store.LookupOrCreate in memory.
func (m *MemoryStore) LookupOrCreate(_ context.Context, key Key, agentID string) (Record, bool, error) {
	now := m.nowTime()
	mapKey := key.ClientID + "\x00" + key.SID
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)
	if rec, ok := m.sessions[mapKey]; ok {
		if ttl := m.sessionTTL(); ttl <= 0 || now.Sub(rec.UpdatedAt) < ttl {
			if rec.Ended {
				return rec, false, nil
			}
			if rec.Key.UserID != key.UserID || rec.AgentID != agentID {
				return rec, false, errors.New("session identity mismatch (sub or agent_id changed)")
			}
			rec.UpdatedAt = now
			m.sessions[mapKey] = rec
			return rec, false, nil
		}
		delete(m.sessions, mapKey)
	}
	rec := Record{
		Key:       key,
		AgentID:   agentID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.sessions[mapKey] = rec
	return rec, true, nil
}

// End implements Store.End in memory.
func (m *MemoryStore) End(_ context.Context, clientID, sid string) error {
	now := m.nowTime()
	mapKey := clientID + "\x00" + sid
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)
	rec := m.sessions[mapKey]
	rec.Key.ClientID = clientID
	rec.Key.SID = sid
	rec.Ended = true
	rec.UpdatedAt = now
	m.sessions[mapKey] = rec
	return nil
}

// BindDelegatedKey implements Store.BindDelegatedKey in memory.
func (m *MemoryStore) BindDelegatedKey(_ context.Context, clientID, keyThumbprint, userID string, exp time.Time) (bool, error) {
	now := m.nowTime()
	mapKey := clientID + "\x00" + keyThumbprint
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)
	if b, ok := m.delegatedKey[mapKey]; ok && now.Before(b.exp) {
		if b.userID != userID {
			return true, nil
		}
		if exp.After(b.exp) {
			b.exp = exp
			m.delegatedKey[mapKey] = b
		}
		return false, nil
	}
	m.delegatedKey[mapKey] = delegatedBinding{userID: userID, exp: exp}
	return false, nil
}

// Result contains the cryptographically verified Poppy Session claims and metadata.
type Result struct {
	ClientID        string
	UserID          string
	SessionID       string
	AgentID         string
	Audience        string
	ProtocolVersion string
	Extensions      []poppy.ExtensionDeclaration
	IssuedAt        time.Time
	JTI             string
	DelegatedKeyKid string
	DelegationJTI   string
	DelegationExp   time.Time
	DelegationAlg   string
	AccessToken     string
	AuthScheme      string
	NewSession      bool
	ClientMetadata  *identity.ClientMetadata
}

// Verifier verifies incoming Poppy-Session and Poppy-Version headers per Poppy 1.0 §5.2–§5.3.
// Use by pointer only (holds internal synchronization state).
type Verifier struct {
	// Audience is the Company's identifier (§3.2): its OAuth issuer URL, or
	// "https://{organization.domain}" (lowercase host, no trailing slash) when issuerless.
	Audience string

	// SupportedVersions lists the Poppy protocol versions served (defaults to ["1.0"]).
	SupportedVersions []string

	// PublicBaseURL optionally sets the canonical public scheme+host (e.g. "https://api.example.com")
	// used by VerifyRequest when behind TLS-terminating reverse proxies.
	PublicBaseURL string

	// Fetcher resolves the Personal Agent's CIMD and jwks_uri. Defaults to identity.DefaultFetcher().
	Fetcher identity.Fetcher

	// Store tracks session continuity, ended sessions, and delegated-key user bindings.
	// If nil, Verify uses no cross-request session tracking (stateless verification).
	Store Store

	// Replay rejects reused Session JWT jti values within the iat acceptance window.
	// Defaults to an in-memory identity.MemoryReplayStore; set to identity.NoopReplayStore to disable.
	Replay identity.ReplayStore

	// MaxAge sets how old a Session JWT's iat may be. Defaults to 1 minute (§5.3).
	MaxAge time.Duration

	// ClockSkew sets the future-iat / delegation-exp clock skew allowance. Defaults to 30 seconds.
	ClockSkew time.Duration

	// AllowClient optionally enforces a Personal Agent allowlist/denylist policy (§4.1).
	AllowClient func(ctx context.Context, clientID string) error

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	replayOnce sync.Once
}

func (v *Verifier) replayStore() identity.ReplayStore {
	v.replayOnce.Do(func() {
		if v.Replay == nil {
			store := identity.NewMemoryReplayStore()
			if v.Now != nil {
				store.Now = v.Now
			}
			v.Replay = store
		}
	})
	return v.Replay
}

type sessionPayload struct {
	Iss     string          `json:"iss"`
	Aud     json.RawMessage `json:"aud"`
	SID     string          `json:"sid"`
	Sub     string          `json:"sub"`
	AgentID *string         `json:"agent_id,omitempty"`
	HTM     string          `json:"htm"`
	HTU     string          `json:"htu"`
	Iat     *int64          `json:"iat"`
	JTI     string          `json:"jti"`
	Ath     string          `json:"ath,omitempty"`
}

type delegationPayload struct {
	Iss string `json:"iss"`
	Cnf *struct {
		JWK *jws.JWK `json:"jwk"`
	} `json:"cnf"`
	Iat *int64 `json:"iat"`
	Exp *int64 `json:"exp"`
	JTI string `json:"jti"`

	// Explicitly forbidden in delegation.schema.json ("A delegation names no User, Agent ID, or Company").
	Sub     json.RawMessage `json:"sub,omitempty"`
	Aud     json.RawMessage `json:"aud,omitempty"`
	AgentID json.RawMessage `json:"agent_id,omitempty"`
}

// VerifyRequest extracts RequestInput from r and calls Verify.
// On failure the returned error is a *poppy.Error (extractable via errors.AsType[*poppy.Error]).
func (v *Verifier) VerifyRequest(r *http.Request) (*Result, error) {
	return v.Verify(r.Context(), poppy.RequestInputFromHTTP(r, v.publicBaseURL()))
}

// publicBaseURL returns v.PublicBaseURL, or "" for a nil v, whose Verify refuses
// every request.
func (v *Verifier) publicBaseURL() string {
	if v == nil {
		return ""
	}
	return v.PublicBaseURL
}

// Verify validates a framework-neutral HTTP RequestInput against Poppy 1.0 §3.4 and §5.2–§5.3.
// On failure the returned error is a *poppy.Error (extractable via errors.AsType[*poppy.Error]).
//
// If ctx is the context of a request that v.Middleware has already verified and
// req is that same request's input, Verify returns Middleware's Result rather
// than verifying the Session JWT a second time (which replay protection would
// refuse as a reused jti).
func (v *Verifier) Verify(ctx context.Context, req poppy.RequestInput) (*Result, error) {
	if v == nil || strings.TrimSpace(v.Audience) == "" {
		return nil, poppy.InvalidSession("session verifier missing audience")
	}
	if ctx != nil {
		if vr, ok := ctx.Value(verifiedKey{}).(*verifiedRequest); ok && vr.v == v && vr.in == req {
			return vr.res, nil
		}
	}

	rawSession := strings.TrimSpace(req.SessionHeader)
	if rawSession == "" {
		return nil, poppy.InvalidSession("missing Poppy-Session header")
	}

	// §3.4: Poppy-Version is checked wherever the Session header is verified.
	supported := v.SupportedVersions
	if len(supported) == 0 {
		supported = []string{poppy.ProtocolVersion}
	}
	rawVersion := strings.TrimSpace(req.VersionHeader)
	if rawVersion == "" || !poppy.MatchSupportedVersion(rawVersion, supported) {
		return nil, poppy.VersionUnsupported(fmt.Sprintf("unsupported or missing Poppy-Version %q", rawVersion))
	}

	// Step 1: Parse Session JWT structure and header.
	sessTok, err := jws.ParseCompact(rawSession)
	if err != nil {
		return nil, poppy.InvalidSession("malformed Poppy-Session JWT", err)
	}
	if len(sessTok.Header.JWK) > 0 {
		return nil, poppy.InvalidSession("Session JWT must not embed jwk")
	}
	if sessTok.Header.Typ != poppy.TypSessionJWT {
		return nil, poppy.InvalidSession(fmt.Sprintf("Session JWT typ must be %s", poppy.TypSessionJWT))
	}
	if sessTok.Header.Alg != jws.AlgES256 {
		return nil, poppy.InvalidSession("Session JWT alg must be ES256")
	}
	if !thumbprintRE.MatchString(sessTok.Header.Kid) {
		return nil, poppy.InvalidSession("Session JWT kid must be a 43-char JWK thumbprint")
	}
	if strings.TrimSpace(sessTok.Header.PoppyDlg) == "" {
		return nil, poppy.InvalidSession("Session JWT missing poppy_dlg delegation")
	}

	var sClaims sessionPayload
	if err := json.Unmarshal(sessTok.RawPayload, &sClaims); err != nil {
		return nil, poppy.InvalidSession("invalid Session JWT payload JSON", err)
	}
	if !strings.HasPrefix(sClaims.Iss, "https://") {
		return nil, poppy.InvalidSession("Session JWT iss must be an https client_id")
	}
	if v.AllowClient != nil {
		if err := v.AllowClient(ctx, sClaims.Iss); err != nil {
			return nil, poppy.InvalidSession("Personal Agent refused by policy", err)
		}
	}

	// Step 2: Parse and verify the delegation JWT (poppy_dlg) before using cnf.jwk (§5.2).
	dlgTok, err := jws.ParseCompact(sessTok.Header.PoppyDlg)
	if err != nil {
		return nil, poppy.InvalidSession("malformed poppy_dlg delegation JWT", err)
	}
	if len(dlgTok.Header.JWK) > 0 {
		return nil, poppy.InvalidSession("delegation JWT must not embed jwk")
	}
	if dlgTok.Header.Typ != poppy.TypDelegationJWT {
		return nil, poppy.InvalidSession(fmt.Sprintf("delegation typ must be %s", poppy.TypDelegationJWT))
	}
	if dlgTok.Header.Alg != jws.AlgES256 && dlgTok.Header.Alg != jws.AlgPS384 {
		return nil, poppy.InvalidSession("delegation alg must be ES256 or PS384")
	}
	if strings.TrimSpace(dlgTok.Header.Kid) == "" {
		return nil, poppy.InvalidSession("delegation missing kid")
	}

	var dClaims delegationPayload
	if err := json.Unmarshal(dlgTok.RawPayload, &dClaims); err != nil {
		return nil, poppy.InvalidSession("invalid delegation payload JSON", err)
	}
	if len(dClaims.Sub) > 0 || len(dClaims.Aud) > 0 || len(dClaims.AgentID) > 0 {
		return nil, poppy.InvalidSession("delegation must not include sub, aud, or agent_id")
	}
	if dClaims.Iss != sClaims.Iss {
		return nil, poppy.InvalidSession("delegation iss does not match Session JWT iss")
	}
	if dClaims.Iat == nil || dClaims.Exp == nil || len(dClaims.JTI) < 22 {
		return nil, poppy.InvalidSession("delegation missing required iat, exp, or jti")
	}
	if dClaims.Cnf == nil || dClaims.Cnf.JWK == nil {
		return nil, poppy.InvalidSession("delegation missing cnf.jwk")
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
	maxAge := v.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}

	dlgIat := time.Unix(*dClaims.Iat, 0)
	dlgExp := time.Unix(*dClaims.Exp, 0)
	if !dlgExp.After(dlgIat) {
		return nil, poppy.InvalidSession("delegation exp must be after iat")
	}
	if dlgExp.Sub(dlgIat) > MaxDelegationLifetime {
		return nil, poppy.InvalidSession("delegation lifetime exceeds 24 hours")
	}
	if now.After(dlgExp.Add(skew)) {
		return nil, poppy.InvalidSession("delegation expired")
	}
	if dlgIat.After(now.Add(skew)) {
		return nil, poppy.InvalidSession("delegation iat is in the future")
	}

	// Step 3: Check every Session JWT claim that needs no key (aud, sid, sub,
	// agent_id, htm, htu, iat, jti, ath) before any network I/O. The claims are
	// still unauthenticated here, and the signatures verified below are what
	// make them trustworthy; checking them first only means a Session JWT that
	// could never be accepted (wrong audience, stale, bound to another request)
	// is refused without fetching the CIMD and JWKS its iss names.
	aud, err := jws.ParseSingleAudience(sClaims.Aud)
	if err != nil || aud != v.Audience {
		return nil, poppy.InvalidSession("Session JWT aud does not match company identifier", err)
	}
	if !sidRE.MatchString(sClaims.SID) {
		return nil, poppy.InvalidSession("Session JWT sid is missing or malformed")
	}
	if strings.TrimSpace(sClaims.Sub) == "" {
		return nil, poppy.InvalidSession("Session JWT missing sub")
	}
	agentID := ""
	if sClaims.AgentID != nil {
		if strings.TrimSpace(*sClaims.AgentID) == "" {
			return nil, poppy.InvalidSession("Session JWT agent_id must not be empty when present")
		}
		agentID = *sClaims.AgentID
	}
	if !htmRE.MatchString(sClaims.HTM) || !strings.EqualFold(sClaims.HTM, req.Method) {
		return nil, poppy.InvalidSession("Session JWT htm does not match request method")
	}
	if !strings.HasPrefix(sClaims.HTU, "https://") || strings.ContainsAny(sClaims.HTU, "?#") {
		return nil, poppy.InvalidSession("Session JWT htu must be an https URL without query or fragment")
	}
	reqHTU, err := poppy.NormalizeHTU(req.URL)
	if err != nil {
		return nil, poppy.InvalidSession("failed to normalize request URL", err)
	}
	claimHTU, err := poppy.NormalizeHTU(sClaims.HTU)
	if err != nil || claimHTU != reqHTU {
		return nil, poppy.InvalidSession("Session JWT htu does not match request URL")
	}
	if sClaims.Iat == nil {
		return nil, poppy.InvalidSession("Session JWT missing iat")
	}
	sessIat := time.Unix(*sClaims.Iat, 0)
	if now.Sub(sessIat) > maxAge+skew {
		return nil, poppy.InvalidSession("Session JWT iat is too old")
	}
	if sessIat.After(now.Add(skew)) {
		return nil, poppy.InvalidSession("Session JWT iat is in the future")
	}
	if len(sClaims.JTI) < 22 {
		return nil, poppy.InvalidSession("Session JWT jti must be at least 22 characters")
	}

	// Access token hash (ath) binding (§5.2, §5.3 step 3).
	authScheme, accessToken, hasToken := poppy.ExtractAuthorizationToken(req.AuthorizationHeader)
	if hasToken {
		if !thumbprintRE.MatchString(sClaims.Ath) {
			return nil, poppy.InvalidSession("Session JWT missing valid ath for access token")
		}
		expectedAth := poppy.AccessTokenHash(accessToken)
		if subtle.ConstantTimeCompare([]byte(sClaims.Ath), []byte(expectedAth)) != 1 {
			return nil, poppy.InvalidSession("Session JWT ath does not match access token")
		}
	} else if poppy.IsMalformedTokenAuthorization(req.AuthorizationHeader) {
		// Not "no access token": the application may parse this header differently
		// and use a token that no ath was checked against.
		return nil, poppy.InvalidSession("malformed Bearer or DPoP Authorization header")
	} else if sClaims.Ath != "" {
		return nil, poppy.InvalidSession("Session JWT must not include ath without an access token")
	}

	// Step 4: Resolve root key from Personal Agent's verified CIMD + jwks_uri and verify delegation signature.
	fetcher := v.Fetcher
	if fetcher == nil {
		fetcher = identity.DefaultFetcher()
	}
	rootPub, clientMeta, err := fetcher.FetchKey(ctx, sClaims.Iss, dlgTok.Header.Kid)
	if err != nil {
		return nil, poppy.InvalidSession("failed to resolve Personal Agent root key", err)
	}
	if err := jws.VerifySignature(dlgTok, rootPub, jws.AlgES256, jws.AlgPS384); err != nil {
		return nil, poppy.InvalidSession("delegation signature verification failed", err)
	}

	// Step 5: Validate delegated key in cnf.jwk, check kid thumbprint match, verify Session JWT signature.
	delegatedJWK := dClaims.Cnf.JWK
	delegatedPub, err := delegatedJWK.PublicKey()
	if err != nil {
		return nil, poppy.InvalidSession("invalid delegated cnf.jwk", err)
	}
	if delegatedJWK.Kty != "EC" || delegatedJWK.Crv != "P-256" {
		return nil, poppy.InvalidSession("delegated cnf.jwk must be EC P-256")
	}
	tp, err := jws.Thumbprint(delegatedJWK)
	if err != nil || tp != sessTok.Header.Kid {
		return nil, poppy.InvalidSession("Session JWT kid does not match cnf.jwk thumbprint")
	}
	if err := jws.VerifySignature(sessTok, delegatedPub, jws.AlgES256); err != nil {
		return nil, poppy.InvalidSession("Session JWT signature verification failed", err)
	}

	// Step 6: Replay check on Session JWT jti (enabled by default; set Replay to identity.NoopReplayStore to disable).
	if replay := v.replayStore(); replay != nil {
		replayed, err := replay.CheckAndRemember(ctx, "session:"+sClaims.Iss, sClaims.JTI, maxAge+2*skew)
		if err != nil {
			return nil, poppy.InvalidSession("session replay check failed", err)
		}
		if replayed {
			return nil, poppy.InvalidSession("Session JWT jti replayed")
		}
	}

	// Step 7: Delegated key single-user invariant & Session continuity / ended check (§5.2, §5.3, §5.5).
	newSession := false
	if v.Store != nil {
		conflict, err := v.Store.BindDelegatedKey(ctx, sClaims.Iss, tp, sClaims.Sub, dlgExp.Add(skew))
		if err != nil {
			return nil, poppy.InvalidSession("delegated key binding check failed", err)
		}
		if conflict {
			return nil, poppy.InvalidSession("delegated key already used for a different User ID")
		}
		key := Key{
			ClientID: sClaims.Iss,
			SID:      sClaims.SID,
			UserID:   sClaims.Sub,
		}
		rec, created, err := v.Store.LookupOrCreate(ctx, key, agentID)
		if err != nil {
			return nil, poppy.InvalidSession("session continuity violation", err)
		}
		if rec.Ended {
			return nil, poppy.SessionEnded("session has ended")
		}
		newSession = created
	}

	return &Result{
		ClientID:        sClaims.Iss,
		UserID:          sClaims.Sub,
		SessionID:       sClaims.SID,
		AgentID:         agentID,
		Audience:        aud,
		ProtocolVersion: rawVersion,
		Extensions:      poppy.ParseExtensionsHeader(req.ExtensionsHeader),
		IssuedAt:        sessIat,
		JTI:             sClaims.JTI,
		DelegatedKeyKid: tp,
		DelegationJTI:   dClaims.JTI,
		DelegationExp:   dlgExp,
		DelegationAlg:   dlgTok.Header.Alg,
		AccessToken:     accessToken,
		AuthScheme:      authScheme,
		NewSession:      newSession,
		ClientMetadata:  clientMeta,
	}, nil
}

type ctxKey struct{}

// verifiedKey is the context key under which Middleware records the request it
// verified, so that handlers verifying that request again with the same
// Verifier (conversations.Handler, tasks.Handler, tasks.FeedbackHandler,
// webjoin.Handler) get Middleware's Result instead of a replayed-jti error.
// Unlike WithResult, only Middleware can set it.
type verifiedKey struct{}

type verifiedRequest struct {
	v   *Verifier
	in  poppy.RequestInput
	res *Result
}

// WithResult attaches a verified Session Result to ctx.
func WithResult(ctx context.Context, res *Result) context.Context {
	return context.WithValue(ctx, ctxKey{}, res)
}

// FromContext extracts the verified Session Result stored by Middleware, if any.
func FromContext(ctx context.Context) (*Result, bool) {
	res, ok := ctx.Value(ctxKey{}).(*Result)
	return res, ok && res != nil
}

// MiddlewareOption configures Verifier.Middleware.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	optional bool
	onError  func(w http.ResponseWriter, r *http.Request, err *poppy.Error)
}

// WithOptional allows requests without a Poppy-Session header to pass through
// unverified (useful for APIs serving both Poppy and non-Poppy clients).
// Requests that DO include a Poppy-Session header are still strictly verified.
func WithOptional(optional bool) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.optional = optional
	}
}

// WithErrorHandler customizes how *poppy.Error is written on verification failure.
func WithErrorHandler(fn func(w http.ResponseWriter, r *http.Request, err *poppy.Error)) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.onError = fn
	}
}

// Middleware returns net/http middleware that verifies Poppy-Session headers and
// attaches *Result to the request context.
//
// Handlers behind it may verify the same request again with v (as
// conversations.Handler, tasks.Handler, tasks.FeedbackHandler and
// webjoin.Handler do): VerifyRequest and Verify then return Middleware's Result
// for it instead of checking the Session JWT, and its jti, a second time.
func (v *Verifier) Middleware(opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := middlewareConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg.optional && strings.TrimSpace(r.Header.Get(poppy.HeaderSession)) == "" {
				next.ServeHTTP(w, r)
				return
			}
			in := poppy.RequestInputFromHTTP(r, v.publicBaseURL())
			res, err := v.Verify(r.Context(), in)
			if err != nil {
				pe, ok := errors.AsType[*poppy.Error](err)
				if !ok {
					pe = poppy.InvalidSession("session verification failed", err)
				}
				if cfg.onError != nil {
					cfg.onError(w, r, pe)
				} else {
					pe.WriteJSON(w)
				}
				return
			}
			ctx := WithResult(r.Context(), res)
			ctx = context.WithValue(ctx, verifiedKey{}, &verifiedRequest{v: v, in: in, res: res})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
