// Package webjoin implements Poppy 1.0 §6 Browser Session Join, allowing a
// Personal Agent's browser to join an active Poppy Session via a one-time
// code paired with a __Host- join cookie without exposing access tokens to
// the browser (§6, §10.6).
package webjoin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/session"
)

// DefaultCookieName is the recommended __Host- cookie name for Browser Session Join (§6 Guides).
const DefaultCookieName = "__Host-poppy_join"

// ScopeBrowserSignIn is the OAuth scope authorizing a signed-in browser join (§6).
const ScopeBrowserSignIn = "poppy:browser-sign-in"

// DefaultCodeTTL is the default lifetime of an unconsumed browser-session code (60 seconds).
const DefaultCodeTTL = 60 * time.Second

// MaxAuthorizeBodyBytes bounds the POST {endpoint}/authorize JSON body.
const MaxAuthorizeBodyBytes = 4 * 1024

// ErrInvalidCode is returned when a code is unknown, expired, already authorized,
// already submitted, or paired with a different browser cookie.
var ErrInvalidCode = errors.New("invalid, expired, or mismatched browser-session code")

// Authorization captures the Session (and optional signed-in account) that authorized a code.
// Extensions records the Poppy-Extensions declared during step 2 (POST {endpoint}/authorize),
// which govern extensions available to the joined browser (e.g. Operations v3 §2).
type Authorization struct {
	ClientID   string
	UserID     string
	SessionID  string
	AgentID    string
	AccountID  string
	Scopes     []string
	Extensions []poppy.ExtensionDeclaration
}

// Store persists one-time browser-session codes and their cookie bindings (§6).
// Implement with Redis/Valkey for multi-replica deployments.
type Store interface {
	// Issue stores a freshly generated one-time code bound to cookieTokenHash until expiresAt.
	Issue(ctx context.Context, code string, cookieTokenHash [32]byte, expiresAt time.Time) error

	// Authorize transitions an issued, unexpired, not-yet-authorized code into the authorized state.
	// Returns ErrInvalidCode if unknown, expired, already authorized, or already consumed.
	Authorize(ctx context.Context, code string, auth Authorization) error

	// Consume atomically consumes code on the FIRST submission attempt — regardless of whether
	// cookieTokenHash matches — so a failed attempt can never be retried (§6 step 3, §10.6).
	// Returns the Authorization only when code existed, was authorized, unexpired, not yet
	// consumed, and cookieTokenHash matched in constant time.
	Consume(ctx context.Context, code string, cookieTokenHash [32]byte) (*Authorization, error)
}

type memoryEntry struct {
	cookieHash [32]byte
	expiresAt  time.Time
	authorized bool
	auth       Authorization
}

// MemoryStore is a concurrency-safe in-memory Store with periodic and threshold-based expiry pruning.
type MemoryStore struct {
	Now func() time.Time

	mu        sync.Mutex
	entries   map[string]*memoryEntry
	lastPrune time.Time
	// prunedLen is len(entries) after the latest prune. The next threshold-triggered
	// prune waits until entries has doubled since, so pruning costs O(1) per Issue.
	prunedLen int
}

// NewMemoryStore creates an in-memory browser-session Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Now:     time.Now,
		entries: make(map[string]*memoryEntry),
	}
}

func (m *MemoryStore) nowTime() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *MemoryStore) pruneLocked(now time.Time) int {
	removed := 0
	for k, e := range m.entries {
		if !now.Before(e.expiresAt) {
			delete(m.entries, k)
			removed++
		}
	}
	m.lastPrune = now
	m.prunedLen = len(m.entries)
	return removed
}

// Prune removes expired unconsumed codes and returns the number of entries removed.
func (m *MemoryStore) Prune() int {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneLocked(now)
}

// Issue implements Store.Issue in memory.
func (m *MemoryStore) Issue(_ context.Context, code string, cookieTokenHash [32]byte, expiresAt time.Time) error {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) > max(4096, 2*m.prunedLen) || (!m.lastPrune.IsZero() && now.Sub(m.lastPrune) >= time.Minute) {
		m.pruneLocked(now)
	} else if m.lastPrune.IsZero() {
		m.lastPrune = now
	}
	m.entries[code] = &memoryEntry{
		cookieHash: cookieTokenHash,
		expiresAt:  expiresAt,
	}
	return nil
}

// Authorize implements Store.Authorize in memory.
func (m *MemoryStore) Authorize(_ context.Context, code string, auth Authorization) error {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[code]
	if !ok || entry.authorized || !now.Before(entry.expiresAt) {
		if ok && !now.Before(entry.expiresAt) {
			delete(m.entries, code)
		}
		return ErrInvalidCode
	}
	entry.authorized = true
	auth.Scopes = slices.Clone(auth.Scopes)
	auth.Extensions = slices.Clone(auth.Extensions)
	entry.auth = auth
	return nil
}

// Consume implements Store.Consume in memory, deleting the code unconditionally on first attempt.
func (m *MemoryStore) Consume(_ context.Context, code string, cookieTokenHash [32]byte) (*Authorization, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[code]
	if !ok {
		return nil, ErrInvalidCode
	}
	// Delete on the very first submission attempt regardless of cookie validity (§6 step 3).
	delete(m.entries, code)
	if !entry.authorized || !now.Before(entry.expiresAt) {
		return nil, ErrInvalidCode
	}
	if subtle.ConstantTimeCompare(entry.cookieHash[:], cookieTokenHash[:]) != 1 {
		return nil, ErrInvalidCode
	}
	authCopy := entry.auth
	authCopy.Scopes = slices.Clone(authCopy.Scopes)
	authCopy.Extensions = slices.Clone(authCopy.Extensions)
	return &authCopy, nil
}

// AuthorizeHook optionally validates signed-in access tokens (e.g. requiring poppy:browser-sign-in)
// during step 2 (POST {endpoint}/authorize) and returns account metadata to bind to the browser.
// Return a *poppy.Error or an OAuth challenge error if authorization should be rejected.
type AuthorizeHook func(ctx context.Context, sess *session.Result) (accountID string, scopes []string, err error)

// JoinedHandler is invoked on successful step 3 form submission so the Company can set its
// website session cookie and redirect the browser to the desired landing page.
type JoinedHandler func(w http.ResponseWriter, r *http.Request, auth Authorization)

// Handler serves the Poppy 1.0 §6 Browser Session Join endpoints:
//   - GET  {endpoint}           (step 1: HTML form + __Host- join cookie)
//   - POST {endpoint}/authorize (step 2: Session-verified code authorization -> 204)
//   - POST {endpoint}           (step 3: Form + cookie verification -> browser joins Session)
type Handler struct {
	// Verifier validates the Poppy-Session header on POST {endpoint}/authorize.
	Verifier *session.Verifier

	// Store tracks issued, authorized, and consumed codes. Defaults to NewMemoryStore().
	Store Store

	// CookieName sets the join cookie name. Defaults to DefaultCookieName ("__Host-poppy_join").
	CookieName string

	// CodeTTL sets how long a code remains valid before expiry. Defaults to 60 seconds.
	CodeTTL time.Duration

	// OnAuthorize optionally validates signed-in access tokens in step 2.
	OnAuthorize AuthorizeHook

	// OnJoined handles the final browser response after a valid step 3 submission.
	// If nil, responds with 200 OK HTML confirming the Session join.
	OnJoined JoinedHandler

	// PageTitle customizes the HTML title of the step 1 page.
	PageTitle string

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	storeOnce sync.Once
}

// Register mounts step 1/3 at basePath and step 2 at basePath+"/authorize" on mux.
func (h *Handler) Register(mux *http.ServeMux, basePath string) {
	clean := strings.TrimRight(basePath, "/")
	if clean == "" {
		clean = "/poppy/browser-session"
	}
	mux.HandleFunc(clean, h.ServePageOrSubmit)
	mux.HandleFunc(clean+"/authorize", h.ServeAuthorize)
}

// ServePageOrSubmit dispatches GET (step 1) and POST (step 3) on {browser_session_endpoint}.
func (h *Handler) ServePageOrSubmit(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.serveStep1(w, r)
	case http.MethodPost:
		h.serveStep3(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) cookieName() string {
	if h.CookieName != "" {
		return h.CookieName
	}
	return DefaultCookieName
}

func (h *Handler) ttl() time.Duration {
	if h.CodeTTL > 0 {
		return h.CodeTTL
	}
	return DefaultCodeTTL
}

// store returns h.Store, defaulting it to a MemoryStore exactly once so that
// concurrent requests on a Handler without a Store share one store race-free.
func (h *Handler) store() Store {
	h.storeOnce.Do(func() {
		if h.Store == nil {
			h.Store = NewMemoryStore()
		}
	})
	return h.Store
}

func (h *Handler) nowTime() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) serveStep1(w http.ResponseWriter, r *http.Request) {
	code, err := randomToken(24)
	if err != nil {
		http.Error(w, "failed to generate code", http.StatusInternalServerError)
		return
	}
	cookieVal, err := randomToken(32)
	if err != nil {
		http.Error(w, "failed to generate join cookie", http.StatusInternalServerError)
		return
	}
	cookieHash := sha256.Sum256([]byte(cookieVal))
	ttl := h.ttl()
	if err := h.store().Issue(r.Context(), code, cookieHash, h.nowTime().Add(ttl)); err != nil {
		http.Error(w, "failed to persist join code", http.StatusInternalServerError)
		return
	}

	// Required & guide-recommended security headers (spec §6 step 1 & §10.6).
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")

	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(),
		Value:    cookieVal,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	title := h.PageTitle
	if title == "" {
		title = "Join Session"
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>%s</title></head><body><form method="POST"><input type="hidden" name="code" value="%s"><button type="submit">Continue</button></form></body></html>`,
		html.EscapeString(title),
		html.EscapeString(code),
	)
}

// ServeAuthorize handles step 2: POST {browser_session_endpoint}/authorize (§6 step 2).
func (h *Handler) ServeAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Verify Session header BEFORE checking body (spec §5.3 / session.invalid-everywhere).
	sess, err := h.Verifier.VerifyRequest(r)
	if err != nil {
		if pe, ok := errors.AsType[*poppy.Error](err); ok {
			pe.WriteJSON(w)
		} else {
			poppy.InvalidSession("session verification failed", err).WriteJSON(w)
		}
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, MaxAuthorizeBodyBytes+1))
	if err != nil || int64(len(body)) > MaxAuthorizeBodyBytes {
		poppy.InvalidRequest("request body too large or unreadable").WriteJSON(w)
		return
	}
	var payload struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || strings.TrimSpace(payload.Code) == "" {
		poppy.InvalidRequest("code is required").WriteJSON(w)
		return
	}

	var accountID string
	var scopes []string
	if h.OnAuthorize != nil {
		accountID, scopes, err = h.OnAuthorize(r.Context(), sess)
		if err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
				return
			}
			poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
				Scheme: "Bearer",
				Error:  poppy.CodeInvalidToken,
			})
			return
		}
	}

	auth := Authorization{
		ClientID:   sess.ClientID,
		UserID:     sess.UserID,
		SessionID:  sess.SessionID,
		AgentID:    sess.AgentID,
		AccountID:  accountID,
		Scopes:     scopes,
		Extensions: slices.Clone(sess.Extensions),
	}
	if err := h.store().Authorize(r.Context(), payload.Code, auth); err != nil {
		poppy.InvalidRequest("code is unknown, expired, or already authorized").WriteJSON(w)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) serveStep3(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	code := strings.TrimSpace(r.PostForm.Get("code"))
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}

	// Extract the join cookie if present; even if missing, call Consume so the code
	// is invalidated on the first attempt (§6 step 3 / web.form-code-used).
	var cookieHash [32]byte
	cookie, err := r.Cookie(h.cookieName())
	if err == nil && cookie.Value != "" {
		cookieHash = sha256.Sum256([]byte(cookie.Value))
	}

	auth, err := h.store().Consume(r.Context(), code, cookieHash)
	if err != nil || auth == nil {
		// On refusal, set NO non-removal cookies (§6 step 3 / web.form-without-cookie).
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `<!doctype html><html lang="en"><body><p>Invalid or expired browser session code.</p></body></html>`)
		return
	}

	// Clear the one-time join cookie now that the browser has joined.
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	if h.OnJoined != nil {
		h.OnJoined(w, r, *auth)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><body><p>Browser joined session.</p></body></html>`)
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
