package webjoin_test

import (
	"bytes"
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/webjoin"
)

var hiddenCodeRE = regexp.MustCompile(`<input type="hidden" name="code" value="([^"]+)"`)

func newTestJoinHandler(t *testing.T) (*agent.Agent, *webjoin.Handler, *http.ServeMux) {
	t.Helper()
	now := time.Now()
	ag, err := agent.New(agent.Config{
		ClientID:     "https://agent.example/agent.json",
		ClientName:   "Test Agent",
		JWKSURI:      "https://agent.example/jwks.json",
		RedirectURIs: []string{"https://agent.example/cb"},
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	meta := ag.ClientMetadata()
	pub, _ := ag.JWKS().Keys[0].PublicKey()
	fetcher := identity.NewStaticFetcher()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})

	verifier := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}
	h := &webjoin.Handler{
		Verifier: verifier,
		Store:    webjoin.NewMemoryStore(),
		Now:      func() time.Time { return now },
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/browser-session")
	return ag, h, mux
}

func TestBrowserSessionJoinFullFlowAndNegativeCases(t *testing.T) {
	ag, h, mux := newTestJoinHandler(t)
	var joined webjoin.Authorization
	h.OnJoined = func(w http.ResponseWriter, _ *http.Request, auth webjoin.Authorization) {
		joined = auth
		w.WriteHeader(http.StatusOK)
	}
	sess, _ := ag.NewSession(
		"https://company.example",
		"usr_join_1",
		agent.WithExtensions(poppy.ExtensionDeclaration{Name: "operations", Version: "3"}),
	)

	loadPage := func() (string, *http.Cookie, *httptest.ResponseRecorder) {
		req := httptest.NewRequest(http.MethodGet, "https://company.example/poppy/browser-session", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("step 1 status = %d", rec.Code)
		}
		m := hiddenCodeRE.FindStringSubmatch(rec.Body.String())
		if len(m) != 2 {
			t.Fatalf("missing hidden code input in body: %s", rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != webjoin.DefaultCookieName {
			t.Fatalf("unexpected cookies: %+v", cookies)
		}
		return m[1], cookies[0], rec
	}

	authorize := func(code string, signed bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://company.example/poppy/browser-session/authorize", bytes.NewBufferString(`{"code":"`+code+`"}`))
		req.Header.Set("Content-Type", "application/json")
		if signed {
			if err := sess.SignRequest(req); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	submit := func(code string, cookie *http.Cookie) *httptest.ResponseRecorder {
		form := url.Values{"code": {code}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "https://company.example/poppy/browser-session", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Happy path.
	code1, cookie1, pageRec := loadPage()
	if got := pageRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := pageRec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Fatalf("COOP = %q", got)
	}
	if !strings.Contains(pageRec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", pageRec.Header().Get("Content-Security-Policy"))
	}

	// Authorizing without Session header -> 400 invalid_session.
	if rec := authorize(code1, false); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsigned authorize status = %d, want 400", rec.Code)
	}
	// Valid authorize -> 204.
	if rec := authorize(code1, true); rec.Code != http.StatusNoContent {
		t.Fatalf("valid authorize status = %d, want 204", rec.Code)
	}
	// Re-authorizing same code -> 400 invalid_request.
	if rec := authorize(code1, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("reused authorize status = %d, want 400", rec.Code)
	}
	// Submitting with matching cookie -> 200 and OnJoined called with extensions from step 2.
	if rec := submit(code1, cookie1); rec.Code != http.StatusOK || joined.UserID != "usr_join_1" ||
		!poppy.HasExtension(joined.Extensions, "operations", "3") {
		t.Fatalf("happy submit failed: code=%d joined=%+v", rec.Code, joined)
	}

	// Failed submit without cookie MUST consume the code so a retry with cookie fails.
	code2, cookie2, _ := loadPage()
	if rec := authorize(code2, true); rec.Code != http.StatusNoContent {
		t.Fatalf("authorize code2 failed: %d", rec.Code)
	}
	badRec := submit(code2, nil)
	if badRec.Code < 400 || len(badRec.Result().Cookies()) != 0 {
		t.Fatalf("submit without cookie must fail with no Set-Cookie: code=%d cookies=%v", badRec.Code, badRec.Result().Cookies())
	}
	retryRec := submit(code2, cookie2)
	if retryRec.Code < 400 {
		t.Fatalf("retry of consumed code must fail, got %d", retryRec.Code)
	}

	// Cookie from page A cannot submit code from page B.
	_, cookieA, _ := loadPage()
	codeB, _, _ := loadPage()
	if rec := authorize(codeB, true); rec.Code != http.StatusNoContent {
		t.Fatalf("authorize codeB failed: %d", rec.Code)
	}
	mismatchRec := submit(codeB, cookieA)
	if mismatchRec.Code < 400 || len(mismatchRec.Result().Cookies()) != 0 {
		t.Fatalf("cookie/code mismatch must fail with no Set-Cookie: code=%d", mismatchRec.Code)
	}
}

// A Handler without a Store defaults to one shared MemoryStore. Concurrent first
// requests must neither race on that initialization nor end up with separate
// stores (which would lose issued codes).
func TestDefaultStoreSharedUnderConcurrency(t *testing.T) {
	ag, h, mux := newTestJoinHandler(t)
	h.Store = nil
	sess, _ := ag.NewSession("https://company.example", "usr_join_default_store")

	const n = 16
	codes := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://company.example/poppy/browser-session", nil))
			if m := hiddenCodeRE.FindStringSubmatch(rec.Body.String()); len(m) == 2 {
				codes[i] = m[1]
			}
		})
	}
	wg.Wait()

	for i, code := range codes {
		if code == "" {
			t.Fatalf("page %d: missing code", i)
		}
		req := httptest.NewRequest(http.MethodPost, "https://company.example/poppy/browser-session/authorize", bytes.NewBufferString(`{"code":"`+code+`"}`))
		req.Header.Set("Content-Type", "application/json")
		if err := sess.SignRequest(req); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Errorf("authorize code %d: status %d, body %s (code issued into a different store?)", i, rec.Code, rec.Body)
		}
	}
}

func TestMemoryStorePruneAndDeleteOnConsume(t *testing.T) {
	cur := time.Unix(1790900000, 0)
	st := webjoin.NewMemoryStore()
	st.Now = func() time.Time { return cur }

	var hash [32]byte
	hash[0] = 0x42
	if err := st.Issue(t.Context(), "code-exp", hash, cur.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.Issue(t.Context(), "code-consume", hash, cur.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.Authorize(t.Context(), "code-consume", webjoin.Authorization{UserID: "usr_1"}); err != nil {
		t.Fatal(err)
	}
	if auth, err := st.Consume(t.Context(), "code-consume", hash); err != nil || auth == nil || auth.UserID != "usr_1" {
		t.Fatalf("Consume = (%+v, %v)", auth, err)
	}
	// Consumed code is deleted immediately; second consume fails.
	if _, err := st.Consume(t.Context(), "code-consume", hash); err == nil {
		t.Fatal("expected second Consume to fail")
	}

	// Only the expired unconsumed entry remains to be pruned.
	cur = cur.Add(time.Minute)
	if removed := st.Prune(); removed != 1 {
		t.Fatalf("Prune() = %d, want 1", removed)
	}
}
