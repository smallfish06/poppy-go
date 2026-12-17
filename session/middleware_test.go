package session_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/tasks"
	"github.com/smallfish06/poppy-go/webjoin"
)

// The Company handlers that verify the Session themselves keep working behind
// Verifier.Middleware with default replay protection: they get Middleware's
// Result for the request rather than verifying its Session JWT a second time,
// which the replay check refuses as a reused jti.
func TestMiddlewareWrapsSelfVerifyingHandlers(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, fetcher := setupStaticAgent(t, nil, now)
	v := &session.Verifier{ // Replay left nil: default-on replay protection.
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}

	mux := http.NewServeMux()
	provider, err := tasks.StaticProvider(&tasks.Response{})
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/poppy/tasks", tasks.Handler(v, provider))
	mux.Handle("/poppy/feedback", tasks.FeedbackHandler(v, func(context.Context, *session.Result, tasks.FeedbackReport) (*tasks.Alternative, error) {
		return nil, nil
	}))
	conv := &conversations.Handler{
		Verifier:  v,
		OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {},
	}
	conv.Register(mux, "/poppy/conversations")
	join := &webjoin.Handler{Verifier: v}
	join.Register(mux, "/poppy/browser-session")
	// Optional, so that the browser's own steps of the join (no Session header) get through.
	srv := v.Middleware(session.WithOptional(true))(mux)

	// Step 1 of the browser join issues the code that step 2 authorizes below.
	page := httptest.NewRecorder()
	srv.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "https://api.company.example/poppy/browser-session", nil))
	code := regexp.MustCompile(`name="code" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || code == nil {
		t.Fatalf("browser join step 1: status %d, body %q", page.Code, page.Body.String())
	}

	sess, err := ag.NewSession("https://company.example", "usr_mw_handlers")
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://api.company.example"+path, strings.NewReader(body))
		if err := sess.SignRequest(req); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"tasks.Handler", http.MethodGet, "/poppy/tasks", "", http.StatusOK},
		{"tasks.FeedbackHandler", http.MethodPost, "/poppy/feedback", `{"task":"t","description":"d"}`, http.StatusAccepted},
		{"conversations.Handler", http.MethodPost, "/poppy/conversations", `{"id":"req_1","message":{"author":{"type":"agent"},"text":"Hello"}}`, http.StatusCreated},
		{"webjoin.Handler", http.MethodPost, "/poppy/browser-session/authorize", `{"code":"` + code[1] + `"}`, http.StatusNoContent},
	} {
		if rec := send(tc.method, tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s behind Middleware: status %d, body %q; want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

// Middleware's Result stands in only for the request Middleware verified, and
// only for the Verifier whose Middleware it was; anything else is verified.
func TestMiddlewareResultReuseIsScopedToTheVerifiedRequest(t *testing.T) {
	now := time.Unix(1790900000, 0)
	ag, fetcher := setupStaticAgent(t, nil, now)
	newVerifier := func() *session.Verifier {
		return &session.Verifier{
			Audience:      "https://company.example",
			PublicBaseURL: "https://api.company.example",
			Fetcher:       fetcher,
			Store:         session.NewMemoryStore(),
			Now:           func() time.Time { return now },
		}
	}
	v := newVerifier()
	other := newVerifier()

	sess, err := ag.NewSession("https://company.example", "usr_mw_scope")
	if err != nil {
		t.Fatal(err)
	}
	signed := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://api.company.example/v1/items", nil)
		if err := sess.SignRequest(req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	invalidSession := func(err error) bool {
		pe, ok := errors.AsType[*poppy.Error](err)
		return ok && pe.Code == poppy.CodeInvalidSession
	}

	var inner func(t *testing.T, r *http.Request)
	srv := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner(t, r)
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(req *http.Request) int {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	// The same request with the same Verifier: Middleware's Result, as is.
	inner = func(t *testing.T, r *http.Request) {
		fromCtx, _ := session.FromContext(r.Context())
		res, err := v.VerifyRequest(r)
		if err != nil || res != fromCtx || !res.NewSession {
			t.Errorf("VerifyRequest behind Middleware = (%+v, %v); want Middleware's Result %+v", res, err, fromCtx)
		}
		res, err = v.Verify(r.Context(), poppy.RequestInputFromHTTP(r, v.PublicBaseURL))
		if err != nil || res != fromCtx {
			t.Errorf("Verify behind Middleware = (%+v, %v); want Middleware's Result", res, err)
		}
	}
	if code := serve(signed()); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}

	// Anything that differs from what Middleware verified is verified afresh:
	// here its jti has been seen, so it is refused as a replay.
	inner = func(t *testing.T, r *http.Request) {
		if _, err := v.Verify(context.Background(), poppy.RequestInputFromHTTP(r, v.PublicBaseURL)); !invalidSession(err) {
			t.Errorf("Verify without Middleware's context: err = %v; want invalid_session", err)
		}
		changed := r.Clone(r.Context())
		changed.Header.Set(poppy.HeaderExtensions, `operations;v="1"`)
		if _, err := v.VerifyRequest(changed); !invalidSession(err) {
			t.Errorf("VerifyRequest of a request with another header: err = %v; want invalid_session", err)
		}
		in := poppy.RequestInputFromHTTP(r, v.PublicBaseURL)
		in.URL = "https://api.company.example/v1/other"
		if _, err := v.Verify(r.Context(), in); !invalidSession(err) {
			t.Errorf("Verify of another URL: err = %v; want invalid_session", err)
		}
	}
	if code := serve(signed()); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}

	// Another Verifier sharing v's (now created default) replay store does not get v's Result.
	other.Replay = v.Replay
	inner = func(t *testing.T, r *http.Request) {
		if _, err := other.VerifyRequest(r); !invalidSession(err) {
			t.Errorf("another Verifier behind v.Middleware: err = %v; want invalid_session (jti replayed)", err)
		}
	}
	if code := serve(signed()); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}

	// A second HTTP request carrying the same Session JWT is still a replay.
	inner = func(*testing.T, *http.Request) {}
	req := signed()
	if code := serve(req); code != http.StatusNoContent {
		t.Fatalf("first request: status %d", code)
	}
	if code := serve(req.Clone(context.Background())); code != http.StatusBadRequest {
		t.Fatalf("replayed request: status %d, want 400", code)
	}
}

// A nil *Verifier refuses every request with invalid_session, as Verify does,
// whether it is called directly, through VerifyRequest or Middleware, or by a
// handler whose Verifier is left nil, instead of panicking.
func TestNilVerifierRefusesRequests(t *testing.T) {
	var v *session.Verifier
	request := func(method, path string) *http.Request {
		req := httptest.NewRequest(method, "https://api.company.example"+path, strings.NewReader("{}"))
		req.Header.Set(poppy.HeaderSession, "a.b.c")
		req.Header.Set(poppy.HeaderVersion, poppy.ProtocolVersion)
		return req
	}
	invalidSession := func(name string, err error) {
		t.Helper()
		if pe, ok := errors.AsType[*poppy.Error](err); !ok || pe.Code != poppy.CodeInvalidSession {
			t.Errorf("%s on a nil Verifier: error = %v; want invalid_session", name, err)
		}
	}
	_, err := v.Verify(t.Context(), poppy.RequestInput{})
	invalidSession("Verify", err)
	_, err = v.VerifyRequest(request(http.MethodGet, "/v1/items"))
	invalidSession("VerifyRequest", err)

	reached := false
	mw := v.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	provider, err := tasks.StaticProvider(&tasks.Response{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		handler http.Handler
		method  string
	}{
		{"Middleware", mw, http.MethodGet},
		{"conversations.Handler", &conversations.Handler{}, http.MethodPost},
		{"tasks.Handler", tasks.Handler(nil, provider), http.MethodGet},
		{"tasks.FeedbackHandler", tasks.FeedbackHandler(nil, nil), http.MethodPost},
		{"webjoin.Handler.ServeAuthorize", http.HandlerFunc((&webjoin.Handler{}).ServeAuthorize), http.MethodPost},
	} {
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%s with a nil Verifier panicked: %v", tc.name, p)
				}
			}()
			tc.handler.ServeHTTP(rec, request(tc.method, "/poppy"))
		}()
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), poppy.CodeInvalidSession) {
			t.Errorf("%s with a nil Verifier: status %d, body %q; want 400 invalid_session", tc.name, rec.Code, rec.Body.String())
		}
	}
	if reached {
		t.Error("Middleware of a nil Verifier passed a request on")
	}
}
