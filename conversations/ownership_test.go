package conversations_test

import (
	"context"
	"crypto"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/session"
)

const accountScope = "orders:read"

// addAgent registers a second Personal Agent with v, so tests can send requests from
// another client_id.
func addAgent(t *testing.T, v *session.Verifier, clientID string) *agent.Agent {
	t.Helper()
	base := strings.TrimSuffix(clientID, "agent.json")
	now := time.Now()
	ag, err := agent.New(agent.Config{
		ClientID:     clientID,
		ClientName:   "Other Agent",
		JWKSURI:      base + "jwks.json",
		RedirectURIs: []string{base + "cb"},
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	meta := ag.ClientMetadata()
	pub, err := ag.JWKS().Keys[0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	v.Fetcher.(*identity.StaticFetcher).Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})
	return ag
}

// newAccountMux serves a Handler whose access tokens resolve to "acct_" + token.
func newAccountMux(v *session.Verifier, st conversations.Store) *http.ServeMux {
	h := &conversations.Handler{
		Verifier: v,
		Store:    st,
		ResolveAccount: func(_ context.Context, sess *session.Result) (string, error) {
			return "acct_" + sess.AccessToken, nil
		},
		AccountChallenges: []poppy.Challenge{{Scheme: "Bearer", Scope: accountScope}},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	return mux
}

func startBody(id string) string {
	return `{"id":"` + id + `","message":{"author":{"type":"agent"},"text":"hi"}}`
}

func directBody(id, parent string) string {
	return `{"id":"` + id + `","parent_conversation_id":"` + parent + `","message":{"author":{"type":"agent"},"text":"hi"}}`
}

func messageBody(id, text string) string {
	return `{"id":"` + id + `","message":{"author":{"type":"agent"},"text":"` + text + `"}}`
}

func requireStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) *httptest.ResponseRecorder {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d (%s), want %d", rec.Code, strings.TrimSpace(rec.Body.String()), want)
	}
	return rec
}

func requireCode(t *testing.T, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	if got := errorCode(rec); got != code {
		t.Fatalf("status = %d, error = %q (%s), want %s", rec.Code, got, strings.TrimSpace(rec.Body.String()), code)
	}
}

// requireChallenge expects the §8.11 answer to a signed-out request on a conversation
// that uses an account: 401 with the configured challenge and no error code.
func requireChallenge(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	requireStatus(t, rec, http.StatusUnauthorized)
	if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer scope="`+accountScope+`"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
}

func requireNotFound(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	requireStatus(t, rec, http.StatusNotFound)
	requireCode(t, rec, poppy.CodeConversationNotFound)
}

func readEvents(t *testing.T, rec *httptest.ResponseRecorder) conversations.EventsResponse {
	t.Helper()
	requireStatus(t, rec, http.StatusOK)
	var resp conversations.EventsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// §8.2: every conversation endpoint applies the ownership table, not only reads.
func TestConversationOwnershipEveryEndpoint(t *testing.T) {
	ag, v := newRegressionAgent(t)
	otherPA := addAgent(t, v, "https://other-agent.example/agent.json")
	mux := newAccountMux(v, conversations.NewMemoryStore())
	owner, _ := ag.NewSession(regressionAudience, "usr_matrix")
	otherUser, _ := ag.NewSession(regressionAudience, "usr_matrix_other")
	otherAgent, _ := otherPA.NewSession(regressionAudience, "usr_matrix")

	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, owner, http.MethodPost, "/poppy/conversations", startBody("o0"), "A")), http.StatusCreated))
	base := "/poppy/conversations/" + convID

	type endpoint struct {
		name, method, path, body string
		stream                   bool
		status                   int // for the owner, signed in to A
	}
	endpoints := []endpoint{
		{"read", http.MethodGet, base + "/events", "", false, http.StatusOK},
		{"long-poll", http.MethodGet, base + "/events?wait=1", "", false, http.StatusOK},
		{"message", http.MethodPost, base + "/messages", messageBody("o1", "hi"), false, http.StatusAccepted},
		{"handoff", http.MethodPost, base + "/handoff", `{"id":"o2"}`, false, http.StatusAccepted},
		{"handoff cancel", http.MethodPost, base + "/handoff/cancel", `{"id":"o3"}`, false, http.StatusAccepted},
		{"direct start", http.MethodPost, "/poppy/conversations", directBody("o4", convID), false, http.StatusCreated},
		{"close", http.MethodPost, base + "/close", `{"id":"o5"}`, false, http.StatusAccepted},
		{"stream", http.MethodGet, base + "/events", "", true, http.StatusOK}, // ends: the conversation is closed by now
	}
	callers := []struct {
		name   string
		sess   *agent.Session
		bearer string
		want   func(*testing.T, *httptest.ResponseRecorder)
	}{
		{"signed out", owner, "", requireChallenge},
		{"signed in to B", owner, "B", requireNotFound},
		{"other user", otherUser, "A", requireNotFound},
		{"other user signed out", otherUser, "", requireNotFound},
		{"other personal agent", otherAgent, "A", requireNotFound},
	}
	request := func(t *testing.T, sess *agent.Session, ep endpoint, bearer string) *httptest.ResponseRecorder {
		req := signed(t, sess, ep.method, ep.path, ep.body, bearer)
		if ep.stream {
			req.Header.Set("Accept", "text/event-stream")
		}
		return serve(mux, req)
	}

	for _, ep := range endpoints {
		for _, c := range callers {
			t.Run(ep.name+"/"+c.name, func(t *testing.T) {
				c.want(t, request(t, c.sess, ep, c.bearer))
			})
		}
	}

	// None of the refused requests changed the conversation.
	if got := readEvents(t, serve(mux, signed(t, owner, http.MethodGet, base+"/events", "", "A"))); len(got.Events) != 1 || got.Handoff != conversations.HandoffNone || got.Closed {
		t.Fatalf("refused requests changed the conversation: %d events, handoff %q, closed %v", len(got.Events), got.Handoff, got.Closed)
	}

	for _, ep := range endpoints {
		t.Run(ep.name+"/owner", func(t *testing.T) {
			requireStatus(t, request(t, owner, ep, "A"), ep.status)
		})
	}
}

// §8.2, §8.3, §8.10: a retry gets the ownership answer a new request would get; only
// the owner receives the stored response or request_id_conflict.
func TestRetriesCheckOwnershipFirst(t *testing.T) {
	ag, v := newRegressionAgent(t)
	mux := newAccountMux(v, conversations.NewMemoryStore())
	sess, _ := ag.NewSession(regressionAudience, "usr_retry_owner")
	do := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		return serve(mux, signed(t, sess, method, path, body, bearer))
	}

	// Start.
	convID := conversationID(t, requireStatus(t, do(http.MethodPost, "/poppy/conversations", startBody("r1"), "A"), http.StatusCreated))
	requireChallenge(t, do(http.MethodPost, "/poppy/conversations", startBody("r1"), ""))
	requireNotFound(t, do(http.MethodPost, "/poppy/conversations", startBody("r1"), "B"))
	if got := conversationID(t, requireStatus(t, do(http.MethodPost, "/poppy/conversations", startBody("r1"), "A"), http.StatusCreated)); got != convID {
		t.Fatalf("owner retry named %s, want %s", got, convID)
	}

	// Follow-up message, including a conflicting retry.
	msgPath := "/poppy/conversations/" + convID + "/messages"
	requireStatus(t, do(http.MethodPost, msgPath, messageBody("r2", "hi"), "A"), http.StatusAccepted)
	requireChallenge(t, do(http.MethodPost, msgPath, messageBody("r2", "hi"), ""))
	requireNotFound(t, do(http.MethodPost, msgPath, messageBody("r2", "hi"), "B"))
	requireChallenge(t, do(http.MethodPost, msgPath, messageBody("r2", "changed"), ""))
	requireNotFound(t, do(http.MethodPost, msgPath, messageBody("r2", "changed"), "B"))
	requireCode(t, do(http.MethodPost, msgPath, messageBody("r2", "changed"), "A"), poppy.CodeRequestIDConflict)
	requireStatus(t, do(http.MethodPost, msgPath, messageBody("r2", "hi"), "A"), http.StatusAccepted)

	// Handoff, cancel and close.
	for i, action := range []string{"handoff", "handoff/cancel", "close"} {
		path := "/poppy/conversations/" + convID + "/" + action
		body := `{"id":"r3_` + string(rune('a'+i)) + `"}`
		requireStatus(t, do(http.MethodPost, path, body, "A"), http.StatusAccepted)
		requireChallenge(t, do(http.MethodPost, path, body, ""))
		requireNotFound(t, do(http.MethodPost, path, body, "B"))
		requireStatus(t, do(http.MethodPost, path, body, "A"), http.StatusAccepted)
	}

	// Direct Conversation start: the retry is checked against the parent.
	parent := conversationID(t, requireStatus(t, do(http.MethodPost, "/poppy/conversations", startBody("r4"), "A"), http.StatusCreated))
	requireStatus(t, do(http.MethodPost, "/poppy/conversations", directBody("r5", parent), "A"), http.StatusCreated)
	requireChallenge(t, do(http.MethodPost, "/poppy/conversations", directBody("r5", parent), ""))
	requireNotFound(t, do(http.MethodPost, "/poppy/conversations", directBody("r5", parent), "B"))

	// A conversation started signed out that uses an account since: retrying its start
	// signed out no longer returns the stored 201.
	later := conversationID(t, requireStatus(t, do(http.MethodPost, "/poppy/conversations", startBody("r6"), ""), http.StatusCreated))
	requireStatus(t, do(http.MethodPost, "/poppy/conversations/"+later+"/messages", messageBody("r7", "hi"), "A"), http.StatusAccepted)
	requireChallenge(t, do(http.MethodPost, "/poppy/conversations", startBody("r6"), ""))
	requireNotFound(t, do(http.MethodPost, "/poppy/conversations", startBody("r6"), "B"))
}

// §8.2: a conversation starts using an account only when a signed-in request to it is
// accepted, not when the request is refused for another reason.
func TestRejectedRequestsDoNotBindAccount(t *testing.T) {
	ag, v := newRegressionAgent(t)
	mux := newAccountMux(v, conversations.NewMemoryStore())
	sess, _ := ag.NewSession(regressionAudience, "usr_no_bind")
	do := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		return serve(mux, signed(t, sess, method, path, body, bearer))
	}
	convID := conversationID(t, requireStatus(t, do(http.MethodPost, "/poppy/conversations", startBody("n1"), ""), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	usesNoAccount := func(t *testing.T) {
		t.Helper()
		requireStatus(t, do(http.MethodGet, base+"/events", "", ""), http.StatusOK)
	}

	requireCode(t, do(http.MethodGet, base+"/events?cursor=evt_unknown", "", "A"), poppy.CodeInvalidCursor)
	usesNoAccount(t)

	requireCode(t, do(http.MethodPost, base+"/messages", messageBody("n1", "hi"), "A"), poppy.CodeRequestIDConflict)
	usesNoAccount(t)

	requireStatus(t, do(http.MethodPost, "/poppy/conversations", directBody("n2", convID), ""), http.StatusCreated)
	requireCode(t, do(http.MethodPost, "/poppy/conversations", directBody("n3", convID), "A"), poppy.CodeDirectConversationOpen)
	usesNoAccount(t)

	requireStatus(t, do(http.MethodPost, base+"/close", `{"id":"n4"}`, ""), http.StatusAccepted)
	requireCode(t, do(http.MethodPost, base+"/messages", messageBody("n5", "hi"), "A"), poppy.CodeConversationClosed)
	requireCode(t, do(http.MethodPost, base+"/handoff", `{"id":"n6"}`, "A"), poppy.CodeConversationClosed)
	requireCode(t, do(http.MethodPost, base+"/handoff/cancel", `{"id":"n7"}`, "A"), poppy.CodeConversationClosed)
	requireCode(t, do(http.MethodPost, "/poppy/conversations", directBody("n8", convID), "A"), poppy.CodeConversationClosed)
	usesNoAccount(t)

	// An accepted signed-in request does bind it.
	requireStatus(t, do(http.MethodGet, base+"/events", "", "A"), http.StatusOK)
	requireChallenge(t, do(http.MethodGet, base+"/events", "", ""))
}

// subscribeSignal reports each Subscribe, i.e. that a long poll or stream is waiting.
type subscribeSignal struct {
	*conversations.MemoryStore
	subscribed chan struct{}
}

func (s subscribeSignal) Subscribe(convID string) (<-chan struct{}, func()) {
	ch, unsubscribe := s.MemoryStore.Subscribe(convID)
	select {
	case s.subscribed <- struct{}{}:
	default:
	}
	return ch, unsubscribe
}

// A signed-out long poll that is waiting when the conversation starts using an account
// gets the 401 challenge, not the new event.
func TestLongPollEndsWhenConversationStartsUsingAccount(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := subscribeSignal{conversations.NewMemoryStore(), make(chan struct{}, 1)}
	mux := newAccountMux(v, st)
	sess, _ := ag.NewSession(regressionAudience, "usr_long_poll_bind")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("w1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	cursor := *readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Cursor

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := signed(t, sess, http.MethodGet, base+"/events?wait=10&cursor="+cursor, "", "").WithContext(ctx)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve(mux, req) }()

	select {
	case <-st.subscribed:
	case <-ctx.Done():
		t.Fatal("long poll never started waiting")
	}
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", messageBody("w2", "secret-after-sign-in"), "A")), http.StatusAccepted)

	select {
	case rec := <-done:
		requireChallenge(t, rec)
		if strings.Contains(rec.Body.String(), "secret-after-sign-in") {
			t.Fatal("signed-out long poll received an event sent after the conversation started using an account")
		}
	case <-ctx.Done():
		t.Fatal("long poll kept waiting after the conversation started using an account")
	}
}

// A signed-out stream that is open when the conversation starts using an account ends
// without delivering the new event.
func TestStreamEndsWhenConversationStartsUsingAccount(t *testing.T) {
	ag, v := newRegressionAgent(t)
	mux := newAccountMux(v, conversations.NewMemoryStore())
	sess, _ := ag.NewSession(regressionAudience, "usr_stream_bind")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("x1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := signed(t, sess, http.MethodGet, base+"/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); mux.ServeHTTP(rec, req) }()

	select {
	case <-rec.flushed:
	case <-ctx.Done():
		t.Fatal("stream never started")
	}
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", messageBody("x2", "secret-after-sign-in"), "A")), http.StatusAccepted)

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("signed-out stream stayed open after the conversation started using an account")
	}
	if strings.Contains(rec.Body.String(), "secret-after-sign-in") {
		t.Fatal("signed-out stream received an event sent after the conversation started using an account")
	}
}

// AccountChallenges never carry an error code (§7), and every configured scheme is sent.
func TestAccountChallengesCarryNoErrorCode(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{
		Verifier:       v,
		Store:          conversations.NewMemoryStore(),
		ResolveAccount: func(context.Context, *session.Result) (string, error) { return "acct_1", nil },
		AccountChallenges: []poppy.Challenge{
			{Scheme: "Bearer", Scope: accountScope, Error: poppy.CodeInvalidToken, ErrorDescription: "sign in"},
			{Scheme: "DPoP", Scope: accountScope},
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_challenges")
	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("k1"), "tok")))

	rec := requireStatus(t, serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")), http.StatusUnauthorized)
	if got, want := rec.Header().Get("WWW-Authenticate"), `Bearer scope="orders:read", DPoP scope="orders:read"`; got != want {
		t.Fatalf("WWW-Authenticate = %q, want %q", got, want)
	}
	if h.AccountChallenges[0].Error == "" {
		t.Fatal("Handler changed the caller's AccountChallenges")
	}
}

// A signed-out long poll wakes immediately with a 401 challenge when a signed-in
// read-only GET /events binds the conversation without appending any new event.
func TestLongPollEndsWhenSignedInReadBindsAccount(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := subscribeSignal{conversations.NewMemoryStore(), make(chan struct{}, 1)}
	mux := newAccountMux(v, st)
	sess, _ := ag.NewSession(regressionAudience, "usr_long_poll_read_bind")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("rb1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	cursor := *readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Cursor

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := signed(t, sess, http.MethodGet, base+"/events?wait=10&cursor="+cursor, "", "").WithContext(ctx)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- serve(mux, req) }()

	select {
	case <-st.subscribed:
	case <-ctx.Done():
		t.Fatal("long poll never started waiting")
	}

	// Bind the conversation via a read-only signed-in GET (no new event appended).
	requireStatus(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", "A")), http.StatusOK)

	select {
	case rec := <-done:
		requireChallenge(t, rec)
	case <-ctx.Done():
		t.Fatal("long poll kept waiting after a signed-in read bound the conversation")
	}
}

// A signed-out SSE stream ends promptly when a signed-in read-only GET /events
// binds the conversation without appending any new event.
func TestStreamEndsWhenSignedInReadBindsAccount(t *testing.T) {
	ag, v := newRegressionAgent(t)
	mux := newAccountMux(v, conversations.NewMemoryStore())
	sess, _ := ag.NewSession(regressionAudience, "usr_stream_read_bind")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("rb2"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := signed(t, sess, http.MethodGet, base+"/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); mux.ServeHTTP(rec, req) }()

	select {
	case <-rec.flushed:
	case <-ctx.Done():
		t.Fatal("stream never started")
	}

	requireStatus(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", "A")), http.StatusOK)

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("signed-out stream stayed open after a signed-in read bound the conversation")
	}
}
