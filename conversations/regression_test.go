package conversations_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/session"
)

const regressionAudience = "https://company.example"

func newRegressionAgent(t *testing.T) (*agent.Agent, *session.Verifier) {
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
	pub, err := ag.JWKS().Keys[0].PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	fetcher := identity.NewStaticFetcher()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})
	v := &session.Verifier{
		Audience:      regressionAudience,
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}
	return ag, v
}

// signed builds a request signed for sess; bearer, if set, is sent as an access token
// (and bound into the Session JWT's ath).
func signed(t *testing.T, sess *agent.Session, method, path, body, bearer string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, "https://api.company.example"+path, bytes.NewBufferString(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if err := sess.SignRequest(req); err != nil {
		t.Fatal(err)
	}
	return req
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func conversationID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp conversations.ConversationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.ConversationID == "" {
		t.Fatalf("no conversation_id in %d %s", rec.Code, rec.Body)
	}
	return resp.ConversationID
}

func errorCode(rec *httptest.ResponseRecorder) string {
	var pe poppy.Error
	_ = json.Unmarshal(rec.Body.Bytes(), &pe)
	return pe.Code
}

// §8.2 ownership table for accounts.
func TestConversationAccountOwnership(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{
		Verifier: v,
		Store:    conversations.NewMemoryStore(),
		ResolveAccount: func(_ context.Context, sess *session.Result) (string, error) {
			return "acct_" + sess.AccessToken, nil
		},
		AccountChallenges: []poppy.Challenge{{Scheme: "Bearer", Scope: "orders:read"}},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_owner")
	other, _ := ag.NewSession(regressionAudience, "usr_other")
	msg := func(id string) string {
		return `{"id":"` + id + `","message":{"author":{"type":"agent"},"text":"hi"}}`
	}
	events := func(convID string) string { return "/poppy/conversations/" + convID + "/events" }

	wantChallenge := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d (%s), want 401 challenge", rec.Code, rec.Body)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer scope="orders:read"` {
			t.Fatalf("WWW-Authenticate = %q", got)
		}
		if strings.Contains(rec.Header().Get("WWW-Authenticate"), "error=") {
			t.Fatal("signed-out challenge must carry no error code (§7)")
		}
	}
	wantNotFound := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusNotFound || errorCode(rec) != poppy.CodeConversationNotFound {
			t.Fatalf("status = %d %q, want 404 conversation_not_found", rec.Code, errorCode(rec))
		}
	}

	t.Run("started signed in to A", func(t *testing.T) {
		convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", msg("a1"), "A")))

		// Same PA and User, signed out -> challenge; the conversation stays open.
		wantChallenge(t, serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "")))
		wantChallenge(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages", msg("a2"), "")))
		wantChallenge(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/close", `{"id":"a3"}`, "")))
		wantChallenge(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", `{"id":"a4","parent_conversation_id":"`+convID+`","message":{"author":{"type":"agent"},"text":"x"}}`, "")))
		sseReq := signed(t, sess, http.MethodGet, events(convID), "", "")
		sseReq.Header.Set("Accept", "text/event-stream")
		wantChallenge(t, serve(mux, sseReq))

		// Same PA and User, signed in to A -> continues.
		if rec := serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "A")); rec.Code != http.StatusOK {
			t.Fatalf("read with account A = %d %s", rec.Code, rec.Body)
		}
		// Same PA and User, signed in to B -> conversation_not_found.
		wantNotFound(t, serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "B")))
		wantNotFound(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages", msg("a5"), "B")))
		// Same PA, another User ID -> conversation_not_found, signed in or not.
		wantNotFound(t, serve(mux, signed(t, other, http.MethodGet, events(convID), "", "A")))
		wantNotFound(t, serve(mux, signed(t, other, http.MethodGet, events(convID), "", "")))
	})

	t.Run("started signed out", func(t *testing.T) {
		convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", msg("b1"), "")))
		// Before it uses an account, signed-out requests continue.
		if rec := serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "")); rec.Code != http.StatusOK {
			t.Fatalf("signed-out read before account use = %d", rec.Code)
		}
		// Signed in to B -> continues, and the conversation now uses B.
		if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages", msg("b2"), "B")); rec.Code != http.StatusAccepted {
			t.Fatalf("signed-in message = %d %s", rec.Code, rec.Body)
		}
		wantChallenge(t, serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "")))
		wantNotFound(t, serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "A")))
		if rec := serve(mux, signed(t, sess, http.MethodGet, events(convID), "", "B")); rec.Code != http.StatusOK {
			t.Fatalf("read with account B = %d", rec.Code)
		}
	})
}

func TestConversationAccountChallengeDefault(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{
		Verifier:       v,
		Store:          conversations.NewMemoryStore(),
		ResolveAccount: func(context.Context, *session.Result) (string, error) { return "acct_1", nil },
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_default_challenge")
	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"c1","message":{"author":{"type":"agent"},"text":"hi"}}`, "tok")))
	rec := serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", ""))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("got %d %q, want 401 with a bare Bearer challenge", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

// slowStore simulates a networked Store, widening the window between a request
// ID check and its record.
type slowStore struct{ *conversations.MemoryStore }

func (s slowStore) Start(ctx context.Context, o conversations.Owner, r conversations.StartRequest, actionKey, canon string) (string, conversations.CachedResponse, bool, error) {
	time.Sleep(20 * time.Millisecond)
	return s.MemoryStore.Start(ctx, o, r, actionKey, canon)
}

func (s slowStore) AppendUserMessage(ctx context.Context, o conversations.Owner, convID string, r conversations.MessageRequest, actionKey, canon string) (conversations.Event, conversations.CachedResponse, bool, error) {
	time.Sleep(20 * time.Millisecond)
	return s.MemoryStore.AppendUserMessage(ctx, o, convID, r, actionKey, canon)
}

// §8.3: concurrent retries of one request must run the Responder once.
func TestConcurrentRetriesDispatchResponderOnce(t *testing.T) {
	ag, v := newRegressionAgent(t)
	var calls atomic.Int32
	h := &conversations.Handler{
		Verifier: v,
		Store:    slowStore{conversations.NewMemoryStore()},
		OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {
			calls.Add(1)
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_retry")

	fire := func(n int, path, body string) []*httptest.ResponseRecorder {
		reqs := make([]*http.Request, n)
		for i := range reqs {
			reqs[i] = signed(t, sess, http.MethodPost, path, body, "")
		}
		recs := make([]*httptest.ResponseRecorder, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { recs[i] = serve(mux, reqs[i]) })
		}
		wg.Wait()
		return recs
	}
	waitCalls := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for calls.Load() < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // let any duplicate dispatch land
		if got := calls.Load(); got != want {
			t.Fatalf("OnMessage ran %d times, want %d", got, want)
		}
	}

	startRecs := fire(8, "/poppy/conversations", `{"id":"same_start","message":{"author":{"type":"agent"},"text":"order"}}`)
	convID := conversationID(t, startRecs[0])
	for _, rec := range startRecs {
		if rec.Code != http.StatusCreated || conversationID(t, rec) != convID {
			t.Fatalf("retry got %d %s, want the original 201 response", rec.Code, rec.Body)
		}
	}
	waitCalls(1)

	msgRecs := fire(8, "/poppy/conversations/"+convID+"/messages", `{"id":"same_msg","message":{"author":{"type":"agent"},"text":"again"}}`)
	for _, rec := range msgRecs {
		if rec.Code != http.StatusAccepted {
			t.Fatalf("message retry got %d %s", rec.Code, rec.Body)
		}
	}
	waitCalls(2)
}

func countEvents(t *testing.T, st conversations.Store, owner conversations.Owner, convID string) []string {
	t.Helper()
	var ids []string
	cursor := ""
	for {
		page, err := st.ReadEvents(context.Background(), owner, convID, cursor, conversations.MaxPageLimit)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range page.Events {
			ids = append(ids, ev.ID)
		}
		if !page.HasMore {
			return ids
		}
		cursor = *page.Cursor
	}
}

func sseIDs(body string) []string {
	var ids []string
	for line := range strings.SplitSeq(body, "\n") {
		if id, ok := strings.CutPrefix(line, "id: "); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// §8.6: a stream delivers every event after the cursor, not only the first page.
func TestSSEReplaysBacklogBeyondOnePage(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := conversations.NewMemoryStore()
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_backlog")
	owner := conversations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_sse_backlog"}

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"s1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))
	for range 2*conversations.MaxPageLimit + 7 {
		if _, err := st.AppendCompanyMessage(context.Background(), convID, conversations.Message{Text: new("x")}); err != nil {
			t.Fatal(err)
		}
	}
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/close", `{"id":"s2"}`, "")); rec.Code != http.StatusAccepted {
		t.Fatalf("close = %d", rec.Code)
	}
	want := countEvents(t, st, owner, convID)

	req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")
	req.Header.Set("Accept", "text/event-stream")
	got := sseIDs(serve(mux, req).Body.String())
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("SSE streamed %d events, want all %d in order", len(got), len(want))
	}

	// Resuming from the first event with Last-Event-ID still drains everything after it.
	req = signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Last-Event-ID", want[0])
	if got := sseIDs(serve(mux, req).Body.String()); strings.Join(got, ",") != strings.Join(want[1:], ",") {
		t.Fatalf("resumed SSE streamed %d events, want %d", len(got), len(want)-1)
	}
}

// flushSignal reports the first Flush, i.e. that the stream finished its initial replay.
type flushSignal struct {
	*httptest.ResponseRecorder
	once    sync.Once
	flushed chan struct{}
}

func (f *flushSignal) Flush() {
	f.ResponseRecorder.Flush()
	f.once.Do(func() { close(f.flushed) })
}

// gatedFlush parks the stream's first Flush (its headers) until release is closed, so
// a test can change the conversation after the stream's first read and before it
// drains its first notification.
type gatedFlush struct {
	*httptest.ResponseRecorder
	once    sync.Once
	parked  chan struct{}
	release chan struct{}
}

func (g *gatedFlush) Flush() {
	g.once.Do(func() {
		close(g.parked)
		<-g.release
	})
	g.ResponseRecorder.Flush()
}

// Events that arrive while a stream is open are drained past one page as well: the
// burst lands while the stream is parked, so it must page through one notification.
func TestSSELiveBurstBeyondOnePage(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := conversations.NewMemoryStore()
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_live")
	owner := conversations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_sse_live"}

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"l1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := &gatedFlush{ResponseRecorder: httptest.NewRecorder(), parked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); mux.ServeHTTP(rec, req) }()

	select {
	case <-rec.parked:
	case <-ctx.Done():
		t.Fatal("stream never sent its headers")
	}
	for range 2*conversations.MaxPageLimit + 3 {
		if _, err := st.AppendCompanyMessage(context.Background(), convID, conversations.Message{Text: new("x")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Close(context.Background(), owner, convID, "l2", "POST /"+convID+"/close", `{"id":"l2"}`); err != nil {
		t.Fatal(err)
	}
	close(rec.release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("stream did not end after the conversation closed")
	}
	want := countEvents(t, st, owner, convID)
	if got := sseIDs(rec.Body.String()); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("SSE streamed %d events, want all %d in order", len(got), len(want))
	}
}

// A stream resumed at the newest event has nothing to replay; it still sends its
// headers right away instead of at the first event or heartbeat.
func TestSSESendsHeadersWithEmptyBacklog(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_empty")

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"e1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))
	var page conversations.EventsResponse
	if err := json.Unmarshal(serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")).Body.Bytes(), &page); err != nil || page.Cursor == nil {
		t.Fatalf("read events: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Last-Event-ID", *page.Cursor)
	rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); mux.ServeHTTP(rec, req) }()

	select {
	case <-rec.flushed:
	case <-time.After(2 * time.Second):
		t.Fatal("stream with an empty backlog did not send its headers")
	}
	cancel()
	<-done
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("got %d %q, want a 200 event stream", rec.Code, rec.Header().Get("Content-Type"))
	}
	if ids := sseIDs(rec.Body.String()); len(ids) != 0 {
		t.Fatalf("resumed at the newest event, got %d events", len(ids))
	}
}

// stuckStore answers every read with has_more and no events, like a Store whose
// cursor does not advance.
type stuckStore struct {
	*conversations.MemoryStore
	reads atomic.Int32
}

func (s *stuckStore) ReadEvents(_ context.Context, _ conversations.Owner, convID, _ string, _ int) (*conversations.EventsResponse, error) {
	s.reads.Add(1)
	return &conversations.EventsResponse{ConversationID: convID, HasMore: true}, nil
}

// endlessStore always has one more event, so only the end of the request stops a
// stream that drains it.
type endlessStore struct {
	*conversations.MemoryStore
	n atomic.Int64
}

func (s *endlessStore) ReadEvents(_ context.Context, _ conversations.Owner, convID, _ string, _ int) (*conversations.EventsResponse, error) {
	time.Sleep(time.Millisecond)
	id := "evt_" + strconv.FormatInt(s.n.Add(1), 10)
	return &conversations.EventsResponse{
		ConversationID: convID,
		Events:         []conversations.Event{{ID: id, Type: conversations.EventTypeMessage}},
		Cursor:         &id,
		HasMore:        true,
	}, nil
}

// openStream starts a stream on st and returns once it sent its headers.
func openStream(t *testing.T, st conversations.Store, userID string) (cancel func(), done <-chan struct{}) {
	t.Helper()
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, userID)

	ctx, cancelCtx := context.WithCancel(context.Background())
	req := signed(t, sess, http.MethodGet, "/poppy/conversations/cnv_fake/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
	finished := make(chan struct{})
	go func() { defer close(finished); mux.ServeHTTP(rec, req) }()
	select {
	case <-rec.flushed:
	case <-time.After(2 * time.Second):
		cancelCtx()
		t.Fatal("stream never sent its headers")
	}
	return cancelCtx, finished
}

// A Store that reports has_more without progress must not make the stream spin.
func TestSSEStopsDrainingWithoutProgress(t *testing.T) {
	st := &stuckStore{MemoryStore: conversations.NewMemoryStore()}
	cancel, done := openStream(t, st, "usr_sse_stuck")
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if got := st.reads.Load(); got != 1 {
		t.Fatalf("stream read %d pages from a Store that made no progress, want 1", got)
	}
}

// A stream that is still draining stops when its request ends.
func TestSSEStopsDrainingWhenRequestEnds(t *testing.T) {
	st := &endlessStore{MemoryStore: conversations.NewMemoryStore()}
	cancel, done := openStream(t, st, "usr_sse_endless")
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream kept draining after its request ended")
	}
}

// lateEventStore appends an event right after the stream's first read, i.e. before
// the stream starts waiting for notifications.
type lateEventStore struct {
	*conversations.MemoryStore
	once sync.Once
}

func (s *lateEventStore) ReadEvents(ctx context.Context, owner conversations.Owner, convID, cursor string, limit int) (*conversations.EventsResponse, error) {
	resp, err := s.MemoryStore.ReadEvents(ctx, owner, convID, cursor, limit)
	s.once.Do(func() {
		_, _ = s.AppendCompanyMessage(ctx, convID, conversations.Message{Text: new("late")})
	})
	return resp, err
}

// flushCount counts Flush calls.
type flushCount struct {
	*httptest.ResponseRecorder
	n atomic.Int32
}

func (f *flushCount) Flush() {
	f.ResponseRecorder.Flush()
	f.n.Add(1)
}

// An event appended between the stream's first read and its wait is still delivered.
func TestSSEDeliversEventAfterFirstRead(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := &lateEventStore{MemoryStore: conversations.NewMemoryStore()}
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_late")
	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"t1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := &flushCount{ResponseRecorder: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() { defer close(done); mux.ServeHTTP(rec, req) }()

	// Headers, the opening message, then the late event: three flushes.
	deadline := time.Now().Add(2 * time.Second)
	for rec.n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := len(sseIDs(rec.Body.String())); got != 2 {
		t.Fatalf("stream delivered %d events, want the opening message and the late event", got)
	}
}

// A Handler without a Store defaults to one MemoryStore shared by all requests.
func TestDefaultStoreSharedUnderConcurrency(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_default_store")

	const n = 16
	reqs := make([]*http.Request, n)
	for i := range reqs {
		reqs[i] = signed(t, sess, http.MethodPost, "/poppy/conversations",
			`{"id":"d`+string(rune('a'+i))+`","message":{"author":{"type":"agent"},"text":"hi"}}`, "")
	}
	recs := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { recs[i] = serve(mux, reqs[i]) })
	}
	wg.Wait()
	for i, rec := range recs {
		convID := conversationID(t, rec)
		if got := serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")); got.Code != http.StatusOK {
			t.Errorf("conversation %d not found afterwards (%d): started in a different store?", i, got.Code)
		}
	}
}

// unwrapWriter mimics standard Go HTTP middleware that wraps http.ResponseWriter
// without directly implementing http.Flusher, exposing the inner writer via Unwrap.
type unwrapWriter struct {
	w http.ResponseWriter
}

func (u *unwrapWriter) Header() http.Header         { return u.w.Header() }
func (u *unwrapWriter) Write(p []byte) (int, error) { return u.w.Write(p) }
func (u *unwrapWriter) WriteHeader(statusCode int)  { u.w.WriteHeader(statusCode) }
func (u *unwrapWriter) Unwrap() http.ResponseWriter { return u.w }

// nonFlushingWriter implements only http.ResponseWriter (no http.Flusher, no Unwrap).
type nonFlushingWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (n *nonFlushingWriter) Header() http.Header {
	if n.header == nil {
		n.header = make(http.Header)
	}
	return n.header
}
func (n *nonFlushingWriter) Write(p []byte) (int, error) { return n.body.Write(p) }
func (n *nonFlushingWriter) WriteHeader(code int)        { n.code = code }

// SSE must work through standard Unwrap() middleware wrappers and still fall back
// to JSON when no underlying writer implements http.Flusher.
func TestSSEUnwrapsResponseWriterMiddleware(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := conversations.NewMemoryStore()
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_unwrap")

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"u1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/close", `{"id":"u2"}`, "")); rec.Code != http.StatusAccepted {
		t.Fatalf("close = %d", rec.Code)
	}

	req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")
	req.Header.Set("Accept", "text/event-stream")
	inner := httptest.NewRecorder()
	mux.ServeHTTP(&unwrapWriter{w: inner}, req)
	if inner.Code != http.StatusOK || inner.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("wrapped flusher got %d %q, want 200 text/event-stream", inner.Code, inner.Header().Get("Content-Type"))
	}
	if ids := sseIDs(inner.Body.String()); len(ids) != 2 {
		t.Fatalf("wrapped flusher streamed %d events, want 2", len(ids))
	}

	req2 := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")
	req2.Header.Set("Accept", "text/event-stream")
	nf := &nonFlushingWriter{}
	mux.ServeHTTP(&unwrapWriter{w: nf}, req2)
	if nf.code != http.StatusOK || nf.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("non-flusher got %d %q, want 200 application/json fallback", nf.code, nf.Header().Get("Content-Type"))
	}
}

type failingWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (f *failingWriter) Write(_ []byte) (int, error) {
	f.writes++
	return 0, errors.New("broken pipe")
}

// SSE exits immediately when writing an event fails instead of draining further pages.
func TestSSEExitsOnWriteError(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := &endlessStore{MemoryStore: conversations.NewMemoryStore()}
	h := &conversations.Handler{Verifier: v, Store: st}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_sse_write_err")

	req := signed(t, sess, http.MethodGet, "/poppy/conversations/cnv_fake/events", "", "")
	req.Header.Set("Accept", "text/event-stream")
	fw := &failingWriter{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(fw, req)
	if got := st.n.Load(); got != 1 {
		t.Fatalf("stream read %d pages after write error, want 1", got)
	}
	if fw.writes != 1 {
		t.Fatalf("stream attempted %d writes after error, want 1", fw.writes)
	}
}

// Huge ?wait=N values must clamp to MaxWait instead of overflowing int64 duration
// to a negative value and silently skipping the wait.
func TestWaitDurationDoesNotOverflow(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{
		Verifier: v,
		Store:    conversations.NewMemoryStore(),
		MaxWait:  80 * time.Millisecond,
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_wait_overflow")

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"wo1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))
	var page conversations.EventsResponse
	if err := json.Unmarshal(serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")).Body.Bytes(), &page); err != nil || page.Cursor == nil {
		t.Fatalf("read events: %v", err)
	}

	start := time.Now()
	rec := serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events?wait=10000000000&cursor="+*page.Cursor, "", ""))
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s), want 200", rec.Code, rec.Body)
	}
	if elapsed < 60*time.Millisecond {
		t.Fatalf("elapsed = %v, want wait clamped to MaxWait (80ms), not skipped via int64 overflow", elapsed)
	}
}

// Concurrent Responders on one conversation must keep working=true until ALL of
// them finish, and a panicking Responder must be recovered without crashing while
// still resetting working=false.
func TestResponderWorkingCounterAndPanicRecovery(t *testing.T) {
	ag, v := newRegressionAgent(t)
	st := conversations.NewMemoryStore()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondDone := make(chan struct{})
	panicSeen := make(chan any, 1)

	h := &conversations.Handler{
		Verifier: v,
		Store:    st,
		OnResponderPanic: func(_ string, recovered any) {
			panicSeen <- recovered
		},
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, msg conversations.Message, reply conversations.ReplyFunc) {
			switch *msg.Text {
			case "slow":
				close(firstStarted)
				<-releaseFirst
				_ = reply(ctx, conversations.Message{AsOfRequest: msg.ID, Text: new("slow-done")})
			case "fast":
				_ = reply(ctx, conversations.Message{AsOfRequest: msg.ID, Text: new("fast-done")})
				close(secondDone)
			case "boom":
				panic("responder boom")
			}
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_working_cnt")

	// Start with slow responder.
	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"wc1","message":{"author":{"type":"agent"},"text":"slow"}}`, "")))
	<-firstStarted

	// Send fast message while slow is still running; fast finishes immediately.
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages",
		`{"id":"wc2","message":{"author":{"type":"agent"},"text":"fast"}}`, "")); rec.Code != http.StatusAccepted {
		t.Fatalf("fast message = %d", rec.Code)
	}
	<-secondDone
	time.Sleep(25 * time.Millisecond) // allow fast goroutine defer to finish

	// working MUST still be true while slow responder is running.
	var page conversations.EventsResponse
	if err := json.Unmarshal(serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")).Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if !page.Working {
		t.Fatal("working flipped to false while first concurrent responder was still running")
	}

	// Release slow responder -> working must settle to false.
	close(releaseFirst)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = json.Unmarshal(serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")).Body.Bytes(), &page)
		if !page.Working {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if page.Working {
		t.Fatal("working did not settle to false after all responders finished")
	}

	// Trigger panicking responder -> recovered, hook called, working settles to false.
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages",
		`{"id":"wc3","message":{"author":{"type":"agent"},"text":"boom"}}`, "")); rec.Code != http.StatusAccepted {
		t.Fatalf("boom message = %d", rec.Code)
	}
	select {
	case got := <-panicSeen:
		if got != "responder boom" {
			t.Fatalf("OnResponderPanic got %v, want %q", got, "responder boom")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnResponderPanic was not called")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = json.Unmarshal(serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "")).Body.Bytes(), &page)
		if !page.Working {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if page.Working {
		t.Fatal("working stuck true after panicking responder")
	}
}

// Unknown conversation subpaths return 404; known subpaths with wrong HTTP method
// return 405 with an Allow header.
func TestConversationsRouting404Vs405(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_routing")

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
		`{"id":"rt1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))

	// Unknown subpath -> 404 Not Found (not 405).
	if rec := serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/unknown", "", "")); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown subpath status = %d, want 404", rec.Code)
	}

	// Known subpaths with wrong methods -> 405 + Allow.
	wrongMethods := []struct {
		method, subpath, wantAllow string
	}{
		{http.MethodPost, "/events", http.MethodGet},
		{http.MethodGet, "/messages", http.MethodPost},
		{http.MethodGet, "/handoff", http.MethodPost},
		{http.MethodGet, "/handoff/cancel", http.MethodPost},
		{http.MethodGet, "/close", http.MethodPost},
	}
	for _, tc := range wrongMethods {
		rec := serve(mux, signed(t, sess, tc.method, "/poppy/conversations/"+convID+tc.subpath, "", ""))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s status = %d, want 405", tc.method, tc.subpath, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != tc.wantAllow {
			t.Errorf("%s %s Allow = %q, want %q", tc.method, tc.subpath, got, tc.wantAllow)
		}
	}
}

// JSON body canonicalization uses UseNumber so 64-bit integers beyond 2^53 do not
// collide under float64 rounding, and rejects trailing tokens after the JSON object.
func TestUseNumberCanonicalizationPreservesLargeIntegers(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_bignum")

	body1 := `{"id":"bn1","message":{"author":{"type":"agent"},"data":{"order_id":9007199254740993}}}`
	body1Reordered := `{"message":{"data":{"order_id":9007199254740993},"author":{"type":"agent"}},"id":"bn1"}`
	body2 := `{"id":"bn1","message":{"author":{"type":"agent"},"data":{"order_id":9007199254740992}}}`

	convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", body1, "")))
	// Semantically identical with reordered keys -> idempotent retry returns same conversation.
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", body1Reordered, "")); rec.Code != http.StatusCreated || conversationID(t, rec) != convID {
		t.Fatalf("reordered retry = %d %s, want 201 %s", rec.Code, rec.Body, convID)
	}
	// Different 64-bit integer that rounds identically in float64 -> MUST be request_id_conflict.
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", body2, "")); rec.Code != http.StatusConflict || errorCode(rec) != poppy.CodeRequestIDConflict {
		t.Fatalf("distinct 64-bit int retry = %d %s, want 409 request_id_conflict", rec.Code, rec.Body)
	}
	// Trailing JSON object -> 400 invalid_request.
	if rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", body1+` {"extra":1}`, "")); rec.Code != http.StatusBadRequest || errorCode(rec) != poppy.CodeInvalidRequest {
		t.Fatalf("trailing JSON = %d %s, want 400 invalid_request", rec.Code, rec.Body)
	}
}

// Open SSE streams must stop promptly when the Poppy Session ends, the delegation
// expires, or the signed-in access token is revoked.
func TestSSEReChecksSessionOnOpenStream(t *testing.T) {
	t.Run("session ended closes stream on next event without delivering it", func(t *testing.T) {
		ag, v := newRegressionAgent(t)
		st := conversations.NewMemoryStore()
		h := &conversations.Handler{
			Verifier:             v,
			Store:                st,
			SSEHeartbeatInterval: 20 * time.Millisecond,
		}
		mux := http.NewServeMux()
		h.Register(mux, "/poppy/conversations")
		sess, _ := ag.NewSession(regressionAudience, "usr_sse_end")

		convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
			`{"id":"se1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
		req.Header.Set("Accept", "text/event-stream")
		rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); mux.ServeHTTP(rec, req) }()

		<-rec.flushed
		if err := v.Store.End(t.Context(), "https://agent.example/agent.json", sess.SessionID()); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AppendCompanyMessage(t.Context(), convID, conversations.Message{Text: new("after-end")}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("SSE stream stayed open after session ended")
		}
		if strings.Contains(rec.Body.String(), "after-end") {
			t.Fatal("SSE stream delivered an event after the session ended")
		}
	})

	t.Run("delegation expiry closes idle stream on heartbeat", func(t *testing.T) {
		ag, v := newRegressionAgent(t)
		var clockMu sync.Mutex
		cur := time.Now()
		v.Now = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return cur
		}
		h := &conversations.Handler{
			Verifier:             v,
			Store:                conversations.NewMemoryStore(),
			SSEHeartbeatInterval: 15 * time.Millisecond,
		}
		mux := http.NewServeMux()
		h.Register(mux, "/poppy/conversations")
		sess, _ := ag.NewSession(regressionAudience, "usr_sse_exp")

		convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
			`{"id":"sx1","message":{"author":{"type":"agent"},"text":"hi"}}`, "")))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
		req.Header.Set("Accept", "text/event-stream")
		rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); mux.ServeHTTP(rec, req) }()

		<-rec.flushed
		clockMu.Lock()
		cur = cur.Add(25 * time.Hour) // past max 24h delegation + skew
		clockMu.Unlock()

		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("SSE stream stayed open after delegation expired")
		}
	})

	t.Run("access token revocation closes stream before delivering event", func(t *testing.T) {
		ag, v := newRegressionAgent(t)
		st := conversations.NewMemoryStore()
		var revoked atomic.Bool
		h := &conversations.Handler{
			Verifier:             v,
			Store:                st,
			SSEHeartbeatInterval: 20 * time.Millisecond,
			ResolveAccount: func(_ context.Context, sess *session.Result) (string, error) {
				if revoked.Load() {
					return "", errors.New("token revoked")
				}
				return "acct_" + sess.AccessToken, nil
			},
		}
		mux := http.NewServeMux()
		h.Register(mux, "/poppy/conversations")
		sess, _ := ag.NewSession(regressionAudience, "usr_sse_tok")

		convID := conversationID(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations",
			`{"id":"st1","message":{"author":{"type":"agent"},"text":"hi"}}`, "tokA")))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "tokA").WithContext(ctx)
		req.Header.Set("Accept", "text/event-stream")
		rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
		done := make(chan struct{})
		go func() { defer close(done); mux.ServeHTTP(rec, req) }()

		<-rec.flushed
		revoked.Store(true)
		if _, err := st.AppendCompanyMessage(t.Context(), convID, conversations.Message{Text: new("after-revoke")}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("SSE stream stayed open after access token revocation")
		}
		if strings.Contains(rec.Body.String(), "after-revoke") {
			t.Fatal("SSE stream delivered an event after access token revocation")
		}
	})
}

func TestConversationsMemoryStoreRetentionPruning(t *testing.T) {
	cur := time.Unix(1790900000, 0)
	st := conversations.NewMemoryStore()
	st.Retention = 10 * time.Minute
	st.Now = func() time.Time { return cur }

	owner := conversations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_prune"}
	msg := &conversations.Message{Author: conversations.Author{Type: conversations.AuthorTypeAgent}, Text: new("hi")}

	convIdle, _, _, err := st.Start(t.Context(), owner, conversations.StartRequest{ID: "p1", Message: msg}, "POST /", `{"id":"p1"}`)
	if err != nil {
		t.Fatal(err)
	}
	convSub, _, _, err := st.Start(t.Context(), owner, conversations.StartRequest{ID: "p2", Message: msg}, "POST /", `{"id":"p2"}`)
	if err != nil {
		t.Fatal(err)
	}
	_, unsub := st.Subscribe(convSub)
	defer unsub()

	cur = cur.Add(15 * time.Minute)
	if removed := st.Prune(); removed != 2 { // 1 conversation + 1 request ID
		t.Fatalf("Prune() = %d, want 2", removed)
	}
	if _, err := st.ReadEvents(t.Context(), owner, convIdle, "", 10); err == nil {
		t.Fatal("expected pruned conversation to return conversation_not_found")
	}
	if _, err := st.ReadEvents(t.Context(), owner, convSub, "", 10); err != nil {
		t.Fatalf("subscribed conversation must not be pruned: %v", err)
	}
}
