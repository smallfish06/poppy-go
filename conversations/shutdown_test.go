package conversations_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/session"
)

// doneContext returns a context that is already cancelled.
func doneContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// Shutdown cancels the context of running Responders and waits until they returned;
// afterwards, messages that would start a Responder are refused, not accepted.
func TestShutdownCancelsAndWaitsForResponders(t *testing.T) {
	ag, v := newRegressionAgent(t)
	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	finish := newGate(t)
	var finished atomic.Bool
	h := &conversations.Handler{
		Verifier: v,
		Store:    conversations.NewMemoryStore(),
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, _ conversations.Message, _ conversations.ReplyFunc) {
			started <- struct{}{}
			<-ctx.Done()
			cancelled <- struct{}{}
			<-finish.ch
			finished.Store(true)
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_shutdown")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("d1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	waitFor(t, started, "the Responder to start")

	// A Shutdown whose context ends first reports it; the Responder still runs.
	if err := h.Shutdown(doneContext()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Shutdown with a running Responder and a done context = %v, want context.Canceled", err)
	}
	waitFor(t, cancelled, "the Responder's context to be cancelled")

	// Messages are refused while shutting down, a retry of the accepted one too, with a
	// Retry-After; reads and close still work.
	before := len(readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Events)
	for _, req := range []*http.Request{
		signed(t, sess, http.MethodPost, base+"/messages", messageBody("d2", "late"), ""),
		signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("d3"), ""),
		signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("d1"), ""),
	} {
		rec := requireStatus(t, serve(mux, req), http.StatusServiceUnavailable)
		if got := rec.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("503 for %s has Retry-After %q, want 1", req.URL.Path, got)
		}
	}
	if got := readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))); len(got.Events) != before || !got.Working {
		t.Fatalf("after the refused messages: %d events (want %d), working %v (want true)", len(got.Events), before, got.Working)
	}

	result := make(chan error, 1)
	go func() { result <- h.Shutdown(context.Background()) }()
	finish.open()
	if err := waitFor(t, result, "Shutdown to return"); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	if !finished.Load() {
		t.Fatal("Shutdown returned before the Responder did")
	}
	if readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Working {
		t.Fatal("working = true after Shutdown returned")
	}
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/close", `{"id":"d4"}`, "")), http.StatusAccepted)
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown = %v", err)
	}
}

// A Handler with no Responders running shuts down at once, and without OnMessage it
// keeps accepting messages.
func TestShutdownWithoutResponders(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_shutdown_idle")
	if err := h.Shutdown(doneContext()); err != nil {
		t.Fatalf("Shutdown with nothing running = %v", err)
	}
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("i1"), "")), http.StatusCreated))
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages", messageBody("i2", "more"), "")), http.StatusAccepted)
}

// Shutdown returns only after the last Responder's working=false update and its
// OnResponderPanic call returned: while either is held, Shutdown waits (a done context
// reports it).
func TestShutdownWaitsForWorkingClearAndPanicReport(t *testing.T) {
	t.Run("working update", func(t *testing.T) {
		ag, v := newRegressionAgent(t)
		// Call 1 sets working, call 2 clears it when the Responder returns.
		unset := hold(false)
		st := newHoldingStore(t, map[int]*heldCall{2: unset})
		h := &conversations.Handler{
			Verifier:  v,
			Store:     st,
			OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {},
		}
		mux := http.NewServeMux()
		h.Register(mux, "/poppy/conversations")
		sess, _ := ag.NewSession(regressionAudience, "usr_shutdown_clear")
		convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("s1"), "")), http.StatusCreated))
		waitFor(t, unset.held, "the Responder's working=false update")

		if err := h.Shutdown(doneContext()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown while working=false is held = %v, want context.Canceled", err)
		}
		unset.open()
		if err := h.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		if readEvents(t, serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", ""))).Working {
			t.Fatal("working = true after Shutdown returned")
		}
	})
	t.Run("panic report", func(t *testing.T) {
		ag, v := newRegressionAgent(t)
		reporting := make(chan struct{}, 1)
		report := newGate(t)
		h := &conversations.Handler{
			Verifier: v,
			Store:    conversations.NewMemoryStore(),
			OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {
				panic("responder bug")
			},
			OnResponderPanic: func(string, any) {
				reporting <- struct{}{}
				<-report.ch
			},
		}
		mux := http.NewServeMux()
		h.Register(mux, "/poppy/conversations")
		sess, _ := ag.NewSession(regressionAudience, "usr_shutdown_report")
		requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("s2"), "")), http.StatusCreated)
		waitFor(t, reporting, "the panic report")

		if err := h.Shutdown(doneContext()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Shutdown while the panic report runs = %v, want context.Canceled", err)
		}
		report.open()
		if err := h.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
	})
}

// Handler.Shutdown ends the Handler's event streams and answers its long polls, so the
// documented order works while a Personal Agent has them open: http.Server.Shutdown,
// with Handler.Shutdown registered to run when it starts, does not wait for them, and
// Handler.Shutdown, called again after it, waits for the Responder.
func TestShutdownEndsStreamsForHTTPServerShutdown(t *testing.T) {
	ag, v := newRegressionAgent(t)
	started := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	finish := newGate(t)
	var finished atomic.Bool
	st := subscribeSignal{conversations.NewMemoryStore(), make(chan struct{}, 2)}
	h := &conversations.Handler{
		Verifier: v,
		Store:    st,
		MaxWait:  time.Minute,
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, _ conversations.Message, _ conversations.ReplyFunc) {
			started <- struct{}{}
			<-ctx.Done()
			cancelled <- struct{}{}
			<-finish.ch
			finished.Store(true)
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// Cut the client requests off before srv.Close waits for them, should the test fail.
	clientCtx, cutOff := context.WithCancel(context.Background())
	t.Cleanup(cutOff)
	sess, _ := ag.NewSession(regressionAudience, "usr_shutdown_streams")

	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("e1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	waitFor(t, started, "the Responder to start")
	cursor := readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Cursor

	// toServer signs a GET for the Verifier's public URL and sends it to srv instead.
	toServer := func(path, accept string) *http.Request {
		pub := signed(t, sess, http.MethodGet, path, "", "")
		req, err := http.NewRequestWithContext(clientCtx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = pub.Header.Clone()
		req.Header.Set("Accept", accept)
		return req
	}
	type result struct {
		status int
		body   []byte
		err    error
	}
	do := func(req *http.Request, out chan<- result) {
		resp, err := srv.Client().Do(req)
		if err != nil {
			out <- result{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		out <- result{resp.StatusCode, body, err}
	}

	stream := make(chan result, 1)
	go do(toServer(base+"/events", "text/event-stream"), stream)
	waitFor(t, st.subscribed, "the event stream to open")
	poll := make(chan result, 1)
	go do(toServer(base+"/events?wait=60&cursor="+*cursor, "application/json"), poll)
	waitFor(t, st.subscribed, "the long poll to wait")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Config.RegisterOnShutdown(func() { _ = h.Shutdown(ctx) })
	if err := srv.Config.Shutdown(ctx); err != nil {
		t.Fatalf("http.Server.Shutdown with an event stream and a long poll open = %v", err)
	}
	if r := waitFor(t, stream, "the event stream to end"); r.err != nil || r.status != http.StatusOK || len(sseIDs(string(r.body))) != 1 {
		t.Fatalf("event stream ended with %d %q, %v; want 200 and the opening message", r.status, r.body, r.err)
	}
	r := waitFor(t, poll, "the long poll's response")
	var got conversations.EventsResponse
	if r.err != nil || r.status != http.StatusOK || json.Unmarshal(r.body, &got) != nil || len(got.Events) != 0 || !got.Working {
		t.Fatalf("long poll answered %d %q, %v; want 200, no events, working", r.status, r.body, r.err)
	}

	waitFor(t, cancelled, "the Responder's context to be cancelled")
	if err := h.Shutdown(doneContext()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Handler.Shutdown with the Responder running and a done context = %v, want context.Canceled", err)
	}
	finish.open()
	if err := h.Shutdown(ctx); err != nil {
		t.Fatalf("Handler.Shutdown = %v", err)
	}
	if !finished.Load() {
		t.Fatal("Handler.Shutdown returned before the Responder did")
	}
}

// After Shutdown, an event stream ends once it has sent the recorded events and a long
// poll returns without waiting, even on a Handler without OnMessage.
func TestStreamsOpenedAfterShutdownEnd(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore(), MaxWait: time.Minute}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_after_shutdown")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("a1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	cursor := readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Cursor
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}

	stream := signed(t, sess, http.MethodGet, base+"/events", "", "")
	stream.Header.Set("Accept", "text/event-stream")
	poll := signed(t, sess, http.MethodGet, base+"/events?wait=60&cursor="+*cursor, "", "")
	answered := make(chan *httptest.ResponseRecorder, 1)
	for _, req := range []*http.Request{stream, poll} {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go func() { answered <- serve(mux, req.WithContext(ctx)) }()
		rec := waitFor(t, answered, "the request to end after Shutdown")
		requireStatus(t, rec, http.StatusOK)
		if req == stream {
			if ids := sseIDs(rec.Body.String()); len(ids) != 1 {
				t.Fatalf("stream sent %v, want the opening message", ids)
			}
		} else if got := readEvents(t, rec); len(got.Events) != 0 {
			t.Fatalf("long poll returned %d events, want none", len(got.Events))
		}
	}
}

// MaxConcurrentResponders bounds the OnMessage calls running at once; a Responder over
// the bound waits for a slot while its conversation already reports working.
func TestMaxConcurrentResponders(t *testing.T) {
	ag, v := newRegressionAgent(t)
	started := make(chan string, 2)
	gates := map[string]*gate{"q1": newGate(t), "q2": newGate(t)}
	queued := make(chan string, 2)
	h := &conversations.Handler{
		Verifier:                v,
		Store:                   conversations.NewMemoryStore(),
		OnMessage:               gatedResponder(gates, started),
		MaxConcurrentResponders: 1,
	}
	conversations.SetResponderQueuedHook(h, func(convID string) { queued <- convID })
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_bounded")

	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("q1"), "")), http.StatusCreated)
	if id := waitFor(t, started, "the first Responder"); id != "q1" {
		t.Fatalf("first Responder ran for %s", id)
	}
	second := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("q2"), "")), http.StatusCreated))
	if got := waitFor(t, queued, "the second Responder to wait for a slot"); got != second {
		t.Fatalf("queued Responder is for %s, want %s", got, second)
	}
	if len(started) != 0 {
		t.Fatal("second Responder started while the first held the only slot")
	}
	if !readEvents(t, serve(mux, signed(t, sess, http.MethodGet, "/poppy/conversations/"+second+"/events", "", ""))).Working {
		t.Fatal("a conversation whose Responder waits for a slot must report working")
	}

	gates["q1"].open()
	if id := waitFor(t, started, "the second Responder"); id != "q2" {
		t.Fatalf("second Responder ran for %s", id)
	}
	gates["q2"].open()
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
}

// A Responder still waiting for a slot when Shutdown is called runs with its context
// already cancelled, so every accepted message reaches OnMessage, and Shutdown waits
// for it too.
func TestShutdownRunsQueuedRespondersCancelled(t *testing.T) {
	ag, v := newRegressionAgent(t)
	first := newGate(t)
	started := make(chan string, 2)
	errs := make(chan error, 2)
	queued := make(chan string, 1)
	h := &conversations.Handler{
		Verifier: v,
		Store:    conversations.NewMemoryStore(),
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, msg conversations.Message, _ conversations.ReplyFunc) {
			started <- msg.ID
			if msg.ID == "x1" {
				<-first.ch // ignores ctx
			}
			errs <- ctx.Err()
		},
		MaxConcurrentResponders: 1,
	}
	conversations.SetResponderQueuedHook(h, func(convID string) { queued <- convID })
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_shutdown_queued")

	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("x1"), "")), http.StatusCreated)
	waitFor(t, started, "the first Responder")
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("x2"), "")), http.StatusCreated)
	waitFor(t, queued, "the second Responder to wait for a slot")

	if err := h.Shutdown(doneContext()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Shutdown with Responders pending and a done context = %v, want context.Canceled", err)
	}
	first.open()
	if err := h.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	if id := waitFor(t, started, "the queued Responder"); id != "x2" {
		t.Fatalf("queued Responder ran for %s", id)
	}
	for range 2 {
		if err := waitFor(t, errs, "a Responder's context error"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Responder context error = %v, want context.Canceled", err)
		}
	}
}
