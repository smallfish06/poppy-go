package conversations_test

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/session"
)

func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// waitWorking reads the conversation until its working flag is want, and fails the
// test if it is not within a few seconds.
func waitWorking(t *testing.T, h http.Handler, sess *agent.Session, convID string, want bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := readEvents(t, serve(h, signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", ""))).Working
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("working = %v %s, want %v", got, what, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// A panic in OnResponderPanic is recovered as well: the hook reports a bug in
// OnMessage, and a bug in the report must not end the process either.
func TestPanicInOnResponderPanicIsRecovered(t *testing.T) {
	ag, v := newRegressionAgent(t)
	reported := make(chan any, 2)
	h := &conversations.Handler{
		Verifier: v,
		Store:    conversations.NewMemoryStore(),
		OnResponderPanic: func(_ string, recovered any) {
			reported <- recovered
			panic("hook bug")
		},
		OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {
			panic("responder bug")
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_hook_panic")

	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("hp1"), "")), http.StatusCreated))
	if got := waitFor(t, reported, "the first panic to be reported"); got != "responder bug" {
		t.Fatalf("OnResponderPanic got %v", got)
	}
	waitWorking(t, mux, sess, convID, false, "after the Responder and its panic hook panicked")

	// The Handler still serves and still reports.
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations/"+convID+"/messages", messageBody("hp2", "again"), "")), http.StatusAccepted)
	waitFor(t, reported, "the second panic to be reported")
	waitWorking(t, mux, sess, convID, false, "after the second Responder panicked")
}

// heldCall holds one SetWorking call of a holdingStore until it is opened. With
// applyFirst, the update is applied before the call waits (a Store slow to return);
// otherwise the call waits before it is applied (a slow write).
type heldCall struct {
	applyFirst bool
	held       chan struct{} // closed when the call starts to wait
	release    chan struct{}
	returned   chan struct{} // closed when the call returns
	once       sync.Once
}

func hold(applyFirst bool) *heldCall {
	return &heldCall{
		applyFirst: applyFirst,
		held:       make(chan struct{}),
		release:    make(chan struct{}),
		returned:   make(chan struct{}),
	}
}

func (c *heldCall) open() { c.once.Do(func() { close(c.release) }) }

// holdingStore holds the SetWorking calls listed in holds, by call number from 1.
type holdingStore struct {
	*conversations.MemoryStore
	holds map[int]*heldCall

	mu    sync.Mutex
	calls int
}

func newHoldingStore(t *testing.T, holds map[int]*heldCall) *holdingStore {
	t.Cleanup(func() {
		for _, c := range holds {
			c.open()
		}
	})
	return &holdingStore{MemoryStore: conversations.NewMemoryStore(), holds: holds}
}

func (s *holdingStore) SetWorking(ctx context.Context, convID string, working bool) error {
	s.mu.Lock()
	s.calls++
	c := s.holds[s.calls]
	s.mu.Unlock()
	if c == nil {
		return s.MemoryStore.SetWorking(ctx, convID, working)
	}
	defer close(c.returned)
	var err error
	if c.applyFirst {
		err = s.MemoryStore.SetWorking(ctx, convID, working)
	}
	close(c.held)
	<-c.release
	if !c.applyFirst {
		err = s.MemoryStore.SetWorking(ctx, convID, working)
	}
	return err
}

// gate blocks a Responder until it is opened; opening it twice is fine.
type gate struct {
	once sync.Once
	ch   chan struct{}
}

func newGate(t *testing.T) *gate {
	g := &gate{ch: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

func (g *gate) open() { g.once.Do(func() { close(g.ch) }) }

// gatedResponder returns an OnMessage that reports each message ID on started and, for
// the IDs in gates, then waits until that gate opens.
func gatedResponder(gates map[string]*gate, started chan<- string) conversations.Responder {
	return func(_ context.Context, _ *session.Result, _ string, msg conversations.Message, _ conversations.ReplyFunc) {
		started <- msg.ID
		if g := gates[msg.ID]; g != nil {
			<-g.ch
		}
	}
}

// §8.7: a follow-up message is answered while another Responder's working=false update
// on the same conversation is still in progress, and the conversation is working when
// it is answered. Once the held update returns, working settles to true while the new
// Responder runs, whichever update reached the Store last.
func TestWorkingClearDoesNotHoldUpFollowUp(t *testing.T) {
	for _, applyFirst := range []bool{false, true} {
		t.Run("applyFirst="+strconv.FormatBool(applyFirst), func(t *testing.T) {
			ag, v := newRegressionAgent(t)
			// Call 1 sets working for f1, call 2 clears it when f1 returns.
			unset := hold(applyFirst)
			st := newHoldingStore(t, map[int]*heldCall{2: unset})
			started := make(chan string, 2)
			second := newGate(t)
			h := &conversations.Handler{
				Verifier:  v,
				Store:     st,
				OnMessage: gatedResponder(map[string]*gate{"f2": second}, started),
			}
			mux := http.NewServeMux()
			h.Register(mux, "/poppy/conversations")
			sess, _ := ag.NewSession(regressionAudience, "usr_held_clear")

			convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("f1"), "")), http.StatusCreated))
			base := "/poppy/conversations/" + convID
			waitFor(t, started, "the first Responder")
			waitFor(t, unset.held, "the first Responder's working=false update")

			followUp := make(chan *httptest.ResponseRecorder, 1)
			req := signed(t, sess, http.MethodPost, base+"/messages", messageBody("f2", "more"), "")
			go func() { followUp <- serve(mux, req) }()
			requireStatus(t, waitFor(t, followUp, "the follow-up while working=false is held"), http.StatusAccepted)
			if !readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Working {
				t.Fatal("working = false when the follow-up was answered")
			}
			waitFor(t, started, "the second Responder")

			unset.open()
			waitFor(t, unset.returned, "the first Responder's update to return")
			waitWorking(t, mux, sess, convID, true, "while the second Responder runs, after the first one's update returned")
			second.open()
			waitWorking(t, mux, sess, convID, false, "after both Responders returned")
		})
	}
}

// A message accepted while another Responder runs on the conversation and a working
// update is still in progress writes working=true itself: the update in progress may
// be a working=false that reached the Store last.
func TestWorkingSetWhileAnotherUpdateIsInProgress(t *testing.T) {
	ag, v := newRegressionAgent(t)
	// Call 1 sets working for g1, call 2 clears it when g1 returns (applied, then held),
	// call 3 sets it for g2 (held before it is applied), call 4 is g3's.
	unset, set := hold(true), hold(false)
	st := newHoldingStore(t, map[int]*heldCall{2: unset, 3: set})
	started := make(chan string, 3)
	gates := map[string]*gate{"g2": newGate(t), "g3": newGate(t)}
	h := &conversations.Handler{Verifier: v, Store: st, OnMessage: gatedResponder(gates, started)}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_held_set")

	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("g1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	waitFor(t, started, "the first Responder")
	waitFor(t, unset.held, "the first Responder's working=false update")

	second := make(chan *httptest.ResponseRecorder, 1)
	req := signed(t, sess, http.MethodPost, base+"/messages", messageBody("g2", "more"), "")
	go func() { second <- serve(mux, req) }()
	waitFor(t, set.held, "the second message's working=true update")

	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", messageBody("g3", "more"), "")), http.StatusAccepted)
	if !readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Working {
		t.Fatal("working = false when the third message was answered")
	}

	unset.open()
	set.open()
	requireStatus(t, waitFor(t, second, "the second message's response"), http.StatusAccepted)
	waitFor(t, unset.returned, "the first Responder's update to return")
	waitWorking(t, mux, sess, convID, true, "while two Responders run")
	gates["g2"].open()
	gates["g3"].open()
	waitWorking(t, mux, sess, convID, false, "after every Responder returned")
}

// jitterStore delays each working update by a random time before applying it, so that
// concurrent updates overlap and reach the Store in varying order.
type jitterStore struct{ *conversations.MemoryStore }

func (s jitterStore) SetWorking(ctx context.Context, convID string, working bool) error {
	time.Sleep(time.Duration(rand.N(200)) * time.Microsecond)
	return s.MemoryStore.SetWorking(ctx, convID, working)
}

// Many Responders starting and returning at once on one conversation leave it not
// working once they all returned.
func TestConcurrentRespondersSettleWorking(t *testing.T) {
	t.Run("MemoryStore", func(t *testing.T) {
		testConcurrentRespondersSettle(t, conversations.NewMemoryStore())
	})
	t.Run("slow updates", func(t *testing.T) {
		testConcurrentRespondersSettle(t, jitterStore{conversations.NewMemoryStore()})
	})
}

func testConcurrentRespondersSettle(t *testing.T, st conversations.Store) {
	ag, v := newRegressionAgent(t)
	const n = 24
	returned := make(chan struct{}, n+1)
	h := &conversations.Handler{
		Verifier: v,
		Store:    st,
		OnMessage: func(context.Context, *session.Result, string, conversations.Message, conversations.ReplyFunc) {
			returned <- struct{}{}
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_many_responders")

	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("m0"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	reqs := make([]*http.Request, n)
	for i := range reqs {
		reqs[i] = signed(t, sess, http.MethodPost, base+"/messages", messageBody("m"+strconv.Itoa(i+1), "hi"), "")
	}
	recs := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range reqs {
		wg.Go(func() { recs[i] = serve(mux, reqs[i]) })
	}
	wg.Wait()
	for _, rec := range recs {
		requireStatus(t, rec, http.StatusAccepted)
	}
	for range n + 1 {
		waitFor(t, returned, "every Responder to return")
	}
	waitWorking(t, mux, sess, convID, false, "after every Responder returned")
}
