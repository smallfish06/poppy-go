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

// heldCall holds one SetWorking call of a holdingStore: before the update is applied
// until apply is opened, then before the call returns until release is opened.
type heldCall struct {
	held     chan struct{} // closed when the call starts to wait, before the update is applied
	apply    chan struct{}
	applied  chan struct{} // closed once the update is applied
	release  chan struct{}
	returned chan struct{} // closed when the call returns

	applyOnce, releaseOnce sync.Once
}

func hold() *heldCall {
	return &heldCall{
		held:     make(chan struct{}),
		apply:    make(chan struct{}),
		applied:  make(chan struct{}),
		release:  make(chan struct{}),
		returned: make(chan struct{}),
	}
}

// openApply lets the call apply the update; it still waits before it returns.
func (c *heldCall) openApply() { c.applyOnce.Do(func() { close(c.apply) }) }

// open lets the call apply the update and return.
func (c *heldCall) open() {
	c.openApply()
	c.releaseOnce.Do(func() { close(c.release) })
}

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
	close(c.held)
	<-c.apply
	err := s.MemoryStore.SetWorking(ctx, convID, working)
	close(c.applied)
	<-c.release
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

// §8.7: working is true from the moment the Company accepts a message until its
// Responder returns. A follow-up accepted while the previous Responder's working=false
// update is in progress must not be answered before that update reached the Store and
// returned, or the update may land after the follow-up's working=true: the conversation
// would then read not working while the new Responder runs, and a Personal Agent that
// reads until working is false would stop before the reply.
func TestFollowUpIsWorkingAfterPreviousResponderClears(t *testing.T) {
	ag, v := newRegressionAgent(t)
	// Call 1 sets working for f1, call 2 clears it when f1 returns.
	unset := hold()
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
	// Give the Handler time to answer the follow-up while the update is in progress.
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-followUp:
	case <-time.After(100 * time.Millisecond):
	}
	// The first Responder's working=false reaches the Store now; its call has not returned.
	unset.openApply()
	waitFor(t, unset.applied, "the first Responder's working=false to be applied")
	if rec != nil {
		requireStatus(t, rec, http.StatusAccepted)
		waitFor(t, started, "the second Responder")
		if !readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Working {
			t.Fatal("working = false after the follow-up was answered, while its Responder runs")
		}
	}
	unset.open()
	if rec == nil {
		requireStatus(t, waitFor(t, followUp, "the follow-up once the update returned"), http.StatusAccepted)
		waitFor(t, started, "the second Responder")
	}
	if !readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))).Working {
		t.Fatal("working = false while the second Responder runs")
	}
	second.open()
	waitWorking(t, mux, sess, convID, false, "after both Responders returned")
}

// jitterStore delays each working update by a random time before applying it, so that
// messages are accepted and Responders return while an update is in progress.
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
