package conversations_test

import (
	"context"
	"net/http"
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
