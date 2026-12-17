package conversations_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/conversations"
)

// Cases TestSSEReChecksSessionOnOpenStream does not cover: an idle stream ends at the
// next heartbeat once its Session has ended, and a stream ends, without delivering the
// event, once the Verifier's AllowClient refuses the Personal Agent.
func TestSSEReChecksSessionMoreCases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		event  bool // append an event after invalidating the Session
		denied *atomic.Bool
	}{
		{name: "session ended, no events"},
		{name: "client no longer allowed", event: true, denied: new(atomic.Bool)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ag, v := newRegressionAgent(t)
			if tc.denied != nil {
				v.AllowClient = func(context.Context, string) error {
					if tc.denied.Load() {
						return errors.New("client blocked")
					}
					return nil
				}
			}
			st := conversations.NewMemoryStore()
			h := &conversations.Handler{Verifier: v, Store: st, SSEHeartbeatInterval: 10 * time.Millisecond}
			mux := http.NewServeMux()
			h.Register(mux, "/poppy/conversations")
			sess, _ := ag.NewSession(regressionAudience, "usr_sse_more")
			convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("sm1"), "")), http.StatusCreated))

			ctx := t.Context()
			req := signed(t, sess, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", "").WithContext(ctx)
			req.Header.Set("Accept", "text/event-stream")
			rec := &flushSignal{ResponseRecorder: httptest.NewRecorder(), flushed: make(chan struct{})}
			done := make(chan struct{})
			go func() { defer close(done); mux.ServeHTTP(rec, req) }()
			waitFor(t, rec.flushed, "the stream to open")

			if tc.denied != nil {
				tc.denied.Store(true)
			} else if err := v.Store.End(t.Context(), "https://agent.example/agent.json", sess.SessionID()); err != nil {
				t.Fatal(err)
			}
			if tc.event {
				if _, err := st.AppendCompanyMessage(t.Context(), convID, conversations.Message{Text: new("after-end")}); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, done, "the stream to end")
			if strings.Contains(rec.Body.String(), "after-end") {
				t.Fatal("stream delivered an event after its Session stopped being valid")
			}
		})
	}
}
