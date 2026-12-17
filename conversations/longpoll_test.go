package conversations_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/session"
)

// A waiting long poll (?wait) stops, as an open event stream does, when its Session
// ends, its delegation expires, its access token is revoked or AllowClient refuses the
// Personal Agent: an event recorded afterwards is not delivered to it, and it is
// answered at once, without new events.
func TestLongPollReChecksSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setup configures the Handler and returns the access token to send, if any, and
		// a func that makes the Session invalid.
		setup func(h *conversations.Handler, v *session.Verifier) (bearer string, end func(t *testing.T, sess *agent.Session))
	}{
		{"session ended", func(_ *conversations.Handler, v *session.Verifier) (string, func(*testing.T, *agent.Session)) {
			return "", func(t *testing.T, sess *agent.Session) {
				if err := v.Store.End(t.Context(), "https://agent.example/agent.json", sess.SessionID()); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"delegation expired", func(_ *conversations.Handler, v *session.Verifier) (string, func(*testing.T, *agent.Session)) {
			var mu sync.Mutex
			cur := v.Now()
			v.Now = func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return cur
			}
			return "", func(*testing.T, *agent.Session) {
				mu.Lock()
				cur = cur.Add(25 * time.Hour) // past the longest delegation and the clock skew
				mu.Unlock()
			}
		}},
		{"access token revoked", func(h *conversations.Handler, _ *session.Verifier) (string, func(*testing.T, *agent.Session)) {
			var revoked atomic.Bool
			h.ResolveAccount = func(_ context.Context, sess *session.Result) (string, error) {
				if revoked.Load() {
					return "", errors.New("token revoked")
				}
				return "acct_" + sess.AccessToken, nil
			}
			return "tokA", func(*testing.T, *agent.Session) { revoked.Store(true) }
		}},
		{"client no longer allowed", func(_ *conversations.Handler, v *session.Verifier) (string, func(*testing.T, *agent.Session)) {
			var denied atomic.Bool
			v.AllowClient = func(context.Context, string) error {
				if denied.Load() {
					return errors.New("client blocked")
				}
				return nil
			}
			return "", func(*testing.T, *agent.Session) { denied.Store(true) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ag, v := newRegressionAgent(t)
			st := &cursorReadSignal{MemoryStore: conversations.NewMemoryStore(), read: make(chan struct{}, 2)}
			h := &conversations.Handler{Verifier: v, Store: st, MaxWait: time.Minute}
			bearer, end := tc.setup(h, v)
			mux := http.NewServeMux()
			h.Register(mux, "/poppy/conversations")
			sess, _ := ag.NewSession(regressionAudience, "usr_long_poll_session")

			convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("lp1"), bearer)), http.StatusCreated))
			base := "/poppy/conversations/" + convID
			cursor := *readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", bearer))).Cursor

			ctx := t.Context()
			req := signed(t, sess, http.MethodGet, base+"/events?wait=60&cursor="+cursor, "", bearer).WithContext(ctx)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- serve(mux, req) }()
			// The long poll reads, subscribes and reads again before it waits; an event
			// recorded before that second read is returned by it, as by any read.
			waitFor(t, st.read, "the long poll's first read")
			waitFor(t, st.read, "the long poll's read after subscribing")

			end(t, sess)
			if _, err := st.AppendCompanyMessage(t.Context(), convID, conversations.Message{Text: new("after-end")}); err != nil {
				t.Fatal(err)
			}
			rec := waitFor(t, done, "the long poll to answer")
			if strings.Contains(rec.Body.String(), "after-end") {
				t.Fatal("long poll delivered an event recorded after its Session stopped being valid")
			}
			if got := readEvents(t, rec); len(got.Events) != 0 {
				t.Fatalf("long poll returned %d events, want none", len(got.Events))
			}
		})
	}
}

// cursorReadSignal reports each ReadEvents with a cursor once it returned: the reads of a
// long poll that resumes after an event.
type cursorReadSignal struct {
	*conversations.MemoryStore
	read chan struct{}
}

func (s *cursorReadSignal) ReadEvents(ctx context.Context, owner conversations.Owner, convID, cursor string, limit int) (*conversations.EventsResponse, error) {
	resp, err := s.MemoryStore.ReadEvents(ctx, owner, convID, cursor, limit)
	if cursor != "" {
		s.read <- struct{}{}
	}
	return resp, err
}
