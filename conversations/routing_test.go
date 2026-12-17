package conversations_test

import (
	"net/http"
	"testing"

	"github.com/smallfish06/poppy-go/conversations"
)

// Routes that TestConversationsRouting404Vs405 does not cover: the endpoint itself with
// a wrong method gets 405 with Allow: POST; deeper or unknown paths, with any method,
// get 404; a conversation path without an action gets conversation_not_found. None of
// them changes the conversation.
func TestConversationsRoutingMoreRoutes(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_routing_more")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("rm1"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID

	for _, tc := range []struct {
		method, path, body string
		status             int
		allow              string
	}{
		{http.MethodGet, "/poppy/conversations", "", http.StatusMethodNotAllowed, http.MethodPost},
		{http.MethodDelete, "/poppy/conversations/", "", http.StatusMethodNotAllowed, http.MethodPost},
		{http.MethodDelete, base + "/close", "", http.StatusMethodNotAllowed, http.MethodPost},
		{http.MethodPost, base + "/unknown", `{"id":"rm2"}`, http.StatusNotFound, ""},
		{http.MethodGet, base + "/events/extra", "", http.StatusNotFound, ""},
		{http.MethodPost, base + "/handoff/other", `{"id":"rm3"}`, http.StatusNotFound, ""},
		{http.MethodPost, base + "/close/now", `{"id":"rm4"}`, http.StatusNotFound, ""},
	} {
		rec := serve(mux, signed(t, sess, tc.method, tc.path, tc.body, ""))
		if rec.Code != tc.status || rec.Header().Get("Allow") != tc.allow {
			t.Errorf("%s %s = %d, Allow %q; want %d, Allow %q", tc.method, tc.path, rec.Code, rec.Header().Get("Allow"), tc.status, tc.allow)
		}
	}
	requireNotFound(t, serve(mux, signed(t, sess, http.MethodGet, base, "", "")))

	if got := readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))); len(got.Events) != 1 || got.Closed || got.Handoff != conversations.HandoffNone {
		t.Fatalf("refused routes changed the conversation: %d events, closed %v, handoff %q", len(got.Events), got.Closed, got.Handoff)
	}
}
