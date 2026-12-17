package conversations_test

import (
	"bytes"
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

func setupConversationServer(t *testing.T) (*agent.Agent, *conversations.Handler, *http.ServeMux) {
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
	pub, _ := ag.JWKS().Keys[0].PublicKey()
	fetcher := identity.NewStaticFetcher()
	fetcher.Register(&meta, map[string]crypto.PublicKey{ag.RootKid(): pub})

	verifier := &session.Verifier{
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}
	h := &conversations.Handler{
		Verifier: verifier,
		Store:    conversations.NewMemoryStore(),
		OnMessage: func(ctx context.Context, _ *session.Result, _ string, userMsg conversations.Message, reply conversations.ReplyFunc) {
			txt := "Ack: " + userMsg.ID
			_ = reply(ctx, conversations.Message{
				AsOfRequest: userMsg.ID,
				Author:      conversations.Author{Type: conversations.AuthorTypeAgent, Name: "Support"},
				Text:        &txt,
			})
		},
	}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	return ag, h, mux
}

func TestConversationsFullLifecycle(t *testing.T) {
	ag, _, mux := setupConversationServer(t)
	sess1, _ := ag.NewSession("https://company.example", "usr_conv_1")
	sessOther, _ := ag.NewSession("https://company.example", "usr_conv_2")

	doReq := func(sess *agent.Session, method, path, body string, extraHeaders map[string]string) *httptest.ResponseRecorder {
		var rbody *bytes.Buffer
		if body != "" {
			rbody = bytes.NewBufferString(body)
		} else {
			rbody = bytes.NewBuffer(nil)
		}
		req := httptest.NewRequest(method, "https://api.company.example"+path, rbody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		if sess != nil {
			if err := sess.SignRequest(req); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Start conversation -> 201
	startBody := `{"id":"req_1","message":{"author":{"type":"agent"},"text":"Hello"}}`
	rec := doReq(sess1, http.MethodPost, "/poppy/conversations", startBody, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start status = %d body = %s", rec.Code, rec.Body.String())
	}
	var startResp conversations.ConversationResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	convID := startResp.ConversationID
	if convID == "" {
		t.Fatal("missing conversation_id")
	}

	// 2. Exact retry -> same 201 and same conversation_id
	retryRec := doReq(sess1, http.MethodPost, "/poppy/conversations", startBody, nil)
	if retryRec.Code != http.StatusCreated || retryRec.Body.String() != rec.Body.String() {
		t.Fatalf("retry mismatch: code=%d body=%s", retryRec.Code, retryRec.Body.String())
	}

	// 3. Same request ID with different text -> 409 request_id_conflict
	conflictRec := doReq(sess1, http.MethodPost, "/poppy/conversations", `{"id":"req_1","message":{"author":{"type":"agent"},"text":"Changed"}}`, nil)
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d, want 409", conflictRec.Code)
	}

	// 4. Other user cannot read -> 404 conversation_not_found
	otherRec := doReq(sessOther, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", nil)
	if otherRec.Code != http.StatusNotFound {
		t.Fatalf("other user status = %d, want 404", otherRec.Code)
	}

	// 5. Follow-up message with data + context -> 202
	msgBody := `{"id":"req_2","message":{"author":{"type":"agent"},"text":"Followup","data":{"k":1},"context":{"user_available":false}}}`
	msgRec := doReq(sess1, http.MethodPost, "/poppy/conversations/"+convID+"/messages", msgBody, nil)
	if msgRec.Code != http.StatusAccepted {
		t.Fatalf("follow-up status = %d body = %s", msgRec.Code, msgRec.Body.String())
	}

	// 6. Read events with wait=1 until working settles
	evRec := doReq(sess1, http.MethodGet, "/poppy/conversations/"+convID+"/events?wait=1", "", nil)
	if evRec.Code != http.StatusOK {
		t.Fatalf("events status = %d", evRec.Code)
	}
	var evResp conversations.EventsResponse
	if err := json.Unmarshal(evRec.Body.Bytes(), &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Events) < 2 || evResp.Cursor == nil {
		t.Fatalf("unexpected events response: %+v", evResp)
	}

	// 7. Unknown cursor -> 400 invalid_cursor
	badCur := doReq(sess1, http.MethodGet, "/poppy/conversations/"+convID+"/events?cursor=evt_unknown", "", nil)
	if badCur.Code != http.StatusBadRequest {
		t.Fatalf("unknown cursor status = %d, want 400", badCur.Code)
	}

	// 8. Invalid wait -> 400 invalid_request
	badWait := doReq(sess1, http.MethodGet, "/poppy/conversations/"+convID+"/events?wait=soon", "", nil)
	if badWait.Code != http.StatusBadRequest {
		t.Fatalf("invalid wait status = %d, want 400", badWait.Code)
	}

	// 9. Close -> 202, close again with new id -> 202 (no error), post message after close -> 409
	closeRec := doReq(sess1, http.MethodPost, "/poppy/conversations/"+convID+"/close", `{"id":"req_close_1"}`, nil)
	if closeRec.Code != http.StatusAccepted {
		t.Fatalf("close status = %d", closeRec.Code)
	}
	closeAgain := doReq(sess1, http.MethodPost, "/poppy/conversations/"+convID+"/close", `{"id":"req_close_2"}`, nil)
	if closeAgain.Code != http.StatusAccepted {
		t.Fatalf("close again status = %d, want 202", closeAgain.Code)
	}
	afterClose := doReq(sess1, http.MethodPost, "/poppy/conversations/"+convID+"/messages", `{"id":"req_after","message":{"author":{"type":"agent"},"text":"late"}}`, nil)
	var pe poppy.Error
	_ = json.Unmarshal(afterClose.Body.Bytes(), &pe)
	if afterClose.Code != http.StatusConflict || pe.Code != poppy.CodeConversationClosed {
		t.Fatalf("after close = %d %s", afterClose.Code, pe.Code)
	}

	// 10. Direct conversation on closed parent -> 409 conversation_closed
	directClosed := doReq(sess1, http.MethodPost, "/poppy/conversations", `{"id":"req_direct_1","parent_conversation_id":"`+convID+`","message":{"author":{"type":"agent"},"text":"hi"}}`, nil)
	if directClosed.Code != http.StatusConflict {
		t.Fatalf("direct closed parent status = %d, want 409", directClosed.Code)
	}

	// 11. SSE read on closed conversation streams all events and exits cleanly.
	sseRec := doReq(sess1, http.MethodGet, "/poppy/conversations/"+convID+"/events", "", map[string]string{"Accept": "text/event-stream"})
	if sseRec.Code != http.StatusOK || !strings.HasPrefix(sseRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE failed: code=%d ct=%q", sseRec.Code, sseRec.Header().Get("Content-Type"))
	}
	if !strings.Contains(sseRec.Body.String(), "id: ") || !strings.Contains(sseRec.Body.String(), "data: ") {
		t.Fatalf("unexpected SSE body: %s", sseRec.Body.String())
	}
}
