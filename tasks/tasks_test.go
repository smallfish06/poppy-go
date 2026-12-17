package tasks_test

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
	"github.com/smallfish06/poppy-go/discovery"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/tasks"
)

func testSessionVerifier(t *testing.T) (*agent.Agent, *session.Verifier) {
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
		Audience:      "https://company.example",
		PublicBaseURL: "https://api.company.example",
		Fetcher:       fetcher,
		Store:         session.NewMemoryStore(),
		Now:           func() time.Time { return now },
	}
	return ag, v
}

func TestTasksValidationAndHandlers(t *testing.T) {
	apis := []discovery.API{
		{Type: discovery.APITypeMCP, URL: "https://api.company.example/mcp", Description: "MCP"},
	}
	resp := &tasks.Response{
		ExcludedTasks: []tasks.ExcludedTask{
			{
				Task: "Delete account permanently",
				Alternative: &tasks.Alternative{
					Instructions: "Visit account settings on the website.",
					References: []tasks.Reference{
						{Type: tasks.ReferenceTypeWeb, URL: "https://company.example/settings"},
						{Type: tasks.ReferenceTypeMCP, URL: "https://api.company.example/mcp", Tool: "account.status"},
					},
				},
			},
		},
		SkillIndex: &tasks.SkillIndex{
			Schema: tasks.SkillIndexSchemaV020,
			Skills: []tasks.Skill{
				{
					Name:        "filing-research",
					Description: "Research filings",
					Type:        tasks.SkillTypeMarkdown,
					URL:         "/skills/filing-research/SKILL.md",
					Digest:      "sha256:" + strings.Repeat("a", 64),
				},
			},
		},
		Feedback: &tasks.FeedbackConfig{
			Endpoint: "https://api.company.example/poppy/feedback",
		},
	}

	if err := resp.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if err := resp.ValidateReferencesAgainstAPIs(apis); err != nil {
		t.Fatalf("ValidateReferencesAgainstAPIs failed: %v", err)
	}

	// Unlisted MCP URL must fail reference check.
	if err := resp.ValidateReferencesAgainstAPIs(nil); err == nil {
		t.Fatal("expected unlisted MCP reference to fail")
	}

	ag, v := testSessionVerifier(t)
	sess, _ := ag.NewSession("https://company.example", "usr_1")

	prov, err := tasks.StaticProvider(resp)
	if err != nil {
		t.Fatal(err)
	}
	th := tasks.TasksHandler(v, prov)

	// Missing Session header -> 400 invalid_session
	recNoSess := httptest.NewRecorder()
	th.ServeHTTP(recNoSess, httptest.NewRequest(http.MethodGet, "https://api.company.example/poppy/tasks", nil))
	if recNoSess.Code != http.StatusBadRequest {
		t.Fatalf("no session status = %d, want 400", recNoSess.Code)
	}

	// Valid Session header -> 200 JSON
	req := httptest.NewRequest(http.MethodGet, "https://api.company.example/poppy/tasks", nil)
	if err := sess.SignRequest(req); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	th.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tasks status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Feedback handler tests.
	var received tasks.FeedbackReport
	fh := tasks.FeedbackHandler(v, func(_ context.Context, _ *session.Result, rep tasks.FeedbackReport) (*tasks.Alternative, error) {
		received = rep
		if rep.Task == "want-alt" {
			return &tasks.Alternative{Instructions: "Use MCP"}, nil
		}
		return nil, nil
	})

	// 202 with empty body
	fbReq := httptest.NewRequest(http.MethodPost, "https://api.company.example/poppy/feedback", bytes.NewBufferString(`{"task":"Track order","description":"Need tracking"}`))
	_ = sess.SignRequest(fbReq)
	fbRec := httptest.NewRecorder()
	fh.ServeHTTP(fbRec, fbReq)
	if fbRec.Code != http.StatusAccepted || fbRec.Body.Len() != 0 || received.Task != "Track order" {
		t.Fatalf("202 feedback unexpected: code=%d body=%q received=%+v", fbRec.Code, fbRec.Body.String(), received)
	}

	// 200 with Alternative
	altReq := httptest.NewRequest(http.MethodPost, "https://api.company.example/poppy/feedback", bytes.NewBufferString(`{"task":"want-alt","description":"Need help"}`))
	_ = sess.SignRequest(altReq)
	altRec := httptest.NewRecorder()
	fh.ServeHTTP(altRec, altReq)
	if altRec.Code != http.StatusOK {
		t.Fatalf("200 alternative unexpected: code=%d body=%s", altRec.Code, altRec.Body.String())
	}

	// Malformed task (number) and overlong task (>200 chars) -> 400 invalid_request
	for _, body := range []string{
		`{"task":42}`,
		`{"task":"` + strings.Repeat("x", 201) + `","description":"ok"}`,
	} {
		badReq := httptest.NewRequest(http.MethodPost, "https://api.company.example/poppy/feedback", bytes.NewBufferString(body))
		_ = sess.SignRequest(badReq)
		badRec := httptest.NewRecorder()
		fh.ServeHTTP(badRec, badReq)
		var pe poppy.Error
		_ = json.Unmarshal(badRec.Body.Bytes(), &pe)
		if badRec.Code != http.StatusBadRequest || pe.Code != poppy.CodeInvalidRequest {
			t.Fatalf("bad feedback %s -> code=%d err=%q", body, badRec.Code, pe.Code)
		}
	}
}
