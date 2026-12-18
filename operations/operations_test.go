package operations_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/agent"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/identity"
	"github.com/smallfish06/poppy-go/operations"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/tasks"
)

func newTestAgentAndVerifier(t *testing.T, audience string) (*agent.Agent, *session.Verifier) {
	t.Helper()
	ag, err := agent.New(agent.Config{
		ClientID:     "https://agent.example/agent.json",
		ClientName:   "Test Agent",
		JWKSURI:      "https://agent.example/jwks.json",
		RedirectURIs: []string{"https://agent.example/cb"},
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

	verifier := &session.Verifier{
		Audience:          audience,
		SupportedVersions: []string{poppy.ProtocolVersion},
		PublicBaseURL:     audience,
		Fetcher:           fetcher,
		Store:             session.NewMemoryStore(),
		Replay:            identity.NewMemoryReplayStore(),
	}
	return ag, verifier
}

func TestApprovalHeaderParseAndFormat(t *testing.T) {
	approvedAt := int64(1791487260)
	orig := operations.Approval{
		OperationID: "exc_5Rt2",
		Revision:    "1791487200-k3Jd9Qx2mW8v",
		Approver:    operations.ApproverUser,
		ApprovedAt:  &approvedAt,
		InputType:   "tap",
		Reference:   "apr_01JD8ZK3Q9",
	}
	hdr, err := operations.FormatApprovalHeader(orig)
	if err != nil {
		t.Fatalf("FormatApprovalHeader: %v", err)
	}
	parsed, err := operations.ParseApprovalHeader(hdr)
	if err != nil {
		t.Fatalf("ParseApprovalHeader(%q): %v", hdr, err)
	}
	if parsed.OperationID != orig.OperationID || parsed.Revision != orig.Revision ||
		parsed.Approver != orig.Approver || parsed.ApprovedAt == nil || *parsed.ApprovedAt != approvedAt ||
		parsed.InputType != "tap" || parsed.Reference != orig.Reference {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsed, orig)
	}

	// Unknown RFC 9651 members (strings, tokens, booleans, decimals, bytes, inner lists, dates, params)
	// MUST be ignored (§6).
	futureHdr := `operation_id="exc_5Rt2";p=1, revision="rev_1", approver="user", ` +
		`sig=:AQID:, verified=?1, score=1.25, mode=hardware, list=("a" "b";k="v"), ` +
		`signed_at=@1791487260, flag, input_type="custom_biometric"`
	parsedFuture, err := operations.ParseApprovalHeader(futureHdr)
	if err != nil {
		t.Fatalf("ParseApprovalHeader with unknown RFC 9651 members failed: %v", err)
	}
	if parsedFuture.OperationID != "exc_5Rt2" || parsedFuture.InputType != "custom_biometric" {
		t.Fatalf("unexpected parsed future header: %+v", parsedFuture)
	}

	// Agent approval with input_type: FormatApprovalHeader rejects sending (§6),
	// ParseApprovalHeader ignores input_type when receiving (§6).
	badSend := operations.Approval{
		OperationID: "exc_1",
		Revision:    "rev_1",
		Approver:    operations.ApproverAgent,
		InputType:   "tap",
	}
	if _, err := operations.FormatApprovalHeader(badSend); err == nil {
		t.Fatal("FormatApprovalHeader should reject agent approval with input_type")
	}
	agentParsed, err := operations.ParseApprovalHeader(`operation_id="exc_1", revision="rev_1", approver="agent", input_type="tap"`)
	if err != nil {
		t.Fatalf("ParseApprovalHeader should accept agent approval ignoring input_type: %v", err)
	}
	if agentParsed.InputType != "" {
		t.Fatalf("expected input_type cleared on agent approval, got %q", agentParsed.InputType)
	}

	// Malformed headers must be rejected.
	for _, bad := range []string{
		"",
		`operation_id="exc_1",`,
		`operation_id=123, revision="rev_1", approver="user"`,
		`operation_id="exc_1", revision="rev_1", approver="admin"`,
		`operation_id="exc_1", revision="rev_1", approver="user", approved_at="notint"`,
		`operation_id="exc_1", revision="unterminated`,
	} {
		if _, err := operations.ParseApprovalHeader(bad); err == nil {
			t.Errorf("ParseApprovalHeader(%q) succeeded, want error", bad)
		}
	}
}

func TestWebsiteOperationHeaderAndResponse(t *testing.T) {
	hdr, err := operations.FormatOperationHeader("ses_Hq3vT8nW2kLm9xRb", "exc_5Rt2.1791487200.k3Jd9Qx2mW8v")
	if err != nil {
		t.Fatalf("FormatOperationHeader: %v", err)
	}
	parsed, err := operations.ParseOperationHeader(hdr)
	if err != nil {
		t.Fatalf("ParseOperationHeader: %v", err)
	}
	if parsed.SID != "ses_Hq3vT8nW2kLm9xRb" || parsed.Ref != "exc_5Rt2.1791487200.k3Jd9Qx2mW8v" {
		t.Fatalf("unexpected parsed Poppy-Operation: %+v", parsed)
	}

	// JSON Accept returns {"error":"approval_required"} without operation body.
	jsonReq := httptest.NewRequest(http.MethodPost, "https://example.com/orders/1/exchange", nil)
	jsonReq.Header.Set("Accept", "application/json")
	jsonRec := httptest.NewRecorder()
	if err := operations.WriteWebsiteApprovalRequired(jsonRec, jsonReq, parsed.SID, parsed.Ref, ""); err != nil {
		t.Fatal(err)
	}
	if jsonRec.Code != http.StatusForbidden || jsonRec.Header().Get(poppy.HeaderOperation) != hdr ||
		jsonRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("JSON website 403 unexpected: status=%d hdr=%q cc=%q", jsonRec.Code, jsonRec.Header().Get(poppy.HeaderOperation), jsonRec.Header().Get("Cache-Control"))
	}
	var body map[string]any
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != poppy.CodeApprovalRequired || body["operation"] != nil {
		t.Fatalf("JSON website body must have only approval_required without operation: %+v", body)
	}

	// HTML Accept returns waiting page.
	htmlReq := httptest.NewRequest(http.MethodPost, "https://example.com/orders/1/exchange", nil)
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	htmlRec := httptest.NewRecorder()
	page := operations.DefaultWebsiteWaitingPage("Your jacket exchange")
	if err := operations.WriteWebsiteApprovalRequired(htmlRec, htmlReq, parsed.SID, parsed.Ref, page); err != nil {
		t.Fatal(err)
	}
	if htmlRec.Code != http.StatusForbidden || !strings.Contains(htmlRec.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(htmlRec.Body.String(), "Your jacket exchange") {
		t.Fatalf("HTML website 403 unexpected: status=%d ct=%q body=%q", htmlRec.Code, htmlRec.Header().Get("Content-Type"), htmlRec.Body.String())
	}
}

func TestCanonicalTermsAndRevisionSigner(t *testing.T) {
	signer, err := operations.NewRevisionSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t1, err := operations.CanonicalTerms([]byte(`{ "b": 1.0, "a": {"z": true, "y": "hi"} }`))
	if err != nil {
		t.Fatal(err)
	}
	t2, err := operations.CanonicalTerms([]byte(`{"a":{"y":"hi","z":true},"b":1.0}`))
	if err != nil {
		t.Fatal(err)
	}
	if t1 != t2 {
		t.Fatalf("canonical terms differ for equivalent objects: %q vs %q", t1, t2)
	}
	// Exact number spelling preserved (1.0 != 1).
	t3, err := operations.CanonicalTerms([]byte(`{"a":{"y":"hi","z":true},"b":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if t1 == t3 {
		t.Fatalf("canonical terms collapsed 1.0 to 1: %q", t1)
	}

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	exp := now.Add(15 * time.Minute)
	owner := operations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_1", AccountID: "acct_1"}
	rev, err := signer.Sign(owner, operations.ChannelAPI, "exc_5Rt2", t1, exp)
	if err != nil {
		t.Fatal(err)
	}
	if gotExp, ok := signer.Verify(owner, operations.ChannelAPI, "exc_5Rt2", t2, rev, now); !ok || !gotExp.Equal(exp) {
		t.Fatalf("Verify failed for valid revision: ok=%v exp=%v", ok, gotExp)
	}
	// Fails on wrong channel, wrong owner, expired time, or modified terms.
	if _, ok := signer.Verify(owner, operations.ChannelMCP, "exc_5Rt2", t1, rev, now); ok {
		t.Fatal("Verify must fail across channels")
	}
	otherOwner := owner
	otherOwner.AccountID = "acct_2"
	if _, ok := signer.Verify(otherOwner, operations.ChannelAPI, "exc_5Rt2", t1, rev, now); ok {
		t.Fatal("Verify must fail for different account")
	}
	if _, ok := signer.Verify(owner, operations.ChannelAPI, "exc_5Rt2", t1, rev, exp.Add(time.Second)); ok {
		t.Fatal("Verify must fail after expiry")
	}
	if _, ok := signer.Verify(owner, operations.ChannelAPI, "exc_5Rt2", `{"a":1}`, rev, now); ok {
		t.Fatal("Verify must fail for changed terms")
	}
}

func TestGuardLifecycleAtMostOnceDeclineAndRetries(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	store := operations.NewMemoryStore()
	store.Now = nowFn
	signer, err := operations.NewRevisionSigner([]byte("test-secret-key-at-least-16-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	guard := &operations.Guard{
		Signer:     signer,
		Store:      store,
		DefaultTTL: 10 * time.Minute,
		Now:        nowFn,
	}

	owner := operations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_1", AccountID: "acct_1"}
	sessNoExt := &session.Result{ClientID: owner.ClientID, UserID: owner.UserID, SessionID: "sid_1"}
	sessWrongVer := &session.Result{
		ClientID: owner.ClientID, UserID: owner.UserID, SessionID: "sid_1",
		Extensions: []poppy.ExtensionDeclaration{{Name: operations.ExtensionName, Version: "1"}},
	}
	sessV3 := &session.Result{
		ClientID: owner.ClientID, UserID: owner.UserID, SessionID: "sid_1",
		Extensions: []poppy.ExtensionDeclaration{operations.Declaration()},
	}
	sessV3NewSID := &session.Result{
		ClientID: owner.ClientID, UserID: owner.UserID, SessionID: "sid_2_after_restart",
		Extensions: []poppy.ExtensionDeclaration{operations.Declaration()},
	}

	terms := json.RawMessage(`{"order_id":"ord_7Hk2","price_difference":{"amount":"70.00","currency":"USD"}}`)
	var performCalls atomic.Int32
	perform := func(_ context.Context, ap operations.Approval) (operations.StoredOutcome, error) {
		n := performCalls.Add(1)
		body, _ := json.Marshal(map[string]any{"exchanged": true, "call": n, "op": ap.OperationID})
		return operations.StoredOutcome{
			StatusCode:  http.StatusOK,
			ContentType: "application/json",
			Body:        body,
		}, nil
	}

	// 1. Missing or wrong major version in Poppy-Extensions -> DecisionExtensionRequired.
	for _, s := range []*session.Result{sessNoExt, sessWrongVer} {
		dec, err := guard.Execute(t.Context(), operations.GuardInput{
			Session:  s,
			Owner:    owner,
			Channel:  operations.ChannelAPI,
			Proposal: operations.Proposal{Summary: "Exchange jacket", Terms: terms},
		}, perform)
		if err != nil || dec.Kind != operations.DecisionExtensionRequired {
			t.Fatalf("without operations v3: dec=%+v err=%v", dec, err)
		}
	}
	if performCalls.Load() != 0 {
		t.Fatal("perform must not run when extension not declared")
	}

	// 2. No approval -> DecisionApprovalRequired with valid Operation, performs nothing.
	dec1, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Proposal: operations.Proposal{IDPrefix: "exc_", Summary: "Exchange jacket for $70 more.", Terms: terms},
	}, perform)
	if err != nil || dec1.Kind != operations.DecisionApprovalRequired || dec1.Operation == nil {
		t.Fatalf("first call: dec=%+v err=%v", dec1, err)
	}
	if err := dec1.Operation.Validate(); err != nil {
		t.Fatalf("issued operation invalid: %v", err)
	}
	if performCalls.Load() != 0 {
		t.Fatal("perform must not run before approval")
	}
	op := *dec1.Operation

	// 3. Rewording summary without changing terms does not invalidate approval;
	//    approval with changed terms fails check 3 and returns a NEW revision keeping operation_id.
	changedTerms := json.RawMessage(`{"order_id":"ord_7Hk2","price_difference":{"amount":"80.00","currency":"USD"}}`)
	ap := operations.Approval{OperationID: op.OperationID, Revision: op.Revision, Approver: operations.ApproverUser, InputType: "tap"}
	decChanged, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Summary: "Exchange jacket for $80 more.", Terms: changedTerms},
	}, perform)
	if err != nil || decChanged.Kind != operations.DecisionApprovalRequired || decChanged.Operation == nil {
		t.Fatalf("changed terms: dec=%+v err=%v", decChanged, err)
	}
	if decChanged.Operation.OperationID != op.OperationID {
		t.Fatalf("expected same operation_id %q, got %q", op.OperationID, decChanged.Operation.OperationID)
	}
	if decChanged.Operation.Revision == op.Revision {
		t.Fatal("MUST NOT return the same revision named in the approval")
	}

	// 4. Decline check runs after checks 1–3 pass, performs nothing, does NOT record execution.
	agentAp := operations.Approval{OperationID: op.OperationID, Revision: op.Revision, Approver: operations.ApproverAgent}
	decDeclined, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &agentAp,
		Proposal: operations.Proposal{Summary: "Reworded summary", Terms: terms},
		Decline: func(_ context.Context, a operations.Approval) *operations.Declined {
			if a.Approver == operations.ApproverAgent {
				return &operations.Declined{
					Reason: "Only the account holder can approve this exchange.",
					Alternative: &tasks.Alternative{
						Instructions: "Complete the exchange in the Example web app.",
						References:   []tasks.Reference{{Type: tasks.ReferenceTypeWeb, URL: "https://example.com/orders/ord_7Hk2"}},
					},
				}
			}
			return nil
		},
	}, perform)
	if err != nil || decDeclined.Kind != operations.DecisionApprovalDeclined || decDeclined.Declined == nil {
		t.Fatalf("declined approval: dec=%+v err=%v", decDeclined, err)
	}
	if err := decDeclined.Declined.Validate(true); err != nil {
		t.Fatalf("declined payload invalid: %v", err)
	}
	if performCalls.Load() != 0 {
		t.Fatal("perform must not run when approval is declined")
	}

	// 5. Valid user approval from a DIFFERENT Session (new sid) of the same Personal Agent + User + Account succeeds ONCE.
	decDone, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3NewSID,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Summary: "Reworded summary", Terms: terms},
	}, perform)
	if err != nil || decDone.Kind != operations.DecisionPerformed || decDone.Replayed || decDone.Outcome == nil {
		t.Fatalf("valid approval: dec=%+v err=%v", decDone, err)
	}
	if performCalls.Load() != 1 {
		t.Fatalf("performCalls = %d, want 1", performCalls.Load())
	}

	// 6. Retry with the SAME approval (even after live terms changed as a side effect!) returns
	//    the original cached response without calling perform a second time (§6–§7).
	decRetry, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3NewSID,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Summary: "Already exchanged", Terms: changedTerms},
	}, perform)
	if err != nil || decRetry.Kind != operations.DecisionPerformed || !decRetry.Replayed {
		t.Fatalf("retry after execution: dec=%+v err=%v", decRetry, err)
	}
	if !bytes.Equal(decRetry.Outcome.Body, decDone.Outcome.Body) {
		t.Fatalf("retry outcome body = %s, want %s", decRetry.Outcome.Body, decDone.Outcome.Body)
	}
	if performCalls.Load() != 1 {
		t.Fatalf("performCalls after retry = %d, want 1", performCalls.Load())
	}

	// 7. After expires_at, MemoryStore.Prune() evicts it and a stale retry gets a new revision without performing.
	now = now.Add(11 * time.Minute)
	if removed := store.Prune(); removed != 1 {
		t.Fatalf("Prune() = %d, want 1", removed)
	}
	decExpired, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sessV3NewSID,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Summary: "Exchange jacket", Terms: terms},
	}, perform)
	if err != nil || decExpired.Kind != operations.DecisionApprovalRequired || decExpired.Operation.Revision == op.Revision {
		t.Fatalf("expired retry: dec=%+v err=%v", decExpired, err)
	}
	if performCalls.Load() != 1 {
		t.Fatalf("performCalls after expiry = %d, want 1", performCalls.Load())
	}
}

func TestGuardInFlightAndUnknownOutcomeReturn503(t *testing.T) {
	guard := &operations.Guard{RetryAfter: 3 * time.Second}
	owner := operations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_1"}
	sess := &session.Result{
		ClientID: owner.ClientID, UserID: owner.UserID, SessionID: "sid_1",
		Extensions: []poppy.ExtensionDeclaration{operations.Declaration()},
	}
	terms := json.RawMessage(`{"action":"transfer","amount":"50.00"}`)

	first, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sess,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Proposal: operations.Proposal{Terms: terms},
	}, nil)
	if err != nil || first.Kind != operations.DecisionApprovalRequired {
		t.Fatalf("first: %+v %v", first, err)
	}
	ap := operations.Approval{
		OperationID: first.Operation.OperationID,
		Revision:    first.Operation.Revision,
		Approver:    operations.ApproverUser,
	}

	// Simulate concurrent retry while perform is blocked, then perform returns ErrUnknownOutcome.
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	var firstDec operations.Decision
	var firstErr error
	wg.Go(func() {
		firstDec, firstErr = guard.Execute(t.Context(), operations.GuardInput{
			Session:  sess,
			Owner:    owner,
			Channel:  operations.ChannelAPI,
			Approval: &ap,
			Proposal: operations.Proposal{Terms: terms},
		}, func(_ context.Context, _ operations.Approval) (operations.StoredOutcome, error) {
			close(started)
			<-release
			return operations.StoredOutcome{}, errors.Join(operations.ErrUnknownOutcome, errors.New("downstream timeout"))
		})
	})

	<-started
	concurrent, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sess,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Terms: terms},
	}, func(_ context.Context, _ operations.Approval) (operations.StoredOutcome, error) {
		t.Error("concurrent retry must never invoke perform")
		return operations.StoredOutcome{}, nil
	})
	if err != nil || concurrent.Kind != operations.DecisionPerforming || concurrent.RetryAfter != 3*time.Second {
		t.Fatalf("concurrent retry = %+v err=%v, want DecisionPerforming", concurrent, err)
	}

	close(release)
	wg.Wait()
	if firstErr != nil || firstDec.Kind != operations.DecisionPerforming {
		t.Fatalf("unknown outcome first call = %+v err=%v, want DecisionPerforming", firstDec, firstErr)
	}

	// Subsequent retry while outcome remains unknown STILL receives DecisionPerforming (503).
	afterUnknown, err := guard.Execute(t.Context(), operations.GuardInput{
		Session:  sess,
		Owner:    owner,
		Channel:  operations.ChannelAPI,
		Approval: &ap,
		Proposal: operations.Proposal{Terms: terms},
	}, func(_ context.Context, _ operations.Approval) (operations.StoredOutcome, error) {
		t.Error("retry after ErrUnknownOutcome must never invoke perform again")
		return operations.StoredOutcome{}, nil
	})
	if err != nil || afterUnknown.Kind != operations.DecisionPerforming {
		t.Fatalf("retry after unknown outcome = %+v err=%v, want DecisionPerforming", afterUnknown, err)
	}
}

func TestWebsiteOperationsEndpointAndBrowserConsume(t *testing.T) {
	origin := "https://example.com"
	ag, verifier := newTestAgentAndVerifier(t, origin)
	store := operations.NewMemoryStore()
	now := time.Now().UTC()
	exp := now.Add(15 * time.Minute).Truncate(time.Second)

	owner := operations.Owner{ClientID: ag.ClientMetadata().ClientID, UserID: "usr_web_1", AccountID: "acct_web_1"}
	op := operations.Operation{
		OperationID: "exc_web_1",
		Revision:    "1791487200-webRev1",
		Summary:     "Exchange item on website",
		Terms:       json.RawMessage(`{"order_id":"ord_1","sku":"insulated-m"}`),
		ExpiresAt:   exp.Format(time.RFC3339),
	}
	ref := "exc_web_1.1791487200.webRev1"
	fingerprint := "POST:/orders/ord_1/exchange:insulated-m"
	if err := store.RegisterWebsiteOperation(t.Context(), owner, ref, op, fingerprint, exp); err != nil {
		t.Fatal(err)
	}

	var declineAgent atomic.Bool
	declineAgent.Store(true)
	ep := &operations.EndpointHandler{
		Verifier: verifier,
		Store:    store,
		ResolveAccount: func(_ context.Context, sess *session.Result) (string, error) {
			if sess.AccessToken == "tok_acct_web_1" {
				return "acct_web_1", nil
			}
			return "", errors.New("invalid token")
		},
		Decline: func(_ context.Context, _ *session.Result, _ operations.WebsiteOperation, a operations.Approval) *operations.Declined {
			if declineAgent.Load() && a.Approver == operations.ApproverAgent {
				return &operations.Declined{Reason: "Website exchange requires user approval."}
			}
			return nil
		},
	}

	sessNoExt, err := ag.NewSession(origin, "usr_web_1")
	if err != nil {
		t.Fatal(err)
	}
	sessV3, err := ag.NewSession(origin, "usr_web_1", agent.WithExtensions(operations.Declaration()))
	if err != nil {
		t.Fatal(err)
	}

	doPost := func(sess *agent.Session, token, approvalHdr, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, origin+"/poppy/operations", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if approvalHdr != "" {
			req.Header.Set(poppy.HeaderApproval, approvalHdr)
		}
		if sess != nil {
			if err := sess.SignRequest(req); err != nil {
				t.Fatal(err)
			}
		}
		rec := httptest.NewRecorder()
		ep.ServeHTTP(rec, req)
		return rec
	}

	// 1. Missing session checked BEFORE body -> 400 invalid_session.
	noSess := doPost(nil, "", "", "not-json")
	if noSess.Code != http.StatusBadRequest || !strings.Contains(noSess.Body.String(), poppy.CodeInvalidSession) {
		t.Fatalf("missing session = %d %s", noSess.Code, noSess.Body.String())
	}

	// 2. Missing Poppy-Extensions "operations";v="3" -> 403 extension_required.
	noExt := doPost(sessNoExt, "tok_acct_web_1", "", `{"ref":"`+ref+`"}`)
	if noExt.Code != http.StatusForbidden || !strings.Contains(noExt.Body.String(), poppy.CodeExtensionRequired) {
		t.Fatalf("missing extension = %d %s", noExt.Code, noExt.Body.String())
	}

	// 3. Signed-out Session for account-owned op -> 401 WWW-Authenticate challenge (§3–§4).
	signedOut := doPost(sessV3, "", "", `{"ref":"`+ref+`"}`)
	if signedOut.Code != http.StatusUnauthorized || signedOut.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("signed-out lookup of account op = %d hdr=%q", signedOut.Code, signedOut.Header().Get("WWW-Authenticate"))
	}

	// 4. Signed-in lookup without Poppy-Approval -> 403 approval_required with full operation.
	lookup := doPost(sessV3, "tok_acct_web_1", "", `{"ref":"`+ref+`"}`)
	if lookup.Code != http.StatusForbidden {
		t.Fatalf("lookup = %d %s, want 403", lookup.Code, lookup.Body.String())
	}
	var ar operations.ApprovalRequiredResponse
	if err := json.Unmarshal(lookup.Body.Bytes(), &ar); err != nil {
		t.Fatal(err)
	}
	if ar.Error != poppy.CodeApprovalRequired || ar.Operation.OperationID != op.OperationID || ar.Operation.Revision != op.Revision {
		t.Fatalf("unexpected lookup body: %+v", ar)
	}

	// 5. Declined agent approval -> 403 approval_declined and MUST NOT record approval.
	agentHdr, err := operations.FormatApprovalHeader(operations.Approval{
		OperationID: op.OperationID, Revision: op.Revision, Approver: operations.ApproverAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	declined := doPost(sessV3, "tok_acct_web_1", agentHdr, `{"ref":"`+ref+`"}`)
	if declined.Code != http.StatusForbidden || !strings.Contains(declined.Body.String(), poppy.CodeApprovalDeclined) {
		t.Fatalf("declined = %d %s", declined.Code, declined.Body.String())
	}
	if _, _, err := store.ConsumeWebsiteApproval(t.Context(), owner, fingerprint); !errors.Is(err, operations.ErrNotFound) {
		t.Fatalf("declined approval must not be consumable by browser, got err=%v", err)
	}

	// 6. User approval -> 204 No Content; lookup now returns 200 {"operation_id", "status": "approved"}.
	userHdr, err := operations.FormatApprovalHeader(operations.Approval{
		OperationID: op.OperationID, Revision: op.Revision, Approver: operations.ApproverUser, InputType: "tap",
	})
	if err != nil {
		t.Fatal(err)
	}
	approved := doPost(sessV3, "tok_acct_web_1", userHdr, `{"ref":"`+ref+`"}`)
	if approved.Code != http.StatusNoContent {
		t.Fatalf("approve = %d %s, want 204", approved.Code, approved.Body.String())
	}
	statusApproved := doPost(sessV3, "tok_acct_web_1", "", `{"ref":"`+ref+`"}`)
	if statusApproved.Code != http.StatusOK || !strings.Contains(statusApproved.Body.String(), `"status":"approved"`) {
		t.Fatalf("status after approve = %d %s", statusApproved.Code, statusApproved.Body.String())
	}

	// 7. Browser repeats request -> consumes approval (performing), completes (performed),
	//    and next browser request gets ErrNotFound (used up).
	consumed, st, err := store.ConsumeWebsiteApproval(t.Context(), owner, fingerprint)
	if err != nil || st != operations.StateAcquired || consumed.Operation.OperationID != op.OperationID {
		t.Fatalf("ConsumeWebsiteApproval = %+v st=%v err=%v", consumed, st, err)
	}
	statusPerforming := doPost(sessV3, "tok_acct_web_1", "", `{"ref":"`+ref+`"}`)
	if statusPerforming.Code != http.StatusOK || !strings.Contains(statusPerforming.Body.String(), `"status":"performing"`) {
		t.Fatalf("status while performing = %d %s", statusPerforming.Code, statusPerforming.Body.String())
	}
	if err := store.CompleteWebsiteOperation(t.Context(), owner, op.OperationID, operations.StoredOutcome{StatusCode: http.StatusOK}, exp); err != nil {
		t.Fatal(err)
	}
	statusPerformed := doPost(sessV3, "tok_acct_web_1", "", `{"ref":"`+ref+`"}`)
	if statusPerformed.Code != http.StatusOK || !strings.Contains(statusPerformed.Body.String(), `"status":"performed"`) {
		t.Fatalf("status after performed = %d %s", statusPerformed.Code, statusPerformed.Body.String())
	}
	if _, _, err := store.ConsumeWebsiteApproval(t.Context(), owner, fingerprint); !errors.Is(err, operations.ErrNotFound) {
		t.Fatalf("used-up approval must not match again, got err=%v", err)
	}
}

func TestMCPAndConversationsHelpers(t *testing.T) {
	op := operations.Operation{
		OperationID: "exc_5Rt2",
		Revision:    "1791487200-k3Jd9Qx2mW8v",
		Summary:     "Exchange Stormline Jacket for $70 more.",
		Terms:       json.RawMessage(`{"order_id":"ord_7Hk2"}`),
		ExpiresAt:   "2026-12-18T00:00:00Z",
	}

	// MCP helpers
	mcpReq := operations.MCPApprovalRequiredResult(op, "")
	if mcpReq["isError"] != true {
		t.Fatalf("expected isError=true, got %+v", mcpReq)
	}
	sc, _ := mcpReq["structuredContent"].(map[string]any)
	if _, ok := sc["operation"].(operations.Operation); !ok {
		t.Fatalf("expected structuredContent.operation, got %+v", sc)
	}

	meta := map[string]any{
		operations.MCPApprovalMetaKey: map[string]any{
			"operation_id": op.OperationID,
			"revision":     op.Revision,
			"approver":     "user",
			"approved_at":  1791487260,
			"input_type":   "tap",
			"extra_future": "ignored",
		},
	}
	ap, found, err := operations.ExtractMCPApproval(meta)
	if err != nil || !found || ap.OperationID != op.OperationID || ap.InputType != "tap" {
		t.Fatalf("ExtractMCPApproval = %+v found=%v err=%v", ap, found, err)
	}

	dec := operations.Declined{OperationID: op.OperationID, Revision: op.Revision, Reason: "Risk policy."}
	mcpDec := operations.MCPApprovalDeclinedResult(dec, "")
	if mcpDec["isError"] != true {
		t.Fatalf("expected isError=true on declined MCP result: %+v", mcpDec)
	}

	// Conversations helpers: operation, approval, declined (declined MUST omit error!)
	extOp, err := operations.ConversationExtensions(operations.MessageContent{Operation: &op})
	if err != nil {
		t.Fatalf("ConversationExtensions(operation): %v", err)
	}
	msgOp := conversations.Message{Author: conversations.Author{Type: conversations.AuthorTypeAgent}, Extensions: extOp}
	gotOp, ok, err := operations.ExtractFromConversationMessage(msgOp)
	if err != nil || !ok || gotOp.Operation == nil || gotOp.Operation.OperationID != op.OperationID {
		t.Fatalf("ExtractFromConversationMessage(operation) = %+v ok=%v err=%v", gotOp, ok, err)
	}

	decWithErr := operations.Declined{Error: poppy.CodeApprovalDeclined, OperationID: op.OperationID, Revision: op.Revision, Reason: "Declined."}
	extDec, err := operations.ConversationExtensions(operations.MessageContent{Declined: &decWithErr})
	if err != nil {
		t.Fatalf("ConversationExtensions(declined): %v", err)
	}
	if strings.Contains(string(extDec), `"error"`) {
		t.Fatalf("conversation extensions.operations.declined MUST NOT include error: %s", extDec)
	}
	msgDec := conversations.Message{Author: conversations.Author{Type: conversations.AuthorTypeAgent}, Extensions: extDec}
	gotDec, ok, err := operations.ExtractFromConversationMessage(msgDec)
	if err != nil || !ok || gotDec.Declined == nil || gotDec.Declined.Error != "" {
		t.Fatalf("ExtractFromConversationMessage(declined) = %+v ok=%v err=%v", gotDec, ok, err)
	}
}

// A revision has one spelling: the expiry Sign wrote. Leading zeros used to
// verify too, giving one revision many names.
func TestRevisionSignerRejectsNonCanonicalExpiry(t *testing.T) {
	signer, err := operations.NewRevisionSigner(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	owner := operations.Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_1"}
	rev, err := signer.Sign(owner, operations.ChannelAPI, "op_1", `{}`, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := signer.Verify(owner, operations.ChannelAPI, "op_1", `{}`, rev, now); !ok {
		t.Fatal("issued revision must verify")
	}
	for _, bad := range []string{"0" + rev, "000" + rev} {
		if _, ok := signer.Verify(owner, operations.ChannelAPI, "op_1", `{}`, bad, now); ok {
			t.Errorf("revision %q must not verify", bad)
		}
	}
}
