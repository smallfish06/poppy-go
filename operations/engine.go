package operations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/session"
)

// Sentinel errors returned by Store and Guard operations.
var (
	// ErrAccountRequired indicates an operation belongs to a signed-in account and the
	// caller is signed out with the same Personal Agent and User (Operations §3, §4).
	ErrAccountRequired = errors.New("operation belongs to a signed-in account")

	// ErrNotFound indicates a website operation reference is unknown, expired, or belongs
	// to a different Personal Agent, User, or account.
	ErrNotFound = errors.New("operation not found")

	// ErrUnknownOutcome may be returned (or wrapped) by a Guard perform callback when
	// downstream execution timed out or its effect is unknown. Guard keeps the operation
	// in the performing state so retries receive HTTP 503 + Retry-After instead of
	// running the action twice (Operations §7).
	ErrUnknownOutcome = errors.New("operation execution outcome unknown")
)

// Owner identifies who can approve an operation (Operations §3 "Who can approve it").
// An operation can be approved in any Session of the same (ClientID, UserID):
//   - if AccountID == "", only while signed out;
//   - if AccountID != "", only while signed in to the same AccountID.
type Owner struct {
	ClientID  string
	UserID    string
	AccountID string
}

// ExecutionState reports the atomic state of an operation in Store.
type ExecutionState int

const (
	// StateAcquired means this caller acquired the exclusive right to perform the operation.
	StateAcquired ExecutionState = iota
	// StatePerforming means another call is currently performing the operation (or its
	// outcome is unknown); respond with HTTP 503 + Retry-After (Operations §7).
	StatePerforming
	// StatePerformed means the operation was already performed; return the stored outcome.
	StatePerformed
)

// StoredOutcome captures the response of a performed operation so retries with the
// same approval receive the original result at least until expires_at (Operations §7).
type StoredOutcome struct {
	StatusCode  int
	ContentType string
	Headers     http.Header
	Body        []byte
}

// WriteTo writes o to an http.ResponseWriter with Cache-Control: no-store.
func (o StoredOutcome) WriteTo(w http.ResponseWriter) {
	for k, vals := range o.Headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if o.ContentType != "" {
		w.Header().Set("Content-Type", o.ContentType)
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	status := o.StatusCode
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if len(o.Body) > 0 {
		_, _ = w.Write(o.Body)
	}
}

// WebsiteOperation captures a website operation registered via Poppy-Operation
// and its approval/execution lifecycle (Operations §4 & §6 Websites).
type WebsiteOperation struct {
	Ref         string
	Owner       Owner
	Operation   Operation
	Fingerprint string
	ExpiresAt   time.Time
	Status      string // "", StatusApproved, StatusPerforming, StatusPerformed
	Approval    *Approval
	ApprovedAt  time.Time
	Outcome     *StoredOutcome
}

// Store persists at-most-once execution records and optional website operation state
// (Operations §6–§7). Implement this interface with Redis or Postgres for multi-replica
// deployments.
type Store interface {
	// BeginExecution atomically checks whether (owner, channel, approval.OperationID)
	// is already performing or performed; if neither, it marks it performing and returns
	// StateAcquired so this caller may execute it once.
	//
	// retainUntil MUST be at least the approved revision's expires_at (§7).
	// If an entry already exists for (owner, channel, approval.OperationID) with a
	// different revision than approval.Revision, BeginExecution still returns
	// StatePerforming/StatePerformed (with recordedRev set) so the operation is never
	// performed twice.
	BeginExecution(ctx context.Context, owner Owner, channel Channel, approval Approval, retainUntil time.Time) (state ExecutionState, outcome *StoredOutcome, recordedRev string, err error)

	// CompleteExecution transitions a performing operation to performed and retains
	// outcome at least until retainUntil.
	CompleteExecution(ctx context.Context, owner Owner, channel Channel, operationID string, outcome StoredOutcome, retainUntil time.Time) error

	// AbortExecution releases a performing lock when the action was definitely NOT
	// started (for example, when Decline refuses the approval before acting).
	// Do NOT call AbortExecution when downstream outcome is unknown (§7).
	AbortExecution(ctx context.Context, owner Owner, channel Channel, operationID string) error

	// RegisterWebsiteOperation stores a website operation returned via Poppy-Operation
	// until expiresAt. fingerprint identifies the semantic action so ConsumeWebsiteApproval
	// matches the browser's repeated request (§6 Websites).
	RegisterWebsiteOperation(ctx context.Context, owner Owner, ref string, op Operation, fingerprint string, expiresAt time.Time) error

	// LookupWebsiteOperation retrieves a website operation by ref enforcing §3 ownership:
	// returns ErrAccountRequired if owner is signed out and the operation belongs to an
	// account of the same (ClientID, UserID); returns ErrNotFound if unknown, expired
	// (while unapproved), or owned by another ClientID/UserID/AccountID.
	LookupWebsiteOperation(ctx context.Context, owner Owner, ref string) (*WebsiteOperation, error)

	// RecordWebsiteApproval atomically records an approval on ref (transitioning status
	// to StatusApproved) and retains it until the operation's expires_at.
	// Returns StatePerformed or StatePerforming if already executed/in-flight.
	RecordWebsiteApproval(ctx context.Context, owner Owner, ref string, approval Approval) (ExecutionState, error)

	// ConsumeWebsiteApproval finds the earliest unused recorded approval matching
	// (owner, fingerprint) that has not expired, atomically transitions it to
	// StatusPerforming so the browser's repeated request executes it once, and returns
	// the operation. Returns (nil, StateAcquired, ErrNotFound) when no matching recorded
	// approval exists (so the website issues a new reference as in §4).
	ConsumeWebsiteApproval(ctx context.Context, owner Owner, fingerprint string) (*WebsiteOperation, ExecutionState, error)

	// CompleteWebsiteOperation transitions a performing website operation to
	// StatusPerformed and retains its status at least until retainUntil.
	CompleteWebsiteOperation(ctx context.Context, owner Owner, operationID string, outcome StoredOutcome, retainUntil time.Time) error

	// AbortWebsiteOperation restores a performing website operation back to StatusApproved
	// only when the action was definitely not started.
	AbortWebsiteOperation(ctx context.Context, owner Owner, operationID string) error
}

type memExecution struct {
	owner       Owner
	channel     Channel
	operationID string
	approval    Approval
	state       ExecutionState
	outcome     *StoredOutcome
	retainUntil time.Time
}

type memWebsiteOp struct {
	WebsiteOperation
	seq uint64
}

// MemoryStore is a concurrency-safe in-memory Store with TTL pruning for expired records.
type MemoryStore struct {
	Now func() time.Time

	mu          sync.Mutex
	executions  map[string]*memExecution // key: execKey(owner, channel, opID)
	websiteRefs map[string]*memWebsiteOp // key: ref
	websiteByOp map[string]*memWebsiteOp // key: webOpKey(owner, opID)
	nextSeq     uint64
	lastPrune   time.Time
	prunedExecs int
	prunedWeb   int
}

// NewMemoryStore creates an in-memory Operations Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Now:         time.Now,
		executions:  make(map[string]*memExecution),
		websiteRefs: make(map[string]*memWebsiteOp),
		websiteByOp: make(map[string]*memWebsiteOp),
	}
}

func (m *MemoryStore) nowTime() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func execKey(owner Owner, channel Channel, operationID string) string {
	return owner.ClientID + "\x00" + owner.UserID + "\x00" + owner.AccountID + "\x00" + string(channel) + "\x00" + operationID
}

func webOpKey(owner Owner, operationID string) string {
	return owner.ClientID + "\x00" + owner.UserID + "\x00" + owner.AccountID + "\x00" + operationID
}

func (m *MemoryStore) pruneLocked(now time.Time) int {
	removed := 0
	for k, rec := range m.executions {
		// Never evict an in-flight operation or one still within its retention window (§7).
		if rec.state == StatePerforming || now.Before(rec.retainUntil) {
			continue
		}
		delete(m.executions, k)
		removed++
	}
	for ref, rec := range m.websiteRefs {
		if rec.Status == StatusPerforming || now.Before(rec.ExpiresAt) {
			continue
		}
		delete(m.websiteRefs, ref)
		if cur := m.websiteByOp[webOpKey(rec.Owner, rec.Operation.OperationID)]; cur == rec {
			delete(m.websiteByOp, webOpKey(rec.Owner, rec.Operation.OperationID))
		}
		removed++
	}
	m.lastPrune = now
	m.prunedExecs = len(m.executions)
	m.prunedWeb = len(m.websiteRefs)
	return removed
}

func (m *MemoryStore) maybePruneLocked(now time.Time) {
	if len(m.executions) > max(4096, 2*m.prunedExecs) ||
		len(m.websiteRefs) > max(4096, 2*m.prunedWeb) ||
		(!m.lastPrune.IsZero() && now.Sub(m.lastPrune) >= time.Minute) {
		m.pruneLocked(now)
	} else if m.lastPrune.IsZero() {
		m.lastPrune = now
	}
}

// Prune removes expired execution and website operation records (never removing
// operations still performing or within their expires_at window).
func (m *MemoryStore) Prune() int {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneLocked(now)
}

// BeginExecution implements Store.BeginExecution in memory.
func (m *MemoryStore) BeginExecution(_ context.Context, owner Owner, channel Channel, approval Approval, retainUntil time.Time) (ExecutionState, *StoredOutcome, string, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)

	k := execKey(owner, channel, approval.OperationID)
	if existing, ok := m.executions[k]; ok {
		if existing.state == StatePerforming {
			return StatePerforming, nil, existing.approval.Revision, nil
		}
		if now.Before(existing.retainUntil) {
			return StatePerformed, cloneOutcome(existing.outcome), existing.approval.Revision, nil
		}
		delete(m.executions, k)
	}
	m.executions[k] = &memExecution{
		owner:       owner,
		channel:     channel,
		operationID: approval.OperationID,
		approval:    approval,
		state:       StatePerforming,
		retainUntil: retainUntil,
	}
	return StateAcquired, nil, "", nil
}

// CompleteExecution implements Store.CompleteExecution in memory.
func (m *MemoryStore) CompleteExecution(_ context.Context, owner Owner, channel Channel, operationID string, outcome StoredOutcome, retainUntil time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := execKey(owner, channel, operationID)
	rec, ok := m.executions[k]
	if !ok {
		return ErrNotFound
	}
	rec.state = StatePerformed
	rec.outcome = cloneOutcome(&outcome)
	if retainUntil.After(rec.retainUntil) {
		rec.retainUntil = retainUntil
	}
	return nil
}

// AbortExecution implements Store.AbortExecution in memory.
func (m *MemoryStore) AbortExecution(_ context.Context, owner Owner, channel Channel, operationID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := execKey(owner, channel, operationID)
	if rec, ok := m.executions[k]; ok && rec.state == StatePerforming {
		delete(m.executions, k)
	}
	return nil
}

// RegisterWebsiteOperation implements Store.RegisterWebsiteOperation in memory.
func (m *MemoryStore) RegisterWebsiteOperation(_ context.Context, owner Owner, ref string, op Operation, fingerprint string, expiresAt time.Time) error {
	if !ValidRef(ref) {
		return fmt.Errorf("invalid ref %q", ref)
	}
	if err := op.Validate(); err != nil {
		return err
	}
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)

	rec := &memWebsiteOp{
		Ref:         ref,
		Owner:       owner,
		Operation:   cloneOperation(op),
		Fingerprint: fingerprint,
		ExpiresAt:   expiresAt,
	}
	m.websiteRefs[ref] = rec
	m.websiteByOp[webOpKey(owner, op.OperationID)] = rec
	return nil
}

// LookupWebsiteOperation implements Store.LookupWebsiteOperation in memory.
func (m *MemoryStore) LookupWebsiteOperation(_ context.Context, owner Owner, ref string) (*WebsiteOperation, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.websiteRefs[ref]
	if !ok {
		return nil, ErrNotFound
	}
	if err := checkOwnerAccess(rec.Owner, owner); err != nil {
		return nil, err
	}
	// Expired and never started/performed -> treat as not found (§4 Websites).
	if rec.Status != StatusPerforming && !now.Before(rec.ExpiresAt) {
		return nil, ErrNotFound
	}
	return cloneWebsiteOp(&rec.WebsiteOperation), nil
}

// RecordWebsiteApproval implements Store.RecordWebsiteApproval in memory.
func (m *MemoryStore) RecordWebsiteApproval(_ context.Context, owner Owner, ref string, approval Approval) (ExecutionState, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.websiteRefs[ref]
	if !ok {
		return StateAcquired, ErrNotFound
	}
	if err := checkOwnerAccess(rec.Owner, owner); err != nil {
		return StateAcquired, err
	}
	if rec.Status == StatusPerforming {
		return StatePerforming, nil
	}
	if rec.Status == StatusPerformed {
		if now.Before(rec.ExpiresAt) {
			return StatePerformed, nil
		}
		return StateAcquired, ErrNotFound
	}
	if !now.Before(rec.ExpiresAt) {
		return StateAcquired, ErrNotFound
	}
	if rec.Status == StatusApproved {
		// Idempotent retry of recording the same approval.
		if rec.Approval != nil && rec.Approval.OperationID == approval.OperationID && rec.Approval.Revision == approval.Revision {
			return StateAcquired, nil
		}
		return StatePerforming, nil
	}
	m.nextSeq++
	apCopy := approval
	rec.Status = StatusApproved
	rec.Approval = &apCopy
	rec.ApprovedAt = now
	rec.seq = m.nextSeq
	return StateAcquired, nil
}

// ConsumeWebsiteApproval implements Store.ConsumeWebsiteApproval in memory.
func (m *MemoryStore) ConsumeWebsiteApproval(_ context.Context, owner Owner, fingerprint string) (*WebsiteOperation, ExecutionState, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()

	var earliest *memWebsiteOp
	for _, rec := range m.websiteRefs {
		if rec.Owner != owner || rec.Fingerprint != fingerprint {
			continue
		}
		if rec.Status == StatusPerforming {
			return cloneWebsiteOp(&rec.WebsiteOperation), StatePerforming, nil
		}
		if rec.Status != StatusApproved || !now.Before(rec.ExpiresAt) {
			continue
		}
		if earliest == nil || rec.seq < earliest.seq {
			earliest = rec
		}
	}
	if earliest == nil {
		return nil, StateAcquired, ErrNotFound
	}
	earliest.Status = StatusPerforming
	return cloneWebsiteOp(&earliest.WebsiteOperation), StateAcquired, nil
}

// CompleteWebsiteOperation implements Store.CompleteWebsiteOperation in memory.
func (m *MemoryStore) CompleteWebsiteOperation(_ context.Context, owner Owner, operationID string, outcome StoredOutcome, retainUntil time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.websiteByOp[webOpKey(owner, operationID)]
	if !ok {
		return ErrNotFound
	}
	rec.Status = StatusPerformed
	rec.Outcome = cloneOutcome(&outcome)
	if retainUntil.After(rec.ExpiresAt) {
		rec.ExpiresAt = retainUntil
	}
	return nil
}

// AbortWebsiteOperation implements Store.AbortWebsiteOperation in memory.
func (m *MemoryStore) AbortWebsiteOperation(_ context.Context, owner Owner, operationID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.websiteByOp[webOpKey(owner, operationID)]
	if !ok {
		return ErrNotFound
	}
	if rec.Status == StatusPerforming {
		rec.Status = StatusApproved
	}
	return nil
}

// checkOwnerAccess applies Operations §3 "Who can approve it" rules.
func checkOwnerAccess(opOwner, reqOwner Owner) error {
	if opOwner.ClientID != reqOwner.ClientID || opOwner.UserID != reqOwner.UserID {
		return ErrNotFound
	}
	switch {
	case opOwner.AccountID == "" && reqOwner.AccountID == "":
		return nil
	case opOwner.AccountID != "" && reqOwner.AccountID == "":
		return ErrAccountRequired
	case opOwner.AccountID != reqOwner.AccountID:
		return ErrNotFound
	default:
		return nil
	}
}

func cloneOutcome(o *StoredOutcome) *StoredOutcome {
	if o == nil {
		return nil
	}
	cp := *o
	cp.Body = slices.Clone(o.Body)
	if o.Headers != nil {
		cp.Headers = make(http.Header, len(o.Headers))
		maps.Copy(cp.Headers, o.Headers)
		for k, v := range cp.Headers {
			cp.Headers[k] = slices.Clone(v)
		}
	}
	return &cp
}

func cloneOperation(o Operation) Operation {
	o.Terms = slices.Clone(o.Terms)
	return o
}

func cloneWebsiteOp(w *WebsiteOperation) *WebsiteOperation {
	if w == nil {
		return nil
	}
	cp := *w
	cp.Operation = cloneOperation(w.Operation)
	if w.Approval != nil {
		ap := *w.Approval
		if ap.ApprovedAt != nil {
			ap.ApprovedAt = new(*ap.ApprovedAt)
		}
		cp.Approval = &ap
	}
	cp.Outcome = cloneOutcome(w.Outcome)
	return &cp
}

// --- High-level Guard for API & MCP endpoints ---

// Proposal describes the semantic action that an incoming API or MCP request wants to perform.
type Proposal struct {
	// OperationID optionally pins the operation_id (for example, keeping an existing ID
	// when terms changed). If empty, Guard generates a fresh ID (or preserves approval.OperationID
	// when a request carried an approval whose revision failed Check 3).
	OperationID string

	// IDPrefix is used when generating a new OperationID (defaults to "op_").
	IDPrefix string

	// Summary is an optional plain-language/basic-Markdown description of Terms (§3).
	Summary string

	// Terms is a JSON object describing everything that affects the action (§3).
	Terms json.RawMessage

	// TTL sets how long a newly issued revision remains valid (defaults to 15 minutes).
	TTL time.Duration
}

// GuardInput carries the verified request context for Guard.Execute.
type GuardInput struct {
	Session  *session.Result
	Owner    Owner
	Channel  Channel
	Approval *Approval // nil when request carries no approval
	Proposal Proposal

	// Decline optionally refuses an approval AFTER checks 1–3 pass (Operations §6).
	// Return a non-nil *Declined to refuse without performing the action or recording execution.
	Decline func(ctx context.Context, approval Approval) *Declined
}

// DecisionKind classifies the outcome of Guard.Execute.
type DecisionKind int

const (
	// DecisionPerformed means the action was performed (either now or on an earlier
	// identical retry) and Outcome contains the response.
	DecisionPerformed DecisionKind = iota
	// DecisionApprovalRequired means nothing was performed and Operation must be returned
	// to the Personal Agent (HTTP 403 approval_required or MCP error result).
	DecisionApprovalRequired
	// DecisionApprovalDeclined means the approval passed checks 1–3 and was declined;
	// nothing was performed and no new operation was issued.
	DecisionApprovalDeclined
	// DecisionPerforming means the operation is currently in flight or its outcome is
	// unknown; respond with HTTP 503 + Retry-After (Operations §7).
	DecisionPerforming
	// DecisionExtensionRequired means the request did not declare "operations";v="3"
	// in Poppy-Extensions (Operations §2).
	DecisionExtensionRequired
)

// Decision is returned by Guard.Execute.
type Decision struct {
	Kind       DecisionKind
	Operation  *Operation
	Declined   *Declined
	Outcome    *StoredOutcome
	RetryAfter time.Duration
	Replayed   bool
}

// Guard enforces the full Operations v3 lifecycle (extension negotiation, revision
// signing & verification, ownership, decline handling, and at-most-once execution)
// for REST APIs and MCP servers. Use by pointer only.
type Guard struct {
	// Signer issues and verifies stateless HMAC revisions. Defaults to an in-process
	// random key; inject NewRevisionSigner(sharedKey) for multi-replica deployments.
	Signer *RevisionSigner

	// Store tracks performing and performed operations until expires_at.
	// Defaults to NewMemoryStore().
	Store Store

	// DefaultTTL is used when Proposal.TTL <= 0. Defaults to 15 minutes.
	DefaultTTL time.Duration

	// RetryAfter sets the Retry-After duration returned on DecisionPerforming.
	// Defaults to DefaultRetryAfter (2 seconds).
	RetryAfter time.Duration

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	initOnce sync.Once
}

func (g *Guard) init() {
	g.initOnce.Do(func() {
		if g.Store == nil {
			g.Store = NewMemoryStore()
		}
		if g.Signer == nil {
			s, err := NewRevisionSigner(nil)
			if err != nil {
				panic(err)
			}
			g.Signer = s
		}
	})
}

func (g *Guard) nowTime() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Guard) defaultTTL() time.Duration {
	if g.DefaultTTL > 0 {
		return g.DefaultTTL
	}
	return 15 * time.Minute
}

func (g *Guard) retryAfter() time.Duration {
	if g.RetryAfter > 0 {
		return g.RetryAfter
	}
	return DefaultRetryAfter
}

// Execute runs the Operations v3 protocol state machine for one API or MCP request:
//  1. Verifies the request declared "operations";v="3" (Operations §2).
//  2. If no approval was sent, returns DecisionApprovalRequired without performing.
//  3. Enforces checks 1–3 (§6): ownership, at-most-once (returning cached Outcome or
//     DecisionPerforming), and exact canonical-terms + unexpired revision match.
//     If check 3 fails, returns a fresh Operation that NEVER reuses approval.Revision.
//  4. Runs optional Decline hook (without performing or recording).
//  5. Runs perform at most once and caches its StoredOutcome until expires_at.
//     If perform returns an error wrapping ErrUnknownOutcome, the operation remains in
//     StatePerforming so retries receive DecisionPerforming (503 Retry-After).
func (g *Guard) Execute(ctx context.Context, in GuardInput, perform func(ctx context.Context, approval Approval) (StoredOutcome, error)) (Decision, error) {
	if g == nil {
		return Decision{}, errors.New("operations guard is nil")
	}
	g.init()

	if in.Session != nil && !DeclaredInSession(in.Session) {
		return Decision{Kind: DecisionExtensionRequired}, nil
	}
	if in.Channel == "" {
		in.Channel = ChannelAPI
	}
	if in.Channel == ChannelWebsite {
		return Decision{}, errors.New("website operations must be approved at EndpointHandler, not Guard.Execute")
	}

	canonTerms, err := CanonicalTerms(in.Proposal.Terms)
	if err != nil {
		return Decision{}, fmt.Errorf("invalid proposal terms: %w", err)
	}

	now := g.nowTime().UTC()
	ttl := in.Proposal.TTL
	if ttl <= 0 {
		ttl = g.defaultTTL()
	}

	issueNew := func(preferredOpID, avoidRev string) (Decision, error) {
		opID := preferredOpID
		if !ValidID(opID) {
			prefix := in.Proposal.IDPrefix
			if prefix == "" {
				prefix = "op_"
			}
			opID = NewID(prefix)
		}
		exp := now.Add(ttl).UTC().Truncate(time.Second)
		rev, err := g.Signer.Sign(in.Owner, in.Channel, opID, canonTerms, exp)
		if err != nil {
			return Decision{}, err
		}
		// §6 MUST: never answer an approval with the revision it names.
		if avoidRev != "" && rev == avoidRev {
			exp = exp.Add(time.Second)
			rev, err = g.Signer.Sign(in.Owner, in.Channel, opID, canonTerms, exp)
			if err != nil {
				return Decision{}, err
			}
		}
		op := Operation{
			OperationID: opID,
			Revision:    rev,
			Summary:     in.Proposal.Summary,
			Terms:       json.RawMessage(canonTerms),
			ExpiresAt:   exp.Format(time.RFC3339),
		}
		return Decision{
			Kind:      DecisionApprovalRequired,
			Operation: &op,
		}, nil
	}

	if in.Approval == nil {
		return issueNew(in.Proposal.OperationID, "")
	}
	ap := *in.Approval
	ap.normalizeReceived()
	if err := ap.Validate(); err != nil {
		return issueNew(in.Proposal.OperationID, ap.Revision)
	}

	// Verify revision first to know its expiry, while ALSO checking Store so a retry
	// of an already-performed operation returns the cached response even if live terms
	// changed as a side effect of performing it (§6 check 2 before check 3, §7).
	exp, revValid := g.Signer.Verify(in.Owner, in.Channel, ap.OperationID, canonTerms, ap.Revision, now)

	if !revValid {
		// Check whether this exact (owner, channel, operation_id, revision) was already
		// performed or is currently performing before treating as a check 3 mismatch.
		state, outcome, recordedRev, err := g.peekOrTryReuse(ctx, in.Owner, in.Channel, ap)
		if err != nil {
			return Decision{}, err
		}
		if state == StatePerforming && recordedRev == ap.Revision {
			return Decision{Kind: DecisionPerforming, RetryAfter: g.retryAfter()}, nil
		}
		if state == StatePerformed && recordedRev == ap.Revision && outcome != nil {
			return Decision{Kind: DecisionPerformed, Outcome: outcome, Replayed: true}, nil
		}
		// Check 3 failed: keep operation_id if proposal didn't override, return a new revision.
		keepID := in.Proposal.OperationID
		if keepID == "" {
			keepID = ap.OperationID
		}
		return issueNew(keepID, ap.Revision)
	}

	// Acquire exclusive execution right (Check 2: at-most-once).
	state, outcome, recordedRev, err := g.Store.BeginExecution(ctx, in.Owner, in.Channel, ap, exp)
	if err != nil {
		return Decision{}, fmt.Errorf("begin operation execution: %w", err)
	}
	switch state {
	case StatePerforming:
		return Decision{Kind: DecisionPerforming, RetryAfter: g.retryAfter()}, nil
	case StatePerformed:
		if recordedRev != "" && outcome != nil {
			return Decision{Kind: DecisionPerformed, Outcome: outcome, Replayed: true}, nil
		}
		return Decision{Kind: DecisionPerforming, RetryAfter: g.retryAfter()}, nil
	case StateAcquired:
		// Acquired exclusive lock to perform once.
	}

	// Optional decline check (§6 Declining an approval): runs AFTER checks 1–3 pass,
	// performs nothing, and MUST NOT record the declined approval as performed.
	if in.Decline != nil {
		if dec := in.Decline(ctx, ap); dec != nil {
			_ = g.Store.AbortExecution(ctx, in.Owner, in.Channel, ap.OperationID)
			out := *dec
			out.Error = poppy.CodeApprovalDeclined
			out.OperationID = ap.OperationID
			out.Revision = ap.Revision
			return Decision{
				Kind:     DecisionApprovalDeclined,
				Declined: &out,
			}, nil
		}
	}

	if perform == nil {
		_ = g.Store.AbortExecution(ctx, in.Owner, in.Channel, ap.OperationID)
		return Decision{}, errors.New("perform callback is nil")
	}

	res, err := perform(ctx, ap)
	if err != nil {
		if errors.Is(err, ErrUnknownOutcome) {
			// §7: outcome is unknown — keep StatePerforming so retries get 503 Retry-After.
			return Decision{Kind: DecisionPerforming, RetryAfter: g.retryAfter()}, nil
		}
		// Definitive pre-effect failure: caller returned a regular error, keep StatePerforming
		// only if caller signalled ErrUnknownOutcome; otherwise release lock so caller can handle.
		_ = g.Store.AbortExecution(ctx, in.Owner, in.Channel, ap.OperationID)
		return Decision{}, err
	}

	if err := g.Store.CompleteExecution(ctx, in.Owner, in.Channel, ap.OperationID, res, exp); err != nil {
		return Decision{}, fmt.Errorf("complete operation execution: %w", err)
	}
	return Decision{
		Kind:    DecisionPerformed,
		Outcome: cloneOutcome(&res),
	}, nil
}

// peekOrTryReuse checks if an operation is already performing or performed without
// creating a new execution entry (for retries whose live terms changed after execution).
func (g *Guard) peekOrTryReuse(ctx context.Context, owner Owner, channel Channel, ap Approval) (ExecutionState, *StoredOutcome, string, error) {
	if ms, ok := g.Store.(*MemoryStore); ok {
		now := ms.nowTime()
		ms.mu.Lock()
		defer ms.mu.Unlock()
		rec, exists := ms.executions[execKey(owner, channel, ap.OperationID)]
		if !exists {
			return StateAcquired, nil, "", nil
		}
		if rec.state == StatePerforming {
			return StatePerforming, nil, rec.approval.Revision, nil
		}
		if now.Before(rec.retainUntil) {
			return StatePerformed, cloneOutcome(rec.outcome), rec.approval.Revision, nil
		}
		return StateAcquired, nil, "", nil
	}
	// For external Stores, BeginExecution + immediate AbortExecution on StateAcquired
	// safely inspects existing performing/performed state without keeping a lock.
	state, outcome, recordedRev, err := g.Store.BeginExecution(ctx, owner, channel, ap, g.nowTime().Add(time.Second))
	if err != nil {
		return StateAcquired, nil, "", err
	}
	if state == StateAcquired {
		_ = g.Store.AbortExecution(ctx, owner, channel, ap.OperationID)
	}
	return state, outcome, recordedRev, nil
}

// --- Website Operations Endpoint Handler (Operations §4 & §6 Websites) ---

// EndpointHandler serves POST {extensions.operations[0].endpoint} for website
// operations (Operations §4 & §6 Websites):
//   - POST with {"ref": "..."} and no Poppy-Approval: returns HTTP 403 approval_required
//     with the operation, or HTTP 200 {"operation_id", "status"} if already approved/performing/performed.
//   - POST with {"ref": "..."} and Poppy-Approval header: validates ownership, state,
//     and revision, runs optional Decline hook, records approval, and responds HTTP 204.
type EndpointHandler struct {
	// Verifier verifies the Poppy-Session header before reading the request body (§5.3).
	Verifier *session.Verifier

	// Store holds registered website operations and recorded approvals.
	Store Store

	// ResolveAccount optionally resolves an access token into an AccountID.
	// Return an error to reject invalid tokens with HTTP 401 WWW-Authenticate.
	ResolveAccount func(ctx context.Context, sess *session.Result) (accountID string, err error)

	// AccountChallenges configures the WWW-Authenticate challenges returned when a
	// signed-out Session requests an account-owned website operation (Operations §3–§4).
	AccountChallenges []poppy.Challenge

	// Decline optionally refuses an approval that passed checks 1–3 (§6 Declining an approval).
	// Declined approvals are NEVER recorded.
	Decline func(ctx context.Context, sess *session.Result, op WebsiteOperation, approval Approval) *Declined

	// MaxBodyBytes bounds the JSON request body (defaults to DefaultMaxBodyBytes).
	MaxBodyBytes int64

	// RetryAfter sets the Retry-After duration on HTTP 503 responses (defaults to DefaultRetryAfter).
	RetryAfter time.Duration

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	storeOnce sync.Once
}

func (h *EndpointHandler) store() Store {
	h.storeOnce.Do(func() {
		if h.Store == nil {
			h.Store = NewMemoryStore()
		}
	})
	return h.Store
}

func (h *EndpointHandler) nowTime() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *EndpointHandler) maxBodyBytes() int64 {
	if h.MaxBodyBytes > 0 {
		return h.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

func (h *EndpointHandler) retryAfter() time.Duration {
	if h.RetryAfter > 0 {
		return h.RetryAfter
	}
	return DefaultRetryAfter
}

// ServeHTTP handles POST {extensions.operations[0].endpoint}.
func (h *EndpointHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Verify Session header BEFORE reading the request body (§5.3).
	sess, err := h.Verifier.VerifyRequest(r)
	if err != nil {
		if pe, ok := errors.AsType[*poppy.Error](err); ok {
			pe.WriteJSON(w)
		} else {
			poppy.InvalidSession("session verification failed", err).WriteJSON(w)
		}
		return
	}

	// Operations §2: extension is used only when the request declares "operations";v="3".
	if !DeclaredInSession(sess) {
		ExtensionRequiredError(`Poppy-Extensions must declare "operations";v="3"`).WriteJSON(w)
		return
	}

	owner := Owner{
		ClientID: sess.ClientID,
		UserID:   sess.UserID,
	}
	if sess.AccessToken != "" && h.ResolveAccount != nil {
		acctID, err := h.ResolveAccount(r.Context(), sess)
		if err != nil {
			h.writeUnauthorized(w, poppy.CodeInvalidToken)
			return
		}
		owner.AccountID = acctID
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyBytes()+1))
	if err != nil || int64(len(body)) > h.maxBodyBytes() {
		poppy.InvalidRequest("request body too large or unreadable").WriteJSON(w)
		return
	}
	var payload struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || !ValidRef(payload.Ref) {
		poppy.InvalidRequest("valid ref is required").WriteJSON(w)
		return
	}

	op, err := h.store().LookupWebsiteOperation(r.Context(), owner, payload.Ref)
	if err != nil {
		if errors.Is(err, ErrAccountRequired) {
			h.writeUnauthorized(w, "")
			return
		}
		poppy.InvalidRequest("unknown, expired, or inaccessible operation reference").WriteJSON(w)
		return
	}

	rawApproval := strings.TrimSpace(r.Header.Get(poppy.HeaderApproval))
	if rawApproval == "" {
		// No approval header: either report recorded status (200) or return operation (403).
		if op.Status == StatusApproved || op.Status == StatusPerforming || op.Status == StatusPerformed {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(WebsiteStatusResponse{
				OperationID: op.Operation.OperationID,
				Status:      op.Status,
			})
			return
		}
		WriteApprovalRequired(w, op.Operation)
		return
	}

	// Approval header present: parse and run §6 checks 1–3.
	ap, err := ParseApprovalHeader(rawApproval)
	if err != nil {
		poppy.InvalidRequest(err.Error()).WriteJSON(w)
		return
	}

	// Check 2: already approved (idempotent retry), performing, or performed.
	if op.Status == StatusPerforming {
		WritePerforming(w, h.retryAfter())
		return
	}
	if op.Status == StatusPerformed {
		// Retry of recording approval after the browser already performed it -> 204 (§7).
		if op.Approval != nil && op.Approval.OperationID == ap.OperationID && op.Approval.Revision == ap.Revision {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		poppy.InvalidRequest("operation was already performed with a different revision").WriteJSON(w)
		return
	}
	if op.Status == StatusApproved && op.Approval != nil &&
		op.Approval.OperationID == ap.OperationID && op.Approval.Revision == ap.Revision {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Check 3: operation_id & revision match this reference and not expired.
	now := h.nowTime().UTC()
	if !now.Before(op.ExpiresAt) {
		poppy.InvalidRequest("operation has expired").WriteJSON(w)
		return
	}
	if ap.OperationID != op.Operation.OperationID || ap.Revision != op.Operation.Revision {
		// §6 MUST: never answer an approval with the revision it names.
		if ap.Revision == op.Operation.Revision {
			poppy.InvalidRequest("approval operation_id does not match reference").WriteJSON(w)
			return
		}
		WriteApprovalRequired(w, op.Operation)
		return
	}

	// Optional decline check (§6): decline before recording; never record a declined approval.
	if h.Decline != nil {
		if dec := h.Decline(r.Context(), sess, *op, *ap); dec != nil {
			out := *dec
			out.Error = poppy.CodeApprovalDeclined
			out.OperationID = ap.OperationID
			out.Revision = ap.Revision
			WriteApprovalDeclined(w, out)
			return
		}
	}

	state, err := h.store().RecordWebsiteApproval(r.Context(), owner, payload.Ref, *ap)
	if err != nil {
		if errors.Is(err, ErrAccountRequired) {
			h.writeUnauthorized(w, "")
			return
		}
		poppy.InvalidRequest("unable to record approval for reference").WriteJSON(w)
		return
	}
	if state == StatePerforming {
		WritePerforming(w, h.retryAfter())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *EndpointHandler) writeUnauthorized(w http.ResponseWriter, errCode string) {
	challenges := make([]poppy.Challenge, 0, max(len(h.AccountChallenges), 1))
	for _, c := range h.AccountChallenges {
		c.Error = errCode
		c.ErrorDescription = ""
		challenges = append(challenges, c)
	}
	if len(challenges) == 0 {
		challenges = append(challenges, poppy.Challenge{
			Scheme: "Bearer",
			Error:  errCode,
		})
	}
	poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, challenges...)
}
