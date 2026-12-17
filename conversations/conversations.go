// Package conversations implements Poppy 1.0 §8 Conversations: starting and
// continuing conversations, Direct Conversations (§8.10), per-user request ID
// idempotency & conflict detection (§8.3), ordered event logs with cursors and
// wait long-polling (§8.5), Server-Sent Events streaming with Last-Event-ID
// (§8.6), human handoff lifecycle (§8.9), and closing (§8.12).
package conversations

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/session"
)

// Conversation event types defined by Poppy 1.0 §8.5, §8.7, §8.10, §8.11.
const (
	EventTypeMessage       = "message"
	EventTypeState         = "state"
	EventTypeAuthorization = "authorization"
	EventTypeUserRequested = "user_requested"
	EventTypeDirectOpened  = "direct_opened"
	EventTypeDirectClosed  = "direct_closed"
)

// Message roles and author types defined by Poppy 1.0 §8.4.
const (
	RoleUser    = "user"
	RoleCompany = "company"

	AuthorTypeAgent = "agent"
	AuthorTypeHuman = "human"
)

// Conversation state values defined by Poppy 1.0 §8.7 & §8.9.
const (
	HandoffNone    = "none"
	HandoffPending = "pending"

	ResponderAgent = "agent"
	ResponderHuman = "human"
)

// Default limits for conversation requests and reads.
const (
	DefaultMaxBodyBytes         = 64 * 1024
	DefaultPageLimit            = 100
	MaxPageLimit                = 500
	DefaultMaxWait              = 30 * time.Second
	DefaultSSEHeartbeatInterval = 15 * time.Second
	// DefaultRetention is the default retention window for MemoryStore conversations
	// and their idempotency records (30 days, matching Poppy Guides).
	DefaultRetention = 30 * 24 * time.Hour
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
var wholeSecondsRE = regexp.MustCompile(`^[0-9]+$`)

// ValidID reports whether s matches Poppy §8.2's ID format (1..256 URL-safe base64 chars).
func ValidID(s string) bool {
	return idRE.MatchString(s)
}

// Owner identifies who owns a conversation (§8.2).
type Owner struct {
	ClientID  string
	UserID    string
	AccountID string
}

// Author identifies who authored a message (§8.4).
type Author struct {
	Type  string `json:"type"`
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Image string `json:"image,omitempty"`
}

// Message represents a Poppy 1.0 conversation message (message.schema.json, §8.4).
// Data, Context, and Extensions use json.RawMessage so arbitrary JSON objects
// (including null values and empty objects) are preserved verbatim.
type Message struct {
	ID          string          `json:"id,omitempty"`
	Role        string          `json:"role,omitempty"`
	AsOfRequest string          `json:"as_of_request,omitempty"`
	AsOfCursor  string          `json:"as_of_cursor,omitempty"`
	Author      Author          `json:"author"`
	Text        *string         `json:"text,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
	Context     json.RawMessage `json:"context,omitempty"`
	Extensions  json.RawMessage `json:"extensions,omitempty"`
}

// ValidateIncoming validates a Personal Agent message per message.schema.json (§8.4).
func (m *Message) ValidateIncoming() error {
	if m == nil {
		return errors.New("message is required")
	}
	if m.Author.Type != AuthorTypeAgent && m.Author.Type != AuthorTypeHuman {
		return fmt.Errorf("author.type must be agent or human, got %q", m.Author.Type)
	}
	if m.Author.Image != "" && !strings.HasPrefix(m.Author.Image, "https://") {
		return errors.New("author.image must be an https URL")
	}
	if m.Author.Type == AuthorTypeHuman && (m.AsOfCursor != "" || m.AsOfRequest != "") {
		return errors.New("human-authored message must not include as_of_cursor or as_of_request")
	}
	if m.AsOfRequest != "" {
		return errors.New("user message must not include as_of_request")
	}
	if len(m.Data) > 0 && !isJSONObject(m.Data) {
		return errors.New("message.data must be a JSON object")
	}
	if len(m.Context) > 0 && !isJSONObject(m.Context) {
		return errors.New("message.context must be a JSON object")
	}
	if len(m.Extensions) > 0 && !isJSONObject(m.Extensions) {
		return errors.New("message.extensions must be a JSON object")
	}
	if m.Text == nil && len(m.Data) == 0 && len(m.Context) == 0 && len(m.Extensions) == 0 {
		return errors.New("message must include at least one of text, data, context, or extensions")
	}
	return nil
}

// Event represents a single recorded event in a conversation (event.schema.json, §8.5).
type Event struct {
	ID             string   `json:"id"`
	Type           string   `json:"type"`
	CreatedAt      string   `json:"created_at"`
	Message        *Message `json:"message,omitempty"`
	Handoff        string   `json:"handoff,omitempty"`
	Responder      string   `json:"responder,omitempty"`
	Closed         *bool    `json:"closed,omitempty"`
	Error          string   `json:"error,omitempty"`
	Scope          string   `json:"scope,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	ConversationID string   `json:"conversation_id,omitempty"`
}

// State captures the live status fields returned in EventsResponse (§8.7).
type State struct {
	Working   bool   `json:"working"`
	Handoff   string `json:"handoff"`
	Responder string `json:"responder"`
	Closed    bool   `json:"closed"`
}

// ConversationResponse is returned by POST endpoints without wait (conversation-response.schema.json).
type ConversationResponse struct {
	ConversationID string `json:"conversation_id"`
}

// EventsResponse is returned by GET {endpoint}/{id}/events (events-response.schema.json).
type EventsResponse struct {
	ConversationID string  `json:"conversation_id"`
	Events         []Event `json:"events"`
	Cursor         *string `json:"cursor"`
	HasMore        bool    `json:"has_more"`
	Working        bool    `json:"working"`
	Handoff        string  `json:"handoff"`
	Responder      string  `json:"responder"`
	Closed         bool    `json:"closed"`
}

// StartRequest is the JSON body of POST {endpoint} (conversation-request.schema.json).
type StartRequest struct {
	ID                   string   `json:"id"`
	Message              *Message `json:"message,omitempty"`
	ParentConversationID string   `json:"parent_conversation_id,omitempty"`
	UserRequestedEventID string   `json:"user_requested_event_id,omitempty"`
}

// MessageRequest is the JSON body of POST {endpoint}/{id}/messages (conversation-message-request.schema.json).
type MessageRequest struct {
	ID      string   `json:"id"`
	Message *Message `json:"message"`
}

// ActionRequest is the JSON body of POST /handoff, /handoff/cancel, and /close.
type ActionRequest struct {
	ID string `json:"id"`
}

// CachedResponse stores an accepted POST's response for per-user request ID idempotency (§8.3).
type CachedResponse struct {
	ActionKey     string
	CanonicalBody string
	StatusCode    int
	Body          []byte
}

// ErrAccountRequired is returned by Store methods when the conversation already uses
// the User's account and the request has no access token for it (§8.2, §8.11).
// Handler answers it with an HTTP 401 challenge (see Handler.AccountChallenges);
// the conversation stays open.
var ErrAccountRequired = errors.New("conversation uses the User's account; request has no access token for it")

// Store persists conversations, events, per-user request IDs, and live event notifications.
// Implement this interface with Postgres + Redis Pub/Sub for multi-replica deployments.
//
// Every method that takes an Owner MUST apply the §8.2 ownership rules to the
// conversation it targets (the path's conversation, or the parent of a Direct
// Conversation) before anything else:
//   - a different ClientID or UserID: *poppy.Error conversation_not_found;
//   - the conversation uses an account and Owner.AccountID is empty: ErrAccountRequired;
//   - the conversation uses an account and Owner.AccountID differs: conversation_not_found;
//   - the conversation uses no account yet and Owner.AccountID is set: the request
//     continues, and once it is accepted the conversation uses that account. A request
//     the Store rejects (conversation_closed, invalid_cursor, direct_conversation_open,
//     request_id_conflict) does not bind the conversation.
//
// Only after the ownership check do the methods that take a request ID look it up
// (§8.3, §8.10): a retry gets the same ownership answer a new request would, so a
// signed-out retry or one signed in to another account never receives a stored
// response. When (clientID, userID, reqID) was already accepted, the method returns
// the stored response if actionKey and canonicalBody match, and otherwise
// *poppy.Error request_id_conflict. A stored response is returned even if the
// conversation has closed since.
//
// canonicalBody is the request body with members sorted by name, no insignificant
// whitespace and numbers exactly as written; compare it byte for byte. Its format may
// change between versions of this package: before v0.3.0, numbers were decoded as
// float64, so 1.0 was stored as 1, 1e2 as 100, and integers above 2^53 were rounded.
// So, in a Store shared by servers running different versions (e.g. during a rolling
// upgrade), a retry handled by another version than the original request can get
// request_id_conflict.
type Store interface {
	// LookupRequestID checks whether (clientID, userID, reqID) was already accepted.
	// Handler does not use it to decide whether to run OnMessage (see the created
	// result of Start and AppendUserMessage), since a separate lookup races with
	// concurrent retries of the same request.
	LookupRequestID(ctx context.Context, clientID, userID, reqID string) (*CachedResponse, bool, error)

	// Start creates a new conversation (or Direct Conversation if parentID != ""), records the
	// optional opening message event, and saves the idempotency record atomically.
	//
	// created reports whether this call accepted the request ID for the first time. When
	// (clientID, userID, req.ID) was already accepted with the same actionKey and
	// canonicalBody, Start returns the stored response with created == false and must not
	// create anything. The check and the record MUST be one atomic step (e.g. a single
	// transaction or INSERT ... ON CONFLICT), because Handler runs OnMessage only when
	// created is true: two concurrent retries must not both see created == true.
	Start(ctx context.Context, owner Owner, req StartRequest, actionKey, canonicalBody string) (convID string, cached CachedResponse, created bool, err error)

	// AppendUserMessage records a follow-up user message event and saves the idempotency record.
	// created has the same meaning and atomicity requirement as in Start; on an idempotent
	// replay the returned Event is the zero value.
	AppendUserMessage(ctx context.Context, owner Owner, convID string, req MessageRequest, actionKey, canonicalBody string) (ev Event, cached CachedResponse, created bool, err error)

	// AppendCompanyMessage appends a company agent or human message event and wakes waiters.
	AppendCompanyMessage(ctx context.Context, convID string, msg Message) (Event, error)

	// SetWorking updates the conversation's working flag and wakes waiters.
	SetWorking(ctx context.Context, convID string, working bool) error

	// RequestHandoff transitions handoff to pending (if none), emits a state event, and records idempotency.
	RequestHandoff(ctx context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error)

	// CancelHandoff transitions handoff to none (if pending), emits a state event if changed, and records idempotency.
	CancelHandoff(ctx context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error)

	// Close transitions closed to true (idempotent if already closed), emits a state event if changed, and records idempotency.
	Close(ctx context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error)

	// ReadEvents reads up to limit events strictly after cursor (or all from start if cursor == "").
	// Returns *poppy.Error with conversation_not_found or invalid_cursor on failure.
	ReadEvents(ctx context.Context, owner Owner, convID, cursor string, limit int) (*EventsResponse, error)

	// Subscribe registers a notification channel signalled whenever events, state, or account
	// binding change on convID (signalling on account binding lets open signed-out long polls
	// and SSE streams re-check ownership promptly).
	// The returned unsubscribe function MUST be called to avoid leaks.
	Subscribe(convID string) (ch <-chan struct{}, unsubscribe func())
}

type memConversation struct {
	id         string
	owner      Owner
	parentID   string
	openDirect string
	state      State
	events     []Event
	eventIndex map[string]int
	updatedAt  time.Time
}

// MemoryStore is a concurrency-safe in-memory Store with real-time notifications for wait & SSE
// and TTL-based retention pruning.
type MemoryStore struct {
	// Retention controls how long inactive conversations (with no active subscribers)
	// and their request-ID records are kept before pruning. Zero defaults to
	// DefaultRetention (30 days); a negative value disables pruning.
	Retention time.Duration

	Now func() time.Time

	mu        sync.Mutex
	convs     map[string]*memConversation
	requests  map[string]memRequest // key: clientID + \x00 + userID + \x00 + reqID
	subs      map[string]map[chan struct{}]struct{}
	lastPrune time.Time
}

// memRequest is an accepted request ID: its stored response and the conversation
// that response is about.
type memRequest struct {
	resp   CachedResponse
	convID string
}

// NewMemoryStore creates an in-memory Conversations Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Retention: DefaultRetention,
		Now:       time.Now,
		convs:     make(map[string]*memConversation),
		requests:  make(map[string]memRequest),
		subs:      make(map[string]map[chan struct{}]struct{}),
	}
}

func (m *MemoryStore) nowTime() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *MemoryStore) retention() time.Duration {
	if m.Retention == 0 {
		return DefaultRetention
	}
	return m.Retention
}

func (m *MemoryStore) pruneLocked(now time.Time) int {
	ret := m.retention()
	if ret <= 0 {
		m.lastPrune = now
		return 0
	}
	removed := 0
	for id, c := range m.convs {
		if len(m.subs[id]) > 0 {
			continue
		}
		if now.Sub(c.updatedAt) >= ret {
			if c.parentID != "" {
				if parent, ok := m.convs[c.parentID]; ok && parent.openDirect == id {
					parent.openDirect = ""
				}
			}
			delete(m.convs, id)
			removed++
		}
	}
	for rk, rec := range m.requests {
		if _, exists := m.convs[rec.convID]; !exists {
			delete(m.requests, rk)
			removed++
		}
	}
	m.lastPrune = now
	return removed
}

func (m *MemoryStore) maybePruneLocked(now time.Time) {
	if len(m.convs) > 4096 || len(m.requests) > 16384 || (!m.lastPrune.IsZero() && now.Sub(m.lastPrune) >= time.Minute) {
		m.pruneLocked(now)
	} else if m.lastPrune.IsZero() {
		m.lastPrune = now
	}
}

// Prune removes conversations inactive for at least Retention (with no active subscribers)
// together with their associated request-ID records, returning the total entries removed.
func (m *MemoryStore) Prune() int {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneLocked(now)
}

func reqMapKey(clientID, userID, reqID string) string {
	return clientID + "\x00" + userID + "\x00" + reqID
}

func (m *MemoryStore) notifyLocked(convID string) {
	for ch := range m.subs[convID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (m *MemoryStore) appendEventLocked(c *memConversation, ev Event) Event {
	now := m.nowTime()
	if ev.ID == "" {
		ev.ID = "evt_" + mustRandomID(12)
	}
	if ev.CreatedAt == "" {
		ev.CreatedAt = now.UTC().Format(time.RFC3339Nano)
	}
	c.eventIndex[ev.ID] = len(c.events)
	c.events = append(c.events, ev)
	c.updatedAt = now
	m.notifyLocked(c.id)
	return ev
}

// ownerErr applies the §8.2 ownership table without changing c. It returns nil when
// owner may act on c; bindAccountLocked records the account once the request is accepted.
func ownerErr(c *memConversation, owner Owner) error {
	if c == nil || c.owner.ClientID != owner.ClientID || c.owner.UserID != owner.UserID {
		return poppy.ConversationNotFound("conversation not found")
	}
	switch {
	case c.owner.AccountID == "":
		return nil
	case owner.AccountID == "":
		return ErrAccountRequired
	case owner.AccountID != c.owner.AccountID:
		return poppy.ConversationNotFound("conversation not found")
	}
	return nil
}

// bindAccountLocked makes c use owner's account if c uses none yet (§8.2) and
// wakes subscribers so open signed-out long polls and SSE streams re-check
// ownership promptly even when no event was appended (e.g. a signed-in read or
// replay). Call it only after ownerErr passed and the request was accepted.
func (m *MemoryStore) bindAccountLocked(c *memConversation, owner Owner) {
	if c != nil && c.owner.AccountID == "" && owner.AccountID != "" {
		c.owner.AccountID = owner.AccountID
		c.updatedAt = m.nowTime()
		m.notifyLocked(c.id)
	}
}

// replayLocked looks up an accepted request ID (§8.3). It returns the stored request
// when actionKey and canonicalBody match, request_id_conflict when they differ, and
// (nil, nil) for a new request ID. Callers run the ownership check first.
func (m *MemoryStore) replayLocked(owner Owner, reqID, actionKey, canonicalBody string) (*memRequest, error) {
	existing, ok := m.requests[reqMapKey(owner.ClientID, owner.UserID, reqID)]
	if !ok {
		return nil, nil
	}
	if existing.resp.ActionKey == actionKey && existing.resp.CanonicalBody == canonicalBody {
		return &existing, nil
	}
	return nil, poppy.RequestIDConflict("request id already used with a different URL or body")
}

// acceptLocked stores the response of a newly accepted request ID.
func (m *MemoryStore) acceptLocked(owner Owner, reqID, convID string, status int, actionKey, canonicalBody string) CachedResponse {
	body, _ := json.Marshal(ConversationResponse{ConversationID: convID})
	cached := CachedResponse{
		ActionKey:     actionKey,
		CanonicalBody: canonicalBody,
		StatusCode:    status,
		Body:          body,
	}
	m.requests[reqMapKey(owner.ClientID, owner.UserID, reqID)] = memRequest{
		resp:   cached,
		convID: convID,
	}
	return cached
}

// LookupRequestID implements Store.LookupRequestID in memory.
func (m *MemoryStore) LookupRequestID(_ context.Context, clientID, userID, reqID string) (*CachedResponse, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.requests[reqMapKey(clientID, userID, reqID)]
	if !ok {
		return nil, false, nil
	}
	return &rec.resp, true, nil
}

// Start implements Store.Start in memory.
func (m *MemoryStore) Start(_ context.Context, owner Owner, req StartRequest, actionKey, canonicalBody string) (string, CachedResponse, bool, error) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maybePruneLocked(now)

	var parent *memConversation
	if req.ParentConversationID != "" {
		parent = m.convs[req.ParentConversationID]
		if err := ownerErr(parent, owner); err != nil {
			if errors.Is(err, ErrAccountRequired) {
				return "", CachedResponse{}, false, err
			}
			return "", CachedResponse{}, false, poppy.ConversationNotFound("parent conversation not found")
		}
	}

	rec, err := m.replayLocked(owner, req.ID, actionKey, canonicalBody)
	if err != nil {
		return "", CachedResponse{}, false, err
	}
	if rec != nil {
		// The stored response names the conversation this request created, so the
		// retry must also pass the ownership check on that conversation (§8.10).
		c := m.convs[rec.convID]
		if err := ownerErr(c, owner); err != nil {
			return "", CachedResponse{}, false, err
		}
		m.bindAccountLocked(parent, owner)
		m.bindAccountLocked(c, owner)
		return rec.convID, rec.resp, false, nil
	}

	if parent != nil {
		if parent.state.Closed {
			return "", CachedResponse{}, false, poppy.ConversationClosed("parent conversation is closed")
		}
		if parent.openDirect != "" {
			return "", CachedResponse{}, false, poppy.DirectConversationOpen(parent.openDirect, "a direct conversation is already open on this parent")
		}
	}

	convID := "cnv_" + mustRandomID(12)
	c := &memConversation{
		id:       convID,
		owner:    owner,
		parentID: req.ParentConversationID,
		state: State{
			Working:   false,
			Handoff:   HandoffNone,
			Responder: ResponderAgent,
			Closed:    false,
		},
		eventIndex: make(map[string]int),
		updatedAt:  now,
	}
	m.convs[convID] = c

	if req.Message != nil {
		recorded := *req.Message
		recorded.ID = req.ID
		recorded.Role = RoleUser
		m.appendEventLocked(c, Event{
			Type:    EventTypeMessage,
			Message: &recorded,
		})
	}
	if parent != nil {
		m.bindAccountLocked(parent, owner)
		parent.openDirect = convID
		m.appendEventLocked(parent, Event{
			Type:           EventTypeDirectOpened,
			ConversationID: convID,
		})
	}

	cached := m.acceptLocked(owner, req.ID, convID, http.StatusCreated, actionKey, canonicalBody)
	return convID, cached, true, nil
}

// AppendUserMessage implements Store.AppendUserMessage in memory.
func (m *MemoryStore) AppendUserMessage(_ context.Context, owner Owner, convID string, req MessageRequest, actionKey, canonicalBody string) (Event, CachedResponse, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := m.convs[convID]
	if err := ownerErr(c, owner); err != nil {
		return Event{}, CachedResponse{}, false, err
	}
	rec, err := m.replayLocked(owner, req.ID, actionKey, canonicalBody)
	if err != nil {
		return Event{}, CachedResponse{}, false, err
	}
	if rec != nil {
		m.bindAccountLocked(c, owner)
		return Event{}, rec.resp, false, nil
	}
	if c.state.Closed {
		return Event{}, CachedResponse{}, false, poppy.ConversationClosed("conversation is closed")
	}
	m.bindAccountLocked(c, owner)

	recorded := *req.Message
	recorded.ID = req.ID
	recorded.Role = RoleUser
	ev := m.appendEventLocked(c, Event{
		Type:    EventTypeMessage,
		Message: &recorded,
	})

	cached := m.acceptLocked(owner, req.ID, convID, http.StatusAccepted, actionKey, canonicalBody)
	return ev, cached, true, nil
}

// AppendCompanyMessage implements Store.AppendCompanyMessage in memory.
func (m *MemoryStore) AppendCompanyMessage(_ context.Context, convID string, msg Message) (Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.convs[convID]
	if !ok {
		return Event{}, poppy.ConversationNotFound("conversation not found")
	}
	if msg.ID == "" {
		msg.ID = "msg_" + mustRandomID(12)
	}
	msg.Role = RoleCompany
	if msg.Author.Type == "" {
		msg.Author.Type = AuthorTypeAgent
	}
	ev := m.appendEventLocked(c, Event{
		Type:    EventTypeMessage,
		Message: &msg,
	})
	return ev, nil
}

// SetWorking implements Store.SetWorking in memory.
func (m *MemoryStore) SetWorking(_ context.Context, convID string, working bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.convs[convID]
	if !ok {
		return poppy.ConversationNotFound("conversation not found")
	}
	if c.state.Closed {
		c.state.Working = false
	} else {
		c.state.Working = working
	}
	c.updatedAt = m.nowTime()
	m.notifyLocked(convID)
	return nil
}

// RequestHandoff implements Store.RequestHandoff in memory.
func (m *MemoryStore) RequestHandoff(_ context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := m.convs[convID]
	if err := ownerErr(c, owner); err != nil {
		return CachedResponse{}, err
	}
	rec, err := m.replayLocked(owner, reqID, actionKey, canonicalBody)
	if err != nil {
		return CachedResponse{}, err
	}
	if rec != nil {
		m.bindAccountLocked(c, owner)
		return rec.resp, nil
	}
	if c.state.Closed {
		return CachedResponse{}, poppy.ConversationClosed("conversation is closed")
	}
	m.bindAccountLocked(c, owner)
	if c.state.Handoff != HandoffPending && c.state.Responder != ResponderHuman {
		c.state.Handoff = HandoffPending
		m.appendEventLocked(c, Event{
			Type:      EventTypeState,
			Handoff:   c.state.Handoff,
			Responder: c.state.Responder,
			Closed:    new(c.state.Closed),
		})
	}
	return m.acceptLocked(owner, reqID, convID, http.StatusAccepted, actionKey, canonicalBody), nil
}

// CancelHandoff implements Store.CancelHandoff in memory.
func (m *MemoryStore) CancelHandoff(_ context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := m.convs[convID]
	if err := ownerErr(c, owner); err != nil {
		return CachedResponse{}, err
	}
	rec, err := m.replayLocked(owner, reqID, actionKey, canonicalBody)
	if err != nil {
		return CachedResponse{}, err
	}
	if rec != nil {
		m.bindAccountLocked(c, owner)
		return rec.resp, nil
	}
	if c.state.Closed {
		return CachedResponse{}, poppy.ConversationClosed("conversation is closed")
	}
	m.bindAccountLocked(c, owner)
	if c.state.Handoff == HandoffPending {
		c.state.Handoff = HandoffNone
		m.appendEventLocked(c, Event{
			Type:      EventTypeState,
			Handoff:   c.state.Handoff,
			Responder: c.state.Responder,
			Closed:    new(c.state.Closed),
		})
	}
	return m.acceptLocked(owner, reqID, convID, http.StatusAccepted, actionKey, canonicalBody), nil
}

// Close implements Store.Close in memory. Closing an already-closed conversation
// returns 202 and emits no new state event (§8.12).
func (m *MemoryStore) Close(_ context.Context, owner Owner, convID, reqID, actionKey, canonicalBody string) (CachedResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := m.convs[convID]
	if err := ownerErr(c, owner); err != nil {
		return CachedResponse{}, err
	}
	rec, err := m.replayLocked(owner, reqID, actionKey, canonicalBody)
	if err != nil {
		return CachedResponse{}, err
	}
	if rec != nil {
		m.bindAccountLocked(c, owner)
		return rec.resp, nil
	}
	m.bindAccountLocked(c, owner)
	if !c.state.Closed {
		c.state.Closed = true
		c.state.Working = false
		c.state.Handoff = HandoffNone
		m.appendEventLocked(c, Event{
			Type:      EventTypeState,
			Handoff:   c.state.Handoff,
			Responder: c.state.Responder,
			Closed:    new(true),
		})
		if c.parentID != "" {
			if parent, ok := m.convs[c.parentID]; ok {
				if parent.openDirect == convID {
					parent.openDirect = ""
				}
				m.appendEventLocked(parent, Event{
					Type:           EventTypeDirectClosed,
					ConversationID: convID,
				})
			}
		}
	}
	return m.acceptLocked(owner, reqID, convID, http.StatusAccepted, actionKey, canonicalBody), nil
}

// ReadEvents implements Store.ReadEvents in memory.
func (m *MemoryStore) ReadEvents(_ context.Context, owner Owner, convID, cursor string, limit int) (*EventsResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c := m.convs[convID]
	if err := ownerErr(c, owner); err != nil {
		return nil, err
	}
	startIdx := 0
	if cursor != "" {
		idx, ok := c.eventIndex[cursor]
		if !ok {
			return nil, poppy.InvalidCursor("unknown cursor for this conversation")
		}
		startIdx = idx + 1
	}
	m.bindAccountLocked(c, owner)
	if limit <= 0 || limit > MaxPageLimit {
		limit = DefaultPageLimit
	}
	remaining := c.events[startIdx:]
	hasMore := false
	if len(remaining) > limit {
		remaining = remaining[:limit]
		hasMore = true
	}
	out := make([]Event, len(remaining))
	copy(out, remaining)

	var respCursor *string
	if len(out) > 0 {
		respCursor = new(out[len(out)-1].ID)
	} else if cursor != "" {
		respCursor = new(cursor)
	}
	return &EventsResponse{
		ConversationID: convID,
		Events:         out,
		Cursor:         respCursor,
		HasMore:        hasMore,
		Working:        c.state.Working,
		Handoff:        c.state.Handoff,
		Responder:      c.state.Responder,
		Closed:         c.state.Closed,
	}, nil
}

// Subscribe implements Store.Subscribe in memory.
func (m *MemoryStore) Subscribe(convID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	if m.subs[convID] == nil {
		m.subs[convID] = make(map[chan struct{}]struct{})
	}
	m.subs[convID][ch] = struct{}{}
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		delete(m.subs[convID], ch)
		if len(m.subs[convID]) == 0 {
			delete(m.subs, convID)
		}
		m.mu.Unlock()
	}
}

// ReplyFunc lets a Responder append one or more company messages to a conversation.
type ReplyFunc func(ctx context.Context, msg Message) error

// Responder handles incoming user messages asynchronously (or synchronously).
// While Responder runs, the conversation's `working` state is true; when it returns,
// `working` is automatically set back to false, or, when several Responders run on the
// conversation at once, when the last of them returns (see Handler.OnMessage). ctx is
// cancelled by Handler.Shutdown.
// IMPORTANT (§8.4): only include extension content in replies when sess.Extensions
// declares that extension.
type Responder func(ctx context.Context, sess *session.Result, convID string, userMsg Message, reply ReplyFunc)

// AccountResolver optionally resolves a signed-in access token into an AccountID (§8.2).
// Return an error to reject invalid tokens with 401 WWW-Authenticate: Bearer error="invalid_token".
// Returning an empty accountID with a nil error treats the request as signed out: it
// cannot reach a conversation that uses an account, and it binds none.
type AccountResolver func(ctx context.Context, sess *session.Result) (accountID string, err error)

// Handler implements the Poppy 1.0 §8 Conversations HTTP API.
type Handler struct {
	// Verifier validates the Poppy-Session header on every conversation request (§5.3, §8.2).
	Verifier *session.Verifier

	// Store persists conversations, events, and per-user idempotency keys. Defaults to NewMemoryStore().
	Store Store

	// OnMessage is called whenever a new user message is accepted (start or follow-up).
	// If nil, conversations accept and record messages immediately with working=false.
	//
	// The Handler counts the Responders running on each conversation and clears working
	// when the last one returns. The count is per Handler, i.e. per process: when several
	// replicas share a Store, a Responder returning on one replica can clear working while
	// another replica's Responder on the same conversation still runs.
	OnMessage Responder

	// OnResponderPanic is optionally called when OnMessage panics inside its background
	// goroutine. Panics are always recovered so the server does not crash and the
	// conversation's working state is still decremented cleanly. A panic in
	// OnResponderPanic itself is recovered and dropped.
	OnResponderPanic func(convID string, recovered any)

	// ResolveAccount optionally validates signed-in access tokens.
	ResolveAccount AccountResolver

	// AccountChallenges are sent in WWW-Authenticate, with HTTP 401 and no error code, when a
	// request without an access token targets a conversation that already uses the User's
	// account (§8.2, §8.11, §7). Include one challenge per scheme the endpoint accepts (e.g.
	// Bearer and DPoP), with Scope set to the scopes the Personal Agent must sign in for and
	// ResourceMetadata where the endpoint publishes RFC 9728 metadata. Error and
	// ErrorDescription are cleared before sending. Defaults to a single bare "Bearer"
	// challenge, which names no scope: set this field so Personal Agents know what to ask for.
	AccountChallenges []poppy.Challenge

	// MaxWait caps the ?wait=N query parameter duration (defaults to 30s).
	MaxWait time.Duration

	// SSEHeartbeatInterval sets how often open SSE streams send keep-alive comments and
	// re-validate the Session / access token. Defaults to DefaultSSEHeartbeatInterval (15s).
	SSEHeartbeatInterval time.Duration

	// MaxBodyBytes bounds JSON request bodies (defaults to 64 KiB).
	MaxBodyBytes int64

	// DisableSSE forces JSON responses even when Accept includes text/event-stream (§8.6).
	DisableSSE bool

	// BasePath is the mount prefix stripped before routing (e.g. "/poppy/conversations").
	BasePath string

	// MaxConcurrentResponders bounds how many OnMessage calls run at once, across all
	// conversations; 0 (the default) means no bound. A message accepted while the bound
	// is reached is still answered as usual and its conversation is working (§8.7); its
	// Responder waits until a running one returns. Responders still waiting when
	// Shutdown is called run with their context already cancelled, so every accepted
	// message reaches OnMessage. Set it before the Handler serves.
	MaxConcurrentResponders int

	storeOnce sync.Once

	lifecycleOnce sync.Once
	baseCtx       context.Context    // passed to OnMessage; Shutdown cancels it
	cancelBase    context.CancelFunc // cancels baseCtx
	idle          chan struct{}      // closed once stopped and pending == 0
	slots         chan struct{}      // one per running Responder; nil when unbounded

	workingMu sync.Mutex // guards working, stopped and pending
	working   map[string]*workingEntry
	stopped   bool // Shutdown was called
	pending   int  // Responders reserved and not yet finished

	// onResponderQueued, a test hook (export_test.go), is called when a Responder starts
	// waiting for a MaxConcurrentResponders slot.
	onResponderQueued func(convID string)
}

// workingEntry counts the Responders running on one conversation, so that working is
// cleared only when the last of them returns.
type workingEntry struct {
	refs int // guarded by Handler.workingMu; the entry stays in Handler.working while refs > 0

	// mu guards the fields below. It is not held during a Store call, so that a slow
	// working update holds up neither another update nor the request that makes it.
	mu      sync.Mutex
	count   int  // Responders started and not yet returned
	writes  int  // SetWorking calls in progress
	overlap bool // SetWorking calls overlapped, so they may have reached the Store in any order
}

// setWorking writes working to the Store. It is called with e.mu held and returns with
// it released; e.mu is not held during the Store call. Updates on one conversation may
// therefore overlap and reach the Store in any order, so the last of several
// overlapping updates to return writes the current value (count > 0) again, alone,
// until no other update overlapped it: once no update is in progress, the Store holds
// the current value, unless an update failed.
func (e *workingEntry) setWorking(ctx context.Context, st Store, convID string, working bool) {
	for {
		if e.writes > 0 {
			e.overlap = true
		}
		e.writes++
		e.mu.Unlock()
		err := st.SetWorking(ctx, convID, working)
		e.mu.Lock()
		e.writes--
		if err != nil || e.writes > 0 || !e.overlap {
			// An update still in progress writes the current value when it returns.
			e.mu.Unlock()
			return
		}
		e.overlap = false
		working = e.count > 0
	}
}

// Register mounts the conversation routes on mux at basePath (e.g. "/poppy/conversations").
func (h *Handler) Register(mux *http.ServeMux, basePath string) {
	clean := strings.TrimRight(basePath, "/")
	if clean == "" {
		clean = "/poppy/conversations"
	}
	h.BasePath = clean
	mux.Handle(clean, h)
	mux.Handle(clean+"/", h)
}

// store returns h.Store, defaulting it to a MemoryStore exactly once so that
// concurrent requests on a Handler without a Store share one store race-free.
func (h *Handler) store() Store {
	h.storeOnce.Do(func() {
		if h.Store == nil {
			h.Store = NewMemoryStore()
		}
	})
	return h.Store
}

// initLifecycle sets up, once, the context Responders run with, the channel Shutdown
// waits on and the MaxConcurrentResponders slots.
func (h *Handler) initLifecycle() {
	h.lifecycleOnce.Do(func() {
		h.baseCtx, h.cancelBase = context.WithCancel(context.Background())
		h.idle = make(chan struct{})
		if n := h.MaxConcurrentResponders; n > 0 {
			h.slots = make(chan struct{}, n)
		}
	})
}

// stopping returns a channel that is closed once Shutdown was called.
func (h *Handler) stopping() <-chan struct{} {
	h.initLifecycle()
	return h.baseCtx.Done()
}

// Shutdown stops the Handler: it cancels the context passed to OnMessage, ends the
// Handler's event streams and answers its long polls, then waits until every Responder
// has returned and its working update and OnResponderPanic call are done, or until ctx
// is done, in which case it returns ctx.Err().
//
// From the first call on, while OnMessage is set, every request that carries a user
// message gets HTTP 503 with Retry-After and is not accepted, so the Personal Agent can
// send it again later, to this or another server, with the same request ID (§8.3). This
// includes a retry of a message accepted before Shutdown: the 503 comes before the
// Store looks up the request ID. An event stream ends once it has sent the events
// already recorded (§8.6 lets the Company close a stream at any time; the Personal
// Agent reconnects with Last-Event-ID), and a long poll (?wait) returns without waiting
// (§8.5). The other requests are served as before.
//
// http.Server.Shutdown waits for open requests, event streams and long polls included,
// until its context is done. So start Shutdown no later than http.Server.Shutdown, and
// call it again afterwards to wait for the Responders; Shutdown may be called more than
// once. For example, with one deadline for both:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
//	defer cancel()
//	srv.RegisterOnShutdown(func() { _ = h.Shutdown(ctx) }) // runs once srv stops accepting
//	err := srv.Shutdown(ctx)                                // does not wait for streams
//	err = errors.Join(err, h.Shutdown(ctx))                 // waits for the Responders
func (h *Handler) Shutdown(ctx context.Context) error {
	h.initLifecycle()
	h.workingMu.Lock()
	if !h.stopped {
		h.stopped = true
		if h.pending == 0 {
			close(h.idle)
		}
	}
	h.workingMu.Unlock()
	h.cancelBase()
	select {
	case <-h.idle: // checked first: a done ctx does not hide that nothing runs
		return nil
	default:
	}
	select {
	case <-h.idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// reserveResponder counts a Responder before the Store accepts its message, so that
// Shutdown either waits for that Responder or refuses the request before the message
// is accepted. It reports false, reserving nothing, once Shutdown was called.
// dispatchResponder takes a reservation over; otherwise give it back with
// releaseResponder.
func (h *Handler) reserveResponder() bool {
	h.initLifecycle()
	h.workingMu.Lock()
	defer h.workingMu.Unlock()
	if h.stopped {
		return false
	}
	h.pending++
	return true
}

func (h *Handler) releaseResponder() {
	h.workingMu.Lock()
	defer h.workingMu.Unlock()
	h.pending--
	if h.stopped && h.pending == 0 {
		close(h.idle)
	}
}

// writeShuttingDown refuses a request after Shutdown. Retry-After asks the Personal
// Agent to wait a little before sending it again, by which time this server is likely
// gone.
func writeShuttingDown(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "1")
	http.Error(w, "conversations handler is shutting down", http.StatusServiceUnavailable)
}

func (h *Handler) maxWait() time.Duration {
	if h.MaxWait > 0 {
		return h.MaxWait
	}
	return DefaultMaxWait
}

func (h *Handler) maxBodyBytes() int64 {
	if h.MaxBodyBytes > 0 {
		return h.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

func (h *Handler) sseHeartbeatInterval() time.Duration {
	if h.SSEHeartbeatInterval > 0 {
		return h.SSEHeartbeatInterval
	}
	return DefaultSSEHeartbeatInterval
}

// ServeHTTP dispatches Poppy 1.0 §8.2 conversation endpoints.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Step 1: Verify Session header BEFORE checking body or route details (§5.3 / session.invalid-everywhere).
	sess, err := h.Verifier.VerifyRequest(r)
	if err != nil {
		if pe, ok := errors.AsType[*poppy.Error](err); ok {
			pe.WriteJSON(w)
		} else {
			poppy.InvalidSession("session verification failed", err).WriteJSON(w)
		}
		return
	}

	var accountID string
	if sess.AccessToken != "" {
		if h.ResolveAccount == nil {
			poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
				Scheme: "Bearer",
				Error:  poppy.CodeInvalidToken,
			})
			return
		}
		var err error
		accountID, err = h.ResolveAccount(r.Context(), sess)
		if err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
				return
			}
			poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, poppy.Challenge{
				Scheme: "Bearer",
				Error:  poppy.CodeInvalidToken,
			})
			return
		}
	}

	owner := Owner{
		ClientID:  sess.ClientID,
		UserID:    sess.UserID,
		AccountID: accountID,
	}

	rel := r.URL.Path
	if h.BasePath != "" {
		rel = strings.TrimPrefix(rel, h.BasePath)
	}
	rel = strings.TrimRight(rel, "/")

	// POST {endpoint} -> start conversation
	if rel == "" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleStart(w, r, sess, owner)
		return
	}

	// Parse /{id}/{subpath...}
	trimmed := strings.TrimPrefix(rel, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 {
		poppy.ConversationNotFound("unknown conversation route").WriteJSON(w)
		return
	}
	convID := parts[0]
	if !ValidID(convID) {
		poppy.ConversationNotFound("invalid conversation id").WriteJSON(w)
		return
	}
	action := strings.Join(parts[1:], "/")

	switch action {
	case "events":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleReadEvents(w, r, sess, owner, convID)
	case "messages":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handlePostMessage(w, r, sess, owner, convID)
	case "handoff", "handoff/cancel", "close":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.handleAction(w, r, owner, convID, action)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) readBodyAndCanonical(r *http.Request) ([]byte, string, *poppy.Error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyBytes()+1))
	if err != nil || int64(len(body)) > h.maxBodyBytes() {
		return nil, "", poppy.InvalidRequest("request body too large or unreadable")
	}
	canon, perr := canonicalJSONObject(body)
	if perr != nil {
		return nil, "", perr
	}
	return body, canon, nil
}

// canonicalJSONObject re-encodes body, which must be a single JSON object, with sorted
// member names and no insignificant whitespace, keeping numbers as written, so that a
// retried request compares equal to the original (§8.3).
//
// Bodies that compare equal must also decode to the same request, so a body is
// invalid_request when that is not certain: when an object repeats a member name
// (encoding/json keeps the last value, or merges both into a struct field, while the
// canonical form keeps one), or when the request object, its message or the message's
// author has member names that differ only in case (encoding/json matches field names
// case-insensitively and the last one wins, while the canonical form keeps both).
func canonicalJSONObject(body []byte) (string, *poppy.Error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	generic, perr := readCanonicalValue(dec)
	if perr != nil {
		return "", perr
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", poppy.InvalidRequest("request body must be a single JSON object")
	}
	obj, isObj := generic.(map[string]any)
	if !isObj {
		return "", poppy.InvalidRequest("request body must be a JSON object")
	}
	if perr := checkRequestNames(obj); perr != nil {
		return "", perr
	}
	canon, err := json.Marshal(obj)
	if err != nil {
		return "", poppy.InvalidRequest("failed to canonicalize JSON body")
	}
	return string(canon), nil
}

func errInvalidJSON() *poppy.Error { return poppy.InvalidRequest("request body must be valid JSON") }

// readCanonicalValue reads the next JSON value from dec, which uses UseNumber, as
// map[string]any, []any, string, json.Number, bool or nil. It refuses an object that
// repeats a member name, and a number out of float64 range. dec.Token checks the
// syntax and, as json.Unmarshal does, the nesting depth.
func readCanonicalValue(dec *json.Decoder) (any, *poppy.Error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, errInvalidJSON()
	}
	if n, isNumber := tok.(json.Number); isNumber {
		// A number out of float64 range was invalid_request while bodies were decoded with
		// float64 numbers, and stored it would make the events undecodable for readers
		// that use float64. The canonical form still keeps the exact text.
		if _, err := strconv.ParseFloat(n.String(), 64); errors.Is(err, strconv.ErrRange) {
			return nil, errInvalidJSON()
		}
		return n, nil
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '[':
		arr := []any{}
		for dec.More() {
			v, perr := readCanonicalValue(dec)
			if perr != nil {
				return nil, perr
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil { // ']'
			return nil, errInvalidJSON()
		}
		return arr, nil
	case '{':
		obj := map[string]any{}
		for dec.More() {
			tok, err := dec.Token()
			name, isName := tok.(string)
			if err != nil || !isName {
				return nil, errInvalidJSON()
			}
			if _, dup := obj[name]; dup {
				return nil, poppy.InvalidRequest("request body must not repeat a member name")
			}
			v, perr := readCanonicalValue(dec)
			if perr != nil {
				return nil, perr
			}
			obj[name] = v
		}
		if _, err := dec.Token(); err != nil { // '}'
			return nil, errInvalidJSON()
		}
		return obj, nil
	}
	return nil, errInvalidJSON() // Token reports a misplaced ']' or '}' as an error
}

// checkRequestNames refuses member names that differ only in case in the objects that
// Handler decodes into structs: the request body, its "message" member (StartRequest,
// MessageRequest) and the message's "author". Elsewhere, e.g. in data, context and
// extensions, which Handler keeps as raw JSON, names may differ only in case.
func checkRequestNames(body map[string]any) *poppy.Error {
	obj := body
	for _, member := range []string{"message", "author", ""} {
		folded := make(map[string]bool, len(obj))
		var next any
		for name, v := range obj {
			f := foldName(name)
			if folded[f] {
				return poppy.InvalidRequest("request body must not have member names that differ only in case")
			}
			folded[f] = true
			if member != "" && f == foldName(member) {
				next = v
			}
		}
		var isObj bool
		if obj, isObj = next.(map[string]any); !isObj {
			return nil
		}
	}
	return nil
}

// foldName folds name as encoding/json does to match it to a struct field: two names
// fold equal exactly when strings.EqualFold reports them equal.
func foldName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		// The smallest rune in r's case folding orbit.
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (h *Handler) handleStart(w http.ResponseWriter, r *http.Request, sess *session.Result, owner Owner) {
	body, canon, perr := h.readBodyAndCanonical(r)
	if perr != nil {
		perr.WriteJSON(w)
		return
	}
	var req StartRequest
	if err := json.Unmarshal(body, &req); err != nil {
		poppy.InvalidRequest("invalid start conversation request").WriteJSON(w)
		return
	}
	if !ValidID(req.ID) {
		poppy.InvalidRequest("id is required and must be 1..256 URL-safe base64 chars").WriteJSON(w)
		return
	}
	if req.ParentConversationID != "" && !ValidID(req.ParentConversationID) {
		poppy.InvalidRequest("invalid parent_conversation_id").WriteJSON(w)
		return
	}
	if req.UserRequestedEventID != "" {
		if !ValidID(req.UserRequestedEventID) || req.ParentConversationID == "" {
			poppy.InvalidRequest("user_requested_event_id requires valid parent_conversation_id").WriteJSON(w)
			return
		}
	} else if req.Message == nil {
		poppy.InvalidRequest("message is required").WriteJSON(w)
		return
	}
	if req.Message != nil {
		if err := req.Message.ValidateIncoming(); err != nil {
			poppy.InvalidRequest(err.Error()).WriteJSON(w)
			return
		}
	}

	reserved := false
	if req.Message != nil && h.OnMessage != nil {
		if reserved = h.reserveResponder(); !reserved {
			writeShuttingDown(w)
			return
		}
		defer func() {
			if reserved {
				h.releaseResponder()
			}
		}()
	}

	// The Store decides atomically whether this request ID is new (§8.3): only the
	// request that created the conversation runs the Responder, never a retry.
	convID, cached, created, err := h.store().Start(r.Context(), owner, req, "POST /", canon)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	if created && reserved {
		msgCopy := *req.Message
		msgCopy.ID = req.ID
		msgCopy.Role = RoleUser
		h.dispatchResponder(sess, convID, msgCopy)
		reserved = false // the Responder releases it
	}
	writeCachedResponse(w, cached)
}

func (h *Handler) handlePostMessage(w http.ResponseWriter, r *http.Request, sess *session.Result, owner Owner, convID string) {
	body, canon, perr := h.readBodyAndCanonical(r)
	if perr != nil {
		perr.WriteJSON(w)
		return
	}
	var req MessageRequest
	if err := json.Unmarshal(body, &req); err != nil {
		poppy.InvalidRequest("invalid message request").WriteJSON(w)
		return
	}
	if !ValidID(req.ID) {
		poppy.InvalidRequest("id is required and must be 1..256 URL-safe base64 chars").WriteJSON(w)
		return
	}
	if err := req.Message.ValidateIncoming(); err != nil {
		poppy.InvalidRequest(err.Error()).WriteJSON(w)
		return
	}

	reserved := false
	if h.OnMessage != nil {
		if reserved = h.reserveResponder(); !reserved {
			writeShuttingDown(w)
			return
		}
		defer func() {
			if reserved {
				h.releaseResponder()
			}
		}()
	}

	actionKey := "POST /" + convID + "/messages"
	_, cached, created, err := h.store().AppendUserMessage(r.Context(), owner, convID, req, actionKey, canon)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	if created && reserved {
		msgCopy := *req.Message
		msgCopy.ID = req.ID
		msgCopy.Role = RoleUser
		h.dispatchResponder(sess, convID, msgCopy)
		reserved = false // the Responder releases it
	}
	writeCachedResponse(w, cached)
}

func (h *Handler) handleAction(w http.ResponseWriter, r *http.Request, owner Owner, convID, action string) {
	body, canon, perr := h.readBodyAndCanonical(r)
	if perr != nil {
		perr.WriteJSON(w)
		return
	}
	var req ActionRequest
	if err := json.Unmarshal(body, &req); err != nil || !ValidID(req.ID) {
		poppy.InvalidRequest("id is required and must be 1..256 URL-safe base64 chars").WriteJSON(w)
		return
	}
	actionKey := "POST /" + convID + "/" + action
	var (
		cached CachedResponse
		err    error
	)
	switch action {
	case "handoff":
		cached, err = h.store().RequestHandoff(r.Context(), owner, convID, req.ID, actionKey, canon)
	case "handoff/cancel":
		cached, err = h.store().CancelHandoff(r.Context(), owner, convID, req.ID, actionKey, canon)
	case "close":
		cached, err = h.store().Close(r.Context(), owner, convID, req.ID, actionKey, canon)
	}
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	writeCachedResponse(w, cached)
}

// dispatchResponder runs OnMessage for an accepted user message in its own goroutine,
// taking over a reservation from reserveResponder.
func (h *Handler) dispatchResponder(sess *session.Result, convID string, userMsg Message) {
	st := h.store()

	h.workingMu.Lock()
	if h.working == nil {
		h.working = make(map[string]*workingEntry)
	}
	entry := h.working[convID]
	if entry == nil {
		entry = &workingEntry{}
		h.working[convID] = entry
	}
	entry.refs++
	h.workingMu.Unlock()

	// The conversation must be working when the request that accepted the message is
	// answered (§8.7), so wait for working=true to reach the Store, but only for this
	// update, not for one another Responder has in progress. With another Responder
	// running and no update in progress, the Store holds true already. This Responder
	// stays counted until after the update, so the update writes only true.
	entry.mu.Lock()
	entry.count++
	if entry.count == 1 || entry.writes > 0 {
		entry.setWorking(context.Background(), st, convID, true)
	} else {
		entry.mu.Unlock()
	}

	sessCopy := *sess
	sessCopy.Extensions = slices.Clone(sess.Extensions)
	go func() {
		// Released last, so that Shutdown waits for the working update and the panic report.
		defer h.releaseResponder()
		defer func() {
			r := recover()
			entry.mu.Lock()
			entry.count--
			if entry.count == 0 {
				entry.setWorking(context.Background(), st, convID, false)
			} else {
				entry.mu.Unlock()
			}

			h.workingMu.Lock()
			entry.refs--
			if entry.refs == 0 {
				delete(h.working, convID)
			}
			h.workingMu.Unlock()

			if r != nil {
				h.reportResponderPanic(convID, r)
			}
		}()
		if h.slots != nil {
			select {
			case h.slots <- struct{}{}:
			default:
				if h.onResponderQueued != nil {
					h.onResponderQueued(convID)
				}
				h.slots <- struct{}{}
			}
			defer func() { <-h.slots }()
		}
		reply := func(rctx context.Context, msg Message) error {
			_, err := st.AppendCompanyMessage(rctx, convID, msg)
			return err
		}
		h.OnMessage(h.baseCtx, &sessCopy, convID, userMsg, reply)
	}()
}

// reportResponderPanic passes a panic recovered from OnMessage to OnResponderPanic. It
// runs in the Responder's goroutine, where an unrecovered panic ends the process, so a
// panic in OnResponderPanic itself is recovered and dropped.
func (h *Handler) reportResponderPanic(convID string, recovered any) {
	if h.OnResponderPanic == nil {
		return
	}
	defer func() { _ = recover() }()
	h.OnResponderPanic(convID, recovered)
}

func (h *Handler) handleReadEvents(w http.ResponseWriter, r *http.Request, sess *session.Result, owner Owner, convID string) {
	q := r.URL.Query()
	cursor := q.Get("cursor")

	var waitDur time.Duration
	if rawWait := q.Get("wait"); rawWait != "" {
		if !wholeSecondsRE.MatchString(rawWait) {
			poppy.InvalidRequest("wait must be a whole number of seconds").WriteJSON(w)
			return
		}
		secs, err := strconv.Atoi(rawWait)
		if err != nil || secs < 0 {
			poppy.InvalidRequest("wait must be a non-negative integer").WriteJSON(w)
			return
		}
		maxWait := h.maxWait()
		switch {
		case secs == 0:
			waitDur = 0
		case int64(secs) > int64(maxWait/time.Second):
			waitDur = maxWait
		default:
			waitDur = min(time.Duration(secs)*time.Second, maxWait)
		}
	}

	limit := DefaultPageLimit
	if rawLimit := q.Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n <= 0 || n > MaxPageLimit {
			poppy.InvalidRequest("limit must be an integer between 1 and 500").WriteJSON(w)
			return
		}
		limit = n
	}

	if !h.DisableSSE && wantsSSE(r.Header.Get("Accept")) {
		// §8.6: If both cursor and Last-Event-ID are present, Last-Event-ID wins.
		if lastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastID != "" {
			cursor = lastID
		}
		h.serveSSE(w, r, sess, owner, convID, cursor)
		return
	}

	st := h.store()
	resp, err := st.ReadEvents(r.Context(), owner, convID, cursor, limit)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}

	if waitDur > 0 && len(resp.Events) == 0 && !resp.Closed {
		sub, unsub := st.Subscribe(convID)
		defer unsub()
		// Re-check after subscribing to avoid missed notifications.
		resp, err = st.ReadEvents(r.Context(), owner, convID, cursor, limit)
		if err != nil {
			h.writeStoreError(w, err)
			return
		}
		if len(resp.Events) == 0 && !resp.Closed {
			timer := time.NewTimer(waitDur)
			defer timer.Stop()
			stopping := h.stopping()
			wasWorking := resp.Working
			for {
				last := false
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
					last = true
				case <-stopping:
					// Handler.Shutdown: answer now (§8.5 lets the Company return sooner),
					// so that http.Server.Shutdown does not wait for this request.
					last = true
				case <-sub:
				}
				// As an event stream does, a long poll delivers nothing recorded after its
				// Session ended, its delegation expired or its access token stopped
				// resolving to the account: it answers with the page it has, which has no
				// new events (§8.5 lets the Company return sooner), and the next read gets
				// the error.
				if !h.sessionStillValid(r.Context(), sess, owner) {
					break
				}
				resp, err = st.ReadEvents(r.Context(), owner, convID, cursor, limit)
				if err != nil {
					h.writeStoreError(w, err)
					return
				}
				if last || len(resp.Events) > 0 || resp.Closed || (wasWorking && !resp.Working) {
					break
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *Handler) sessionStillValid(ctx context.Context, sess *session.Result, owner Owner) bool {
	if sess == nil {
		return false
	}
	if h.Verifier != nil {
		now := time.Now()
		if h.Verifier.Now != nil {
			now = h.Verifier.Now()
		}
		skew := h.Verifier.ClockSkew
		if skew <= 0 {
			skew = session.DefaultClockSkew
		}
		if !sess.DelegationExp.IsZero() && now.After(sess.DelegationExp.Add(skew)) {
			return false
		}
		if h.Verifier.AllowClient != nil {
			if err := h.Verifier.AllowClient(ctx, sess.ClientID); err != nil {
				return false
			}
		}
		if h.Verifier.Store != nil {
			rec, _, err := h.Verifier.Store.LookupOrCreate(ctx, session.Key{
				ClientID: sess.ClientID,
				SID:      sess.SessionID,
				UserID:   sess.UserID,
			}, sess.AgentID)
			if err != nil || rec.Ended {
				return false
			}
		}
	}
	if sess.AccessToken != "" && h.ResolveAccount != nil {
		acctID, err := h.ResolveAccount(ctx, sess)
		if err != nil || acctID != owner.AccountID {
			return false
		}
	}
	return true
}

func (h *Handler) serveSSE(w http.ResponseWriter, r *http.Request, sess *session.Result, owner Owner, convID, cursor string) {
	st := h.store()
	// Subscribe before the first read, so an event appended between the two still
	// signals sub instead of waiting for the next one.
	sub, unsub := st.Subscribe(convID)
	defer unsub()

	// Validate ownership and cursor BEFORE writing SSE headers.
	initial, err := st.ReadEvents(r.Context(), owner, convID, cursor, MaxPageLimit)
	if err != nil {
		h.writeStoreError(w, err)
		return
	}
	flusher, ok := unwrapFlusher(w)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(initial)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	// Send the headers now: the backlog may be empty (a reconnect at the newest
	// Last-Event-ID), and the client should not wait for the first event or heartbeat.
	flusher.Flush()

	// drain streams page and then keeps reading while has_more is true, so the client
	// gets every event after cursor instead of one page per notification (§8.5, §8.6).
	// It reports whether the stream should end: the conversation is closed after the
	// last page, the request is gone, the session is no longer valid, a write failed,
	// or a read failed.
	drain := func(page *EventsResponse) bool {
		for {
			if r.Context().Err() != nil {
				return true
			}
			prev := cursor
			for _, ev := range page.Events {
				if ev.ID == "" {
					continue
				}
				b, err := json.Marshal(ev)
				if err != nil {
					continue
				}
				if _, err := fmt.Fprintf(w, "id: %s\ndata: %s\n\n", ev.ID, b); err != nil {
					return true
				}
				cursor = ev.ID
			}
			if cursor != prev {
				flusher.Flush()
			}
			// Stop when the backlog is drained, or if a page made no progress (a Store
			// reporting has_more with no usable events) to avoid spinning on it.
			if !page.HasMore || cursor == prev {
				return page.Closed
			}
			if !h.sessionStillValid(r.Context(), sess, owner) {
				return true
			}
			next, err := st.ReadEvents(r.Context(), owner, convID, cursor, MaxPageLimit)
			if err != nil {
				return true
			}
			page = next
		}
	}

	if drain(initial) {
		return
	}

	heartbeat := time.NewTicker(h.sseHeartbeatInterval())
	defer heartbeat.Stop()
	// Handler.Shutdown ends the stream (§8.6: the Company MAY close a stream at any
	// time), so that http.Server.Shutdown does not wait for it.
	stopping := h.stopping()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-stopping:
			return
		case <-heartbeat.C:
			if !h.sessionStillValid(r.Context(), sess, owner) {
				return
			}
			if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-sub:
			if !h.sessionStillValid(r.Context(), sess, owner) {
				return
			}
			next, err := st.ReadEvents(r.Context(), owner, convID, cursor, MaxPageLimit)
			if err != nil {
				return
			}
			if drain(next) {
				return
			}
		}
	}
}

// unwrapFlusher finds an http.Flusher on w or any wrapped http.ResponseWriter
// implementing Unwrap() http.ResponseWriter, matching http.ResponseController.
func unwrapFlusher(w http.ResponseWriter) (http.Flusher, bool) {
	for w != nil {
		if f, ok := w.(http.Flusher); ok {
			return f, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
	return nil, false
}

func wantsSSE(accept string) bool {
	for part := range strings.SplitSeq(accept, ",") {
		media, _, _ := strings.Cut(part, ";")
		if strings.EqualFold(strings.TrimSpace(media), "text/event-stream") {
			return true
		}
	}
	return false
}

func writeCachedResponse(w http.ResponseWriter, cached CachedResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(cached.StatusCode)
	_, _ = w.Write(cached.Body)
}

func (h *Handler) writeStoreError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrAccountRequired) {
		// §8.2/§8.11: signed out on a conversation that uses an account -> 401 challenge
		// with no error code (§7); the conversation stays open.
		challenges := make([]poppy.Challenge, 0, max(len(h.AccountChallenges), 1))
		for _, c := range h.AccountChallenges {
			c.Error, c.ErrorDescription = "", ""
			challenges = append(challenges, c)
		}
		if len(challenges) == 0 {
			challenges = append(challenges, poppy.Challenge{Scheme: "Bearer"})
		}
		poppy.WriteWWWAuthenticate(w, http.StatusUnauthorized, challenges...)
		return
	}
	if pe, ok := errors.AsType[*poppy.Error](err); ok {
		pe.WriteJSON(w)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return false
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(raw, &m) == nil && m != nil
}

func mustRandomID(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
