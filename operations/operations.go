// Package operations implements the Poppy 1.0 Operations extension (version 3):
// https://personalagentprotocol.org/docs/extensions/operations
//
// Operations v3 lets a Company require explicit approval of exact terms before
// performing an action with business effect across REST APIs, MCP tools,
// Conversations (§8), and joined Websites (§6), while guaranteeing at-most-once
// execution across retries.
package operations

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	"time"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/conversations"
	"github.com/smallfish06/poppy-go/session"
	"github.com/smallfish06/poppy-go/tasks"
)

// Extension identifiers and interface metadata keys defined by Operations v3 (§2, §6).
const (
	ExtensionName    = "operations"
	ExtensionVersion = "3"

	// MCPApprovalMetaKey is the _meta key carrying an Approval on MCP tools/call (§6 MCP).
	MCPApprovalMetaKey = "personalagentprotocol.org/approval"
)

// Approver values defined by Operations v3 §5–§6 (approval.schema.json).
const (
	ApproverUser  = "user"
	ApproverAgent = "agent"
)

// Website operation status values returned by POST {extensions.operations[0].endpoint}
// when looking up an approved operation (§6 Websites).
const (
	StatusApproved   = "approved"
	StatusPerforming = "performing"
	StatusPerformed  = "performed"
)

// Channel identifies which Poppy interface originated an operation so approvals
// cannot cross interface boundaries (Operations §6 Websites).
type Channel string

// Supported Poppy interface channels for Operations v3.
const (
	ChannelAPI          Channel = "api"
	ChannelMCP          Channel = "mcp"
	ChannelConversation Channel = "conversation"
	ChannelWebsite      Channel = "website"
)

// Limits and defaults defined by Operations v3 (§4, §7).
const (
	MaxRefLen           = 2048
	DefaultMaxBodyBytes = 16 * 1024
	DefaultRetryAfter   = 2 * time.Second
)

var (
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
	refRE     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	rfc3339RE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})$`)
)

// ValidID reports whether s matches the Poppy ID grammar (^[A-Za-z0-9_-]{1,256}$).
func ValidID(s string) bool {
	return idRE.MatchString(s)
}

// ValidRef reports whether s matches the Operations v3 website reference grammar
// (1..2048 characters from A-Z, a-z, 0-9, '-', '_', and '.', Operations §4).
func ValidRef(s string) bool {
	return len(s) > 0 && len(s) <= MaxRefLen && refRE.MatchString(s)
}

// NewID generates a random URL-safe identifier with an optional prefix (e.g. "op_").
// The prefix, if non-empty, should contain only [A-Za-z0-9_-].
func NewID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Declaration returns the Poppy-Extensions declaration for Operations v3 ("operations";v="3").
func Declaration() poppy.ExtensionDeclaration {
	return poppy.ExtensionDeclaration{
		Name:    ExtensionName,
		Version: ExtensionVersion,
	}
}

// Declared reports whether decls declares exact support for Operations v3 (§2).
// A different major version does not count as support for version 3.
func Declared(decls []poppy.ExtensionDeclaration) bool {
	return poppy.HasExtension(decls, ExtensionName, ExtensionVersion)
}

// DeclaredInRequest reports whether r's Poppy-Extensions header declares Operations v3.
func DeclaredInRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return Declared(poppy.ParseExtensionsHeader(r.Header.Get(poppy.HeaderExtensions)))
}

// DeclaredInSession reports whether a verified Session result declared Operations v3.
func DeclaredInSession(sess *session.Result) bool {
	if sess == nil {
		return false
	}
	return Declared(sess.Extensions)
}

// ExtensionRequiredError constructs the HTTP 403 extension_required error for Operations (§2).
func ExtensionRequiredError(description string) *poppy.Error {
	return poppy.ExtensionRequired(ExtensionName, description)
}

// Operation represents one action the Company will perform once its exact terms
// are approved (operation.schema.json, Operations §3).
type Operation struct {
	OperationID string          `json:"operation_id"`
	Revision    string          `json:"revision"`
	Summary     string          `json:"summary,omitempty"`
	Terms       json.RawMessage `json:"terms"`
	ExpiresAt   string          `json:"expires_at"`
}

// ExpiresAtTime parses Operation.ExpiresAt as RFC 3339.
func (o *Operation) ExpiresAtTime() (time.Time, error) {
	if o == nil {
		return time.Time{}, errors.New("operation is nil")
	}
	if !rfc3339RE.MatchString(o.ExpiresAt) {
		return time.Time{}, fmt.Errorf("expires_at %q must be RFC 3339", o.ExpiresAt)
	}
	t, err := time.Parse(time.RFC3339Nano, o.ExpiresAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("expires_at %q: %w", o.ExpiresAt, err)
	}
	return t, nil
}

// Validate checks Operation against operation.schema.json (Operations §3).
func (o *Operation) Validate() error {
	if o == nil {
		return errors.New("operation is nil")
	}
	var errs []error
	if !ValidID(o.OperationID) {
		errs = append(errs, fmt.Errorf("operation_id %q must match ^[A-Za-z0-9_-]{1,256}$", o.OperationID))
	}
	if !ValidID(o.Revision) {
		errs = append(errs, fmt.Errorf("revision %q must match ^[A-Za-z0-9_-]{1,256}$", o.Revision))
	}
	if !isJSONObject(o.Terms) {
		errs = append(errs, errors.New("terms must be a JSON object"))
	}
	if _, err := o.ExpiresAtTime(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Approval represents a Personal Agent's approval of one revision of an operation
// (approval.schema.json, Operations §5–§6).
type Approval struct {
	OperationID string `json:"operation_id"`
	Revision    string `json:"revision"`
	Approver    string `json:"approver"`
	ApprovedAt  *int64 `json:"approved_at,omitempty"`
	InputType   string `json:"input_type,omitempty"`
	Reference   string `json:"reference,omitempty"`
}

// Validate checks Approval as received by a Company (Operations §6).
// Per §6, unknown members are ignored, optional members may be omitted, any
// non-empty input_type is accepted for user approvals, and input_type is ignored
// when approver is "agent".
func (a *Approval) Validate() error {
	if a == nil {
		return errors.New("approval is nil")
	}
	var errs []error
	if !ValidID(a.OperationID) {
		errs = append(errs, fmt.Errorf("operation_id %q must match ^[A-Za-z0-9_-]{1,256}$", a.OperationID))
	}
	if !ValidID(a.Revision) {
		errs = append(errs, fmt.Errorf("revision %q must match ^[A-Za-z0-9_-]{1,256}$", a.Revision))
	}
	if a.Approver != ApproverUser && a.Approver != ApproverAgent {
		errs = append(errs, fmt.Errorf("approver must be %q or %q, got %q", ApproverUser, ApproverAgent, a.Approver))
	}
	if a.Reference != "" && !ValidID(a.Reference) {
		errs = append(errs, fmt.Errorf("reference %q must match ^[A-Za-z0-9_-]{1,256}$", a.Reference))
	}
	return errors.Join(errs...)
}

// ValidateForSend enforces the stricter Personal Agent sending rules in approval.schema.json,
// including that input_type MUST NOT be included when approver is "agent" (§6).
func (a *Approval) ValidateForSend() error {
	var errs []error
	if err := a.Validate(); err != nil {
		errs = append(errs, err)
	}
	if a != nil && a.Approver == ApproverAgent && a.InputType != "" {
		errs = append(errs, errors.New("input_type must not be set when approver is agent"))
	}
	return errors.Join(errs...)
}

// normalizeReceived clears input_type when approver is "agent" (§6: a Company ignores it there).
func (a *Approval) normalizeReceived() {
	if a != nil && a.Approver == ApproverAgent {
		a.InputType = ""
	}
}

// Declined represents a Company's final refusal of an approval that passed checks 1–3
// (approval-declined.schema.json, Operations §6).
type Declined struct {
	Error       string             `json:"error,omitempty"`
	OperationID string             `json:"operation_id"`
	Revision    string             `json:"revision"`
	Reason      string             `json:"reason,omitempty"`
	Alternative *tasks.Alternative `json:"alternative,omitempty"`
}

// Validate checks Declined against approval-declined.schema.json.
// Set requireError to true for HTTP API, MCP, and website endpoint responses
// (error must equal "approval_declined"), and false for conversation messages
// (where error must be omitted per operations-content.schema.json).
func (d *Declined) Validate(requireError bool) error {
	if d == nil {
		return errors.New("declined approval is nil")
	}
	var errs []error
	if requireError {
		if d.Error != poppy.CodeApprovalDeclined {
			errs = append(errs, fmt.Errorf("error must be %q, got %q", poppy.CodeApprovalDeclined, d.Error))
		}
	} else if d.Error != "" {
		errs = append(errs, errors.New("error must be omitted in conversation extensions.operations.declined"))
	}
	if !ValidID(d.OperationID) {
		errs = append(errs, fmt.Errorf("operation_id %q must match ^[A-Za-z0-9_-]{1,256}$", d.OperationID))
	}
	if !ValidID(d.Revision) {
		errs = append(errs, fmt.Errorf("revision %q must match ^[A-Za-z0-9_-]{1,256}$", d.Revision))
	}
	if d.Alternative != nil {
		if err := d.Alternative.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("alternative: %w", err))
		}
	}
	return errors.Join(errs...)
}

// MessageContent is the value of extensions.operations inside a conversation
// message (operations-content.schema.json, Operations §2, §4, §6).
// Exactly one of Operation, Approval, or Declined must be non-nil.
type MessageContent struct {
	Operation *Operation `json:"operation,omitempty"`
	Approval  *Approval  `json:"approval,omitempty"`
	Declined  *Declined  `json:"declined,omitempty"`
}

// Validate enforces operations-content.schema.json's oneOf constraint and nested schemas.
func (c *MessageContent) Validate() error {
	if c == nil {
		return errors.New("operations message content is nil")
	}
	count := 0
	if c.Operation != nil {
		count++
	}
	if c.Approval != nil {
		count++
	}
	if c.Declined != nil {
		count++
	}
	if count != 1 {
		return fmt.Errorf("operations message content must set exactly one of operation, approval, or declined (got %d)", count)
	}
	if c.Operation != nil {
		return c.Operation.Validate()
	}
	if c.Approval != nil {
		return c.Approval.Validate()
	}
	return c.Declined.Validate(false)
}

// ConversationExtensions validates c and encodes {"operations": c} for use in
// conversations.Message.Extensions. For Declined content, Error is stripped so
// the result conforms to operations-content.schema.json.
func ConversationExtensions(c MessageContent) (json.RawMessage, error) {
	if c.Declined != nil {
		cp := *c.Declined
		cp.Error = ""
		c.Declined = &cp
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Approval != nil {
		if err := c.Approval.ValidateForSend(); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(struct {
		Operations MessageContent `json:"operations"`
	}{Operations: c})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ExtractFromConversationMessage parses extensions.operations from a conversation
// Message if present. Returns (nil, false, nil) when the message carries no
// extensions.operations field.
func ExtractFromConversationMessage(msg conversations.Message) (*MessageContent, bool, error) {
	if len(msg.Extensions) == 0 {
		return nil, false, nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(msg.Extensions, &env); err != nil {
		return nil, false, fmt.Errorf("decode message extensions: %w", err)
	}
	rawOps, ok := env[ExtensionName]
	if !ok || len(rawOps) == 0 || bytes.Equal(bytes.TrimSpace(rawOps), []byte("null")) {
		return nil, false, nil
	}
	var content MessageContent
	if err := json.Unmarshal(rawOps, &content); err != nil {
		return nil, true, fmt.Errorf("decode extensions.operations: %w", err)
	}
	if content.Approval != nil {
		content.Approval.normalizeReceived()
	}
	if err := content.Validate(); err != nil {
		return nil, true, err
	}
	return &content, true, nil
}

// ApprovalRequiredResponse is the HTTP 403 JSON body returned by APIs and website
// operation endpoints when asking for approval (Operations §4).
type ApprovalRequiredResponse struct {
	Error     string    `json:"error"`
	Operation Operation `json:"operation"`
}

// WebsiteStatusResponse is the HTTP 200 JSON body returned by POST {endpoint} when
// looking up an operation that already has a recorded approval (Operations §6 Websites).
type WebsiteStatusResponse struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

// WriteApprovalRequired writes an HTTP 403 JSON response with error "approval_required"
// and op in "operation" (Operations §4 APIs / Websites). It intentionally sets no
// WWW-Authenticate header because approval_required is not an authorization error.
func WriteApprovalRequired(w http.ResponseWriter, op Operation) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(ApprovalRequiredResponse{
		Error:     poppy.CodeApprovalRequired,
		Operation: op,
	})
}

// WriteApprovalDeclined writes an HTTP 403 JSON response with error "approval_declined"
// (Operations §6 Declining an approval).
func WriteApprovalDeclined(w http.ResponseWriter, d Declined) {
	d.Error = poppy.CodeApprovalDeclined
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(d)
}

// WritePerforming writes HTTP 503 Service Unavailable with a Retry-After header while
// an approved operation is still performing or its outcome is unknown (Operations §7).
func WritePerforming(w http.ResponseWriter, retryAfter time.Duration) {
	if retryAfter <= 0 {
		retryAfter = DefaultRetryAfter
	}
	secs := max(int(retryAfter.Round(time.Second)/time.Second), 1)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
}

// MCPApprovalRequiredResult builds an MCP tools/call error result carrying op in
// structuredContent.operation (Operations §4 MCP).
func MCPApprovalRequiredResult(op Operation, text string) map[string]any {
	if strings.TrimSpace(text) == "" {
		if op.Summary != "" {
			text = "Not done yet. This needs approval: " + op.Summary
		} else {
			text = "Not done yet. This action requires approval."
		}
	}
	return map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"structuredContent": map[string]any{
			"operation": op,
		},
	}
}

// MCPApprovalDeclinedResult builds an MCP tools/call error result carrying d (with
// error="approval_declined") in structuredContent (Operations §6 MCP).
func MCPApprovalDeclinedResult(d Declined, text string) map[string]any {
	d.Error = poppy.CodeApprovalDeclined
	if strings.TrimSpace(text) == "" {
		if d.Reason != "" {
			text = d.Reason
		} else {
			text = "The approval was declined and the action was not performed."
		}
	}
	return map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"structuredContent": d,
	}
}

// ExtractMCPApproval extracts an Approval from an MCP tools/call params._meta map
// under "personalagentprotocol.org/approval" (Operations §6 MCP).
// Returns (nil, false, nil) when the key is absent. Unknown fields are ignored and
// input_type is cleared when approver is "agent".
func ExtractMCPApproval(meta map[string]any) (*Approval, bool, error) {
	if len(meta) == 0 {
		return nil, false, nil
	}
	rawVal, ok := meta[MCPApprovalMetaKey]
	if !ok || rawVal == nil {
		return nil, false, nil
	}
	encoded, err := json.Marshal(rawVal)
	if err != nil {
		return nil, true, fmt.Errorf("encode MCP approval metadata: %w", err)
	}
	if !isJSONObject(encoded) {
		return nil, true, errors.New("MCP approval metadata must be a JSON object")
	}
	var a Approval
	if err := json.Unmarshal(encoded, &a); err != nil {
		return nil, true, fmt.Errorf("decode MCP approval metadata: %w", err)
	}
	a.normalizeReceived()
	if err := a.Validate(); err != nil {
		return nil, true, err
	}
	return &a, true, nil
}

// MarshalTerms encodes v as a canonical JSON object suitable for Operation.Terms.
func MarshalTerms(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal terms: %w", err)
	}
	canon, err := CanonicalTerms(raw)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(canon), nil
}

// CanonicalTerms validates that raw is a single JSON object and returns its
// canonical byte form: no insignificant whitespace, object keys sorted byte-wise,
// and JSON number spellings preserved verbatim.
func CanonicalTerms(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("terms must be valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", errors.New("terms contains trailing JSON content")
	}
	if _, ok := v.(map[string]any); !ok {
		return "", errors.New("terms must be a JSON object")
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, v); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(x.String())
	case string:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

// RevisionSigner computes and verifies stateless, HMAC-authenticated revision IDs
// of the form "<expUnix>-<tag>" (Operations §3). Because the tag commits to owner,
// channel, operation_id, canonical terms, and expires_at, a Company does not need
// to store unapproved operations in a database to prove that an incoming approval
// matches a revision it issued for the exact same terms and owner.
//
// In multi-replica deployments, pass the same secret key to NewRevisionSigner on
// every replica.
type RevisionSigner struct {
	secret []byte
}

// NewRevisionSigner constructs a RevisionSigner using secret (at least 16 bytes).
// If secret is empty, a fresh 32-byte random key is generated for single-process use.
func NewRevisionSigner(secret []byte) (*RevisionSigner, error) {
	if len(secret) == 0 {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate revision secret: %w", err)
		}
		return &RevisionSigner{secret: key}, nil
	}
	if len(secret) < 16 {
		return nil, errors.New("revision secret must be at least 16 bytes")
	}
	return &RevisionSigner{secret: slices.Clone(secret)}, nil
}

// Sign computes a revision ID binding (owner, channel, operationID, canonicalTerms, expiresAt).
// expiresAt is truncated to whole seconds (matching Unix second precision in the prefix).
func (s *RevisionSigner) Sign(owner Owner, channel Channel, operationID, canonicalTerms string, expiresAt time.Time) (string, error) {
	if s == nil || len(s.secret) == 0 {
		return "", errors.New("revision signer is not initialized")
	}
	if !ValidID(operationID) {
		return "", fmt.Errorf("invalid operation_id %q", operationID)
	}
	expUnix := expiresAt.UTC().Unix()
	tag := s.tag(owner, channel, operationID, canonicalTerms, expUnix)
	return fmt.Sprintf("%d-%s", expUnix, tag), nil
}

// Verify checks that revision was issued by s for (owner, channel, operationID, canonicalTerms)
// and has not expired at now. On success it returns the revision's expiry timestamp.
func (s *RevisionSigner) Verify(owner Owner, channel Channel, operationID, canonicalTerms, revision string, now time.Time) (time.Time, bool) {
	if s == nil || len(s.secret) == 0 || !ValidID(operationID) || !ValidID(revision) {
		return time.Time{}, false
	}
	rawExp, gotTag, ok := strings.Cut(revision, "-")
	if !ok || rawExp == "" || gotTag == "" {
		return time.Time{}, false
	}
	expUnix, err := strconv.ParseInt(rawExp, 10, 64)
	// Only the spelling Sign writes: "0123-tag" would otherwise verify as "123-tag",
	// giving one revision many names.
	if err != nil || expUnix <= 0 || strconv.FormatInt(expUnix, 10) != rawExp {
		return time.Time{}, false
	}
	exp := time.Unix(expUnix, 0).UTC()
	if now.UTC().After(exp) {
		return time.Time{}, false
	}
	wantTag := s.tag(owner, channel, operationID, canonicalTerms, expUnix)
	if !hmac.Equal([]byte(gotTag), []byte(wantTag)) {
		return time.Time{}, false
	}
	return exp, true
}

func (s *RevisionSigner) tag(owner Owner, channel Channel, operationID, canonicalTerms string, expUnix int64) string {
	mac := hmac.New(sha256.New, s.secret)
	writeLenPrefixed(mac, "poppy-operations-v3")
	writeLenPrefixed(mac, owner.ClientID)
	writeLenPrefixed(mac, owner.UserID)
	writeLenPrefixed(mac, owner.AccountID)
	writeLenPrefixed(mac, string(channel))
	writeLenPrefixed(mac, operationID)
	writeLenPrefixed(mac, canonicalTerms)
	writeLenPrefixed(mac, strconv.FormatInt(expUnix, 10))
	sum := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:18]) // 24 base64url chars (144 bits)
}

func writeLenPrefixed(w io.Writer, s string) {
	_, _ = io.WriteString(w, strconv.Itoa(len(s)))
	_, _ = io.WriteString(w, ":")
	_, _ = io.WriteString(w, s)
	_, _ = io.WriteString(w, ";")
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	var m map[string]json.RawMessage
	return json.Unmarshal(trimmed, &m) == nil && m != nil
}
