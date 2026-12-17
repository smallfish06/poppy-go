package operations

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"

	"github.com/smallfish06/poppy-go"
)

// WebsiteHeader represents the Poppy-Operation RFC 9651 Dictionary header returned
// by a Company's website on HTTP 403 responses for joined browsers (Operations §4).
type WebsiteHeader struct {
	SID string
	Ref string
}

// ParseApprovalHeader parses an RFC 9651 Dictionary Structured Field from the
// Poppy-Approval HTTP request header (Operations §6 APIs & Websites).
//
// Per Operations §6:
//   - operation_id, revision, approver, input_type, and reference are Strings;
//   - approved_at is an Integer (Unix seconds);
//   - unknown dictionary members (of any RFC 9651 type) are parsed and ignored;
//   - input_type is ignored when approver is "agent".
func ParseApprovalHeader(raw string) (*Approval, error) {
	dict, err := parseSFDictionary(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid Poppy-Approval header: %w", err)
	}
	if len(dict) == 0 {
		return nil, errors.New("empty Poppy-Approval header")
	}

	var a Approval
	if v, ok := dict["operation_id"]; ok {
		s, ok := v.(sfString)
		if !ok {
			return nil, errors.New("Poppy-Approval operation_id must be a string")
		}
		a.OperationID = string(s)
	}
	if v, ok := dict["revision"]; ok {
		s, ok := v.(sfString)
		if !ok {
			return nil, errors.New("Poppy-Approval revision must be a string")
		}
		a.Revision = string(s)
	}
	if v, ok := dict["approver"]; ok {
		s, ok := v.(sfString)
		if !ok {
			return nil, errors.New("Poppy-Approval approver must be a string")
		}
		a.Approver = string(s)
	}
	if v, ok := dict["approved_at"]; ok {
		n, ok := v.(sfInteger)
		if !ok {
			return nil, errors.New("Poppy-Approval approved_at must be an integer")
		}
		a.ApprovedAt = new(int64(n))
	}
	if v, ok := dict["input_type"]; ok {
		s, ok := v.(sfString)
		if !ok {
			return nil, errors.New("Poppy-Approval input_type must be a string")
		}
		a.InputType = string(s)
	}
	if v, ok := dict["reference"]; ok {
		s, ok := v.(sfString)
		if !ok {
			return nil, errors.New("Poppy-Approval reference must be a string")
		}
		a.Reference = string(s)
	}

	a.normalizeReceived()
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("invalid Poppy-Approval header: %w", err)
	}
	return &a, nil
}

// FormatApprovalHeader serializes a as an RFC 9651 Dictionary Structured Field
// suitable for the Poppy-Approval HTTP header (Operations §6).
func FormatApprovalHeader(a Approval) (string, error) {
	if err := a.ValidateForSend(); err != nil {
		return "", err
	}
	parts := make([]string, 0, 6)
	parts = append(parts, "operation_id="+formatSFString(a.OperationID))
	parts = append(parts, "revision="+formatSFString(a.Revision))
	parts = append(parts, "approver="+formatSFString(a.Approver))
	if a.ApprovedAt != nil {
		parts = append(parts, "approved_at="+strconv.FormatInt(*a.ApprovedAt, 10))
	}
	if a.InputType != "" {
		if !isPrintableASCII(a.InputType) {
			return "", errors.New("input_type must contain only printable ASCII characters for RFC 9651 header")
		}
		parts = append(parts, "input_type="+formatSFString(a.InputType))
	}
	if a.Reference != "" {
		parts = append(parts, "reference="+formatSFString(a.Reference))
	}
	return strings.Join(parts, ", "), nil
}

// ParseOperationHeader parses the Poppy-Operation RFC 9651 Dictionary header
// (sid="..." and ref="...") returned by a Company's website (Operations §4).
func ParseOperationHeader(raw string) (WebsiteHeader, error) {
	dict, err := parseSFDictionary(raw)
	if err != nil {
		return WebsiteHeader{}, fmt.Errorf("invalid Poppy-Operation header: %w", err)
	}
	sidVal, hasSID := dict["sid"]
	refVal, hasRef := dict["ref"]
	if !hasSID || !hasRef {
		return WebsiteHeader{}, errors.New("Poppy-Operation header requires sid and ref")
	}
	sid, okSID := sidVal.(sfString)
	ref, okRef := refVal.(sfString)
	if !okSID || !okRef {
		return WebsiteHeader{}, errors.New("Poppy-Operation sid and ref must be strings")
	}
	if strings.TrimSpace(string(sid)) == "" {
		return WebsiteHeader{}, errors.New("Poppy-Operation sid must not be empty")
	}
	if !ValidRef(string(ref)) {
		return WebsiteHeader{}, fmt.Errorf("Poppy-Operation ref %q is invalid", string(ref))
	}
	return WebsiteHeader{SID: string(sid), Ref: string(ref)}, nil
}

// FormatOperationHeader formats a Poppy-Operation RFC 9651 Dictionary header
// containing sid and ref (Operations §4 Websites).
func FormatOperationHeader(sid, ref string) (string, error) {
	if strings.TrimSpace(sid) == "" || !isPrintableASCII(sid) {
		return "", errors.New("sid must be non-empty printable ASCII")
	}
	if !ValidRef(ref) {
		return "", fmt.Errorf("ref %q must be 1..2048 characters from [A-Za-z0-9._-]", ref)
	}
	return fmt.Sprintf("sid=%s, ref=%s", formatSFString(sid), formatSFString(ref)), nil
}

// WriteWebsiteApprovalRequired writes a website HTTP 403 response carrying the
// Poppy-Operation header without embedding the operation terms in the body
// (Operations §4 Websites).
//
// If r's Accept header indicates a JSON request (e.g. fetch/XHR), it responds with
// application/json `{"error":"approval_required"}`; otherwise it writes an HTML
// waiting page (using htmlBody if non-empty, or a safe default page).
func WriteWebsiteApprovalRequired(w http.ResponseWriter, r *http.Request, sid, ref, htmlBody string) error {
	hdr, err := FormatOperationHeader(sid, ref)
	if err != nil {
		return err
	}
	w.Header().Set(poppy.HeaderOperation, hdr)
	w.Header().Set("Cache-Control", "no-store")

	if r != nil && prefersJSON(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": poppy.CodeApprovalRequired,
		})
		return nil
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if strings.TrimSpace(htmlBody) == "" {
		htmlBody = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Waiting for approval</title></head><body><p>This action is waiting for your approval in your personal agent.</p></body></html>`
	}
	_, _ = w.Write([]byte(htmlBody))
	return nil
}

// DefaultWebsiteWaitingPage renders a safe HTML waiting page with an optional
// human-readable action description (escaped against HTML injection).
func DefaultWebsiteWaitingPage(actionDescription string) string {
	msg := "This action is waiting for your approval in your personal agent."
	if strings.TrimSpace(actionDescription) != "" {
		msg = html.EscapeString(actionDescription) + " is waiting for your approval in your personal agent."
	}
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Waiting for approval</title></head><body><p>` + msg + `</p></body></html>`
}

func prefersJSON(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	for part := range strings.SplitSeq(accept, ",") {
		media, _, _ := strings.Cut(part, ";")
		m := strings.ToLower(strings.TrimSpace(media))
		if m == "application/json" || strings.HasSuffix(m, "+json") {
			return true
		}
		if m == "text/html" || m == "application/xhtml+xml" {
			return false
		}
	}
	return false
}

// --- RFC 9651 Structured Field Dictionary parser & serializer ---

type sfValue interface{ isSFValue() }

type sfString string
type sfInteger int64
type sfOther struct{}

func (sfString) isSFValue()  {}
func (sfInteger) isSFValue() {}
func (sfOther) isSFValue()   {}

// parseSFDictionary parses a subset-complete RFC 9651 Dictionary, preserving
// String and Integer bare item values and skipping all other valid RFC 9651
// bare items, inner lists, and parameters.
func parseSFDictionary(raw string) (map[string]sfValue, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	out := make(map[string]sfValue)
	pos := 0
	for pos < len(s) {
		pos = skipSP(s, pos)
		if pos >= len(s) {
			return nil, errors.New("unexpected end of dictionary")
		}
		key, nextPos, ok := parseSFKey(s, pos)
		if !ok {
			return nil, fmt.Errorf("invalid dictionary key at offset %d", pos)
		}
		pos = nextPos

		var val sfValue
		if pos < len(s) && s[pos] == '=' {
			pos++
			if pos >= len(s) {
				return nil, fmt.Errorf("missing value for key %q", key)
			}
			var err error
			val, pos, err = parseSFMemberValue(s, pos)
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", key, err)
			}
		} else {
			// RFC 9651 §4.2.2: omitted value defaults to boolean true (?1).
			val = sfOther{}
		}

		// Skip optional RFC 9651 parameters (;k=v).
		var err error
		pos, err = skipSFParams(s, pos)
		if err != nil {
			return nil, fmt.Errorf("key %q parameters: %w", key, err)
		}

		out[key] = val
		pos = skipOWS(s, pos)
		if pos < len(s) {
			if s[pos] != ',' {
				return nil, fmt.Errorf("expected ',' at offset %d, got %q", pos, s[pos])
			}
			pos++
			pos = skipOWS(s, pos)
			if pos >= len(s) {
				return nil, errors.New("trailing comma in dictionary")
			}
		}
	}
	return out, nil
}

func parseSFMemberValue(s string, pos int) (sfValue, int, error) {
	if pos >= len(s) {
		return nil, pos, errors.New("unexpected end of member value")
	}
	if s[pos] == '(' {
		end, err := skipSFInnerList(s, pos)
		if err != nil {
			return nil, pos, err
		}
		return sfOther{}, end, nil
	}
	return parseSFBareItem(s, pos)
}

func parseSFBareItem(s string, pos int) (sfValue, int, error) {
	if pos >= len(s) {
		return nil, pos, errors.New("unexpected end of bare item")
	}
	switch c := s[pos]; {
	case c == '"':
		str, nextPos, ok := parseSFString(s, pos)
		if !ok {
			return nil, pos, errors.New("malformed string")
		}
		return sfString(str), nextPos, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return parseSFNumber(s, pos)
	case c == '?':
		if pos+1 >= len(s) || (s[pos+1] != '0' && s[pos+1] != '1') {
			return nil, pos, errors.New("malformed boolean")
		}
		return sfOther{}, pos + 2, nil
	case c == ':':
		pos++
		for pos < len(s) && s[pos] != ':' {
			if !isSFBase64Char(s[pos]) {
				return nil, pos, errors.New("malformed byte sequence")
			}
			pos++
		}
		if pos >= len(s) || s[pos] != ':' {
			return nil, pos, errors.New("unterminated byte sequence")
		}
		return sfOther{}, pos + 1, nil
	case c == '@':
		// RFC 9651 Date (@<integer>)
		_, nextPos, err := parseSFNumber(s, pos+1)
		if err != nil {
			return nil, pos, errors.New("malformed date")
		}
		return sfOther{}, nextPos, nil
	case c == '%':
		// RFC 9651 Display String (%"...")
		if pos+1 >= len(s) || s[pos+1] != '"' {
			return nil, pos, errors.New("malformed display string")
		}
		_, nextPos, ok := parseSFString(s, pos+1)
		if !ok {
			return nil, pos, errors.New("malformed display string")
		}
		return sfOther{}, nextPos, nil
	case isSFTokenStart(c):
		pos++
		for pos < len(s) && isSFTokenChar(s[pos]) {
			pos++
		}
		return sfOther{}, pos, nil
	default:
		return nil, pos, fmt.Errorf("unexpected character %q", c)
	}
}

func parseSFNumber(s string, pos int) (sfValue, int, error) {
	start := pos
	if pos < len(s) && s[pos] == '-' {
		pos++
	}
	digitsStart := pos
	for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
		pos++
	}
	intDigits := pos - digitsStart
	if intDigits == 0 {
		return nil, start, errors.New("malformed number")
	}
	if pos < len(s) && s[pos] == '.' {
		// Decimal: <= 12 integer digits and 1..3 fractional digits (RFC 9651 §3.3.2).
		if intDigits > 12 {
			return nil, start, errors.New("decimal integer part too long")
		}
		pos++
		fracStart := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		fracDigits := pos - fracStart
		if fracDigits < 1 || fracDigits > 3 {
			return nil, start, errors.New("malformed decimal fraction")
		}
		return sfOther{}, pos, nil
	}
	// Integer: <= 15 digits (RFC 9651 §3.3.1).
	if intDigits > 15 {
		return nil, start, errors.New("integer exceeds 15 digits")
	}
	n, err := strconv.ParseInt(s[start:pos], 10, 64)
	if err != nil {
		return nil, start, fmt.Errorf("parse integer: %w", err)
	}
	return sfInteger(n), pos, nil
}

func skipSFInnerList(s string, pos int) (int, error) {
	if pos >= len(s) || s[pos] != '(' {
		return pos, errors.New("expected '('")
	}
	pos++
	for pos < len(s) {
		pos = skipSP(s, pos)
		if pos >= len(s) {
			return pos, errors.New("unterminated inner list")
		}
		if s[pos] == ')' {
			return pos + 1, nil
		}
		var err error
		_, pos, err = parseSFBareItem(s, pos)
		if err != nil {
			return pos, err
		}
		pos, err = skipSFParams(s, pos)
		if err != nil {
			return pos, err
		}
		if pos < len(s) && s[pos] != ' ' && s[pos] != ')' {
			return pos, fmt.Errorf("expected SP or ')' in inner list at offset %d", pos)
		}
	}
	return pos, errors.New("unterminated inner list")
}

func skipSFParams(s string, pos int) (int, error) {
	for pos < len(s) && s[pos] == ';' {
		pos++
		pos = skipSP(s, pos)
		_, nextPos, ok := parseSFKey(s, pos)
		if !ok {
			return pos, fmt.Errorf("invalid parameter key at offset %d", pos)
		}
		pos = nextPos
		if pos < len(s) && s[pos] == '=' {
			pos++
			var err error
			_, pos, err = parseSFBareItem(s, pos)
			if err != nil {
				return pos, err
			}
		}
	}
	return pos, nil
}

func parseSFKey(s string, pos int) (string, int, bool) {
	if pos >= len(s) || !isSFKeyStart(s[pos]) {
		return "", pos, false
	}
	start := pos
	pos++
	for pos < len(s) {
		c := s[pos]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			pos++
			continue
		}
		break
	}
	return s[start:pos], pos, true
}

func parseSFString(s string, pos int) (string, int, bool) {
	if pos >= len(s) || s[pos] != '"' {
		return "", pos, false
	}
	pos++
	var b strings.Builder
	for pos < len(s) {
		c := s[pos]
		if c == '\\' {
			pos++
			if pos >= len(s) || (s[pos] != '"' && s[pos] != '\\') {
				return "", pos, false
			}
			b.WriteByte(s[pos])
			pos++
			continue
		}
		if c == '"' {
			return b.String(), pos + 1, true
		}
		if c < 0x20 || c > 0x7e {
			return "", pos, false
		}
		b.WriteByte(c)
		pos++
	}
	return "", pos, false
}

func formatSFString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

func isPrintableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func isSFBase64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
}

func isSFKeyStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || c == '*'
}

func isSFTokenStart(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '*'
}

func isSFTokenChar(c byte) bool {
	if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~', ':', '/':
		return true
	default:
		return false
	}
}

func skipSP(s string, pos int) int {
	for pos < len(s) && s[pos] == ' ' {
		pos++
	}
	return pos
}

func skipOWS(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	return pos
}
