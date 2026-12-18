package poppy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ProtocolVersion is the Personal Agent Protocol version implemented by this SDK.
const ProtocolVersion = "1.0"

// HTTP headers defined or used by the Personal Agent Protocol.
const (
	HeaderSession       = "Poppy-Session"
	HeaderVersion       = "Poppy-Version"
	HeaderExtensions    = "Poppy-Extensions"
	HeaderApproval      = "Poppy-Approval"
	HeaderOperation     = "Poppy-Operation"
	HeaderDPoP          = "DPoP"
	HeaderAuthorization = "Authorization"
)

// JWT typ header values defined by Poppy and RFC 9449.
const (
	TypSessionJWT    = "poppy-session+jwt"
	TypDelegationJWT = "poppy-delegation+jwt"
	TypDPoPJWT       = "dpop+jwt"
)

// ClientAssertionTypeJWTBearer is the RFC 7523 OAuth client assertion type URI.
//
//nolint:gosec // RFC 7523 standard URI constant, not a credential
const ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Well-known discovery paths defined by Poppy and RFC 8414/9728.
const (
	WellKnownPoppyPath               = "/.well-known/poppy.json"
	WellKnownProtectedResourcePath   = "/.well-known/oauth-protected-resource"
	WellKnownAuthorizationServerPath = "/.well-known/oauth-authorization-server"
)

// Protocol error codes (Poppy 1.0 §3.3, §3.4, §5.3, §5.5, §7, §8.2, §8.13, §9.3).
const (
	CodeInvalidSession         = "invalid_session"
	CodeSessionEnded           = "session_ended"
	CodeVersionUnsupported     = "version_unsupported"
	CodeExtensionRequired      = "extension_required"
	CodeVersionMismatch        = "version_mismatch"
	CodeInvalidClient          = "invalid_client"
	CodeUnauthorizedClient     = "unauthorized_client"
	CodeInvalidToken           = "invalid_token"
	CodeInsufficientScope      = "insufficient_scope"
	CodeInvalidRequest         = "invalid_request"
	CodeInvalidCursor          = "invalid_cursor"
	CodeConversationNotFound   = "conversation_not_found"
	CodeConversationClosed     = "conversation_closed"
	CodeRequestIDConflict      = "request_id_conflict"
	CodeDirectConversationOpen = "direct_conversation_open"
	CodeApprovalRequired       = "approval_required"
	CodeApprovalDeclined       = "approval_declined"
)

// Error represents a structured Poppy JSON protocol error (error.schema.json).
type Error struct {
	Code            string `json:"error"`
	Description     string `json:"error_description,omitempty"`
	Extension       string `json:"extension,omitempty"`
	ConversationID  string `json:"conversation_id,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	HTTPStatus      int    `json:"-"`
	Cause           error  `json:"-"`
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Description != "" {
		return fmt.Sprintf("poppy %s: %s", e.Code, e.Description)
	}
	return "poppy " + e.Code
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// StatusCode returns the HTTP status code for this protocol error.
func (e *Error) StatusCode() int {
	if e == nil {
		return http.StatusInternalServerError
	}
	if e.HTTPStatus > 0 {
		return e.HTTPStatus
	}
	switch e.Code {
	case CodeInvalidSession, CodeSessionEnded, CodeVersionUnsupported, CodeInvalidRequest, CodeInvalidCursor:
		return http.StatusBadRequest
	case CodeExtensionRequired, CodeInsufficientScope, CodeApprovalRequired, CodeApprovalDeclined:
		return http.StatusForbidden
	case CodeConversationNotFound:
		return http.StatusNotFound
	case CodeVersionMismatch, CodeConversationClosed, CodeRequestIDConflict, CodeDirectConversationOpen:
		return http.StatusConflict
	case CodeInvalidClient, CodeInvalidToken:
		return http.StatusUnauthorized
	default:
		return http.StatusBadRequest
	}
}

// WriteJSON writes the Poppy protocol error as an HTTP JSON response with
// Cache-Control: no-store.
func (e *Error) WriteJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.StatusCode())
	_ = json.NewEncoder(w).Encode(e)
}

// Challenge represents an OAuth WWW-Authenticate challenge (RFC 6750 / RFC 9449 / RFC 9728).
type Challenge struct {
	Scheme           string // "Bearer" or "DPoP" (defaults to "Bearer")
	Realm            string
	Error            string // e.g. "invalid_token", "insufficient_scope"
	ErrorDescription string
	Scope            string
	ResourceMetadata string // RFC 9728 §5.1 resource_metadata URL (required on MCP servers)
}

// String formats a Challenge as a WWW-Authenticate header value.
func (c Challenge) String() string {
	scheme := c.Scheme
	if scheme == "" {
		scheme = "Bearer"
	}
	var params []string
	add := func(k, v string) {
		if v == "" {
			return
		}
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v)
		params = append(params, fmt.Sprintf(`%s="%s"`, k, escaped))
	}
	add("realm", c.Realm)
	add("error", c.Error)
	add("error_description", c.ErrorDescription)
	add("scope", c.Scope)
	add("resource_metadata", c.ResourceMetadata)
	if len(params) == 0 {
		return scheme
	}
	return scheme + " " + strings.Join(params, ", ")
}

// WriteWWWAuthenticate writes an HTTP 401/403 OAuth error response with a WWW-Authenticate header.
func WriteWWWAuthenticate(w http.ResponseWriter, status int, challenges ...Challenge) {
	if status <= 0 {
		status = http.StatusUnauthorized
	}
	parts := make([]string, 0, len(challenges))
	for _, c := range challenges {
		parts = append(parts, c.String())
	}
	if len(parts) > 0 {
		w.Header().Set("WWW-Authenticate", strings.Join(parts, ", "))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

// InvalidSession constructs an HTTP 400 invalid_session protocol error.
func InvalidSession(description string, cause ...error) *Error {
	var c error
	if len(cause) > 0 {
		c = cause[0]
	}
	return &Error{
		Code:        CodeInvalidSession,
		Description: description,
		HTTPStatus:  http.StatusBadRequest,
		Cause:       c,
	}
}

// SessionEnded constructs an HTTP 400 session_ended protocol error.
func SessionEnded(description string) *Error {
	return &Error{
		Code:        CodeSessionEnded,
		Description: description,
		HTTPStatus:  http.StatusBadRequest,
	}
}

// VersionUnsupported constructs an HTTP 400 version_unsupported protocol error.
func VersionUnsupported(description string) *Error {
	return &Error{
		Code:        CodeVersionUnsupported,
		Description: description,
		HTTPStatus:  http.StatusBadRequest,
	}
}

// ExtensionRequired constructs an HTTP 403 extension_required protocol error.
func ExtensionRequired(extension, description string) *Error {
	return &Error{
		Code:        CodeExtensionRequired,
		Extension:   extension,
		Description: description,
		HTTPStatus:  http.StatusForbidden,
	}
}

// InvalidRequest constructs an HTTP 400 invalid_request protocol error.
func InvalidRequest(description string) *Error {
	return &Error{
		Code:        CodeInvalidRequest,
		Description: description,
		HTTPStatus:  http.StatusBadRequest,
	}
}

// InvalidCursor constructs an HTTP 400 invalid_cursor protocol error.
func InvalidCursor(description string) *Error {
	return &Error{
		Code:        CodeInvalidCursor,
		Description: description,
		HTTPStatus:  http.StatusBadRequest,
	}
}

// ConversationNotFound constructs an HTTP 404 conversation_not_found protocol error.
func ConversationNotFound(description string) *Error {
	return &Error{
		Code:        CodeConversationNotFound,
		Description: description,
		HTTPStatus:  http.StatusNotFound,
	}
}

// ConversationClosed constructs an HTTP 409 conversation_closed protocol error.
func ConversationClosed(description string) *Error {
	return &Error{
		Code:        CodeConversationClosed,
		Description: description,
		HTTPStatus:  http.StatusConflict,
	}
}

// RequestIDConflict constructs an HTTP 409 request_id_conflict protocol error.
func RequestIDConflict(description string) *Error {
	return &Error{
		Code:        CodeRequestIDConflict,
		Description: description,
		HTTPStatus:  http.StatusConflict,
	}
}

// DirectConversationOpen constructs an HTTP 409 direct_conversation_open protocol error.
func DirectConversationOpen(conversationID, description string) *Error {
	return &Error{
		Code:           CodeDirectConversationOpen,
		ConversationID: conversationID,
		Description:    description,
		HTTPStatus:     http.StatusConflict,
	}
}

// Version represents a parsed major.minor Poppy protocol version.
type Version struct {
	Major int
	Minor int
}

func (v Version) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

var versionRE = regexp.MustCompile(`^([0-9]+)\.([0-9]+)$`)

// ParseVersion parses a strict "major.minor" protocol version string.
func ParseVersion(raw string) (Version, error) {
	m := versionRE.FindStringSubmatch(raw)
	if m == nil {
		return Version{}, fmt.Errorf("invalid protocol version %q", raw)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return Version{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}
	minor, err := strconv.Atoi(m[2])
	if err != nil {
		return Version{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
	}
	return Version{Major: major, Minor: minor}, nil
}

// CompatibleVersion reports whether two Poppy protocol versions are compatible
// according to §3.4: same major version, and before 1.0, same minor version.
func CompatibleVersion(a, b string) bool {
	va, err := ParseVersion(a)
	if err != nil {
		return false
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return false
	}
	if va.Major != vb.Major {
		return false
	}
	if va.Major == 0 {
		return va.Minor == vb.Minor
	}
	return true
}

// MatchSupportedVersion reports whether requested is compatible with at least
// one version in served.
func MatchSupportedVersion(requested string, served []string) bool {
	if _, err := ParseVersion(requested); err != nil {
		return false
	}
	for _, s := range served {
		if CompatibleVersion(requested, s) {
			return true
		}
	}
	return false
}

// SelectVersion picks the newest version from companyVersions that is compatible
// with at least one version in agentVersions (§3.4).
func SelectVersion(agentVersions, companyVersions []string) (string, bool) {
	var bestStr string
	var bestVer Version
	found := false
	for _, cv := range companyVersions {
		parsed, err := ParseVersion(cv)
		if err != nil {
			continue
		}
		if !MatchSupportedVersion(cv, agentVersions) {
			continue
		}
		if !found || parsed.Major > bestVer.Major || (parsed.Major == bestVer.Major && parsed.Minor > bestVer.Minor) {
			bestStr = cv
			bestVer = parsed
			found = true
		}
	}
	return bestStr, found
}

// ExtensionDeclaration represents a single item parsed from Poppy-Extensions (§3.4).
type ExtensionDeclaration struct {
	Name    string
	Version string
}

// ParseExtensionsHeader parses the RFC 9651 Structured Field List of Strings
// used in the Poppy-Extensions header (e.g. `"operations";v="1", "example.com/gift-wrap";v="2"`).
// Per Poppy §3.4 and RFC 9651 §4.2, an empty or malformed header returns nil
// (declaring no extensions).
func ParseExtensionsHeader(raw string) []ExtensionDeclaration {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	var decls []ExtensionDeclaration
	pos := 0
	for pos < len(s) {
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos >= len(s) {
			return nil
		}
		name, nextPos, ok := parseSFString(s, pos)
		if !ok || name == "" {
			return nil
		}
		pos = nextPos
		version := ""
		// Parse optional RFC 9651 parameters (;key=value)
		for pos < len(s) && s[pos] == ';' {
			pos++
			for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
				pos++
			}
			keyStart := pos
			if pos >= len(s) || !isSFKeyStart(s[pos]) {
				return nil
			}
			pos++
			for pos < len(s) && isSFKeyChar(s[pos]) {
				pos++
			}
			key := s[keyStart:pos]
			if pos < len(s) && s[pos] == '=' {
				pos++
				if pos >= len(s) {
					return nil
				}
				if s[pos] == '"' {
					val, afterVal, ok := parseSFString(s, pos)
					if !ok {
						return nil
					}
					pos = afterVal
					if key == "v" {
						version = val
					}
				} else {
					// Skip non-string bare parameter token/boolean/integer
					valStart := pos
					for pos < len(s) && s[pos] != ';' && s[pos] != ',' && s[pos] != ' ' && s[pos] != '\t' {
						pos++
					}
					if pos == valStart {
						return nil
					}
				}
			}
		}
		if version != "" {
			decls = append(decls, ExtensionDeclaration{Name: name, Version: version})
		}
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos < len(s) {
			if s[pos] != ',' {
				return nil
			}
			pos++
			for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
				pos++
			}
			if pos >= len(s) {
				// Trailing comma is invalid in RFC 9651.
				return nil
			}
		}
	}
	return decls
}

// FormatExtensionsHeader formats extension declarations as an RFC 9651 List of Strings.
func FormatExtensionsHeader(decls []ExtensionDeclaration) string {
	if len(decls) == 0 {
		return ""
	}
	parts := make([]string, 0, len(decls))
	for _, d := range decls {
		if d.Name == "" || d.Version == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s;v=%s", formatSFString(d.Name), formatSFString(d.Version)))
	}
	return strings.Join(parts, ", ")
}

// HasExtension reports whether decls declares the exact extension name and version (§3.3–§3.4).
func HasExtension(decls []ExtensionDeclaration, name, version string) bool {
	for _, d := range decls {
		if d.Name == name && d.Version == version {
			return true
		}
	}
	return false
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

func isSFKeyStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || c == '*'
}

func isSFKeyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*'
}

// RequestInput is a framework-neutral representation of an HTTP request.
// It allows verification from net/http, Fiber v3, Gin, Echo, or gRPC gateways
// without constructing or mutating an *http.Request.
type RequestInput struct {
	Method              string
	URL                 string
	SessionHeader       string
	VersionHeader       string
	ExtensionsHeader    string
	ApprovalHeader      string
	AuthorizationHeader string
	DPoPHeader          string
	RawQuery            string
}

// RequestInputFromHTTP builds a RequestInput from a standard *http.Request.
//
// If publicBaseURL is non-empty (recommended behind TLS-terminating reverse proxies,
// e.g. "https://api.example.com"), its scheme and host are used to construct the
// public request URL instead of trusting r.Host / X-Forwarded-* headers.
func RequestInputFromHTTP(r *http.Request, publicBaseURL string) RequestInput {
	rawURL := buildPublicURL(r, publicBaseURL)
	return RequestInput{
		Method:              r.Method,
		URL:                 rawURL,
		SessionHeader:       r.Header.Get(HeaderSession),
		VersionHeader:       r.Header.Get(HeaderVersion),
		ExtensionsHeader:    r.Header.Get(HeaderExtensions),
		ApprovalHeader:      r.Header.Get(HeaderApproval),
		AuthorizationHeader: r.Header.Get(HeaderAuthorization),
		DPoPHeader:          r.Header.Get(HeaderDPoP),
		RawQuery:            r.URL.RawQuery,
	}
}

func buildPublicURL(r *http.Request, publicBaseURL string) string {
	// EscapedPath, not Path: Path is decoded, so a request for /a%3Fb has Path
	// "/a?b", and writing that into a URL would turn "?b" into a query (and
	// "%23" into a fragment) that NormalizeHTU then drops, making the request
	// look like one for /a.
	path := "/"
	if r.URL != nil {
		if p := r.URL.EscapedPath(); p != "" {
			path = p
		}
	}
	if publicBaseURL != "" {
		base := strings.TrimRight(publicBaseURL, "/")
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if r.URL != nil && r.URL.RawQuery != "" {
			return base + path + "?" + r.URL.RawQuery
		}
		return base + path
	}
	scheme := "https"
	if r.URL != nil && r.URL.Scheme != "" {
		scheme = r.URL.Scheme
	} else if r.TLS == nil {
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			first, _, _ := strings.Cut(proto, ",")
			scheme = strings.TrimSpace(first)
		} else {
			scheme = "http"
		}
	}
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	u := scheme + "://" + host + path
	if r.URL != nil && r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery
	}
	return u
}

// NormalizeHTU normalizes a request URL to the htu form defined by RFC 9449 §4.2:
// lowercase scheme and host, default port stripped, no query or fragment.
func NormalizeHTU(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("URL missing host")
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	isDefaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if port != "" && !isDefaultPort {
		if strings.Contains(host, ":") {
			host = "[" + host + "]:" + port
		} else {
			host = host + ":" + port
		}
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

// AccessTokenHash computes the RFC 9449 / Poppy `ath` claim:
// base64url(SHA-256(ASCII(access_token))).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ExtractAuthorizationToken extracts the scheme ("Bearer" or "DPoP") and token
// from an HTTP Authorization header.
func ExtractAuthorizationToken(authHeader string) (scheme, token string, ok bool) {
	trimmed := strings.TrimSpace(authHeader)
	rawScheme, rest, found := strings.Cut(trimmed, " ")
	if !found || rawScheme == "" {
		return "", "", false
	}
	tok := strings.TrimSpace(rest)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", "", false
	}
	switch strings.ToLower(rawScheme) {
	case "bearer":
		return "Bearer", tok, true
	case "dpop":
		return "DPoP", tok, true
	default:
		return "", "", false
	}
}

// IsMalformedTokenAuthorization reports whether authHeader names the Bearer or
// DPoP scheme but carries no token that ExtractAuthorizationToken can extract:
// the scheme alone, a tab instead of the space after it, or more than one token
// ("Bearer a b"). A verifier that treated such a header as "no access token"
// would skip the token's binding (the Session JWT's ath) while the application
// behind it, parsing the header its own way, might still use the token.
func IsMalformedTokenAuthorization(authHeader string) bool {
	trimmed := strings.TrimSpace(authHeader)
	scheme := trimmed
	if i := strings.IndexAny(trimmed, " \t"); i >= 0 {
		scheme = trimmed[:i]
	}
	switch strings.ToLower(scheme) {
	case "bearer", "dpop":
	default:
		return false
	}
	_, _, ok := ExtractAuthorizationToken(authHeader)
	return !ok
}

var urlSecretParamNames = map[string]struct{}{
	"access_token":  {},
	"token":         {},
	"poppy_session": {},
	"poppy-session": {},
	"session_jwt":   {},
}

// HasURLSecret reports whether rawQuery (or query inside rawURL) appears to pass
// an access token or Session JWT via URL query parameters, which Poppy §5.6 forbids.
func HasURLSecret(rawURL, rawQuery string) bool {
	q := rawQuery
	if q == "" && rawURL != "" {
		if _, after, ok := strings.Cut(rawURL, "?"); ok {
			q, _, _ = strings.Cut(after, "#")
		}
	}
	if q == "" {
		return false
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return false
	}
	for k, v := range vals {
		if _, forbidden := urlSecretParamNames[strings.ToLower(k)]; forbidden {
			for _, item := range v {
				if strings.TrimSpace(item) != "" {
					return true
				}
			}
		}
	}
	return false
}
