// Package discovery builds, validates, and serves Personal Agent Protocol (Poppy 1.0)
// discovery documents (/.well-known/poppy.json) as well as RFC 9728 Protected Resource
// Metadata and RFC 8414 OAuth Authorization Server Metadata required by Poppy §3.
package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/smallfish06/poppy-go"
)

// DefaultMaxAge is the default Cache-Control max-age for discovery documents.
const DefaultMaxAge = 5 * time.Minute

// Standard API types defined by Poppy 1.0 §7.
const (
	APITypeOpenAPI = "openapi"
	APITypeMCP     = "mcp"
)

// AgentProtocolPoppy is the standard Company Agent protocol type defined by Poppy 1.0 §8.
const AgentProtocolPoppy = "poppy"

// Scope hint change levels defined by Poppy 1.0 §3.1 and §4.7.
const (
	ChangesNone         = "none"
	ChangesReversible   = "reversible"
	ChangesIrreversible = "irreversible"
)

// Standard OAuth grant types referenced by Poppy 1.0 §3.2 and §4.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	GrantMediatedSignIn    = "https://personalagentprotocol.org/grant/mediated-sign-in"
)

var (
	domainRE          = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+(:[1-9][0-9]{0,4})?$`)
	versionPatternRE  = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	scopeTokenRE      = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)
	domainExtensionRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+/\S+$`)

	reservedExtensions = map[string]struct{}{
		"browser-control":  {},
		"disclosures":      {},
		"links":            {},
		"mediated-sign-in": {},
		"operations":       {},
		"ucp":              {},
	}

	forbiddenMediatedFields = map[string]struct{}{
		"grant_type":            {},
		"scope":                 {},
		"client_id":             {},
		"client_secret":         {},
		"client_assertion":      {},
		"client_assertion_type": {},
		"resource":              {},
		"sign_in_id":            {},
		"one_time_code":         {},
	}
)

// Document represents the Poppy 1.0 discovery manifest served at /.well-known/poppy.json.
type Document struct {
	ProtocolVersion   string                      `json:"protocol_version"`
	SupportedVersions map[string]string           `json:"supported_versions,omitempty"`
	Organization      Organization                `json:"organization"`
	Auth              *Auth                       `json:"auth,omitempty"`
	Agent             *Agent                      `json:"agent,omitempty"`
	Tasks             *Tasks                      `json:"tasks,omitempty"`
	Web               *Web                        `json:"web,omitempty"`
	APIs              []API                       `json:"apis,omitempty"`
	Extensions        map[string][]ExtensionEntry `json:"extensions,omitempty"`
}

// Organization identifies the Company that publishes poppy.json (§3.1).
type Organization struct {
	Name    string `json:"name"`
	Domain  string `json:"domain"`
	LogoURI string `json:"logo_uri,omitempty"`
}

// Auth describes OAuth sign-in configuration and scope hints (§3.1, §3.2, §4.7).
type Auth struct {
	Issuer     string               `json:"issuer,omitempty"`
	Disabled   bool                 `json:"disabled,omitempty"`
	Scopes     map[string]string    `json:"scopes,omitempty"`
	ScopeHints map[string]ScopeHint `json:"scope_hints,omitempty"`
}

// ScopeHint describes the impact of granting a scope (§3.1, §4.7).
type ScopeHint struct {
	Changes      string `json:"changes"`
	PersonalData bool   `json:"personal_data"`
}

// Agent describes the Company's conversational support agent (§3.1, §8).
type Agent struct {
	Protocols []AgentProtocol `json:"protocols"`
}

// AgentProtocol declares a single conversation endpoint for the Company Agent.
type AgentProtocol struct {
	Type        string `json:"type"`
	Endpoint    string `json:"endpoint"`
	Description string `json:"description"`
	Access      string `json:"access,omitempty"`
}

// Tasks advertises the Company's task-coverage, skills, and feedback endpoint (§9).
type Tasks struct {
	Endpoint string `json:"endpoint"`
}

// Web describes website browsing and browser-session join settings (§3.1, §6).
type Web struct {
	BrowserSessionEndpoint string `json:"browser_session_endpoint,omitempty"`
	Disabled               bool   `json:"disabled,omitempty"`
	Unscoped               bool   `json:"unscoped,omitempty"`
}

// API declares an OpenAPI, MCP, or custom API endpoint (§3.1, §7).
type API struct {
	Type        string `json:"type"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

// ExtensionEntry declares one major version of a Poppy extension (§3.3).
type ExtensionEntry struct {
	Version  string          `json:"version"`
	Endpoint string          `json:"endpoint,omitempty"`
	Fields   []MediatedField `json:"fields,omitempty"`
	Scopes   []string        `json:"scopes,omitempty"`
}

// MediatedField defines a credential field for the mediated-sign-in v1 extension.
type MediatedField struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Secret bool   `json:"secret"`
}

// Validate enforces the Poppy 1.0 poppy.schema.json and MUST-level §3/§6 invariants.
func (d *Document) Validate() error {
	if d == nil {
		return errors.New("discovery document is nil")
	}
	var errs []error

	if !versionPatternRE.MatchString(d.ProtocolVersion) {
		errs = append(errs, fmt.Errorf("protocol_version %q must match major.minor", d.ProtocolVersion))
	}
	if strings.TrimSpace(d.Organization.Name) == "" {
		errs = append(errs, errors.New("organization.name is required"))
	}
	if !domainRE.MatchString(d.Organization.Domain) {
		errs = append(errs, fmt.Errorf("organization.domain %q is not a valid domain", d.Organization.Domain))
	}
	if d.Organization.LogoURI != "" {
		if err := validateHTTPSURL(d.Organization.LogoURI); err != nil {
			errs = append(errs, fmt.Errorf("organization.logo_uri: %w", err))
		}
	}

	if len(d.SupportedVersions) > 0 {
		for ver, rawURL := range d.SupportedVersions {
			if !versionPatternRE.MatchString(ver) {
				errs = append(errs, fmt.Errorf("supported_versions key %q must match major.minor", ver))
				continue
			}
			u, err := parseHTTPSURL(rawURL)
			if err != nil {
				errs = append(errs, fmt.Errorf("supported_versions[%q]: %w", ver, err))
				continue
			}
			if d.Organization.Domain != "" && !strings.EqualFold(u.Host, d.Organization.Domain) {
				errs = append(errs, fmt.Errorf("supported_versions[%q] host %q must match organization.domain %q", ver, u.Host, d.Organization.Domain))
			}
		}
	}

	if d.Agent == nil && d.Web == nil && len(d.APIs) == 0 {
		errs = append(errs, errors.New("at least one of agent, apis, or web is required"))
	}

	if d.Auth != nil {
		if d.Auth.Issuer != "" {
			if err := validateHTTPSURL(d.Auth.Issuer); err != nil {
				errs = append(errs, fmt.Errorf("auth.issuer: %w", err))
			}
		}
		for scope, desc := range d.Auth.Scopes {
			if !scopeTokenRE.MatchString(scope) {
				errs = append(errs, fmt.Errorf("auth.scopes key %q is not a valid OAuth scope token", scope))
			}
			if strings.TrimSpace(desc) == "" {
				errs = append(errs, fmt.Errorf("auth.scopes[%q] description must not be empty", scope))
			}
		}
		for scope, hint := range d.Auth.ScopeHints {
			if !scopeTokenRE.MatchString(scope) {
				errs = append(errs, fmt.Errorf("auth.scope_hints key %q is not a valid OAuth scope token", scope))
			}
			switch hint.Changes {
			case ChangesNone, ChangesReversible, ChangesIrreversible:
			default:
				errs = append(errs, fmt.Errorf("auth.scope_hints[%q].changes must be none, reversible, or irreversible", scope))
			}
		}
	}

	hasSignedInAccess := false
	if d.Agent != nil {
		if len(d.Agent.Protocols) == 0 {
			errs = append(errs, errors.New("agent.protocols must have at least one entry when agent is set"))
		}
		for i, p := range d.Agent.Protocols {
			if strings.TrimSpace(p.Type) == "" {
				errs = append(errs, fmt.Errorf("agent.protocols[%d].type is required", i))
			}
			if err := validateHTTPSURL(p.Endpoint); err != nil {
				errs = append(errs, fmt.Errorf("agent.protocols[%d].endpoint: %w", i, err))
			}
			if strings.TrimSpace(p.Description) == "" {
				errs = append(errs, fmt.Errorf("agent.protocols[%d].description is required", i))
			}
			if p.Type == AgentProtocolPoppy && p.Access == "signed_in" {
				hasSignedInAccess = true
			}
		}
	}

	if d.Tasks != nil {
		if err := validateHTTPSURL(d.Tasks.Endpoint); err != nil {
			errs = append(errs, fmt.Errorf("tasks.endpoint: %w", err))
		}
	}

	if d.Web != nil {
		if d.Web.BrowserSessionEndpoint != "" {
			if err := validateHTTPSURL(d.Web.BrowserSessionEndpoint); err != nil {
				errs = append(errs, fmt.Errorf("web.browser_session_endpoint: %w", err))
			}
		}
		if d.Web.Disabled {
			if d.Web.BrowserSessionEndpoint != "" {
				errs = append(errs, errors.New("web.disabled cannot be combined with web.browser_session_endpoint"))
			}
			if d.Agent == nil && len(d.APIs) == 0 {
				errs = append(errs, errors.New("web.disabled requires agent or apis"))
			}
		}
		if d.Web.Unscoped && d.Web.BrowserSessionEndpoint == "" {
			errs = append(errs, errors.New("web.unscoped requires web.browser_session_endpoint"))
		}
	}

	for i, api := range d.APIs {
		if strings.TrimSpace(api.Type) == "" {
			errs = append(errs, fmt.Errorf("apis[%d].type is required", i))
		}
		if err := validateHTTPSURL(api.URL); err != nil {
			errs = append(errs, fmt.Errorf("apis[%d].url: %w", i, err))
		}
		if strings.TrimSpace(api.Description) == "" {
			errs = append(errs, fmt.Errorf("apis[%d].description is required", i))
		}
	}

	hasMediatedSignIn := false
	for name, entries := range d.Extensions {
		if _, reserved := reservedExtensions[name]; !reserved && !domainExtensionRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("extension name %q must be a reserved protocol extension or start with a domain (e.g. example.com/ext)", name))
		}
		if len(entries) == 0 {
			errs = append(errs, fmt.Errorf("extensions[%q] must have at least one version entry", name))
			continue
		}
		if name == "mediated-sign-in" {
			hasMediatedSignIn = true
		}
		for i, entry := range entries {
			if strings.TrimSpace(entry.Version) == "" {
				errs = append(errs, fmt.Errorf("extensions[%q][%d].version is required", name, i))
			}
			if entry.Endpoint != "" {
				if err := validateHTTPSURL(entry.Endpoint); err != nil {
					errs = append(errs, fmt.Errorf("extensions[%q][%d].endpoint: %w", name, i, err))
				}
				if name == "operations" && (d.Web == nil || d.Web.BrowserSessionEndpoint == "") {
					errs = append(errs, fmt.Errorf("extensions[operations][%d].endpoint requires web.browser_session_endpoint", i))
				}
			}
			if name == "mediated-sign-in" && entry.Version == "1" {
				if len(entry.Fields) == 0 {
					errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].fields is required for version 1", i))
				}
				for j, f := range entry.Fields {
					if strings.TrimSpace(f.Name) == "" {
						errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].fields[%d].name is required", i, j))
					} else if _, bad := forbiddenMediatedFields[f.Name]; bad {
						errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].fields[%d].name %q is forbidden", i, j, f.Name))
					}
					if strings.TrimSpace(f.Label) == "" {
						errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].fields[%d].label is required", i, j))
					}
				}
				if len(entry.Scopes) == 0 {
					errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].scopes is required for version 1", i))
				}
				for j, s := range entry.Scopes {
					if !scopeTokenRE.MatchString(s) {
						errs = append(errs, fmt.Errorf("extensions[mediated-sign-in][%d].scopes[%d] %q is invalid", i, j, s))
					}
				}
			}
		}
	}

	if d.Auth != nil && d.Auth.Disabled {
		if hasSignedInAccess {
			errs = append(errs, errors.New("auth.disabled cannot be combined with agent.protocols[].access=signed_in"))
		}
		if hasMediatedSignIn {
			errs = append(errs, errors.New("auth.disabled cannot be combined with extensions.mediated-sign-in"))
		}
	}

	return errors.Join(errs...)
}

// ProtectedResourceMetadata represents RFC 9728 OAuth 2.0 Protected Resource Metadata
// used by Poppy §3.2 (domain discovery) and §7 (MCP/API resource binding).
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	ResourceName           string   `json:"resource_name,omitempty"`
	ResourceDocumentation  string   `json:"resource_documentation,omitempty"`
}

// Validate checks RFC 9728 and Poppy §3.2 requirements.
func (m *ProtectedResourceMetadata) Validate() error {
	if m == nil {
		return errors.New("protected resource metadata is nil")
	}
	var errs []error
	if err := validateHTTPSURL(m.Resource); err != nil {
		errs = append(errs, fmt.Errorf("resource: %w", err))
	}
	for i, as := range m.AuthorizationServers {
		if err := validateHTTPSURL(as); err != nil {
			errs = append(errs, fmt.Errorf("authorization_servers[%d]: %w", i, err))
		}
	}
	for i, s := range m.ScopesSupported {
		if !scopeTokenRE.MatchString(s) {
			errs = append(errs, fmt.Errorf("scopes_supported[%d] %q is invalid", i, s))
		}
	}
	if m.ResourceDocumentation != "" {
		if err := validateHTTPSURL(m.ResourceDocumentation); err != nil {
			errs = append(errs, fmt.Errorf("resource_documentation: %w", err))
		}
	}
	return errors.Join(errs...)
}

// AuthorizationServerMetadata represents RFC 8414 OAuth Authorization Server Metadata
// with the fields required by Poppy 1.0 §3.2 (authorization-server-metadata.schema.json).
type AuthorizationServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint,omitempty"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RequirePushedAuthorizationRequests         bool     `json:"require_pushed_authorization_requests,omitempty"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported,omitempty"`
	ResponseModesSupported                     []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	ProtectedResources                         []string `json:"protected_resources"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported,omitempty"`
	ServiceDocumentation                       string   `json:"service_documentation,omitempty"`
}

// Validate enforces Poppy 1.0 §3.2 authorization-server-metadata requirements.
func (m *AuthorizationServerMetadata) Validate() error {
	if m == nil {
		return errors.New("authorization server metadata is nil")
	}
	var errs []error
	if err := validateHTTPSURL(m.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("issuer: %w", err))
	}
	if err := validateHTTPSURL(m.TokenEndpoint); err != nil {
		errs = append(errs, fmt.Errorf("token_endpoint: %w", err))
	}
	if err := validateHTTPSURL(m.RevocationEndpoint); err != nil {
		errs = append(errs, fmt.Errorf("revocation_endpoint: %w", err))
	}
	if len(m.GrantTypesSupported) == 0 {
		errs = append(errs, errors.New("grant_types_supported is required"))
	} else {
		if !slices.Contains(m.GrantTypesSupported, GrantRefreshToken) {
			errs = append(errs, errors.New("grant_types_supported must include refresh_token"))
		}
		if slices.Contains(m.GrantTypesSupported, GrantAuthorizationCode) {
			if err := validateHTTPSURL(m.AuthorizationEndpoint); err != nil {
				errs = append(errs, fmt.Errorf("authorization_endpoint required for authorization_code grant: %w", err))
			}
		}
		if slices.Contains(m.GrantTypesSupported, GrantDeviceCode) {
			if err := validateHTTPSURL(m.DeviceAuthorizationEndpoint); err != nil {
				errs = append(errs, fmt.Errorf("device_authorization_endpoint required for device_code grant: %w", err))
			}
		}
	}
	if m.AuthorizationEndpoint != "" {
		if err := validateHTTPSURL(m.AuthorizationEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("authorization_endpoint: %w", err))
		}
	}
	if m.DeviceAuthorizationEndpoint != "" {
		if err := validateHTTPSURL(m.DeviceAuthorizationEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("device_authorization_endpoint: %w", err))
		}
	}
	if m.PushedAuthorizationRequestEndpoint != "" {
		if err := validateHTTPSURL(m.PushedAuthorizationRequestEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("pushed_authorization_request_endpoint: %w", err))
		}
	}
	if m.RequirePushedAuthorizationRequests && m.PushedAuthorizationRequestEndpoint == "" {
		errs = append(errs, errors.New("require_pushed_authorization_requests requires pushed_authorization_request_endpoint"))
	}
	if len(m.TokenEndpointAuthSigningAlgValuesSupported) > 0 {
		if !slices.Contains(m.TokenEndpointAuthSigningAlgValuesSupported, "ES256") ||
			!slices.Contains(m.TokenEndpointAuthSigningAlgValuesSupported, "PS384") {
			errs = append(errs, errors.New("token_endpoint_auth_signing_alg_values_supported must include ES256 and PS384"))
		}
	}
	if len(m.ProtectedResources) == 0 {
		errs = append(errs, errors.New("protected_resources must contain at least one HTTPS URL"))
	}
	for i, pr := range m.ProtectedResources {
		if err := validateHTTPSURL(pr); err != nil {
			errs = append(errs, fmt.Errorf("protected_resources[%d]: %w", i, err))
		}
	}
	for i, s := range m.ScopesSupported {
		if !scopeTokenRE.MatchString(s) {
			errs = append(errs, fmt.Errorf("scopes_supported[%d] %q is invalid", i, s))
		}
	}
	return errors.Join(errs...)
}

// HandlerOption configures discovery HTTP handlers.
type HandlerOption func(*handlerConfig)

type handlerConfig struct {
	maxAge time.Duration
	cors   bool
}

// WithMaxAge sets the public Cache-Control max-age header duration.
// Passing d <= 0 sets "no-cache".
func WithMaxAge(d time.Duration) HandlerOption {
	return func(c *handlerConfig) {
		c.maxAge = d
	}
}

// WithCORS controls whether Access-Control-Allow-Origin: * is added (default true).
func WithCORS(enabled bool) HandlerOption {
	return func(c *handlerConfig) {
		c.cors = enabled
	}
}

// Handler validates doc and returns an immutable net/http handler for /.well-known/poppy.json.
func Handler(doc *Document, opts ...HandlerOption) (http.Handler, error) {
	if err := doc.Validate(); err != nil {
		return nil, err
	}
	return staticJSONHandler(doc, opts...)
}

// ProtectedResourceHandler validates meta and returns an immutable net/http handler
// for /.well-known/oauth-protected-resource (or resource-scoped variants).
func ProtectedResourceHandler(meta *ProtectedResourceMetadata, opts ...HandlerOption) (http.Handler, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	return staticJSONHandler(meta, opts...)
}

// AuthorizationServerHandler validates meta and returns an immutable net/http handler
// for /.well-known/oauth-authorization-server.
func AuthorizationServerHandler(meta *AuthorizationServerMetadata, opts ...HandlerOption) (http.Handler, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	return staticJSONHandler(meta, opts...)
}

// Register mounts poppy.json (and optional RFC 9728/8414 metadata)
// onto a standard *http.ServeMux.
func Register(mux *http.ServeMux, doc *Document, prm *ProtectedResourceMetadata, asm *AuthorizationServerMetadata, opts ...HandlerOption) error {
	h, err := Handler(doc, opts...)
	if err != nil {
		return fmt.Errorf("poppy.json: %w", err)
	}
	mux.Handle(poppy.WellKnownPoppyPath, h)
	if prm != nil {
		ph, err := ProtectedResourceHandler(prm, opts...)
		if err != nil {
			return fmt.Errorf("protected resource metadata: %w", err)
		}
		mux.Handle(poppy.WellKnownProtectedResourcePath, ph)
	}
	if asm != nil {
		ah, err := AuthorizationServerHandler(asm, opts...)
		if err != nil {
			return fmt.Errorf("authorization server metadata: %w", err)
		}
		mux.Handle(poppy.WellKnownAuthorizationServerPath, ah)
	}
	return nil
}

func staticJSONHandler(v any, opts ...HandlerOption) (http.Handler, error) {
	cfg := handlerConfig{
		maxAge: DefaultMaxAge,
		cors:   true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	body, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal discovery JSON: %w", err)
	}
	body = append(body, '\n')

	cacheControl := "no-cache"
	if cfg.maxAge > 0 {
		cacheControl = fmt.Sprintf("public, max-age=%d", int(cfg.maxAge.Seconds()))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.cors {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type")
		}
		switch r.Method {
		case http.MethodOptions:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cacheControl)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case http.MethodHead:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cacheControl)
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}), nil
}

func parseHTTPSURL(raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("URL %q must use https scheme", raw)
	}
	if u.Host == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, fmt.Errorf("URL %q missing valid host", raw)
	}
	return u, nil
}

func validateHTTPSURL(raw string) error {
	_, err := parseHTTPSURL(raw)
	return err
}
