// Package tasks implements Poppy 1.0 §9 task coverage: excluded tasks (§9.1),
// alternatives (§9.2), feedback reports (§9.3), and Agent Skills discovery
// indexes (§9.4).
package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/discovery"
	"github.com/smallfish06/poppy-go/session"
)

// SkillIndexSchemaV020 is the pinned Agent Skills discovery schema URI referenced by Poppy 1.0 §9.4.
const SkillIndexSchemaV020 = "https://schemas.agentskills.io/discovery/0.2.0/schema.json"

// Alternative reference types defined by Poppy 1.0 §9.2.
const (
	ReferenceTypeOpenAPI = "openapi"
	ReferenceTypeMCP     = "mcp"
	ReferenceTypeWeb     = "web"
)

// Skill artifact types defined by Agent Skills discovery 0.2.0 (§9.4).
const (
	SkillTypeMarkdown = "skill-md"
	SkillTypeArchive  = "archive"
)

// Feedback report length limits enforced by Poppy 1.0 §9.3 and feedback-report.schema.json.
const (
	MaxFeedbackTaskChars        = 200
	MaxFeedbackDescriptionChars = 2000
	MaxFeedbackBodyBytes        = 16 * 1024
)

var (
	sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	schemePrefixRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

// Response represents the JSON body returned by GET {tasks.endpoint} (tasks.schema.json).
type Response struct {
	ExcludedTasks []ExcludedTask  `json:"excluded_tasks,omitempty"`
	SkillIndex    *SkillIndex     `json:"skill_index,omitempty"`
	Feedback      *FeedbackConfig `json:"feedback,omitempty"`
}

// ExcludedTask describes a task the Company chose not to offer through Poppy (§9.1).
type ExcludedTask struct {
	Task        string       `json:"task"`
	Alternative *Alternative `json:"alternative,omitempty"`
}

// Alternative tells a Personal Agent another way to complete a task (§9.2).
// Used in excluded_tasks and in HTTP 200 responses to feedback reports.
type Alternative struct {
	Instructions string      `json:"instructions,omitempty"`
	References   []Reference `json:"references,omitempty"`
}

// Reference points to an OpenAPI operation, MCP tool, web page, or custom resource (§9.2).
type Reference struct {
	Type        string `json:"type"`
	URL         string `json:"url,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	Tool        string `json:"tool,omitempty"`
}

// SkillIndex represents the optional Agent Skills discovery index in tasks responses (§9.4).
type SkillIndex struct {
	Schema string  `json:"$schema"`
	Skills []Skill `json:"skills,omitempty"`
}

// Skill describes one published skill artifact in a SkillIndex (§9.4).
type Skill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Type        string `json:"type"`
	URL         string `json:"url"`
	Digest      string `json:"digest"`
}

// FeedbackConfig advertises the endpoint for reporting unsupported tasks (§9.3).
type FeedbackConfig struct {
	Endpoint string `json:"endpoint"`
}

// FeedbackReport represents the JSON body POSTed to feedback.endpoint (feedback-report.schema.json).
type FeedbackReport struct {
	Task        string `json:"task"`
	Description string `json:"description"`
}

// Validate checks Response against tasks.schema.json, skill-index.schema.json, and alternative.schema.json.
func (r *Response) Validate() error {
	if r == nil {
		return errors.New("tasks response is nil")
	}
	var errs []error
	for i, et := range r.ExcludedTasks {
		if strings.TrimSpace(et.Task) == "" {
			errs = append(errs, fmt.Errorf("excluded_tasks[%d].task is required", i))
		}
		if et.Alternative != nil {
			if err := et.Alternative.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("excluded_tasks[%d].alternative: %w", i, err))
			}
		}
	}
	if r.SkillIndex != nil {
		if err := r.SkillIndex.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("skill_index: %w", err))
		}
	}
	if r.Feedback != nil {
		if err := validateHTTPSURL(r.Feedback.Endpoint); err != nil {
			errs = append(errs, fmt.Errorf("feedback.endpoint: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ValidateReferencesAgainstAPIs ensures every openapi or mcp reference in excluded_tasks
// matches an entry listed in poppy.json's apis array (§9.2).
func (r *Response) ValidateReferencesAgainstAPIs(apis []discovery.API) error {
	if r == nil {
		return nil
	}
	var errs []error
	for i, et := range r.ExcludedTasks {
		if et.Alternative == nil {
			continue
		}
		if err := et.Alternative.ValidateReferencesAgainstAPIs(apis); err != nil {
			errs = append(errs, fmt.Errorf("excluded_tasks[%d].alternative: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

// Validate checks Alternative against alternative.schema.json.
func (a *Alternative) Validate() error {
	if a == nil {
		return errors.New("alternative is nil")
	}
	if strings.TrimSpace(a.Instructions) == "" && len(a.References) == 0 {
		return errors.New("alternative requires instructions or references")
	}
	var errs []error
	for i, ref := range a.References {
		if strings.TrimSpace(ref.Type) == "" {
			errs = append(errs, fmt.Errorf("references[%d].type is required", i))
			continue
		}
		if ref.URL != "" {
			if err := validateHTTPSURL(ref.URL); err != nil {
				errs = append(errs, fmt.Errorf("references[%d].url: %w", i, err))
			}
		}
		switch ref.Type {
		case ReferenceTypeOpenAPI:
			if err := validateHTTPSURL(ref.URL); err != nil {
				errs = append(errs, fmt.Errorf("references[%d].url required for openapi: %w", i, err))
			}
			if strings.TrimSpace(ref.OperationID) == "" {
				errs = append(errs, fmt.Errorf("references[%d].operation_id required for openapi", i))
			}
		case ReferenceTypeMCP:
			if err := validateHTTPSURL(ref.URL); err != nil {
				errs = append(errs, fmt.Errorf("references[%d].url required for mcp: %w", i, err))
			}
			if strings.TrimSpace(ref.Tool) == "" {
				errs = append(errs, fmt.Errorf("references[%d].tool required for mcp", i))
			}
		case ReferenceTypeWeb:
			if err := validateHTTPSURL(ref.URL); err != nil {
				errs = append(errs, fmt.Errorf("references[%d].url required for web: %w", i, err))
			}
		}
	}
	return errors.Join(errs...)
}

// ValidateReferencesAgainstAPIs ensures every openapi or mcp reference matches a poppy.json API entry (§9.2).
func (a *Alternative) ValidateReferencesAgainstAPIs(apis []discovery.API) error {
	if a == nil {
		return nil
	}
	listed := make(map[string]struct{}, len(apis))
	for _, api := range apis {
		listed[api.Type+" "+api.URL] = struct{}{}
	}
	var errs []error
	for i, ref := range a.References {
		if ref.Type == ReferenceTypeOpenAPI || ref.Type == ReferenceTypeMCP {
			if _, ok := listed[ref.Type+" "+ref.URL]; !ok {
				errs = append(errs, fmt.Errorf("references[%d] (%s %s) is not listed in poppy.json apis", i, ref.Type, ref.URL))
			}
		}
	}
	return errors.Join(errs...)
}

// Validate checks SkillIndex against skill-index.schema.json (§9.4).
func (s *SkillIndex) Validate() error {
	if s == nil {
		return errors.New("skill_index is nil")
	}
	if strings.TrimSpace(s.Schema) == "" {
		return errors.New("$schema is required")
	}
	if s.Schema != SkillIndexSchemaV020 {
		// Unknown schema versions remain opaque per skill-index.schema.json.
		return nil
	}
	if s.Skills == nil {
		return errors.New("skills array is required for schema 0.2.0")
	}
	var errs []error
	for i, sk := range s.Skills {
		if strings.TrimSpace(sk.Name) == "" {
			errs = append(errs, fmt.Errorf("skills[%d].name is required", i))
		}
		if strings.TrimSpace(sk.Description) == "" {
			errs = append(errs, fmt.Errorf("skills[%d].description is required", i))
		}
		if strings.TrimSpace(sk.Type) == "" {
			errs = append(errs, fmt.Errorf("skills[%d].type is required", i))
		}
		if err := validateSkillURL(sk.URL); err != nil {
			errs = append(errs, fmt.Errorf("skills[%d].url: %w", i, err))
		}
		if !sha256DigestRE.MatchString(sk.Digest) {
			errs = append(errs, fmt.Errorf("skills[%d].digest %q must match sha256:<64 hex chars>", i, sk.Digest))
		}
	}
	return errors.Join(errs...)
}

// Validate checks FeedbackReport against feedback-report.schema.json (§9.3).
func (f *FeedbackReport) Validate() error {
	if f == nil {
		return errors.New("feedback report is nil")
	}
	taskLen := utf8.RuneCountInString(f.Task)
	if taskLen == 0 || taskLen > MaxFeedbackTaskChars {
		return fmt.Errorf("task must be 1..%d characters", MaxFeedbackTaskChars)
	}
	descLen := utf8.RuneCountInString(f.Description)
	if descLen == 0 || descLen > MaxFeedbackDescriptionChars {
		return fmt.Errorf("description must be 1..%d characters", MaxFeedbackDescriptionChars)
	}
	return nil
}

// Provider returns the tasks Response for a verified Session.
type Provider func(ctx context.Context, sess *session.Result) (*Response, error)

// StaticProvider returns a Provider that validates resp once and serves it for every Session.
func StaticProvider(resp *Response) (Provider, error) {
	if err := resp.Validate(); err != nil {
		return nil, err
	}
	return func(context.Context, *session.Result) (*Response, error) {
		return resp, nil
	}, nil
}

// Handler returns an http.Handler for GET {tasks.endpoint} (§9).
// It verifies the Poppy-Session header via verifier before calling provider.
func Handler(verifier *session.Verifier, provider Provider) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sess, err := verifier.VerifyRequest(r)
		if err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
			} else {
				poppy.InvalidSession("session verification failed", err).WriteJSON(w)
			}
			return
		}
		resp, err := provider(r.Context(), sess)
		if err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
				return
			}
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if resp == nil {
			resp = &Response{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(resp)
		}
	})
}

// FeedbackReceiver processes a validated FeedbackReport for a verified Session (§9.3).
// Returning (nil, nil) produces HTTP 202 Accepted with an empty body.
// Returning (*Alternative, nil) produces HTTP 200 OK with the JSON Alternative.
type FeedbackReceiver func(ctx context.Context, sess *session.Result, report FeedbackReport) (*Alternative, error)

// FeedbackHandler returns an http.Handler for POST {feedback.endpoint} (§9.3).
// Session verification runs before reading or checking the request body (§5.3).
func FeedbackHandler(verifier *session.Verifier, receiver FeedbackReceiver) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Verify Session header before inspecting body (spec 5.3 / session.invalid-everywhere).
		sess, err := verifier.VerifyRequest(r)
		if err != nil {
			if pe, ok := errors.AsType[*poppy.Error](err); ok {
				pe.WriteJSON(w)
			} else {
				poppy.InvalidSession("session verification failed", err).WriteJSON(w)
			}
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, MaxFeedbackBodyBytes+1))
		if err != nil || int64(len(body)) > MaxFeedbackBodyBytes {
			poppy.InvalidRequest("feedback report body too large or unreadable").WriteJSON(w)
			return
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
			poppy.InvalidRequest("feedback report must be a JSON object").WriteJSON(w)
			return
		}
		var taskStr, descStr string
		if err := json.Unmarshal(raw["task"], &taskStr); err != nil {
			poppy.InvalidRequest("task must be a string").WriteJSON(w)
			return
		}
		if err := json.Unmarshal(raw["description"], &descStr); err != nil {
			poppy.InvalidRequest("description must be a string").WriteJSON(w)
			return
		}
		report := FeedbackReport{Task: taskStr, Description: descStr}
		if err := report.Validate(); err != nil {
			poppy.InvalidRequest(err.Error()).WriteJSON(w)
			return
		}

		var alt *Alternative
		if receiver != nil {
			alt, err = receiver(r.Context(), sess, report)
			if err != nil {
				if pe, ok := errors.AsType[*poppy.Error](err); ok {
					pe.WriteJSON(w)
					return
				}
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
		}

		w.Header().Set("Cache-Control", "no-store")
		if alt != nil {
			if err := alt.Validate(); err != nil {
				http.Error(w, "invalid alternative response", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(alt)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
}

func validateHTTPSURL(raw string) error {
	if strings.TrimSpace(raw) == "" || strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("URL is empty or contains whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("URL %q must be an https URL", raw)
	}
	return nil
}

func validateSkillURL(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n\\") {
		return errors.New("skill url is empty or contains whitespace/backslash")
	}
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		return validateHTTPSURL(raw)
	}
	if schemePrefixRE.MatchString(raw) {
		return fmt.Errorf("skill url %q must be https or a relative reference", raw)
	}
	return nil
}
