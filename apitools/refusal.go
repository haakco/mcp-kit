package apitools

import (
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Categories of a refusal. A Host may use its own words too.
const (
	CategoryInvalid        = "invalid_arguments"
	CategorySecret         = "secret_in_arguments"
	CategoryNotFound       = "not_found"
	CategoryWrongTool      = "wrong_tool"
	CategoryElsewhere      = "not_available_here"
	CategoryNotAllowed     = "not_allowed"
	CategoryApprovalNeeded = "approval_needed"
	CategoryApprovalDenied = "approval_refused"
	CategoryBusy           = "busy"
	CategoryTooLarge       = "too_large"
	CategoryStartAgain     = "start_again"
	CategoryRefused        = "refused"
	CategoryUnavailable    = "unavailable"
	CategoryUnclear        = "unclear"
)

// Refusal is the one form in which a tool says no. It is an error, so that a Host can return it from any method, and
// its fields then reach the caller. It must not repeat what the caller sent.
type Refusal struct {
	Category string `json:"category"`
	Message  string `json:"message"`
	// Fields says what is wrong with each field.
	Fields map[string]string `json:"fields,omitempty"`
	// Status is the HTTP status of the API, if it was the API that refused.
	Status    int    `json:"status,omitempty"`
	RetryAt   string `json:"retryAt,omitempty"`
	Next      string `json:"next,omitempty"`
	RequestID string `json:"requestId,omitempty"`
	// ApproveAt is where a person decides, and ExpiresAt is until when.
	ApproveAt string     `json:"approveAt,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

func (r *Refusal) Error() string { return r.Category + ": " + r.Message }

// clean returns a copy without values under secret names.
func (r *Refusal) clean() *Refusal {
	shown := *r
	shown.Fields = make(map[string]string, len(r.Fields))
	for name, problem := range r.Fields {
		if SecretName(lastName(name)) {
			problem = removed
		}
		shown.Fields[name] = secretText.ReplaceAllLiteralString(problem, removed)
	}
	shown.Message = secretText.ReplaceAllLiteralString(r.Message, removed)
	shown.Next = secretText.ReplaceAllLiteralString(r.Next, removed)
	return &shown
}

func asRefusal(err error) (*Refusal, bool) {
	var refusal *Refusal
	return refusal, errors.As(err, &refusal) && refusal != nil
}

// result writes the answer of a tool as one JSON text, so that a client does not hand the model two copies.
func result(answer any, isError bool) (*mcp.CallToolResult, error) {
	text, err := encode(answer)
	if err != nil {
		return nil, err
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(text)}}, IsError: isError}, nil
}

func refuse(category, message string) *Refusal { return &Refusal{Category: category, Message: message} }
