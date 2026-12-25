package apitools

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Host is what the consumer decides and does. Every method is called with the context of the tool call. An error that
// is or wraps a *Refusal is shown to the caller. Any other error is logged and answered without its text.
type Host interface {
	// Access says who is calling. It is asked once for each tool call.
	Access(ctx context.Context) (Access, error)
	// Send makes the request with the caller's own authority. It adds the address, the credentials and a time limit. It
	// must not try a change twice, nor read more than MaxReplyBytes.
	Send(ctx context.Context, call *Call) (*Reply, error)
	// Approve is asked before each call that asks. Only Approved lets the call through, once. The Host finds an earlier
	// approval by the caller and Call.Fingerprint, and marks it as used before it answers.
	Approve(ctx context.Context, call *Call) (Decision, error)
}

// Allowed says whether the caller holds the permission of an operation.
type Allowed string

const (
	AllowedYes      Allowed = "yes"
	AllowedNo       Allowed = "no"
	AllowedNotKnown Allowed = "not known"
)

// Access describes the caller.
type Access struct {
	// Caller identifies the person or machine. Calls at once are counted by it.
	Caller string
	// WhoAmI is the answer of the whoami tool.
	WhoAmI any
	// ActingFor is shown with a change, so that nobody makes it in the wrong place.
	ActingFor string
	// Fill holds the values for Preset.From. MissingFill tells a caller without such a value what to do.
	Fill        map[string]string
	MissingFill string
	// Grants holds the values for Preset.OpenTo.
	Grants []string
	// Sees says whether the caller may know of an operation. Without it nothing is found.
	Sees func(*Operation) bool
	// Allows says whether the caller may use an operation. Without it the answer is AllowedNotKnown, and the API decides.
	Allows func(*Operation) Allowed
	// Check applies the Host's own rules to a request that fits the contract, also in a dry run and before Approve. A
	// refusal stops the call. Without it nothing more is checked.
	Check func(*Call) *Refusal
}

func (a *Access) opens(preset *Preset) bool {
	return preset.OpenTo != "" && slices.Contains(a.Grants, preset.OpenTo)
}

func (a *Access) sees(operation *Operation) bool { return a.Sees != nil && a.Sees(operation) }

func (a *Access) allows(operation *Operation) Allowed {
	if a.Allows == nil {
		return AllowedNotKnown
	}
	return a.Allows(operation)
}

// Call is one checked request.
type Call struct {
	Operation *Operation
	Access    *Access
	Method    string
	// Path is escaped and has no address.
	Path   string
	Query  url.Values
	Header http.Header
	Body   []byte
	// Ask and Scope are those of the operation, or of a Rule that applies to these arguments.
	Ask   string
	Scope string
	// Fingerprint is the same for the same operation, request and preset values. If the operation has no preset that
	// names the account it acts in, the Host has to add that itself.
	Fingerprint string
	// MadeIdempotencyKey is set when the caller gave none and the kit made it. It is not part of the fingerprint.
	MadeIdempotencyKey bool
}

// Target is the path with its query.
func (c *Call) Target() string {
	if len(c.Query) == 0 {
		return c.Path
	}
	return c.Path + "?" + c.Query.Encode()
}

// Reply is the answer of the API.
type Reply struct {
	Status      int
	ContentType string
	Body        []byte
	// IsCut is set when the Host stopped reading at MaxReplyBytes.
	IsCut     bool
	RequestID string
	// NextPage is the API's own cursor when it is not in the body, such as in a header. It is shown after the last row.
	NextPage string
	// Refusal is the API's own explanation, if the Host understands it. Without it a refusal shows the status only.
	Refusal *Refusal
}

// Verdict is what Approve found.
type Verdict string

const (
	// Approved lets this call through.
	Approved Verdict = "approved"
	// Waiting means that a person has to decide at Decision.URL.
	Waiting Verdict = "waiting"
	// Denied means that a person said no.
	Denied Verdict = "denied"
)

// Decision is the answer of Approve. The zero value refuses.
type Decision struct {
	Verdict Verdict
	URL     string
	// ExpiresAt is until when a person can decide.
	ExpiresAt time.Time
}
