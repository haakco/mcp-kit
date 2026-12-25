package apitools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Names of the tools.
const (
	ToolWhoAmI = "whoami"
	ToolSearch = "api_search"
	ToolRead   = "api_read"
	ToolWrite  = "api_write"
)

// Modes of api_write.
const (
	modeDryRun  = "dry-run"
	modeConfirm = "confirm"
)

// Config is what the consumer supplies.
type Config struct {
	Catalogue *Catalogue
	Host      Host
	// Guides are found by api_search beside the operations.
	Guides []Guide
	// Logger gets errors of the Host that a caller must not see. The default is slog.Default.
	Logger *slog.Logger
}

// Tool is one tool to register: server.AddTool(tool.Definition, tool.Handle). The consumer decides which callers get it
// and may change the title and the description.
type Tool struct {
	Definition *mcp.Tool
	Handle     mcp.ToolHandler
}

type toolset struct {
	catalogue *Catalogue
	host      Host
	search    *finder
	logger    *slog.Logger
	open      openCalls
}

// New returns the four tools: whoami, api_search, api_read and api_write. They share the limit of calls at once.
func New(config *Config) ([]Tool, error) {
	if config.Catalogue == nil || config.Host == nil {
		return nil, errors.New("apitools: a catalogue and a host are required")
	}
	search, err := newFinder(config.Catalogue, config.Guides)
	if err != nil {
		return nil, err
	}
	tools := &toolset{catalogue: config.Catalogue, host: config.Host, search: search, logger: config.Logger}
	if tools.logger == nil {
		tools.logger = slog.Default()
	}
	return []Tool{
		{Definition: whoAmIDefinition(), Handle: tools.handler(tools.whoAmI)},
		{Definition: searchDefinition(), Handle: tools.handler(tools.find)},
		{Definition: readDefinition(), Handle: tools.handler(tools.read)},
		{Definition: writeDefinition(), Handle: tools.handler(tools.write)},
	}, nil
}

// run is the work of one tool. Every error becomes a refusal.
type run func(ctx context.Context, access *Access, raw json.RawMessage) (any, error)

func (t *toolset) handler(work run) mcp.ToolHandler {
	return func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		access, err := t.host.Access(ctx)
		var answer any
		if err == nil {
			answer, err = work(ctx, &access, request.Params.Arguments)
		}
		if err != nil {
			return result(t.explain(ctx, request.Params.Name, err), true)
		}
		return result(answer, false)
	}
}

// explain turns an error into a refusal. Only the log gets the text of an unexpected one.
func (t *toolset) explain(ctx context.Context, tool string, err error) *Refusal {
	if refusal, isRefusal := asRefusal(err); isRefusal {
		return refusal.clean()
	}
	t.logger.ErrorContext(ctx, "mcp tool failed", "tool", tool, "error", err)
	return &Refusal{Category: CategoryUnavailable, Message: "This did not work because of an error on the server.", Next: "Try again shortly."}
}

func (t *toolset) whoAmI(_ context.Context, access *Access, raw json.RawMessage) (any, error) {
	if refusal := decodeArguments(raw, &struct{}{}); refusal != nil {
		return nil, refusal
	}
	return access.WhoAmI, nil
}

// operation finds the operation for one of the call tools.
func (t *toolset) operation(access *Access, id string, effect Effect) (*entry, error) {
	known := t.catalogue.byID[id]
	switch {
	case known == nil || !access.sees(known.Operation):
		return nil, &Refusal{Category: CategoryNotFound, Message: "There is no such operation.", Next: "Find it with api_search."}
	case known.Elsewhere != "":
		return nil, &Refusal{Category: CategoryElsewhere, Message: "These tools cannot do this. A person can.", Next: known.Elsewhere}
	case known.Effect != effect:
		return nil, wrongTool(known.Effect)
	case access.allows(known.Operation) == AllowedNo:
		refusal := refuse(CategoryNotAllowed, "Nothing was sent, because you do not have the permission for this.")
		if known.Permission != "" {
			refusal.Next = "It needs " + known.Permission + "."
		}
		return nil, refusal
	}
	return known, nil
}

func wrongTool(effect Effect) *Refusal {
	if effect == EffectWrite {
		return refuse(CategoryWrongTool, "Nothing was sent, because this operation changes something. Use api_write.")
	}
	return refuse(CategoryWrongTool, "Nothing was sent, because this operation only reads. Use api_read.")
}

func (t *toolset) read(ctx context.Context, access *Access, raw json.RawMessage) (any, error) {
	given := &readArguments{MaxBytes: DefaultReadBytes}
	if refusal := decodeArguments(raw, given); refusal != nil {
		return nil, refusal
	}
	known, err := t.operation(access, given.Operation, EffectRead)
	if err != nil {
		return nil, err
	}
	if given.MaxBytes < minReadBytes || given.MaxBytes > MaxReadBytes {
		return nil, invalid("maxBytes", fmt.Sprintf("must be from %d to %d", minReadBytes, MaxReadBytes))
	}
	picked, refusal := known.pick(t.catalogue.schemas, given.Fields)
	if refusal != nil {
		return nil, refusal
	}
	call, refusal := known.newCall(t.catalogue.schemas, access, &given.request, &writeArguments{})
	if refusal != nil {
		return nil, refusal
	}
	done, err := t.start(access)
	if err != nil {
		return nil, err
	}
	defer done()
	reply, err := t.host.Send(ctx, call)
	if err != nil {
		return nil, fmt.Errorf("send %s: %w", known.ID, err)
	}
	if refusal := refusedBy(reply); refusal != nil {
		return nil, refusal
	}
	return answered(known.show(t.catalogue.schemas, reply, &view{picks: picked, position: given.Position, limit: given.MaxBytes}))
}

// answered keeps a nil refusal from becoming an error that is not nil.
func answered(shown *shownAnswer, refusal *Refusal) (any, error) {
	if refusal != nil {
		return nil, refusal
	}
	return shown, nil
}

func (t *toolset) start(access *Access) (func(), error) {
	done, ok := t.open.start(access.Caller)
	if !ok {
		return nil, &Refusal{
			Category: CategoryBusy, Message: fmt.Sprintf("Nothing was sent, because %d of your calls are still open.", CallsAtOnce),
			Next: "Wait for one of them, then try again.",
		}
	}
	return done, nil
}

// refusedBy explains an answer that is not a success. Without the API's own explanation it shows the status only.
func refusedBy(reply *Reply) *Refusal {
	if reply == nil {
		return refuse(CategoryUnavailable, "The API gave no answer.")
	}
	if reply.Status >= 200 && reply.Status < 300 || reply.Status == http.StatusNotModified {
		return nil
	}
	refusal := &Refusal{Category: CategoryRefused, Message: "The API refused the call."}
	if reply.Refusal != nil {
		explained := *reply.Refusal
		refusal = &explained
	}
	refusal.Status = reply.Status
	if refusal.RequestID == "" {
		refusal.RequestID = reply.RequestID
	}
	return refusal
}

func (t *toolset) write(ctx context.Context, access *Access, raw json.RawMessage) (any, error) {
	given := &writeArguments{}
	if refusal := decodeArguments(raw, given); refusal != nil {
		return nil, refusal
	}
	known, err := t.operation(access, given.Operation, EffectWrite)
	if err != nil {
		return nil, err
	}
	if given.Mode != modeDryRun && given.Mode != modeConfirm {
		return nil, invalid("mode", "must be dry-run or confirm")
	}
	call, refusal := known.newCall(t.catalogue.schemas, access, &given.request, given)
	if refusal != nil {
		return nil, refusal
	}
	if given.Mode == modeDryRun {
		return newPreview(call), nil
	}
	done, err := t.start(access)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := t.approve(ctx, call); err != nil {
		return nil, err
	}
	return t.change(ctx, known, call)
}

// approve lets a call that asks go on only with a clear yes.
func (t *toolset) approve(ctx context.Context, call *Call) error {
	if call.Ask == "" {
		return nil
	}
	decision, err := t.host.Approve(ctx, call)
	if err != nil {
		return fmt.Errorf("ask for approval of %s: %w", call.Operation.ID, err)
	}
	switch {
	case decision.Verdict == Approved:
		return nil
	case decision.Verdict == Waiting && decision.URL != "":
		refusal := &Refusal{
			Category: CategoryApprovalNeeded, Message: "Nothing was sent. A person must approve this first.",
			ApproveAt: decision.URL, Next: "Show the person this link and wait. Then send the same call again.",
		}
		if !decision.ExpiresAt.IsZero() {
			expiresAt := decision.ExpiresAt.UTC().Truncate(time.Second)
			refusal.ExpiresAt = &expiresAt
		}
		return refusal
	case decision.Verdict == Denied:
		return refuse(CategoryApprovalDenied, "Nothing was sent, because a person refused it. Do not ask again without a new reason.")
	}
	return refuse(CategoryApprovalDenied, "Nothing was sent, because this needs an approval and there is no way to get one.")
}

// change sends once. After that every answer has to say what is known about the change.
func (t *toolset) change(ctx context.Context, known *entry, call *Call) (any, error) {
	reply, err := t.host.Send(ctx, call)
	if err != nil {
		if _, isRefusal := asRefusal(err); isRefusal {
			return nil, err
		}
		t.logger.ErrorContext(ctx, "mcp change has no clear result", "operation", known.ID, "error", err)
		return nil, unclear("")
	}
	if reply == nil || reply.Status >= http.StatusInternalServerError {
		requestID := ""
		if reply != nil {
			requestID = reply.RequestID
		}
		return nil, unclear(requestID)
	}
	if refusal := refusedBy(reply); refusal != nil {
		return nil, refusal
	}
	shown, refusal := known.show(t.catalogue.schemas, reply, &view{picks: &picks{}, limit: math.MaxInt})
	if refusal != nil {
		shown = &shownAnswer{Operation: known.ID, Status: reply.Status, Note: "The change was accepted. " + refusal.Message}
	}
	return shown, nil
}

func unclear(requestID string) *Refusal {
	return &Refusal{
		Category: CategoryUnclear, Message: "There is no clear answer. The change may have been made.",
		Next: "Read the current state before you try again.", RequestID: requestID,
	}
}
