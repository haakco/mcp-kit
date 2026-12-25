package apitools

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// preview is the answer of a dry run.
type preview struct {
	Mode       string            `json:"mode"`
	Sent       bool              `json:"sent"`
	Operation  string            `json:"operation"`
	Summary    string            `json:"summary"`
	ActingFor  string            `json:"actingFor,omitempty"`
	Effect     Effect            `json:"effect"`
	Scope      string            `json:"scope,omitempty"`
	Permission string            `json:"permission,omitempty"`
	Allowed    Allowed           `json:"allowed"`
	Ask        string            `json:"asksAPersonBecause,omitempty"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       json.RawMessage   `json:"body,omitempty"`
	BodyBytes  int               `json:"bodyBytes,omitempty"`
	Note       string            `json:"note"`
}

func newPreview(call *Call) *preview {
	operation := call.Operation
	shown := &preview{
		Mode: modeDryRun, Operation: operation.ID, Summary: operation.Summary, ActingFor: call.Access.ActingFor,
		Effect: operation.Effect, Scope: call.Scope, Permission: operation.Permission, Allowed: call.Access.allows(operation),
		Ask: call.Ask, Method: call.Method, Path: call.Target(), BodyBytes: len(call.Body), Headers: map[string]string{},
		Note: "Nothing was sent. The arguments fit the contract, but the API has not checked them.",
	}
	for _, name := range slices.Sorted(maps.Keys(call.Header)) {
		shown.Headers[name] = strings.Join(call.Header[name], ", ")
	}
	if call.MadeIdempotencyKey {
		shown.Headers[idempotencyHeader] = "made new for each confirm"
	}
	if isJSONType(call.Header.Get("Content-Type")) && len(call.Body) <= MaxReadBytes {
		shown.Body = call.Body
	}
	return shown
}
