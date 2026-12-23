package testkit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/haakco/mcp-kit/mcpkit"
	"github.com/haakco/mcp-kit/testkit"
)

// The tests in this file pin the MCP 2026-07-28 transport and result contract
// as the kit composes it: the SDK's Streamable HTTP handler, stateless, behind
// the kit's Origin → Bearer → Envelope middleware. They assert the wire, not
// kit internals, because that is what clients and the conformance suite see.

func TestStatelessTransportServesPOSTAndRejectsOtherMethods(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	post := testkit.Post(t, server.MCPURL, token, "tools/list", nil)
	if post.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200; body=%s", post.StatusCode, post.Body)
	}

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		wire := testkit.Do(t, server.MCPURL, token, method)
		if wire.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, wire.StatusCode)
		}
		if allow := wire.Header.Get("Allow"); allow != http.MethodPost {
			t.Fatalf("%s Allow = %q, want POST", method, allow)
		}
	}
}

func TestStatelessTransportNeitherRequiresNorEmitsSessionID(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	wire := testkit.Post(t, server.MCPURL, token, "tools/list", nil)
	if sessionID := wire.Header.Get("Mcp-Session-Id"); sessionID != "" {
		t.Fatalf("Mcp-Session-Id = %q, want none in stateless mode", sessionID)
	}

	// A client that still sends a session header must be served on its merits,
	// not resumed into server state. Two calls with different bogus session IDs
	// must both succeed and be identical.
	first := testkit.PostHeaders(t, server.MCPURL, token, "tools/list", nil, map[string]string{"Mcp-Session-Id": "stale-session-a"})
	second := testkit.PostHeaders(t, server.MCPURL, token, "tools/list", nil, map[string]string{"Mcp-Session-Id": "stale-session-b"})
	if first.StatusCode != http.StatusOK || second.StatusCode != http.StatusOK {
		t.Fatalf("stale session statuses = %d, %d; want 200, 200", first.StatusCode, second.StatusCode)
	}
	if !bytes.Equal(first.JSON(), second.JSON()) {
		t.Fatalf("stale session changed the result:\n%s\n%s", first.JSON(), second.JSON())
	}
}

func TestHeaderAndMetadataViolationsReturnProtocolErrors(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	tests := []struct {
		name       string
		method     string
		params     map[string]any
		headers    map[string]string
		wantCode   int
		wantStatus int
	}{
		{
			name:       "method header mismatch",
			method:     "tools/list",
			headers:    map[string]string{"Mcp-Method": "tools/call"},
			wantCode:   -32020,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:   "protocol version header disagreeing with body",
			method: "tools/list",
			params: map[string]any{"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    mcpkit.ProtocolVersion,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			}},
			headers:    map[string]string{"Mcp-Protocol-Version": "2027-01-01"},
			wantCode:   -32020,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:   "missing protocol version metadata",
			method: "tools/list",
			params: map[string]any{"_meta": map[string]any{
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			}},
			wantCode:   -32602,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:   "unsupported protocol version",
			method: "tools/list",
			params: map[string]any{"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    "2027-01-01",
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			}},
			headers:    map[string]string{"Mcp-Protocol-Version": "2027-01-01"},
			wantCode:   -32022,
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := testkit.PostHeaders(t, server.MCPURL, token, tt.method, tt.params, tt.headers)
			if wire.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", wire.StatusCode, tt.wantStatus, wire.Body)
			}
			var payload struct {
				Error *struct {
					Code int             `json:"code"`
					Data json.RawMessage `json:"data"`
				} `json:"error"`
			}
			if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
				t.Fatalf("decode error response %s: %v", wire.JSON(), err)
			}
			if payload.Error == nil {
				t.Fatalf("response has no JSON-RPC error: %s", wire.JSON())
			}
			if payload.Error.Code != tt.wantCode {
				t.Fatalf("error code = %d, want %d; body=%s", payload.Error.Code, tt.wantCode, wire.Body)
			}
			if tt.wantCode == -32022 {
				var data struct {
					Supported []string `json:"supported"`
					Requested string   `json:"requested"`
				}
				if err := json.Unmarshal(payload.Error.Data, &data); err != nil {
					t.Fatalf("decode unsupported-version data %s: %v", payload.Error.Data, err)
				}
				if !slices.Equal(data.Supported, mcp.SupportedProtocolVersions()) {
					t.Fatalf("supported = %v, want %v", data.Supported, mcp.SupportedProtocolVersions())
				}
				if data.Requested != "2027-01-01" {
					t.Fatalf("requested = %q, want 2027-01-01", data.Requested)
				}
			}
		})
	}
}

func TestUnknownLegacyProtocolVersionListsSupportedVersions(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	// The SDK refuses this in plain text, which a client cannot parse. The kit's
	// envelope turns it into the error the specification requires.
	wire := testkit.PostHeaders(t, server.MCPURL, token, "tools/list", nil,
		map[string]string{"Mcp-Protocol-Version": "2024-01-01"})

	var payload struct {
		Error struct {
			Code int `json:"code"`
			Data struct {
				Supported []string `json:"supported"`
				Requested string   `json:"requested"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
		t.Fatalf("decode %s: %v", wire.Body, err)
	}
	if wire.StatusCode != http.StatusBadRequest || payload.Error.Code != -32022 || payload.Error.Data.Requested != "2024-01-01" {
		t.Fatalf("status = %d, error = %+v, want 400 with -32022", wire.StatusCode, payload.Error)
	}
	if !slices.Equal(payload.Error.Data.Supported, mcp.SupportedProtocolVersions()) {
		t.Fatalf("supported = %v, want %v", payload.Error.Data.Supported, mcp.SupportedProtocolVersions())
	}
}

// Clients on earlier revisions open with initialize and send no 2026-07-28
// headers or metadata.
func TestClientsOnEarlierRevisionsAreServed(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	for _, version := range mcp.SupportedProtocolVersions() {
		if version >= mcpkit.ProtocolVersion {
			continue
		}
		t.Run(version, func(t *testing.T) {
			status, body := postLegacy(t, server.MCPURL, token, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{`+
				`"protocolVersion":"`+version+`","capabilities":{},"clientInfo":{"name":"legacy","version":"1"}}}`)
			if status != http.StatusOK || !strings.Contains(body, `"protocolVersion":"`+version+`"`) {
				t.Fatalf("initialize = %d %s, want 200 with %s", status, body, version)
			}
			if status, body = postLegacy(t, server.MCPURL, token, version, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); status != http.StatusAccepted {
				t.Fatalf("initialized = %d %s, want 202", status, body)
			}
			status, body = postLegacy(t, server.MCPURL, token, version, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			if status != http.StatusOK || !strings.Contains(body, testkit.HelloTool) {
				t.Fatalf("tools/list = %d %s, want 200 with %s", status, body, testkit.HelloTool)
			}
		})
	}
}

func postLegacy(t *testing.T, mcpURL, token, version, body string) (int, string) {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, mcpURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if version != "" {
		request.Header.Set("Mcp-Protocol-Version", version)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST %s: %v", mcpURL, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return response.StatusCode, string(raw)
}

func TestClosingTheRequestCancelsTheTool(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")
	started, cancelled := make(chan struct{}), make(chan struct{})
	server.MCP.AddTool(&mcp.Tool{Name: "wait", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			close(started)
			select {
			case <-ctx.Done():
				close(cancelled)
			case <-time.After(5 * time.Second):
			}
			return &mcp.CallToolResult{}, nil
		})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.MCPURL, strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wait","arguments":{},"_meta":{`+
			`"io.modelcontextprotocol/protocolVersion":"`+mcpkit.ProtocolVersion+`","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	for name, value := range map[string]string{
		"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"Mcp-Protocol-Version": mcpkit.ProtocolVersion, "Mcp-Method": "tools/call", "Mcp-Name": "wait",
	} {
		request.Header.Set(name, value)
	}
	go func() {
		if response, err := http.DefaultClient.Do(request); err == nil {
			_ = response.Body.Close()
		}
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("tool did not start")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("tool context was not cancelled when the client closed the request")
	}
}

func TestUnknownMethodReturnsMethodNotFoundWith404(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	wire := testkit.Post(t, server.MCPURL, token, "no/such/method", nil)
	// SEP-2575: MethodNotFound MUST return HTTP 404, and the body stays a
	// JSON-RPC error so clients can distinguish it from a transport failure.
	if wire.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", wire.StatusCode, wire.Body)
	}
	var payload struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
		t.Fatalf("decode error response %s: %v", wire.JSON(), err)
	}
	if payload.Error == nil || payload.Error.Code != -32601 {
		t.Fatalf("error = %+v, want code -32601; body=%s", payload.Error, wire.Body)
	}
}

func TestDiscoverAndListResultsCarryResultTypeAndPrivateCache(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")

	for _, method := range []string{"server/discover", "tools/list"} {
		t.Run(method, func(t *testing.T) {
			wire := testkit.Post(t, server.MCPURL, token, method, nil)
			if wire.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", wire.StatusCode, wire.Body)
			}
			var payload struct {
				Result struct {
					ResultType string `json:"resultType"`
					TTLMs      int    `json:"ttlMs"`
					CacheScope string `json:"cacheScope"`
				} `json:"result"`
			}
			if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
				t.Fatalf("decode %s result %s: %v", method, wire.JSON(), err)
			}
			if payload.Result.ResultType != "complete" {
				t.Fatalf("%s resultType = %q, want complete", method, payload.Result.ResultType)
			}
			if payload.Result.TTLMs <= 0 {
				t.Fatalf("%s ttlMs = %d, want a positive hint", method, payload.Result.TTLMs)
			}
			if payload.Result.CacheScope != "private" {
				t.Fatalf("%s cacheScope = %q, want private for authenticated results", method, payload.Result.CacheScope)
			}
		})
	}
}

func TestResourceReadCarriesCacheContractAndMissingResourceIsInvalidParams(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")
	server.MCP.AddResource(&mcp.Resource{URI: "file:///known", Name: "known"}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{URI: "file:///known", Text: "hi"}},
		}, nil
	})

	read := func(uri string) testkit.Wire {
		return testkit.PostHeaders(t, server.MCPURL, token, "resources/read",
			map[string]any{"uri": uri}, map[string]string{"Mcp-Name": uri})
	}

	known := read("file:///known")
	if known.StatusCode != http.StatusOK {
		t.Fatalf("known resource status = %d, want 200; body=%s", known.StatusCode, known.Body)
	}
	var payload struct {
		Result struct {
			ResultType string `json:"resultType"`
			TTLMs      int    `json:"ttlMs"`
			CacheScope string `json:"cacheScope"`
		} `json:"result"`
	}
	if err := json.Unmarshal(known.JSON(), &payload); err != nil {
		t.Fatalf("decode resources/read result %s: %v", known.JSON(), err)
	}
	if payload.Result.ResultType != "complete" || payload.Result.CacheScope != "private" {
		t.Fatalf("resources/read result = %+v, want complete/private", payload.Result)
	}

	// SEP-2164: a missing resource is invalid params (-32602), not the retired
	// -32002 "Resource not found" code.
	missing := read("file:///missing")
	var missingPayload struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(missing.JSON(), &missingPayload); err != nil {
		t.Fatalf("decode missing-resource response %s: %v", missing.JSON(), err)
	}
	if missingPayload.Error == nil || missingPayload.Error.Code != -32602 {
		t.Fatalf("missing-resource error = %+v, want code -32602; body=%s", missingPayload.Error, missing.Body)
	}
}

func TestToolListOrderIsDeterministic(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")
	for _, name := range []string{"zulu_tool", "alpha_tool", "mike_tool"} {
		server.MCP.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
	}

	first := testkit.ListTools(t, server, token)
	second := testkit.ListTools(t, server, token)
	if len(first) != len(second) {
		t.Fatalf("tool counts differ between calls: %v vs %v", first, second)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("tool order is not stable: %v vs %v", first, second)
		}
	}
	if !sort.StringsAreSorted(first) {
		t.Fatalf("tool order = %v, want sorted for deterministic pagination", first)
	}
}

func TestDraft202012SchemaWithLocalRefIsServedUnchanged(t *testing.T) {
	server := testkit.NewServer(t)
	token := testkit.MintToken(t, "mcp.read")
	server.MCP.AddTool(&mcp.Tool{
		Name: "schema_2020",
		InputSchema: map[string]any{
			"$schema":    "https://json-schema.org/draft/2020-12/schema",
			"type":       "object",
			"$defs":      map[string]any{"name": map[string]any{"type": "string"}},
			"properties": map[string]any{"a": map[string]any{"$ref": "#/$defs/name"}},
		},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})

	wire := testkit.Post(t, server.MCPURL, token, "tools/list", nil)
	if wire.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", wire.StatusCode, wire.Body)
	}
	var payload struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(wire.JSON(), &payload); err != nil {
		t.Fatalf("decode tools/list %s: %v", wire.JSON(), err)
	}
	for _, tool := range payload.Result.Tools {
		if tool.Name != "schema_2020" {
			continue
		}
		if tool.InputSchema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Fatalf("$schema = %v, want draft 2020-12", tool.InputSchema["$schema"])
		}
		properties, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("properties = %#v, want an object", tool.InputSchema["properties"])
		}
		ref, ok := properties["a"].(map[string]any)["$ref"]
		if !ok || ref != "#/$defs/name" {
			t.Fatalf("local $ref = %#v, want #/$defs/name", ref)
		}
		// The server must not resolve external references on the client's
		// behalf; a schema it cannot fetch is not a reason to fetch anything.
		if _, ok := tool.InputSchema["$defs"]; !ok {
			t.Fatal("$defs was dropped; local references would no longer resolve")
		}
		return
	}
	t.Fatal("schema_2020 tool not found in tools/list")
}
