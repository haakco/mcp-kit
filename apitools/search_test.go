package apitools

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSearchFindsOperationsByOtherNames(t *testing.T) {
	s := openShop(t, shopHost())
	var answer found
	s.call(t, ToolSearch, `{"query": "what was sold", "otherNames": ["sales"], "limit": 1}`, &answer)
	if len(answer.Operations) != 1 || len(answer.Areas) != 0 {
		t.Fatalf("answer = %+v", answer)
	}
	first := answer.Operations[0]
	want := []string{"header.if-none-match", "query.ids", "query.limit", "query.state", "query.tags"}
	slices.Sort(first.Optional)
	if first.Operation != "orders-list" || first.Summary != "Shows what customers bought" || first.Tool != ToolRead || first.Allowed != AllowedNotKnown ||
		len(first.Required) != 0 || !slices.Equal(first.Optional, want) {
		t.Fatalf("hit = %+v", first)
	}
	// Presets and secrets are left out.
	s.call(t, ToolSearch, `{"query": "place an order"}`, &answer)
	create := answer.Operations[slices.IndexFunc(answer.Operations, func(one hit) bool { return one.Operation == "orders-create" })]
	if text := strings.Join(slices.Concat(create.Required, create.Optional), " "); strings.Contains(text, "shop ") ||
		strings.Contains(text, "password") || strings.Contains(text, "madeBy") || !slices.Contains(create.Required, "body.item") {
		t.Fatalf("hit = %+v", create)
	}
}

func TestSearchShowsOnlyWhatTheCallerMayKnow(t *testing.T) {
	s := openShop(t, shopHost())
	const query = `{"query": "close any shop for good"}`
	if text, _ := s.raw(t, ToolSearch, query); strings.Contains(text, "shops-close") || strings.Contains(text, `"platform"`) {
		t.Fatalf("a hidden operation was found: %s", text)
	}
	s.refused(t, ToolSearch, `{"operation": "shops-close"}`, CategoryNotFound)
	s.access.Sees = func(*Operation) bool { return true }
	var answer found
	if s.call(t, ToolSearch, query, &answer); answer.Operations[0].Operation != "shops-close" || answer.Operations[0].Ask != "platform" {
		t.Fatalf("answer = %+v", answer)
	}
	s.access.Sees = func(operation *Operation) bool { return operation.Area == "looks" }
	s.refused(t, ToolSearch, `{"schema": "Order"}`, CategoryNotFound)
}

func TestAWeakMatchListsTheAreas(t *testing.T) {
	s := openShop(t, shopHost())
	var answer found
	s.call(t, ToolSearch, `{"query": "rocket launch telemetry"}`, &answer)
	if len(answer.Operations) != 0 || answer.Areas["orders"] != 4 || answer.Areas["platform"] != 0 {
		t.Fatalf("answer = %+v", answer)
	}
}

func TestSearchDescribesOneThingInFull(t *testing.T) {
	s := openShop(t, shopHost())
	var full detail
	s.call(t, ToolSearch, `{"operation": "orders-create"}`, &full)
	if full.Method != "POST" || len(full.Parameters) != 2 || full.Schemas["NewOrder"] == nil || full.Schemas["Customer"] == nil ||
		!slices.Contains(full.FilledIn, "body.shop") || !slices.Contains(full.Refused, "body.password") || len(full.AsksWhen) != 1 {
		t.Fatalf("detail = %+v", full)
	}
	var schema schemaAnswer
	if s.call(t, ToolSearch, `{"schema": "#/schemas/Order"}`, &schema); schema.Name != "Order" || schema.Schema == nil {
		t.Fatalf("schema = %+v", schema)
	}
	var page guideAnswer
	if s.call(t, ToolSearch, `{"guide": "refunds"}`, &page); page.Text != "Ask the customer first." {
		t.Fatalf("guide = %+v", page)
	}
	var answer found
	if s.call(t, ToolSearch, `{"query": "refunds"}`, &answer); len(answer.Guides) != 1 || answer.Guides[0].Guide != "refunds" {
		t.Fatalf("answer = %+v", answer)
	}
	if refusal := s.refused(t, ToolSearch, `{"guide": "x"}`, CategoryNotFound); !strings.Contains(refusal.Next, "refunds") {
		t.Fatalf("refusal = %+v", refusal)
	}
	for _, arguments := range []string{`{}`, `{"query": "a", "guide": "refunds"}`, `{"query": "a", "limit": 21}`} {
		s.refused(t, ToolSearch, arguments, CategoryInvalid)
	}
}

// A real client and server prove the names, the hints, the schemas and the encoding of an answer.
func TestToolsWorkOverMCP(t *testing.T) {
	host := shopHost()
	catalogue, err := Load(broken(t, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	tools, err := New(&Config{Catalogue: catalogue, Host: host})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "shop", Version: "1"}, nil)
	for _, tool := range tools {
		server.AddTool(tool.Definition, tool.Handle)
	}
	near, far := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), near, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "1"}, nil).Connect(t.Context(), far, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		if isWrite := tool.Name == ToolWrite; tool.Title == "" || tool.Annotations.ReadOnlyHint == isWrite || *tool.Annotations.DestructiveHint != isWrite {
			t.Errorf("%s has the hints %+v", tool.Name, tool.Annotations)
		}
	}
	if !slices.Equal(names, []string{ToolRead, ToolSearch, ToolWrite, ToolWhoAmI}) {
		t.Fatalf("tools = %v", names)
	}
	if size := jsonSize(listed); size > 6<<10 {
		t.Errorf("the list has %d bytes", size)
	}
	answer, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: ToolWhoAmI})
	if err != nil {
		t.Fatal(err)
	}
	var person map[string]string
	if err := json.Unmarshal([]byte(answer.Content[0].(*mcp.TextContent).Text), &person); err != nil || person["person"] != "Ann" {
		t.Fatalf("whoami = %+v (%v)", answer, err)
	}
}
