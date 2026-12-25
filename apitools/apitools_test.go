package apitools

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeHost is a shop whose API answers with reply and remembers what it was sent.
type fakeHost struct {
	mutex    sync.Mutex
	access   Access
	reply    *Reply
	err      error
	decision Decision
	sent     []*Call
	asked    []*Call
	// hold keeps requests open until it is closed.
	hold    chan struct{}
	arrived chan struct{}
}

func (h *fakeHost) Access(context.Context) (Access, error) { return h.access, nil }

func (h *fakeHost) Send(_ context.Context, call *Call) (*Reply, error) {
	h.mutex.Lock()
	h.sent = append(h.sent, call)
	h.mutex.Unlock()
	if h.hold != nil {
		h.arrived <- struct{}{}
		<-h.hold
	}
	return h.reply, h.err
}

func (h *fakeHost) Approve(_ context.Context, call *Call) (Decision, error) {
	h.asked = append(h.asked, call)
	return h.decision, nil
}

func shopHost() *fakeHost {
	return &fakeHost{
		reply: &Reply{Status: 200, ContentType: "application/json", Body: []byte(`{}`)},
		access: Access{
			Caller: "ann", WhoAmI: map[string]string{"person": "Ann"}, ActingFor: "Corner Shop",
			Fill: map[string]string{"shop": "corner"}, MissingFill: "Choose a shop first.",
			Sees: func(operation *Operation) bool { return operation.Scope != "platform" },
		},
	}
}

// shop is the four tools over the catalogue in testdata.
type shop struct {
	*fakeHost
	tools map[string]mcp.ToolHandler
}

func openShop(t *testing.T, host *fakeHost) *shop {
	t.Helper()
	data, err := os.ReadFile("testdata/shop.json")
	if err != nil {
		t.Fatal(err)
	}
	return openCatalogue(t, host, data)
}

func openCatalogue(t *testing.T, host *fakeHost, data []byte) *shop {
	t.Helper()
	catalogue, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := New(&Config{
		Catalogue: catalogue, Host: host, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Guides: []Guide{{Name: "refunds", Title: "Refunds", About: "Before you give money back", Text: "Ask the customer first."}},
	})
	if err != nil {
		t.Fatal(err)
	}
	open := &shop{fakeHost: host, tools: map[string]mcp.ToolHandler{}}
	for _, tool := range tools {
		open.tools[tool.Definition.Name] = tool.Handle
	}
	return open
}

// call uses a tool and decodes its answer. It fails if the tool refuses.
func (s *shop) call(t *testing.T, tool, arguments string, into any) {
	t.Helper()
	text, isError := s.raw(t, tool, arguments)
	if isError {
		t.Fatalf("%s %s refused: %s", tool, arguments, text)
	}
	if err := json.Unmarshal([]byte(text), into); err != nil {
		t.Fatalf("%s: %v in %s", tool, err, text)
	}
}

// refused uses a tool that has to refuse.
func (s *shop) refused(t *testing.T, tool, arguments, category string) Refusal {
	t.Helper()
	text, isError := s.raw(t, tool, arguments)
	var refusal Refusal
	if err := json.Unmarshal([]byte(text), &refusal); err != nil {
		t.Fatal(err)
	}
	if !isError || refusal.Category != category {
		t.Fatalf("%s %s = %s, want %s", tool, arguments, text, category)
	}
	return refusal
}

func (s *shop) raw(t *testing.T, tool, arguments string) (text string, isError bool) {
	t.Helper()
	answer, err := s.tools[tool](t.Context(), &mcp.CallToolRequest{
		Params: &mcp.CallToolParamsRaw{Name: tool, Arguments: json.RawMessage(arguments)},
	})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	content, isText := answer.Content[0].(*mcp.TextContent)
	if !isText || len(answer.Content) != 1 {
		t.Fatalf("%s answered with %+v", tool, answer.Content)
	}
	return content.Text, answer.IsError
}

func (s *shop) sentNothing(t *testing.T) {
	t.Helper()
	if len(s.sent) != 0 {
		t.Fatalf("a request was sent: %s %s", s.sent[0].Method, s.sent[0].Target())
	}
}

func TestReadBuildsTheRequestFromTheContract(t *testing.T) {
	s := openShop(t, shopHost())
	s.call(t, ToolRead, `{"operation": "orders-list", "headers": {"if-none-match": "v1"},
		"query": {"state": "open", "limit": 20, "ids": ["a", "b,c"], "tags": ["x", "y"]}}`, &shownAnswer{})
	const want = "/shops/corner/orders?ids=a%2Cb%2Cc&limit=20&state=open&tags=x&tags=y"
	if call := s.sent[0]; call.Method != "GET" || call.Target() != want || call.Header.Get("If-None-Match") != "v1" || call.Body != nil {
		t.Fatalf("sent %s %s %v %s", call.Method, call.Target(), call.Header, call.Body)
	}
}

func TestArgumentsMustFitTheContract(t *testing.T) {
	for name, scenario := range map[string]struct{ tool, arguments, field, problem string }{
		"unknown query":     {ToolRead, `{"operation": "orders-list", "query": {"stat": "open"}}`, "query.stat", "not in the contract"},
		"unknown header":    {ToolRead, `{"operation": "orders-list", "headers": {"X-Shop": "other"}}`, "header.x-shop", "not in the contract"},
		"not in the list":   {ToolRead, `{"operation": "orders-list", "query": {"state": "lost"}}`, "query.state", "one of [open paid]"},
		"too large":         {ToolRead, `{"operation": "orders-list", "query": {"limit": 1001}}`, "query.limit", "at most 1000"},
		"wrong type":        {ToolRead, `{"operation": "orders-list", "query": {"limit": "many"}}`, "query.limit", "must be integer"},
		"missing path":      {ToolRead, `{"operation": "orders-get"}`, "path.orderId", "is required"},
		"wrong format":      {ToolRead, `{"operation": "orders-get", "path": {"orderId": "1/../2"}}`, "path.orderId", "valid uuid"},
		"climbing path":     {ToolWrite, `{"operation": "refunds-create", "mode": "dry-run", "path": {"orderId": ".."}}`, "path.orderId", "not a name"},
		"missing in body":   {ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "body": {}}`, "body.item", "is required"},
		"unknown in body":   {ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "body": {"item": "tea", "lines": [{"price": 1}]}}`, "body.lines[].price", "not in the contract"},
		"body as text":      {ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "body": "{}"}`, "body", "must be object"},
		"text for JSON":     {ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "text": "tea"}`, "text", "use body"},
		"other shop":        {ToolRead, `{"operation": "orders-list", "path": {"shop": "north"}}`, "path.shop", "set by your access"},
		"other shop inside": {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea", "lines": [{"shop": "north"}]}}`, "body.lines[].shop", "set by your access"},
		"fixed value":       {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea", "madeBy": "Ann"}}`, "body.madeBy", "set by your access"},
		"no mode":           {ToolWrite, `{"operation": "orders-create", "body": {"item": "tea"}}`, "mode", "dry-run or confirm"},
		"unknown argument":  {ToolRead, `{"operation": "orders-list", "mode": "confirm"}`, "mode", "not an argument"},
		"type of file":      {ToolWrite, `{"operation": "prices-import", "mode": "dry-run", "text": "a", "contentType": "image/png"}`, "contentType", "text/csv"},
		"unknown field":     {ToolRead, `{"operation": "orders-list", "fields": ["customer.age"]}`, "fields", "does not have"},
	} {
		t.Run(name, func(t *testing.T) {
			s := openShop(t, shopHost())
			refusal := s.refused(t, scenario.tool, scenario.arguments, CategoryInvalid)
			if !strings.Contains(refusal.Fields[scenario.field], scenario.problem) {
				t.Fatalf("fields = %v, want %s: %s", refusal.Fields, scenario.field, scenario.problem)
			}
			s.sentNothing(t)
		})
	}
}
