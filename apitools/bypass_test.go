package apitools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"slices"
	"strings"
	"testing"
)

// thing opens a catalogue with one operation, thing-set, that has these parts beside the usual ones.
func thing(t *testing.T, parts string) *shop {
	t.Helper()
	return openCatalogue(t, shopHost(), []byte(`{
		"schemas": {
			"Group": {"type": "object", "additionalProperties": false, "properties": {
				"shop": {"type": "string"}, "all": {"type": "boolean"},
				"children": {"type": "array", "items": {"anyOf": [{"$ref": "#/schemas/Group"}, {"type": "null"}]}}}},
			"Leaf": {"type": "object", "additionalProperties": false, "properties": {"shop": {"type": "string"}, "size": {"type": "integer"}}},
			"Mixed": {"type": "object", "properties": {
				"shop": {"type": "string"}, "next": {"anyOf": [{"$ref": "#/schemas/Mixed"}, {"$ref": "#/schemas/Leaf"}]}}}
		},
		"operations": [{"id": "thing-set", "service": "shop", "method": "POST", "path": "/thing", "summary": "Set a thing",
			"effect": "write", `+parts+`}]}`))
}

func confirm(arguments string) string {
	return `{"operation": "thing-set", "mode": "confirm", ` + arguments + `}`
}

func quoted(text string) string {
	data, err := json.Marshal(text)
	if err != nil {
		panic(err)
	}
	return string(data)
}

const formParts = `"body": {"contentTypes": ["multipart/form-data"], "file": {"field": "file", "name": "f"}, "schema": {"type": "object",
	"properties": {"shop": {"type": "string"}, "note": {"type": "string"}, "allShops": {"type": "boolean"}}}},
	"presets": [{"field": "body.shop", "from": "shop"}], "rules": [{"field": "body.allShops", "values": ["true"], "ask": "every shop"}]`

func TestAFormHoldsOnlyTheFieldsThatWereChecked(t *testing.T) {
	const data = "data"
	hash := sha256.Sum256([]byte(data))
	extra := "\r\n--" + hex.EncodeToString(hash[:]) + "\r\nContent-Disposition: form-data; name=\"allShops\"\r\n\r\ntrue"
	s := thing(t, formParts)
	s.call(t, ToolWrite, confirm(`"text": "data", "contentType": "Text/Plain; charset=\"utf-8\"", "body": {"note": `+quoted("hi"+extra)+`}`), &shownAnswer{})
	_, parameters, err := mime.ParseMediaType(s.sent[0].Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	form := multipart.NewReader(strings.NewReader(string(s.sent[0].Body)), parameters["boundary"])
	got := map[string]string{}
	for {
		part, err := form.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		got[part.FormName()+part.Header.Get("Content-Type")] = string(text)
	}
	if want := map[string]string{"shop": "corner", "note": "hi" + extra, "filetext/plain; charset=utf-8": data}; !maps.Equal(got, want) {
		t.Fatalf("the form holds %q", got)
	}
	s.sent = nil
	for _, contentType := range []string{"text/plain" + extra, "text/plain;\r\n a=b", "text/plain; a=\"\r\n\r\nb\"", "text", "te xt/plain"} {
		refusal := s.refused(t, ToolWrite, confirm(`"text": "data", "contentType": `+quoted(contentType)), CategoryInvalid)
		if refusal.Fields["contentType"] == "" {
			t.Errorf("%q: %+v", contentType, refusal)
		}
	}
	s.sentNothing(t)
}

// Whoever could tell the boundary beforehand could end a part early, so it has to depend on everything in the form.
func TestTheBoundaryDependsOnTheWholeForm(t *testing.T) {
	s := thing(t, formParts)
	seen := map[string]bool{}
	for _, arguments := range []string{
		`"text": "a"`, `"text": "b"`, `"text": "a", "contentType": "text/plain"`, `"text": "a", "body": {"note": "a"}`, `"text": "a", "body": {"note": "b"}`,
	} {
		for range 2 {
			s.sent = nil
			s.call(t, ToolWrite, confirm(arguments), &shownAnswer{})
			seen[s.sent[0].Header.Get("Content-Type")] = true
		}
	}
	if len(seen) != 5 {
		t.Fatalf("five forms, each sent twice, have %d boundaries", len(seen))
	}
}

func TestAHeaderInTwoSpellingsIsRefused(t *testing.T) {
	s := thing(t, `"parameters": [{"name": "X-Shop", "in": "header", "schema": {"type": "string"}}, {"name": "X-All", "in": "header", "schema": {"type": "string"}}],
		"presets": [{"field": "header.x-shop", "from": "shop"}], "rules": [{"field": "header.x-all", "values": ["true"], "ask": "every shop"}]`)
	for _, headers := range []string{`{"X-Shop": "corner", "x-shop": "north"}`, `{"X-All": "true", "x-all": "false"}`} {
		for range 50 {
			s.refused(t, ToolWrite, confirm(`"headers": `+headers), CategoryInvalid)
		}
	}
	s.refused(t, ToolWrite, confirm(`"headers": {"X-SHOP": "north"}`), CategoryInvalid)
	s.refused(t, ToolWrite, confirm(`"headers": {"X-ALL": "true"}`), CategoryApprovalDenied)
	s.sentNothing(t)
	s.call(t, ToolWrite, confirm(`"headers": {"X-SHOP": "corner"}`), &shownAnswer{})
	if values := s.sent[0].Header["X-Shop"]; len(values) != 1 || values[0] != "corner" {
		t.Fatalf("header = %v", s.sent[0].Header)
	}
}

const (
	mapParts = `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {"items": {"type": "object",
		"additionalProperties": {"type": "object", "properties": {"shop": {"type": "string"}, "all": {"type": "boolean"}}}}}}},
		"presets": [{"field": "body.items.*.shop", "from": "shop"}], "rules": [{"field": "body.items.*.all", "values": ["true"], "ask": "every shop"}]`
	treeParts = `"body": {"contentTypes": ["application/json"], "schema": {"$ref": "#/schemas/Group"}},
		"presets": [{"field": "body.shop", "from": "shop"}], "rules": [{"field": "body.all", "values": ["true"], "ask": "every shop"}]`
	mixedParts = `"body": {"contentTypes": ["application/json"], "schema": {"$ref": "#/schemas/Mixed"}},
		"presets": [{"field": "body.shop", "from": "shop"}, {"field": "body.next.shop", "from": "shop"}, {"field": "body.next.size", "value": 1}]`
	dotParts = `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {"a.b": {"type": "string"}}}},
		"presets": [{"field": "body.a.b", "from": "shop"}]`
)

func TestPresetsReachEveryPlaceOfTheirField(t *testing.T) {
	for name, scenario := range map[string]struct{ parts, other, body, want string }{
		"under a free key": {mapParts, `{"items": {"a": {"shop": "north"}}}`, `{"items": {"a": {}, "b": {"shop": "corner"}}}`,
			`{"items":{"a":{"shop":"corner"},"b":{"shop":"corner"}}}`},
		"in a schema that contains itself": {treeParts, `{"children": [{"children": [{"shop": "north"}]}]}`, `{"children": [null, {"children": [{}]}]}`,
			`{"children":[null,{"children":[{"shop":"corner"}],"shop":"corner"}],"shop":"corner"}`},
		"where another schema joins the first": {mixedParts, `{"next": {"next": {"shop": "north"}}}`, `{"next": {"size": 1}}`,
			`{"next":{"shop":"corner","size":1},"shop":"corner"}`},
		"with a dot in its name": {dotParts, `{"a.b": "north"}`, `{}`, `{"a.b":"corner"}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := thing(t, scenario.parts)
			s.refused(t, ToolWrite, confirm(`"body": `+scenario.other), CategoryInvalid)
			s.sentNothing(t)
			s.call(t, ToolWrite, confirm(`"body": `+scenario.body), &shownAnswer{})
			if body := string(s.sent[0].Body); body != scenario.want {
				t.Fatalf("sent %s, want %s", body, scenario.want)
			}
		})
	}
}

// A preset below another preset must not write into the catalogue, which all callers share.
func TestAPresetDoesNotStayForTheNextCaller(t *testing.T) {
	s := thing(t, `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {
		"of": {"type": "object", "properties": {"kind": {"type": "string"}, "shop": {"type": "string"}}}}}},
		"presets": [{"field": "body.of", "value": {"kind": "shop"}}, {"field": "body.of.shop", "from": "shop"}]`)
	for _, name := range []string{"corner", "north"} {
		s.access.Fill = map[string]string{"shop": name}
		s.sent = nil
		s.call(t, ToolWrite, confirm(`"body": {}`), &shownAnswer{})
		if body := string(s.sent[0].Body); body != `{"of":{"kind":"shop","shop":"`+name+`"}}` {
			t.Fatalf("%s sent %s", name, body)
		}
	}
}

func TestRulesReachEveryPlaceAndSpellingOfTheirField(t *testing.T) {
	const listParts = `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {
		"admins": {"type": ["array", "null"], "items": {"type": "string"}}, "n": {"type": "integer"},
		"roles": {"type": "array", "items": {"type": "string"}}, "free": {"type": "object"}}}},
		"rules": [{"field": "body.admins", "ask": "admins"}, {"field": "body.n", "values": ["1"], "ask": "n"},
			{"field": "body.roles", "values": ["owner"], "ask": "owner"}]`
	const anywhereParts = `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {
		"force": {"type": "boolean"}, "free": {"type": "object"}}}}, "rules": [{"field": "*.force", "values": ["true"], "ask": "force"}]`
	for _, scenario := range []struct {
		parts, body string
		asks        bool
	}{
		{mapParts, `{"items": {"a": {"all": true}}}`, true},
		{mapParts, `{"items": {"a": {"all": false}}}`, false},
		{treeParts, `{"children": [{"children": [{"all": true}]}]}`, true},
		{listParts, `{"admins": ["a"]}`, true},
		{listParts, `{"admins": []}`, true},
		{listParts, `{"admins": null}`, true},
		{listParts, `{"n": 1}`, true},
		{listParts, `{"n": 1.0}`, true},
		{listParts, `{"n": 10e-1}`, true},
		{listParts, `{"n": 2}`, false},
		{listParts, `{"roles": ["reader", "Owner"]}`, true},
		{listParts, `{"roles": ["reader"]}`, false},
		{listParts, `{"roles": [], "free": {"admins": ["a"]}}`, false},
		{anywhereParts, `{"free": {"deep": [{"force": true}]}}`, true},
		{anywhereParts, `{"free": {"Force": true}}`, true},
		{anywhereParts, `{"force": false}`, false},
	} {
		s := thing(t, scenario.parts)
		_, isRefused := s.raw(t, ToolWrite, confirm(`"body": `+scenario.body))
		if hasAsked := len(s.asked) == 1; hasAsked != scenario.asks || isRefused != scenario.asks || len(s.sent) == len(s.asked) {
			t.Errorf("%s: asked %d, sent %d, want an ask: %v", scenario.body, len(s.asked), len(s.sent), scenario.asks)
		}
	}
}

func TestARuleForTheScopeKeepsTheAskOfTheOperation(t *testing.T) {
	s := thing(t, `"ask": "money", "parameters": [{"name": "far", "in": "query", "schema": {"type": "boolean"}}],
		"rules": [{"field": "query.far", "values": ["true"], "scope": "platform"}]`)
	s.refused(t, ToolWrite, confirm(`"query": {"far": true}`), CategoryApprovalDenied)
	s.sentNothing(t)
	if len(s.asked) != 1 || s.asked[0].Ask != "money" || s.asked[0].Scope != "platform" {
		t.Fatalf("asked %+v", s.asked)
	}
}

func TestAFreeKeyMustNotLookLikeADeclaredField(t *testing.T) {
	for _, extra := range []string{`true`, `{"type": "string"}`} {
		s := thing(t, `"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "additionalProperties": `+extra+`,
			"properties": {"shopName": {"type": "string"}}}}, "presets": [{"field": "body.shopName", "from": "shop"}]`)
		refusal := s.refused(t, ToolWrite, confirm(`"body": {"shopname": "north"}`), CategoryInvalid)
		if !strings.Contains(refusal.Fields["body.shopname"], "not in the contract") {
			t.Errorf("refusal = %+v", refusal)
		}
		s.sentNothing(t)
		s.call(t, ToolWrite, confirm(`"body": {"shopname2": "north"}`), &shownAnswer{})
	}
}

func TestParametersArePlainValuesOnOneLine(t *testing.T) {
	s := thing(t, `"parameters": [{"name": "X-Note", "in": "header", "schema": {}}, {"name": "filter", "in": "query", "schema": {}}]`)
	for arguments, field := range map[string]string{
		`"headers": {"X-Note": "a\r\nX-Shop: north"}`: "header.x-note",
		`"headers": {"X-Note": "a\nb"}`:               "header.x-note",
		`"headers": {"X-Note": ["a", "b\u0000"]}`:     "header.x-note",
		`"query": {"filter": {"shop": "north"}}`:      "query.filter",
		`"query": {"filter": ["a", {"shop": "b"}]}`:   "query.filter",
	} {
		if refusal := s.refused(t, ToolWrite, confirm(arguments), CategoryInvalid); refusal.Fields[field] == "" {
			t.Errorf("%s: %+v", arguments, refusal)
		}
	}
	s.sentNothing(t)
}

func TestAnAnswerOfAnotherTypeIsNotShown(t *testing.T) {
	s := openShop(t, shopHost())
	const secret = "t0ken-never-shown"
	body := []byte(`{"orders": [{"id": "1", "hook": "https://h/x", "customer": {"accessToken": "` + secret + `"}}]}`)
	for _, contentType := range []string{"text/plain; charset=utf-8", "text/html", "text/csv", "application/x-ndjson", "", "application/problem+json"} {
		s.reply = &Reply{Status: 200, ContentType: contentType, Body: body}
		text, isError := s.raw(t, ToolRead, `{"operation": "orders-list"}`)
		if isError || strings.Contains(text, "https://h/x") || strings.Contains(text, secret) || !strings.Contains(text, "does not declare") {
			t.Errorf("%q: %s", contentType, text)
		}
	}
	// A contract with both types still gets JSON cleaned when it comes with the wrong one.
	s = openCatalogue(t, shopHost(), broken(t, "orders-list", setIn("answer", "contentTypes", []string{"application/json", "text/plain; charset=utf-8"})))
	s.reply = &Reply{Status: 200, ContentType: "text/plain; charset=utf-8", Body: body}
	var shown shownAnswer
	s.call(t, ToolRead, `{"operation": "orders-list"}`, &shown)
	if answer, _ := json.Marshal(shown.Answer); string(answer) != `{"orders":[{"customer":{},"id":"1"}]}` || shown.Text != "" || !slices.Contains(shown.Omitted, "orders[].hook") {
		t.Errorf("shown = %+v", shown)
	}
}
