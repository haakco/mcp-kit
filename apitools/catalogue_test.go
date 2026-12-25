package apitools

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// broken returns the shop catalogue after a change to one operation.
func broken(t *testing.T, id string, change func(operation map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/shop.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Schemas    map[string]any   `json:"schemas"`
		Operations []map[string]any `json:"operations"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for _, operation := range file.Operations {
		if change != nil && operation["id"] == id {
			change(operation)
		}
	}
	if data, err = json.Marshal(file); err != nil {
		t.Fatal(err)
	}
	return data
}

func set(name string, value any) func(map[string]any) {
	return func(operation map[string]any) { operation[name] = value }
}

func setIn(part, name string, value any) func(map[string]any) {
	return func(operation map[string]any) { operation[part].(map[string]any)[name] = value }
}

func TestACatalogueProblemFailsAtLoad(t *testing.T) {
	mark := func(field string) []any { return []any{map[string]any{"field": field, "from": "shop"}} }
	text := map[string]any{"type": "string"}
	parameter := func(name, in string) []any { return []any{map[string]any{"name": name, "in": in, "schema": text}} }
	for want, scenario := range map[string]struct {
		id     string
		change func(map[string]any)
	}{
		`effect "" must be read or write`:                {"orders-get", set("effect", "")},
		"id, service, method and summary are required":   {"orders-get", set("summary", "")},
		"the ID is used twice":                           {"orders-get", set("id", "orders-list")},
		"path.orderId is not declared":                   {"orders-get", set("parameters", nil)},
		"path.other is not in the path":                  {"orders-get", set("parameters", parameter("other", "path"))},
		"is declared twice":                              {"orders-get", set("parameters", append(parameter("orderId", "path"), parameter("orderId", "path")...))},
		"header.authorization is set by the Host":        {"orders-get", set("parameters", parameter("Authorization", "header"))},
		"not in path, query or header":                   {"orders-get", set("parameters", parameter("orderId", "cookie"))},
		"query.token may hold a secret: omit it or show": {"orders-get", set("parameters", append(parameter("orderId", "path"), parameter("token", "query")...))},
		"customer.accessToken may hold a secret":         {"orders-get", setIn("answer", "omit", nil)},
		"body.password may hold a secret":                {"orders-create", set("inputOmit", nil)},
		"body.pasword is marked but not in the contract": {"orders-create", set("inputOmit", []string{"body.pasword", "body.password"})},
		"hok is marked but not in the contract":          {"orders-get", setIn("answer", "show", []string{"hok"})},
		"hook is both omitted and shown":                 {"orders-get", setIn("answer", "omit", []string{"hook", "*.accessToken"})},
		"preset body.shops is not in the contract":       {"orders-create", set("presets", mark("body.shops"))},
		"needs either from or value":                     {"orders-create", set("presets", []any{map[string]any{"field": "body.shop"}})},
		"preset body.shop is fixed, so it cannot be open": {"orders-create", set("presets", []any{
			map[string]any{"field": "body.shop", "value": "corner", "openTo": "branches"},
		})},
		"rule query.all is not in the contract":     {"orders-create", set("rules", []any{map[string]any{"field": "query.all", "ask": "x"}})},
		"rule query.allShops changes nothing":       {"orders-create", set("rules", []any{map[string]any{"field": "query.allShops"}})},
		"a read cannot ask":                         {"orders-get", set("ask", "money")},
		"a JSON body needs a schema":                {"orders-create", setIn("body", "schema", nil)},
		"the answer needs a content type":           {"orders-get", setIn("answer", "contentTypes", nil)},
		"a JSON answer needs a schema":              {"orders-get", setIn("answer", "schema", nil)},
		"rows customer[] is not a list":             {"orders-get", setIn("answer", "rows", "customer[]")},
		"cursor next is not a field":                {"orders-get", setIn("answer", "cursor", "next")},
		"answer: check schema":                      {"orders-get", setIn("answer", "schema", map[string]any{"$ref": "#/schemas/Gone"})},
		"a body with a file is multipart/form-data": {"logo-set", setIn("body", "file", nil)},
		"unknown field":                             {"orders-get", set("efect", "read")},
	} {
		t.Run(want, func(t *testing.T) {
			_, err := Load(broken(t, scenario.id, scenario.change))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLoadNamesEveryProblem(t *testing.T) {
	data := broken(t, "orders-get", func(operation map[string]any) { operation["effect"], operation["path"] = "", "orders" })
	_, err := Load(data)
	for _, want := range []string{`operation "orders-get": effect`, `operation "orders-get": path.orderId is not in`, "must start with /"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %s", err, want)
		}
	}
}

func TestLoadFindsTheRowsAndTheCursor(t *testing.T) {
	catalogue, err := Load(broken(t, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if list := catalogue.byID["orders-list"]; !list.hasRows || list.rows != "orders" || strings.Join(list.cursors, " ") != "nextCursor" {
		t.Fatalf("rows %q, cursors %v", list.rows, list.cursors)
	}
	if catalogue.Operation("orders-list") != catalogue.Operations()[0] || catalogue.Operation("gone") != nil {
		t.Fatal("the operations cannot be read back")
	}
}

func TestNewNeedsACatalogueAndAHost(t *testing.T) {
	if _, err := New(&Config{Host: shopHost()}); err == nil {
		t.Error("no catalogue was accepted")
	}
	catalogue, err := Load(broken(t, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(&Config{Catalogue: catalogue}); err == nil {
		t.Error("no host was accepted")
	}
	if _, err := New(&Config{Catalogue: catalogue, Host: shopHost(), Guides: []Guide{{Name: "a", Text: "x"}, {Name: "a", Text: "y"}}}); err == nil {
		t.Error("two guides with one name were accepted")
	}
}
