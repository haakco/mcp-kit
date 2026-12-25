package apitools

import (
	"slices"
	"testing"
)

// A caller that also looks after other shops may name one of them, where the operation says so. The API checks which.
func TestAnOpenPresetTakesAnotherValueFromACallerWithTheGrant(t *testing.T) {
	const open = `"parameters": [{"name": "shop", "in": "query", "schema": {"type": "string"}}],
		"body": {"contentTypes": ["application/json"], "schema": {"type": "object", "properties": {"shop": {"type": "string"}}}},
		"presets": [{"field": "query.shop", "from": "shop", "openTo": "branches"}, {"field": "body.shop", "from": "shop", "openTo": "branches"}]`
	const other = `"query": {"shop": "north"}, "body": {"shop": "north"}`
	s := thing(t, open)
	s.refused(t, ToolWrite, confirm(other), CategoryInvalid)
	s.sentNothing(t)

	s.access.Grants = []string{"branches"}
	for given, want := range map[string]string{other: "north", `"body": {}`: "corner"} {
		s.sent = nil
		s.call(t, ToolWrite, confirm(given), &shownAnswer{})
		if body := string(s.sent[0].Body); s.sent[0].Query.Get("shop") != want || body != `{"shop":"`+want+`"}` {
			t.Errorf("%s sent %s and %s, want %s", given, s.sent[0].Query, body, want)
		}
	}

	closed := thing(t, `"parameters": [{"name": "shop", "in": "query", "schema": {"type": "string"}}],
		"presets": [{"field": "query.shop", "from": "shop"}]`)
	closed.access.Grants = []string{"branches"}
	closed.refused(t, ToolWrite, confirm(`"query": {"shop": "north"}`), CategoryInvalid)
}

func TestSearchShowsAnOpenPresetOnlyToACallerWithTheGrant(t *testing.T) {
	s := thing(t, `"parameters": [{"name": "shop", "in": "query", "required": true, "schema": {"type": "string"}}],
		"presets": [{"field": "query.shop", "from": "shop", "openTo": "branches"}]`)
	for _, grants := range [][]string{nil, {"branches"}} {
		s.access.Grants = grants
		var answer detail
		s.call(t, ToolSearch, `{"operation": "thing-set"}`, &answer)
		if slices.Contains(answer.Optional, "query.shop") != (grants != nil) || len(answer.Required) != 0 {
			t.Errorf("with %v the fields are %v and %v", grants, answer.Required, answer.Optional)
		}
	}
}
