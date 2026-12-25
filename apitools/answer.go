package apitools

import (
	"bytes"
	"encoding/json"
	"maps"
	"mime"
	"slices"
	"strings"
)

const (
	typeCSV    = "text/csv"
	typeNDJSON = "application/x-ndjson"
)

func isJSONType(contentType string) bool {
	return contentType == "application/json" || strings.HasSuffix(contentType, "+json")
}

// mediaType is a content type without its parameters.
func mediaType(contentType string) string {
	name, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(contentType))
	}
	return name
}

// shownAnswer is what api_read and api_write return for an answer of the API.
type shownAnswer struct {
	Operation string `json:"operation"`
	Status    int    `json:"status"`
	// Answer is the JSON answer, and Text any other one.
	Answer any    `json:"answer,omitempty"`
	Text   string `json:"text,omitempty"`
	// Note explains an answer that is not shown.
	Note string `json:"note,omitempty"`
	// Omitted names the fields that are never shown, and Undeclared counts those that the contract does not have.
	Omitted    []string     `json:"omitted,omitempty"`
	Undeclared int          `json:"undeclaredFields,omitempty"`
	Skipped    []skippedRow `json:"skippedRows,omitempty"`
	More       *moreRows    `json:"more,omitempty"`
	// NextPage is the cursor that came outside the body. Every row of this page is shown before it.
	NextPage string `json:"nextPage,omitempty"`
}

// skippedRow is a row that is larger than the whole limit.
type skippedRow struct {
	Row   int `json:"row"`
	Bytes int `json:"bytes"`
}

// moreRows says how to get the next part.
type moreRows struct {
	Shown    int    `json:"rowsUpTo"`
	Total    int    `json:"rowsInThisPage"`
	Position string `json:"position"`
	Next     string `json:"next"`
}

// cleaner removes what must not be shown from an answer.
type cleaner struct {
	entry      *entry
	schemas    schemaSet
	omitted    map[string]bool
	undeclared int
}

func newCleaner(known *entry, schemas schemaSet) *cleaner {
	return &cleaner{entry: known, schemas: schemas, omitted: map[string]bool{}}
}

func (c *cleaner) describe(shown *shownAnswer) {
	shown.Omitted = slices.Sorted(maps.Keys(c.omitted))
	shown.Undeclared = c.undeclared
}

// clean returns the value without omitted and undeclared fields.
func (c *cleaner) clean(path string, value any, known shape) any {
	path = c.entry.output.at(path)
	switch typed := value.(type) {
	case []any:
		items := c.schemas.expand(known.items()...)
		clean := make([]any, 0, len(typed))
		for _, item := range typed {
			clean = append(clean, c.clean(path+"[]", item, items))
		}
		return clean
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for name, field := range typed {
			if shown, isShown := c.field(path, name, field, known); isShown {
				clean[name] = shown
			}
		}
		return clean
	}
	return value
}

func (c *cleaner) field(parent, name string, value any, known shape) (shown any, isShown bool) {
	schemas, kind := known.field(name)
	children := c.schemas.expand(schemas...)
	path := fieldPath(parent, name)
	switch kind {
	case fieldDeclared:
		if hides(c.entry.Answer.Omit, c.entry.Answer.Show, path, value) {
			c.omitted[path] = true
			return nil, false
		}
		return c.clean(path, value, children), true
	case fieldOfMap:
		if holdsSecret(name, value) {
			return removed, true
		}
		return c.clean(fieldPath(parent, "*"), value, children), true
	case fieldFree:
		if holdsSecret(name, value) {
			return removed, true
		}
		return withoutSecrets(value), true
	}
	c.undeclared++
	return nil, false
}

func decodeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	err := decoder.Decode(&value)
	return value, err
}
