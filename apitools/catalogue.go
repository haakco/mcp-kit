package apitools

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Effect says whether an operation changes anything.
type Effect string

const (
	// EffectRead marks an operation that changes nothing, whatever its HTTP method is.
	EffectRead Effect = "read"
	// EffectWrite marks every other operation.
	EffectWrite Effect = "write"
)

// Places of a parameter.
const (
	InPath   = "path"
	InQuery  = "query"
	InHeader = "header"
)

// Operation is one call of the consumer's API.
//
// Fields of a request are written as query.name, path.name, header.name or body.a.b[].c, and fields of an answer as
// a.b[].c. A step through a map with free keys is written as *. A field that starts with "*." means every field with
// that name. In a schema that contains itself, a field is written once, by its outermost path, and means every level.
type Operation struct {
	// ID is the name callers use. It is unique in the catalogue.
	ID string `json:"id"`
	// Service names the API that answers. Only the Host reads it.
	Service string `json:"service"`
	Method  string `json:"method"`
	// Path is a template such as /orders/{orderId}.
	Path        string `json:"path"`
	Summary     string `json:"summary"`
	Description string `json:"description,omitempty"`
	// Area groups operations. A search that finds little lists the areas.
	Area   string   `json:"area,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Effect Effect   `json:"effect"`
	// Scope is a word of the consumer for how far the operation reaches. Only the Host reads it.
	Scope string `json:"scope,omitempty"`
	// Permission is what the caller needs, if the contract says so.
	Permission string `json:"permission,omitempty"`
	// Ask says why a person must approve each call, such as "money". Empty means that nobody has to.
	Ask string `json:"ask,omitempty"`
	// Rules raise Ask or Scope for some arguments only.
	Rules []Rule `json:"rules,omitempty"`
	// Elsewhere is set when these tools cannot do the operation. It says where a person can. The operation is found and
	// never sent.
	Elsewhere string `json:"elsewhere,omitempty"`

	// Names holds other identifiers of the operation, such as the tool it replaced.
	Names []string `json:"names,omitempty"`
	// Purpose, OtherNames and WhenToUse are the written summary that search relies on.
	Purpose    string   `json:"purpose,omitempty"`
	OtherNames []string `json:"otherNames,omitempty"`
	WhenToUse  string   `json:"whenToUse,omitempty"`

	Parameters []Parameter `json:"parameters,omitempty"`
	Body       *Body       `json:"body,omitempty"`
	// Presets are fields the caller does not choose.
	Presets []Preset `json:"presets,omitempty"`
	// InputOmit names secret fields. A call that holds one is refused. InputShow names fields that only look secret.
	InputOmit []string `json:"inputOmit,omitempty"`
	InputShow []string `json:"inputShow,omitempty"`
	// Answer describes a successful answer. Without one, only the status is shown.
	Answer *Answer `json:"answer,omitempty"`
}

// Rule applies when a call holds the field with one of the values. Without values it applies whenever the call holds the
// field, also when that is empty or null.
type Rule struct {
	Field  string   `json:"field"`
	Values []string `json:"values,omitempty"`
	Ask    string   `json:"ask,omitempty"`
	Scope  string   `json:"scope,omitempty"`
}

// Parameter is one value in the path, the query or a header.
type Parameter struct {
	Name        string `json:"name"`
	In          string `json:"in"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
	Schema      any    `json:"schema"`
	// Joined sends a list as one value with commas. Otherwise the parameter is repeated.
	Joined bool `json:"joined,omitempty"`
}

// Body describes the request body.
type Body struct {
	Required bool `json:"required,omitempty"`
	// ContentTypes are the accepted types, the usual one first. A JSON body or a form needs a Schema; any other type is
	// sent as the given text or bytes.
	ContentTypes []string `json:"contentTypes"`
	Schema       any      `json:"schema,omitempty"`
	// File is the file of a multipart/form-data body. Schema then describes the other fields.
	File *File `json:"file,omitempty"`
	// MaxBytes allows a larger request than MaxRequestBytes.
	MaxBytes int `json:"maxBytes,omitempty"`
}

// File is the part of a form that holds the file.
type File struct {
	Field string `json:"field"`
	Name  string `json:"name"`
}

// Preset sets a field for the caller, from Access.Fill or to a fixed value. A call with another value is refused.
type Preset struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	Value any    `json:"value,omitempty"`
	// OpenTo names the grant of Access.Grants that lets a caller give another value. The API has to check that value.
	OpenTo string `json:"openTo,omitempty"`
}

// Answer describes what comes back.
type Answer struct {
	// ContentTypes are the types that may come back. An answer of any other type is not shown.
	ContentTypes []string `json:"contentTypes"`
	// Schema is needed for a JSON answer. Fields it does not declare are dropped.
	Schema any `json:"schema,omitempty"`
	// Omit names fields that are never shown. Show names fields that only look secret.
	Omit []string `json:"omit,omitempty"`
	Show []string `json:"show,omitempty"`
	// Rows is the list that a long answer is cut in, such as "items[]", or "[]" for the answer itself. When empty, it is
	// the only list at the top of the answer, if there is exactly one.
	Rows string `json:"rows,omitempty"`
	// Cursor is the field with the API's own next page. It is shown after the last row only. When empty, a field with a
	// usual name such as nextCursor is taken.
	Cursor string `json:"cursor,omitempty"`
}

// Catalogue is the checked list of operations. It does not change, so callers may share it.
type Catalogue struct {
	entries []*entry
	byID    map[string]*entry
	schemas schemaSet
}

type catalogueFile struct {
	// Schemas are the shared schemas. Others refer to them as "#/schemas/<name>".
	Schemas    map[string]any `json:"schemas,omitempty"`
	Operations []Operation    `json:"operations"`
}

// Load reads a catalogue: {"schemas": {...}, "operations": [...]}. Schemas are JSON Schema 2020-12. The error names
// every problem with its operation, so that a consumer's test can show them all at once.
func Load(data []byte) (*Catalogue, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var file catalogueFile
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("apitools: read catalogue: %w", err)
	}
	return build(&file)
}

// Operation returns the operation with this ID, or nil. It must not be changed.
func (c *Catalogue) Operation(id string) *Operation {
	if found := c.byID[id]; found != nil {
		return found.Operation
	}
	return nil
}

// Operations returns every operation in the order of the catalogue. They must not be changed.
func (c *Catalogue) Operations() []*Operation {
	operations := make([]*Operation, 0, len(c.entries))
	for _, known := range c.entries {
		operations = append(operations, known.Operation)
	}
	return operations
}
