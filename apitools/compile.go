package apitools

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// schemaRefPrefix is how the schemas of a catalogue refer to a shared one.
	schemaRefPrefix = "#/schemas/"
	// compilerURL names schemas inside the compiler. Nothing is ever fetched.
	compilerURL = "catalogue:///"
)

// compiler prepares schemas for checking. Each one is a document of its own, because the library copies its notes on
// a document for every part that is asked for, which takes seconds for a large catalogue.
type compiler struct {
	library *jsonschema.Compiler
	made    int
}

func newCompiler(shared schemaSet) (*compiler, error) {
	library := jsonschema.NewCompiler()
	library.AssertFormat()
	library.UseLoader(jsonschema.SchemeURLLoader{})
	for name, schema := range shared {
		if err := library.AddResource(sharedURL(name), withSharedURLs(schema)); err != nil {
			return nil, fmt.Errorf("apitools: read schema %s: %w", name, err)
		}
	}
	return &compiler{library: library}, nil
}

func sharedURL(name string) string { return compilerURL + "schemas/" + url.PathEscape(name) }

// withSharedURLs copies a schema and points its references at the documents of the shared schemas.
func withSharedURLs(schema any) any {
	switch typed := schema.(type) {
	case []any:
		parts := make([]any, len(typed))
		for i, part := range typed {
			parts[i] = withSharedURLs(part)
		}
		return parts
	case map[string]any:
		node := make(map[string]any, len(typed))
		for name, part := range typed {
			node[name] = withSharedURLs(part)
		}
		if ref, isRef := typed["$ref"].(string); isRef {
			if name, isShared := strings.CutPrefix(ref, schemaRefPrefix); isShared {
				node["$ref"] = sharedURL(name)
			}
		}
		return node
	}
	return schema
}

func (c *compiler) compile(schema any) (*jsonschema.Schema, error) {
	c.made++
	place := fmt.Sprintf("%soperations/%d", compilerURL, c.made)
	if err := c.library.AddResource(place, withSharedURLs(schema)); err != nil {
		return nil, fmt.Errorf("read schema: %w", err)
	}
	compiled, err := c.library.Compile(place)
	if err != nil {
		return nil, fmt.Errorf("check schema: %w", err)
	}
	return compiled, nil
}
