package apitools

import (
	"maps"
	"reflect"
	"slices"
	"strings"
)

// schemaSet follows references between the shared schemas of a catalogue.
type schemaSet map[string]any

// shape is every schema that may describe one value: the alternatives of anyOf and the parts of allOf side by side.
type shape []map[string]any

// How a schema knows a field.
type fieldKind int

const (
	fieldUnknown  fieldKind = iota // the contract does not have it
	fieldDeclared                  // named in the contract
	fieldOfMap                     // a free key whose value has a schema
	fieldFree                      // the contract allows anything here
)

// expand returns the shape of a schema. It follows references.
func (set schemaSet) expand(schemas ...any) shape {
	var found shape
	seen := map[string]bool{}
	var visit func(schema any)
	visit = func(schema any) {
		if schema == true {
			found = append(found, map[string]any{})
			return
		}
		node, isObject := schema.(map[string]any)
		if !isObject {
			return
		}
		isComposite := false
		if ref, isRef := node["$ref"].(string); isRef {
			isComposite = true
			if name := strings.TrimPrefix(ref, schemaRefPrefix); !seen[name] {
				seen[name] = true
				visit(set[name])
			}
		}
		for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
			for _, part := range list(node[keyword]) {
				isComposite = true
				visit(part)
			}
		}
		if !isComposite || hasStructure(node) {
			found = append(found, node)
		}
	}
	for _, schema := range schemas {
		visit(schema)
	}
	return found.withoutLooseParts()
}

func hasStructure(node map[string]any) bool {
	for _, keyword := range []string{"type", "properties", "patternProperties", "additionalProperties", "items", "enum", "const"} {
		if _, has := node[keyword]; has {
			return true
		}
	}
	return false
}

// withoutLooseParts drops parts that only hold a description, so that they do not open a closed schema.
func (s shape) withoutLooseParts() shape {
	if strict := slices.DeleteFunc(slices.Clone(s), func(node map[string]any) bool { return !hasStructure(node) }); len(strict) > 0 {
		return strict
	}
	return s
}

func list(value any) []any {
	values, _ := value.([]any)
	return values
}

func allowsType(node map[string]any, name string) bool {
	switch types := node["type"].(type) {
	case string:
		return types == name
	case []any:
		return slices.Contains(types, any(name))
	}
	return true
}

func (s shape) allows(name string) bool {
	return slices.ContainsFunc(s, func(node map[string]any) bool { return allowsType(node, name) })
}

// field finds the schemas of one field of an object.
func (s shape) field(name string) (schemas []any, kind fieldKind) {
	for _, node := range s {
		if properties, has := node["properties"].(map[string]any); has {
			if schema, declared := properties[name]; declared {
				schemas = append(schemas, schema)
			}
		}
	}
	if len(schemas) > 0 {
		return schemas, fieldDeclared
	}
	return s.mapValues()
}

// mapValues finds the schemas of the values under free keys. A schema that says nothing about its fields is free. One
// that names some of them is taken as complete, although JSON Schema would allow more.
func (s shape) mapValues() (schemas []any, kind fieldKind) {
	for _, node := range s {
		if !allowsType(node, "object") {
			continue
		}
		patterns, _ := node["patternProperties"].(map[string]any)
		schemas = slices.AppendSeq(schemas, maps.Values(patterns))
		_, hasProperties := node["properties"]
		switch extra := node["additionalProperties"].(type) {
		case nil:
			if !hasProperties && len(patterns) == 0 {
				kind = fieldFree
			}
		case bool:
			if extra {
				kind = fieldFree
			}
		case map[string]any:
			if len(extra) == 0 {
				kind = fieldFree
			} else {
				schemas = append(schemas, extra)
			}
		}
	}
	if len(schemas) > 0 {
		return schemas, fieldOfMap
	}
	return nil, kind
}

// looksDeclared reports a name that differs from a declared field in capital letters only. Many APIs would read it as
// that field.
func (s shape) looksDeclared(name string) bool {
	for _, node := range s {
		properties, _ := node["properties"].(map[string]any)
		for declared := range properties {
			if strings.EqualFold(declared, name) {
				return true
			}
		}
	}
	return false
}

// isSame reports whether two shapes come from the same places of the contract, apart from parts without fields or
// members, such as null.
func (s shape) isSame(other shape) bool {
	return maps.Equal(s.containers(), other.containers())
}

func (s shape) containers() map[uintptr]bool {
	found := map[uintptr]bool{}
	for _, node := range s {
		for _, keyword := range []string{"properties", "patternProperties", "additionalProperties", "items", "prefixItems"} {
			if _, has := node[keyword]; has {
				found[reflect.ValueOf(node).Pointer()] = true
			}
		}
	}
	return found
}

// items finds the schemas of the members of a list.
func (s shape) items() []any {
	var schemas []any
	for _, node := range s {
		if !allowsType(node, "array") {
			continue
		}
		schemas = append(schemas, list(node["prefixItems"])...)
		if items, has := node["items"]; has {
			schemas = append(schemas, items)
		}
	}
	if len(schemas) == 0 {
		return []any{true}
	}
	return schemas
}

// isFree reports a shape that says nothing about the value.
func (s shape) isFree() bool {
	return len(s) > 0 && !slices.ContainsFunc(s, hasStructure)
}

func fieldPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}

func lastName(path string) string {
	path = strings.TrimSuffix(path, "[]")
	return path[strings.LastIndex(path, ".")+1:]
}

// layout is every field that a schema declares, by its path.
type layout struct {
	fields map[string]shape
	// loops leads from a place in a schema that contains itself back to the first place with the same schema.
	loops map[string]string
}

// step is one place on the way down to another.
type step struct {
	path  string
	shape shape
}

func (set schemaSet) layout(root string, schema any) *layout {
	result := &layout{fields: map[string]shape{}, loops: map[string]string{}}
	set.visit(result, step{path: root, shape: set.expand(schema)}, nil)
	return result
}

func (set schemaSet) visit(result *layout, at step, above []step) {
	if len(at.shape.containers()) == 0 {
		return
	}
	for _, earlier := range above {
		if at.shape.isSame(earlier.shape) {
			result.loops[at.path] = earlier.path
			return
		}
	}
	above = append(slices.Clone(above), at)
	below := func(path string, schemas []any) shape {
		found := set.expand(schemas...)
		set.visit(result, step{path: path, shape: found}, above)
		return found
	}
	for _, node := range at.shape {
		properties, _ := node["properties"].(map[string]any)
		for name := range properties {
			path := fieldPath(at.path, name)
			if _, isDone := result.fields[path]; !isDone {
				children, _ := at.shape.field(name)
				result.fields[path] = below(path, children)
			}
		}
	}
	if values, kind := at.shape.mapValues(); kind == fieldOfMap {
		below(fieldPath(at.path, "*"), values)
	}
	if at.shape.allows("array") {
		below(at.path+"[]", at.shape.items())
	}
}

// at returns the path under which the marks of the catalogue know a place.
func (l *layout) at(path string) string {
	if first, isLoop := l.loops[path]; isLoop {
		return first
	}
	return path
}

func (l *layout) has(mark string) bool {
	if name, isAnywhere := strings.CutPrefix(mark, "*."); isAnywhere {
		for path := range l.fields {
			if lastName(path) == name {
				return true
			}
		}
		return false
	}
	_, has := l.fields[mark]
	return has
}
