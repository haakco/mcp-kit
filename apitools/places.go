package apitools

import (
	"encoding/json"
	"math/big"
	"slices"
	"strings"
)

// walker visits every object in a body, the outer ones first. It goes the way that the contract describes, so a field is
// found under each free key and on each level of a schema that contains itself.
type walker struct {
	layout  *layout
	schemas schemaSet
	// visit gets the path under which the catalogue knows the object. It may add fields.
	visit func(path string, object map[string]any, known shape)
}

func (w *walker) walk(path string, value any, known shape) {
	path = w.layout.at(path)
	switch typed := value.(type) {
	case []any:
		items := w.schemas.expand(known.items()...)
		for _, item := range typed {
			w.walk(path+"[]", item, items)
		}
	case map[string]any:
		w.visit(path, typed, known)
		for name, field := range typed {
			schemas, kind := known.field(name)
			if kind == fieldOfMap {
				name = "*"
			}
			w.walk(fieldPath(path, name), field, w.schemas.expand(schemas...))
		}
	}
}

func (b *builder) eachObject(visit func(path string, object map[string]any, known shape)) {
	if b.Body != nil {
		way := &walker{layout: b.input, schemas: b.schemas, visit: visit}
		way.walk("body", b.sent.Body, b.schemas.expand(b.Body.Schema))
	}
}

// addPresets fills the fields that the caller does not choose.
func (b *builder) addPresets() *Refusal {
	inBody := map[string]*filling{}
	for i := range b.Presets {
		preset := &b.Presets[i]
		value, refusal := b.presetValue(preset)
		if refusal != nil {
			return refusal
		}
		fill := &filling{value: value, isOpen: b.access.opens(preset)}
		place, name, _ := strings.Cut(preset.Field, ".")
		isAllowed := true
		switch place {
		case InPath:
			isAllowed = fill.set(&b.sent.Path, name)
		case InQuery:
			isAllowed = fill.set(&b.sent.Query, name)
		case InHeader:
			isAllowed = fill.set(&b.sent.Headers, name)
		default:
			inBody[preset.Field] = fill
		}
		if !isAllowed {
			return otherThanPreset(preset.Field)
		}
	}
	if len(inBody) == 0 {
		return nil
	}
	return b.presetBody(inBody)
}

func (b *builder) presetValue(preset *Preset) (any, *Refusal) {
	if preset.From == "" {
		return preset.Value, nil
	}
	if filled := b.access.Fill[preset.From]; filled != "" {
		return filled, nil
	}
	return nil, &Refusal{
		Category: CategoryNotAllowed, Message: "Nothing was sent, because your access does not name the " + preset.From + ".",
		Next: b.access.MissingFill,
	}
}

func otherThanPreset(field string) *Refusal {
	return invalid(field, "is set by your access, leave it out")
}

// presetBody sets fields in every object that the contract gives them to. It does not make missing objects, apart from
// the body itself: a part that the caller left out names nothing.
func (b *builder) presetBody(fillings map[string]*filling) *Refusal {
	if b.sent.Body == nil {
		b.sent.Body = map[string]any{}
	}
	var refusal *Refusal
	b.eachObject(func(path string, object map[string]any, known shape) {
		for field, fill := range fillings {
			name, isBelow := strings.CutPrefix(field, path+".")
			if _, kind := known.field(name); !isBelow || kind != fieldDeclared {
				continue
			}
			if !fill.set(&object, name) {
				refusal = otherThanPreset(field)
			}
		}
	})
	return refusal
}

// filling is the value of a preset. If it is open, a value that the caller gave stays.
type filling struct {
	value  any
	isOpen bool
}

func (f *filling) set(values *map[string]any, name string) bool {
	return setParameter(values, name, copied(f.value)) || f.isOpen
}

// setParameter sets a value, or reports whether the caller gave the same one.
func setParameter(values *map[string]any, name string, value any) bool {
	if given, has := (*values)[name]; has {
		return wireText(given) == wireText(value)
	}
	if *values == nil {
		*values = map[string]any{}
	}
	(*values)[name] = value
	return true
}

// copied returns a value of the catalogue that a request may change.
func copied(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		object := make(map[string]any, len(typed))
		for name, field := range typed {
			object[name] = copied(field)
		}
		return object
	case []any:
		items := make([]any, len(typed))
		for i, item := range typed {
			items[i] = copied(item)
		}
		return items
	}
	return value
}

// applyRules finds what this call asks for and how far it reaches.
func (b *builder) applyRules() (ask, scope string) {
	ask, scope = b.Ask, b.Scope
	applies := b.matchingRules()
	for i := range b.Rules {
		if !applies[i] {
			continue
		}
		if ask == "" {
			ask = b.Rules[i].Ask
		}
		if b.Rules[i].Scope != "" {
			scope = b.Rules[i].Scope
		}
	}
	return ask, scope
}

// matchingRules reports for each rule whether the arguments hold its field with one of its values.
func (b *builder) matchingRules() []bool {
	applies := make([]bool, len(b.Rules))
	if len(applies) == 0 {
		return applies
	}
	// path is empty for a field that the contract does not name. Only a rule for a name anywhere finds that.
	check := func(path, name string, value any) {
		for i := range b.Rules {
			rule := &b.Rules[i]
			anywhere, isAnywhere := strings.CutPrefix(rule.Field, "*.")
			if (rule.Field == path || isAnywhere && strings.EqualFold(anywhere, name)) && rule.matches(value) {
				applies[i] = true
			}
		}
	}
	for i := range b.Parameters {
		parameter := &b.Parameters[i]
		if value, has := b.sent.value(parameter); has {
			check(parameter.field(), parameter.Name, value)
		}
	}
	b.eachObject(func(path string, object map[string]any, known shape) {
		for name, value := range object {
			field := ""
			if _, kind := known.field(name); kind == fieldDeclared {
				field = fieldPath(path, name)
			}
			check(field, name, value)
		}
	})
	return applies
}

// matches compares a value as text, a number as a number, and a list by its members.
func (r *Rule) matches(value any) bool {
	if len(r.Values) == 0 {
		return true
	}
	if items, isList := value.([]any); isList {
		return slices.ContainsFunc(items, r.matches)
	}
	return slices.ContainsFunc(r.Values, func(wanted string) bool {
		return strings.EqualFold(wanted, wireText(value)) || isAllowedNumber(wanted, value)
	})
}

// isAllowedNumber knows that 1.0 is 1.
func isAllowedNumber(wanted string, value any) bool {
	number, isNumber := value.(json.Number)
	if !isNumber {
		return false
	}
	left, isLeft := new(big.Rat).SetString(wanted)
	right, isRight := new(big.Rat).SetString(number.String())
	return isLeft && isRight && left.Cmp(right) == 0
}
