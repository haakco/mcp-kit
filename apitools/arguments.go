package apitools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// maxProblems bounds how many wrong fields one refusal names.
const maxProblems = 12

// request holds what both call tools take.
type request struct {
	Operation string         `json:"operation"`
	Path      map[string]any `json:"path"`
	Query     map[string]any `json:"query"`
	Headers   map[string]any `json:"headers"`
	Body      any            `json:"body"`
}

type readArguments struct {
	request
	Fields   []string `json:"fields"`
	MaxBytes int      `json:"maxBytes"`
	Position string   `json:"position"`
}

type writeArguments struct {
	request
	Mode        string  `json:"mode"`
	Text        *string `json:"text"`
	Base64      *string `json:"base64"`
	ContentType string  `json:"contentType"`
}

// decodeArguments reads the arguments of a tool. The refusal names the field and never its value.
func decodeArguments(raw json.RawMessage, into any) *Refusal {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	err := decoder.Decode(into)
	if err == nil {
		_, err = decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
	var wrongType *json.UnmarshalTypeError
	if errors.As(err, &wrongType) {
		return invalid(wrongType.Field, "must be "+jsonTypeName(wrongType.Type))
	}
	if _, name, isUnknown := strings.Cut(err.Error(), "unknown field "); isUnknown && !secretText.MatchString(name) {
		return invalid(strings.Trim(name, `"`), "is not an argument of this tool")
	}
	return refuse(CategoryInvalid, "The arguments are not one JSON object.")
}

func jsonTypeName(wanted reflect.Type) string {
	switch wanted.Kind() {
	case reflect.Map, reflect.Struct:
		return "an object"
	case reflect.Slice:
		return "a list"
	case reflect.Int:
		return "a whole number"
	}
	return "text"
}

func invalid(field, problem string) *Refusal {
	return &Refusal{
		Category: CategoryInvalid, Message: "Nothing was sent, because the arguments do not fit.",
		Fields: map[string]string{field: problem},
		Next:   "api_search with this operation shows what it takes.",
	}
}

func secretRefusal(field string) *Refusal {
	return &Refusal{
		Category: CategorySecret, Message: "Nothing was sent, because a secret must not go through this tool.",
		Fields: map[string]string{field: "holds a secret"},
		Next:   "Leave the secret out. If the operation needs it, a person has to do this outside the chat.",
	}
}

// inspector goes through the arguments before anything else does: secrets first, then fields the contract lacks.
type inspector struct {
	entry   *entry
	schemas schemaSet
	secret  string
	unknown []string
}

func (e *entry) inspect(schemas schemaSet, sent *request, texts ...*string) *Refusal {
	look := &inspector{entry: e, schemas: schemas}
	look.parameters(InPath, sent.Path)
	look.parameters(InQuery, sent.Query)
	look.parameters(InHeader, sent.Headers)
	look.body(sent.Body)
	for _, text := range texts {
		if text != nil && secretText.MatchString(*text) {
			look.secret = "body"
		}
	}
	if look.secret != "" {
		return secretRefusal(look.secret)
	}
	if len(look.unknown) > 0 {
		slices.Sort(look.unknown)
		refusal := invalid(look.unknown[0], "is not in the contract")
		for _, field := range look.unknown[:min(len(look.unknown), maxProblems)] {
			refusal.Fields[field] = "is not in the contract"
		}
		return refusal
	}
	return nil
}

func (i *inspector) parameters(in string, values map[string]any) {
	for name, value := range values {
		if in == InHeader {
			name = strings.ToLower(name)
		}
		field := in + "." + name
		declared, isDeclared := i.entry.input.fields[field]
		switch {
		case secretText.MatchString(name):
			i.secret = in
		case isDeclared:
			i.declared(field, value, declared)
		case holdsSecret(name, value) || in == InHeader && isReservedHeader(name):
			i.secret = field
		default:
			i.unknown = append(i.unknown, field)
			i.values(field, value, nil)
		}
	}
}

func (i *inspector) body(value any) {
	if value == nil {
		return
	}
	if i.entry.Body == nil || i.entry.Body.Schema == nil {
		i.unknown = append(i.unknown, "body")
		i.values("body", value, nil)
		return
	}
	found := i.schemas.expand(i.entry.Body.Schema)
	i.values("body", value, found)
}

// declared checks a field that the contract has. A free part below it is checked by the names in it.
func (i *inspector) declared(path string, value any, field shape) {
	if hides(i.entry.InputOmit, i.entry.InputShow, path, value) {
		i.secret = path
		return
	}
	i.values(path, value, field)
}

// values goes into a value. Without a shape only secrets are looked for.
func (i *inspector) values(path string, value any, known shape) {
	path = i.entry.input.at(path)
	switch typed := value.(type) {
	case string:
		if secretText.MatchString(typed) {
			i.secret = path
		}
	case []any:
		var items shape
		if known != nil {
			items = i.schemas.expand(known.items()...)
		}
		for _, item := range typed {
			i.values(path+"[]", item, items)
		}
	case map[string]any:
		for name, field := range typed {
			i.field(path, name, field, known)
		}
	}
}

func (i *inspector) field(parent, name string, value any, known shape) {
	schemas, kind := known.field(name)
	children := i.schemas.expand(schemas...)
	path := fieldPath(parent, name)
	switch {
	case secretText.MatchString(name):
		i.secret = parent
	case kind == fieldDeclared:
		i.declared(path, value, children)
	case holdsSecret(name, value):
		i.secret = path
	case known.looksDeclared(name):
		i.unknown = append(i.unknown, path)
	case kind == fieldOfMap:
		i.values(fieldPath(parent, "*"), value, children)
	case kind == fieldFree || known == nil:
		i.values(path, value, nil)
	default:
		i.unknown = append(i.unknown, path)
		i.values(path, value, nil)
	}
}

// hides decides about a declared field: a mark for this very field first, then a mark for its name, then the name.
func hides(omit, show []string, path string, value any) bool {
	anywhere := "*." + lastName(path)
	switch {
	case slices.Contains(omit, path):
		return true
	case slices.Contains(show, path):
		return false
	case slices.Contains(omit, anywhere):
		return true
	case slices.Contains(show, anywhere):
		return false
	}
	return holdsSecret(lastName(path), value)
}

// validate checks the filled arguments against the schemas of the contract.
func (e *entry) validate(sent *request) *Refusal {
	problems := map[string]string{}
	for i := range e.Parameters {
		parameter := &e.Parameters[i]
		field := parameter.field()
		value, has := sent.value(parameter)
		switch {
		case !has && parameter.Required:
			problems[field] = "is required"
		case has:
			collectProblems(field, e.parameters[field].Validate(value), problems)
		}
	}
	switch {
	case e.Body == nil:
	case sent.Body != nil && e.body != nil:
		collectProblems("body", e.body.Validate(sent.Body), problems)
	case sent.Body == nil && e.Body.Required && e.Body.isJSON():
		problems["body"] = "is required"
	}
	if len(problems) == 0 {
		return nil
	}
	refusal := invalid("", "")
	refusal.Fields = problems
	return refusal
}

// lowerHeaders writes header names in lower case, because their case has no meaning. It refuses a name that is there
// twice, since only one of the two would be checked.
func (r *request) lowerHeaders() *Refusal {
	lower := make(map[string]any, len(r.Headers))
	for name, value := range r.Headers {
		name = strings.ToLower(name)
		if _, isTwice := lower[name]; isTwice {
			return invalid(InHeader+"."+name, "is there twice")
		}
		lower[name] = value
	}
	r.Headers = lower
	return nil
}

// value finds a parameter in the arguments, after lowerHeaders.
func (r *request) value(parameter *Parameter) (any, bool) {
	values, name := r.Query, parameter.Name
	switch parameter.In {
	case InPath:
		values = r.Path
	case InHeader:
		values, name = r.Headers, strings.ToLower(name)
	}
	value, has := values[name]
	return value, has
}

func collectProblems(root string, err error, problems map[string]string) {
	var failed *jsonschema.ValidationError
	if !errors.As(err, &failed) {
		return
	}
	if len(failed.Causes) > 0 {
		for _, cause := range failed.Causes {
			collectProblems(root, cause, problems)
		}
		return
	}
	if len(problems) >= maxProblems {
		return
	}
	field := root
	for _, step := range failed.InstanceLocation {
		field = fieldPath(field, step)
	}
	if required, isRequired := failed.ErrorKind.(*kind.Required); isRequired {
		for _, name := range required.Missing {
			problems[fieldPath(field, name)] = "is required"
		}
		return
	}
	problems[field] = describe(failed.ErrorKind)
}

// describe explains a broken rule from the contract alone. The library's own text would repeat the value.
func describe(broken jsonschema.ErrorKind) string {
	switch rule := broken.(type) {
	case *kind.Type:
		return "must be " + strings.Join(rule.Want, " or ")
	case *kind.Enum:
		return fmt.Sprintf("must be one of %v", rule.Want)
	case *kind.Const:
		return fmt.Sprintf("must be %v", rule.Want)
	case *kind.Format:
		return "must be a valid " + rule.Want
	case *kind.Pattern:
		return "must match " + rule.Want
	case *kind.MinLength:
		return fmt.Sprintf("must have at least %d characters", rule.Want)
	case *kind.MaxLength:
		return fmt.Sprintf("must have at most %d characters", rule.Want)
	case *kind.MinItems:
		return fmt.Sprintf("must have at least %d entries", rule.Want)
	case *kind.MaxItems:
		return fmt.Sprintf("must have at most %d entries", rule.Want)
	case *kind.Minimum:
		return "must be at least " + rule.Want.RatString()
	case *kind.Maximum:
		return "must be at most " + rule.Want.RatString()
	case *kind.AdditionalProperties:
		return "has a field that is not in the contract"
	}
	return "does not fit the contract (" + strings.Join(broken.KeywordPath(), " ") + ")"
}
