package apitools

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// entry is an operation with what Load worked out from it.
type entry struct {
	*Operation
	// parameters has the checked schema of each parameter by its field, such as query.limit.
	parameters map[string]*jsonschema.Schema
	body       *jsonschema.Schema
	input      *layout
	output     *layout
	// rows is the path of the list to cut, without its last "[]". hasRows is false if there is none.
	rows    string
	hasRows bool
	cursors []string
	// requiredInBody are the fields at the top of the body that every call needs.
	requiredInBody map[string]bool
	// schemaNames are the shared schemas that the operation uses.
	schemaNames []string
}

func build(file *catalogueFile) (*Catalogue, error) {
	schemas, err := newCompiler(file.Schemas)
	if err != nil {
		return nil, err
	}
	catalogue := &Catalogue{byID: map[string]*entry{}, schemas: file.Schemas}
	var problems []error
	for i := range file.Operations {
		operation := &file.Operations[i]
		known := &entry{Operation: operation, parameters: map[string]*jsonschema.Schema{}}
		check := &checker{entry: known, schemas: catalogue.schemas, compiler: schemas}
		if catalogue.byID[operation.ID] != nil {
			check.problem("the ID is used twice")
		}
		check.run()
		catalogue.entries = append(catalogue.entries, known)
		catalogue.byID[operation.ID] = known
		problems = append(problems, check.problems...)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return catalogue, nil
}

// checker finds every mistake in one operation.
type checker struct {
	*entry
	schemas  schemaSet
	compiler *compiler
	problems []error
}

func (c *checker) problem(format string, details ...any) {
	c.problems = append(c.problems, fmt.Errorf("apitools: operation %q: %s", c.ID, fmt.Sprintf(format, details...)))
}

func (c *checker) run() {
	if c.ID == "" || c.Service == "" || c.Method == "" || c.Summary == "" {
		c.problem("id, service, method and summary are required")
	}
	if c.Effect != EffectRead && c.Effect != EffectWrite {
		c.problem("effect %q must be read or write", c.Effect)
	}
	c.input = &layout{fields: map[string]shape{}, loops: map[string]string{}}
	c.output = c.input
	c.checkParameters()
	if c.Body != nil {
		c.checkBody()
	}
	c.checkInputMarks()
	c.checkRules()
	if c.Answer != nil {
		c.checkAnswer()
	}
	c.collectSchemaNames()
}

// compile checks a schema and prepares it. place names it in a problem.
func (c *checker) compile(place string, schema any) *jsonschema.Schema {
	compiled, err := c.compiler.compile(schema)
	if err != nil {
		c.problem("%s: %v", place, err)
	}
	return compiled
}

func (c *checker) checkParameters() {
	for i := range c.Parameters {
		parameter := &c.Parameters[i]
		field := parameter.field()
		if _, isTwice := c.parameters[field]; isTwice {
			c.problem("%s is declared twice", field)
		}
		switch parameter.In {
		case InPath:
			if !strings.Contains(c.Path, "{"+parameter.Name+"}") {
				c.problem("%s is not in the path", field)
			}
		case InHeader:
			if isReservedHeader(parameter.Name) {
				c.problem("%s is set by the Host or the transport", field)
			}
		case InQuery:
		default:
			c.problem("parameter %q is in %q, not in path, query or header", parameter.Name, parameter.In)
		}
		c.parameters[field] = c.compile(field, parameter.Schema)
		c.input.fields[field] = c.schemas.expand(parameter.Schema)
	}
	for _, name := range pathNames(c.Path) {
		if _, declared := c.parameters[InPath+"."+name]; !declared {
			c.problem("path.%s is not declared", name)
		}
	}
	if !strings.HasPrefix(c.Path, "/") {
		c.problem("the path must start with /")
	}
}

func (parameter *Parameter) field() string {
	name := parameter.Name
	if parameter.In == InHeader {
		name = strings.ToLower(name)
	}
	return parameter.In + "." + name
}

// pathNames lists the names between braces in a path template.
func pathNames(path string) []string {
	var names []string
	for {
		_, rest, hasName := strings.Cut(path, "{")
		if !hasName {
			return names
		}
		var name string
		name, path, _ = strings.Cut(rest, "}")
		names = append(names, name)
	}
}

// isReservedHeader reports headers that no caller may choose, whatever a contract says.
func isReservedHeader(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "proxy-") || strings.HasPrefix(name, "x-forwarded-") || slices.Contains([]string{
		"authorization", "cookie", "host", "connection", "content-type", "content-length", "content-encoding",
		"transfer-encoding", "forwarded", "te", "trailer", "upgrade", "x-real-ip",
	}, name)
}

func (c *checker) checkBody() {
	body := c.Body
	if len(body.ContentTypes) == 0 {
		c.problem("the body needs a content type")
		return
	}
	if (body.File != nil) != body.isForm() {
		c.problem("a body with a file is multipart/form-data, and the other way round")
	}
	if body.Schema == nil {
		if body.isJSON() {
			c.problem("a JSON body needs a schema")
		}
		return
	}
	c.body = c.compile("body", body.Schema)
	declared := c.schemas.layout("body", body.Schema)
	for path, field := range declared.fields {
		c.input.fields[path] = field
	}
	c.input.loops = declared.loops
	root := c.schemas.expand(body.Schema)
	c.requiredInBody = map[string]bool{}
	for _, node := range root {
		for _, name := range list(node["required"]) {
			text, _ := name.(string)
			c.requiredInBody[text] = true
		}
	}
}

func (body *Body) isJSON() bool { return isJSONType(body.ContentTypes[0]) }

func (body *Body) isForm() bool { return body.ContentTypes[0] == "multipart/form-data" }

func (c *checker) checkInputMarks() {
	c.checkDecisions(c.input, c.InputOmit, c.InputShow, false)
	for _, preset := range c.Presets {
		if !c.input.has(preset.Field) || strings.HasPrefix(preset.Field, "*.") {
			c.problem("preset %s is not in the contract", preset.Field)
		}
		if (preset.From == "") == (preset.Value == nil) {
			c.problem("preset %s needs either from or value", preset.Field)
		}
		if preset.OpenTo != "" && preset.From == "" {
			c.problem("preset %s is fixed, so it cannot be open", preset.Field)
		}
	}
}

// checkDecisions makes sure that each mark names a field, and that each field with a secret name has a mark.
func (c *checker) checkDecisions(fields *layout, omit, show []string, hasOtherFields bool) {
	for _, mark := range slices.Concat(omit, show) {
		if !hasOtherFields && !fields.has(mark) {
			c.problem("%s is marked but not in the contract", mark)
		}
	}
	for path, field := range fields.fields {
		isOmitted, isShown := isMarked(omit, path), isMarked(show, path)
		switch {
		case slices.Contains(omit, path) && slices.Contains(show, path):
			c.problem("%s is both omitted and shown", path)
		case !isOmitted && !isShown && mayHoldSecret(lastName(path), field):
			c.problem("%s may hold a secret: omit it or show it", path)
		}
	}
}

// isMarked reports whether one of the marks names this field.
func isMarked(marks []string, path string) bool {
	return slices.Contains(marks, path) || slices.Contains(marks, "*."+lastName(path))
}

func (c *checker) checkRules() {
	asks := c.Ask != ""
	for _, rule := range c.Rules {
		asks = asks || rule.Ask != ""
		if !c.input.has(rule.Field) {
			c.problem("rule %s is not in the contract", rule.Field)
		}
		if rule.Ask == "" && rule.Scope == "" {
			c.problem("rule %s changes nothing", rule.Field)
		}
	}
	if asks && c.Effect == EffectRead {
		c.problem("a read cannot ask")
	}
}

func (c *checker) checkAnswer() {
	answer := c.Answer
	if len(answer.ContentTypes) == 0 {
		c.problem("the answer needs a content type")
	}
	if answer.Schema != nil {
		c.compile("answer", answer.Schema)
		c.output = c.schemas.layout("", answer.Schema)
	} else {
		c.output = &layout{fields: map[string]shape{}, loops: map[string]string{}}
		if slices.ContainsFunc(answer.ContentTypes, isJSONType) {
			c.problem("a JSON answer needs a schema")
		}
	}
	// The columns of a table are not in the schema, so a mark for one cannot be checked.
	c.checkDecisions(c.output, answer.Omit, answer.Show, slices.Contains(answer.ContentTypes, typeCSV))
	c.findRows()
	c.findCursors()
}

func (c *checker) findRows() {
	if marked := c.Answer.Rows; marked != "" {
		list, isList := strings.CutSuffix(marked, "[]")
		field, isDeclared := c.output.fields[list]
		if !isList || strings.Contains(list, "[]") || list != "" && (!isDeclared || !field.allows("array")) {
			c.problem("rows %s is not a list in the answer", marked)
		}
		c.rows, c.hasRows = list, true
		return
	}
	root := c.schemas.expand(c.Answer.Schema)
	if len(root) > 0 && !root.isFree() && root.allows("array") {
		c.hasRows = true
		return
	}
	var lists []string
	for path, field := range c.output.fields {
		if !strings.ContainsAny(path, ".[") && !field.isFree() && field.allows("array") {
			lists = append(lists, path)
		}
	}
	if len(lists) == 1 {
		c.rows, c.hasRows = lists[0], true
	}
}

// usualCursors are the names under which an API usually gives its next page.
var usualCursors = []string{"nextcursor", "cursor", "nextpage", "nextpagetoken", "nexttoken"}

func (c *checker) findCursors() {
	if cursor := c.Answer.Cursor; cursor != "" {
		if !c.output.has(cursor) || strings.Contains(cursor, "[]") {
			c.problem("cursor %s is not a field of the answer", cursor)
		}
		c.cursors = []string{cursor}
		return
	}
	for path := range c.output.fields {
		name := strings.ToLower(strings.ReplaceAll(lastName(path), "_", ""))
		if !strings.Contains(path, "[]") && slices.Contains(usualCursors, name) {
			c.cursors = append(c.cursors, path)
		}
	}
}

// collectSchemaNames follows every reference from this operation, for api_search.
func (c *checker) collectSchemaNames() {
	seen := map[string]bool{}
	for i := range c.Parameters {
		c.schemas.references(c.Parameters[i].Schema, seen)
	}
	if c.Body != nil {
		c.schemas.references(c.Body.Schema, seen)
	}
	if c.Answer != nil {
		c.schemas.references(c.Answer.Schema, seen)
	}
	for name := range seen {
		c.schemaNames = append(c.schemaNames, name)
	}
	slices.Sort(c.schemaNames)
}

func (set schemaSet) references(schema any, seen map[string]bool) {
	switch typed := schema.(type) {
	case []any:
		for _, part := range typed {
			set.references(part, seen)
		}
	case map[string]any:
		if ref, isRef := typed["$ref"].(string); isRef {
			name := strings.TrimPrefix(ref, schemaRefPrefix)
			if !seen[name] {
				seen[name] = true
				set.references(set[name], seen)
			}
		}
		for _, part := range typed {
			set.references(part, seen)
		}
	}
}
