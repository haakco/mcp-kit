package apitools

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
)

const idempotencyHeader = "Idempotency-Key"

// builder turns checked arguments into a request.
type builder struct {
	*entry
	access *Access
	sent   *request
	file   *payload
}

// payload is a body that is not JSON.
type payload struct {
	data        []byte
	contentType string
}

// newCall checks the arguments and builds the request. It sends nothing.
func (e *entry) newCall(schemas schemaSet, access *Access, sent *request, given *writeArguments) (*Call, *Refusal) {
	if refusal := e.inspect(schemas, sent, given.Text); refusal != nil {
		return nil, refusal
	}
	build := &builder{entry: e, access: access, sent: sent}
	if refusal := build.readFile(given); refusal != nil {
		return nil, refusal
	}
	for i := range e.Presets {
		if refusal := build.preset(&e.Presets[i]); refusal != nil {
			return nil, refusal
		}
	}
	madeKey := build.addIdempotencyKey()
	if refusal := e.validate(sent); refusal != nil {
		return nil, refusal
	}
	call, refusal := build.call()
	if refusal != nil {
		return nil, refusal
	}
	call.MadeIdempotencyKey = madeKey
	call.Ask, call.Scope = e.applyRules(sent)
	call.Fingerprint = call.fingerprint()
	return call, nil
}

// readFile takes the text or the bytes of a body that is not JSON.
func (b *builder) readFile(given *writeArguments) *Refusal {
	isGiven := given.Text != nil || given.Base64 != nil
	takesFile := b.Body != nil && !b.Body.isJSON()
	switch {
	case given.Text != nil && given.Base64 != nil:
		return invalid("base64", "cannot be used together with text")
	case !isGiven && given.ContentType != "":
		return invalid("contentType", "is only for text or base64")
	case isGiven && !takesFile:
		return invalid("text", "is not for this operation, use body")
	case !isGiven && takesFile && b.Body.Required:
		return invalid("text", "or base64 is required, because this operation takes "+b.Body.ContentTypes[0])
	case !isGiven:
		return nil
	}
	b.file = &payload{contentType: given.ContentType}
	if given.Text != nil {
		b.file.data = []byte(*given.Text)
	} else {
		data, err := base64.StdEncoding.DecodeString(*given.Base64)
		if err != nil {
			return invalid("base64", "is not base64")
		}
		if secretText.Match(data) {
			return secretRefusal("base64")
		}
		b.file.data = data
	}
	return b.checkFileType()
}

func (b *builder) checkFileType() *Refusal {
	if b.Body.isForm() {
		if b.file.contentType == "" {
			b.file.contentType = "application/octet-stream"
		}
		return nil
	}
	if b.file.contentType == "" {
		b.file.contentType = b.Body.ContentTypes[0]
	}
	if !slices.Contains(b.Body.ContentTypes, b.file.contentType) {
		return invalid("contentType", "must be one of "+strings.Join(b.Body.ContentTypes, ", "))
	}
	return nil
}

// preset fills a field that the caller does not choose.
func (b *builder) preset(preset *Preset) *Refusal {
	value := preset.Value
	if preset.From != "" {
		filled := b.access.Fill[preset.From]
		if filled == "" {
			return &Refusal{
				Category: CategoryNotAllowed, Message: "Nothing was sent, because your access does not name the " + preset.From + ".",
				Next: b.access.MissingFill,
			}
		}
		value = filled
	}
	place, name, _ := strings.Cut(preset.Field, ".")
	var isSame bool
	switch place {
	case InPath:
		isSame = setParameter(&b.sent.Path, name, value)
	case InQuery:
		isSame = setParameter(&b.sent.Query, name, value)
	case InHeader:
		isSame = setParameter(&b.sent.Headers, b.headerName(name), value)
	default:
		if b.sent.Body == nil && b.Body.Schema != nil {
			b.sent.Body = map[string]any{}
		}
		isSame = setField(b.sent.Body, fieldSteps(preset.Field)[1:], value)
	}
	if !isSame {
		return invalid(preset.Field, "is set by your access, leave it out")
	}
	return nil
}

// headerName returns the caller's spelling of a header, so that it is not set twice.
func (b *builder) headerName(name string) string {
	for given := range b.sent.Headers {
		if strings.EqualFold(given, name) {
			return given
		}
	}
	return name
}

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

// fieldSteps cuts body.a[].b into body, a, [] and b.
func fieldSteps(field string) []string {
	return strings.FieldsFunc(strings.ReplaceAll(field, "[]", ".[]"), func(r rune) bool { return r == '.' })
}

// setField sets a field inside a body, in every member of a list on the way. It does not make missing parents: a part
// that the caller left out names nothing.
func setField(value any, steps []string, preset any) bool {
	switch typed := value.(type) {
	case []any:
		if steps[0] != "[]" {
			return true
		}
		for _, item := range typed {
			if !setField(item, steps[1:], preset) {
				return false
			}
		}
	case map[string]any:
		if len(steps) > 1 {
			return setField(typed[steps[0]], steps[1:], preset)
		}
		return setParameter(&typed, steps[0], preset)
	}
	return true
}

// wireText is a value as it is written into a path, a query or a header.
func wireText(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	}
	text, err := encode(value)
	if err != nil {
		return ""
	}
	return string(text)
}

func (b *builder) addIdempotencyKey() bool {
	for i := range b.Parameters {
		parameter := &b.Parameters[i]
		if parameter.In != InHeader || !strings.EqualFold(parameter.Name, idempotencyHeader) {
			continue
		}
		if _, isGiven := b.sent.value(parameter); isGiven {
			return false
		}
		return setParameter(&b.sent.Headers, idempotencyHeader, uuid.NewString())
	}
	return false
}

// applyRules finds what this call asks for and how far it reaches.
func (e *entry) applyRules(sent *request) (ask, scope string) {
	ask, scope = e.Ask, e.Scope
	for _, rule := range e.Rules {
		if !rule.applies(sent) {
			continue
		}
		if ask == "" {
			ask = rule.Ask
		}
		if rule.Scope != "" {
			scope = rule.Scope
		}
	}
	return ask, scope
}

func (r *Rule) applies(sent *request) bool {
	whole := map[string]any{"path": sent.Path, "query": sent.Query, "header": lowerNames(sent.Headers), "body": sent.Body}
	for _, value := range valuesAt(whole, fieldSteps(r.Field)) {
		matches := func(wanted string) bool { return strings.EqualFold(wanted, wireText(value)) }
		if len(r.Values) == 0 || slices.ContainsFunc(r.Values, matches) {
			return true
		}
	}
	return false
}

func lowerNames(headers map[string]any) map[string]any {
	lower := make(map[string]any, len(headers))
	for name, value := range headers {
		lower[strings.ToLower(name)] = value
	}
	return lower
}

// valuesAt finds every value under a field. A list at the end counts by its members.
func valuesAt(value any, steps []string) []any {
	switch typed := value.(type) {
	case nil:
		return nil
	case []any:
		if len(steps) > 0 && steps[0] == "[]" {
			steps = steps[1:]
		}
		var found []any
		for _, item := range typed {
			found = append(found, valuesAt(item, steps)...)
		}
		return found
	case map[string]any:
		if len(steps) == 0 {
			return []any{typed}
		}
		if steps[0] != "*" {
			return valuesAt(typed[steps[0]], steps[1:])
		}
		var found []any
		for _, field := range typed {
			found = append(found, valuesAt(field, steps)...)
			found = append(found, valuesAt(field, steps[1:])...)
		}
		return found
	}
	if len(steps) > 0 {
		return nil
	}
	return []any{value}
}

func (b *builder) call() (*Call, *Refusal) {
	call := &Call{Operation: b.Operation, Access: b.access, Method: b.Method, Path: b.Path, Header: http.Header{}}
	for i := range b.Parameters {
		if refusal := b.addParameter(call, &b.Parameters[i]); refusal != nil {
			return nil, refusal
		}
	}
	if err := b.addBody(call); err != nil {
		return nil, refuse(CategoryInvalid, "Nothing was sent, because the body cannot be written.")
	}
	limit := MaxRequestBytes
	if b.Body != nil {
		limit = max(limit, b.Body.MaxBytes)
	}
	if size := len(call.Body) + len(call.Target()); size > limit {
		return nil, refuse(CategoryTooLarge, fmt.Sprintf("Nothing was sent, because the request has %d bytes and may have %d.", size, limit))
	}
	return call, nil
}

func (b *builder) addParameter(call *Call, parameter *Parameter) *Refusal {
	value, has := b.sent.value(parameter)
	if !has || value == nil {
		return nil
	}
	values := []string{}
	for _, item := range valuesOf(value) {
		if _, isObject := item.(map[string]any); isObject {
			return invalid(parameter.field(), "must be text, a number, true, false or a list of them")
		}
		values = append(values, wireText(item))
	}
	if parameter.Joined || parameter.In != InQuery {
		values = []string{strings.Join(values, ",")}
	}
	switch parameter.In {
	case InPath:
		if slices.Contains([]string{"", ".", ".."}, values[0]) {
			return invalid(parameter.field(), "is not a name")
		}
		call.Path = strings.Replace(call.Path, "{"+parameter.Name+"}", url.PathEscape(values[0]), 1)
	case InQuery:
		if call.Query == nil {
			call.Query = url.Values{}
		}
		call.Query[parameter.Name] = values
	case InHeader:
		if strings.ContainsAny(values[0], "\r\n\x00") {
			return invalid(parameter.field(), "must be one line")
		}
		call.Header.Set(parameter.Name, values[0])
	}
	return nil
}

func valuesOf(value any) []any {
	if values, isList := value.([]any); isList {
		return values
	}
	return []any{value}
}

func (b *builder) addBody(call *Call) error {
	switch {
	case b.file != nil && b.Body.isForm():
		return b.addForm(call)
	case b.file != nil:
		call.Body = b.file.data
		call.Header.Set("Content-Type", b.file.contentType)
	case b.sent.Body != nil:
		body, err := encode(b.sent.Body)
		if err != nil {
			return err
		}
		call.Body = body
		call.Header.Set("Content-Type", b.Body.ContentTypes[0])
	}
	return nil
}

// addForm writes a form. Its boundary comes from the content, so the same call always gives the same request.
func (b *builder) addForm(call *Call) error {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	hash := sha256.Sum256(b.file.data)
	if err := form.SetBoundary(hex.EncodeToString(hash[:])); err != nil {
		return fmt.Errorf("set form boundary: %w", err)
	}
	fields, _ := b.sent.Body.(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if err := form.WriteField(name, wireText(fields[name])); err != nil {
			return fmt.Errorf("write form field: %w", err)
		}
	}
	part, err := form.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {multipart.FileContentDisposition(b.Body.File.Field, b.Body.File.Name)},
		"Content-Type":        {b.file.contentType},
	})
	if err != nil {
		return fmt.Errorf("write form file: %w", err)
	}
	if _, err := part.Write(b.file.data); err != nil {
		return fmt.Errorf("write form file: %w", err)
	}
	if err := form.Close(); err != nil {
		return fmt.Errorf("close form: %w", err)
	}
	call.Body = body.Bytes()
	call.Header.Set("Content-Type", form.FormDataContentType())
	return nil
}

// fingerprint identifies the request for an approval.
func (c *Call) fingerprint() string {
	hash := sha256.New()
	fmt.Fprintf(hash, "%q %q %q\n", c.Operation.ID, c.Method, c.Target())
	for _, name := range slices.Sorted(maps.Keys(c.Header)) {
		if name != idempotencyHeader || !c.MadeIdempotencyKey {
			fmt.Fprintf(hash, "%q: %q\n", name, c.Header[name])
		}
	}
	hash.Write(c.Body)
	return hex.EncodeToString(hash.Sum(nil))
}
