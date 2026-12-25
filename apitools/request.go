package apitools

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"mime"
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
	schemas schemaSet
	access  *Access
	sent    *request
	file    *payload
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
	if refusal := sent.lowerHeaders(); refusal != nil {
		return nil, refusal
	}
	build := &builder{entry: e, schemas: schemas, access: access, sent: sent}
	if refusal := build.readFile(given); refusal != nil {
		return nil, refusal
	}
	if refusal := build.addPresets(); refusal != nil {
		return nil, refusal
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
	call.Ask, call.Scope = build.applyRules()
	call.Fingerprint = call.fingerprint()
	if access.Check != nil {
		return call, access.Check(call)
	}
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
		return b.file.cleanType()
	}
	if b.file.contentType == "" {
		b.file.contentType = b.Body.ContentTypes[0]
	}
	if !slices.Contains(b.Body.ContentTypes, b.file.contentType) {
		return invalid("contentType", "must be one of "+strings.Join(b.Body.ContentTypes, ", "))
	}
	return nil
}

// cleanType writes the content type anew from its parts, because it becomes a line of the form.
func (p *payload) cleanType() *Refusal {
	name, parameters, err := mime.ParseMediaType(p.contentType)
	clean := mime.FormatMediaType(name, parameters)
	if err != nil || clean == "" || !strings.Contains(name, "/") || strings.ContainsAny(p.contentType, "\r\n") {
		return invalid("contentType", "must be a media type such as image/png")
	}
	p.contentType = clean
	return nil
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
		return setParameter(&b.sent.Headers, strings.ToLower(idempotencyHeader), uuid.NewString())
	}
	return false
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

// addForm writes a form. The same call always gives the same request.
func (b *builder) addForm(call *Call) error {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	fields, _ := b.sent.Body.(map[string]any)
	if err := form.SetBoundary(b.boundary(fields)); err != nil {
		return fmt.Errorf("set form boundary: %w", err)
	}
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

// boundary is a hash of everything in the form. A text that contains its own hash cannot be made, so no field and no
// file can end its part early.
func (b *builder) boundary(fields map[string]any) string {
	hash := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		fmt.Fprintf(hash, "%q: %q\n", name, wireText(fields[name]))
	}
	fmt.Fprintf(hash, "%q\n", b.file.contentType)
	hash.Write(b.file.data)
	return hex.EncodeToString(hash.Sum(nil))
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
