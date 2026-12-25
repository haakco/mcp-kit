package apitools

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// view says which part of an answer to show.
type view struct {
	picks    *picks
	position string
	limit    int
}

// show turns an answer of the API into the answer of a tool.
func (e *entry) show(schemas schemaSet, reply *Reply, wanted *view) (*shownAnswer, *Refusal) {
	shown := &shownAnswer{Operation: e.ID, Status: reply.Status}
	contentType := mediaType(reply.ContentType)
	switch {
	case len(bytes.TrimSpace(reply.Body)) == 0:
		return shown, nil
	case e.Answer == nil:
		shown.Note = "The contract describes no answer, so it is not shown."
		return shown, nil
	case reply.IsCut || len(reply.Body) > MaxReplyBytes:
		return nil, refuse(CategoryTooLarge, fmt.Sprintf("The answer is larger than %d bytes, so it is not shown.", MaxReplyBytes))
	case !e.Answer.declares(contentType):
		shown.Note = fmt.Sprintf("The answer came as %q, which the contract does not declare, so it is not shown.", contentType)
		return shown, nil
	case isJSONType(contentType) || e.isMislabelled(contentType, reply.Body):
		return e.showJSON(schemas, reply, wanted, shown)
	case wanted.picks.isNamed:
		return nil, invalid("fields", "is only for a JSON answer, and this one is "+contentType)
	case contentType == typeCSV:
		return e.showTable(reply, wanted, shown)
	case contentType == typeNDJSON || contentType == "application/ndjson" || contentType == "application/jsonl":
		return e.showLines(schemas, reply, wanted, shown, true)
	case strings.HasPrefix(contentType, "text/"):
		return e.showLines(schemas, reply, wanted, shown, false)
	}
	shown.Note = fmt.Sprintf("The answer is a file (%s, %d bytes), which these tools do not show.", contentType, len(reply.Body))
	return shown, nil
}

func (answer *Answer) declares(contentType string) bool {
	return slices.ContainsFunc(answer.ContentTypes, func(declared string) bool { return mediaType(declared) == contentType })
}

// isMislabelled reports JSON that came as plain text, from an operation that gives both. As text it would be shown
// without cleaning.
func (e *entry) isMislabelled(contentType string, body []byte) bool {
	return e.Answer.Schema != nil && contentType != typeCSV && strings.HasPrefix(contentType, "text/") && json.Valid(body)
}

func unreadable(contentType string) *Refusal {
	return refuse(CategoryUnavailable, "The API answered with "+contentType+" that cannot be read.")
}

func (e *entry) showJSON(schemas schemaSet, reply *Reply, wanted *view, shown *shownAnswer) (*shownAnswer, *Refusal) {
	value, err := decodeJSON(reply.Body)
	if err != nil {
		return nil, unreadable("JSON")
	}
	cleaner := newCleaner(e, schemas)
	known := schemas.expand(e.Answer.Schema)
	value = cleaner.clean("", value, known)
	cleaner.describe(shown)
	rows, isList := e.rowsOf(value)
	if !isList || !wanted.picks.hasRows {
		return showWhole(value, wanted, shown)
	}
	picked := wanted.picks.row
	value = wanted.picks.outside.pick(value)
	set := &rowSet{
		total: len(rows),
		bytes: func(row int) int { return jsonSize(picked.pick(rows[row])) + 1 },
		text:  func(row int) []byte { return mustEncode(rows[row]) },
	}
	rest := jsonSize(e.withRows(value, []any{}))
	if rest >= wanted.limit {
		return nil, tooLarge(rest, wanted.limit)
	}
	taken, refusal := set.cut(wanted.position, wanted.limit-rest)
	if refusal != nil {
		return nil, refusal
	}
	visible := []any{}
	for row := taken.first; row < taken.end; row++ {
		if !taken.isSkipped(row) {
			visible = append(visible, picked.pick(rows[row]))
		}
	}
	taken.describe(shown, set)
	if shown.More != nil {
		for _, cursor := range e.cursors {
			value = without(value, strings.Split(cursor, "."))
		}
	}
	shown.Answer = e.withRows(value, visible)
	return shown, nil
}

func showWhole(value any, wanted *view, shown *shownAnswer) (*shownAnswer, *Refusal) {
	if wanted.position != "" {
		return nil, invalid("position", "is only for answers that come in parts")
	}
	shown.Answer = wanted.picks.outside.pick(value)
	if size := jsonSize(shown.Answer); size > wanted.limit {
		return nil, tooLarge(size, wanted.limit)
	}
	return shown, nil
}

// rowsOf finds the list to cut.
func (e *entry) rowsOf(value any) ([]any, bool) {
	if !e.hasRows {
		return nil, false
	}
	if e.rows != "" {
		for _, step := range strings.Split(e.rows, ".") {
			object, _ := value.(map[string]any)
			value = object[step]
		}
	}
	rows, isList := value.([]any)
	return rows, isList
}

// withRows returns the answer with other rows. It changes the maps on the way to them, which belong to this answer.
func (e *entry) withRows(value any, rows []any) any {
	if e.rows == "" {
		return rows
	}
	steps := strings.Split(e.rows, ".")
	parent, _ := value.(map[string]any)
	for _, step := range steps[:len(steps)-1] {
		parent, _ = parent[step].(map[string]any)
	}
	parent[steps[len(steps)-1]] = rows
	return value
}

func without(value any, steps []string) any {
	object, isObject := value.(map[string]any)
	if !isObject {
		return value
	}
	if len(steps) == 1 {
		delete(object, steps[0])
		return object
	}
	without(object[steps[0]], steps[1:])
	return object
}

// mustEncode writes a value that came out of JSON, which always goes back into it.
func mustEncode(value any) []byte {
	text, err := encode(value)
	if err != nil {
		return []byte(err.Error())
	}
	return text
}

func jsonSize(value any) int { return len(mustEncode(value)) }

// showTable shows whole records of a CSV answer. Every part starts with the header.
func (e *entry) showTable(reply *Reply, wanted *view, shown *shownAnswer) (*shownAnswer, *Refusal) {
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(reply.Body, []byte("\ufeff"))))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) == 0 {
		return nil, unreadable("CSV")
	}
	columns, omitted := e.visibleColumns(records[0])
	shown.Omitted = omitted
	lines := make([]string, len(records))
	for i, record := range records {
		if lines[i], err = csvLine(record, columns); err != nil {
			return nil, unreadable("CSV")
		}
	}
	return showText(shown, wanted, lines[0], lines[1:])
}

func (e *entry) visibleColumns(header []string) (visible []int, omitted []string) {
	for i, name := range header {
		if hides(e.Answer.Omit, e.Answer.Show, name, name) {
			omitted = append(omitted, name)
		} else {
			visible = append(visible, i)
		}
	}
	return visible, omitted
}

func csvLine(record []string, columns []int) (string, error) {
	visible := []string{}
	for _, column := range columns {
		if column < len(record) {
			visible = append(visible, record[column])
		}
	}
	var line strings.Builder
	writer := csv.NewWriter(&line)
	if err := writer.Write(visible); err != nil {
		return "", fmt.Errorf("write CSV: %w", err)
	}
	writer.Flush()
	return line.String(), writer.Error()
}

// showLines shows whole lines. Lines of JSON are cleaned like any JSON answer.
func (e *entry) showLines(schemas schemaSet, reply *Reply, wanted *view, shown *shownAnswer, isJSON bool) (*shownAnswer, *Refusal) {
	lines := slices.Collect(strings.Lines(string(reply.Body)))
	if !isJSON {
		return showText(shown, wanted, "", lines)
	}
	cleaner := newCleaner(e, schemas)
	known := schemas.expand(e.Answer.Schema)
	if e.Answer.Schema == nil {
		known = shape{map[string]any{}}
	}
	clean := []string{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		value, err := decodeJSON([]byte(line))
		if err != nil {
			return nil, unreadable("lines of JSON")
		}
		clean = append(clean, string(mustEncode(cleaner.clean("", value, known)))+"\n")
	}
	cleaner.describe(shown)
	return showText(shown, wanted, "", clean)
}

// showText shows whole lines after the header, which counts as part of every piece.
func showText(shown *shownAnswer, wanted *view, header string, lines []string) (*shownAnswer, *Refusal) {
	set := &rowSet{
		total: len(lines),
		bytes: func(row int) int { return jsonSize(lines[row]) },
		text:  func(row int) []byte { return []byte(lines[row]) },
	}
	rest := jsonSize(header)
	if rest >= wanted.limit {
		return nil, tooLarge(rest, wanted.limit)
	}
	taken, refusal := set.cut(wanted.position, wanted.limit-rest)
	if refusal != nil {
		return nil, refusal
	}
	var text strings.Builder
	text.WriteString(header)
	for row := taken.first; row < taken.end; row++ {
		if !taken.isSkipped(row) {
			text.WriteString(lines[row])
		}
	}
	shown.Text = text.String()
	taken.describe(shown, set)
	return shown, nil
}
