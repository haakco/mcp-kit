package apitools

import (
	"slices"
	"strings"
)

// selection is a tree of the fields that a caller wants to see.
type selection map[string]selection

func newSelection(fields []string) selection {
	root := selection{}
	for _, field := range fields {
		at := root
		for _, step := range strings.Split(field, ".") {
			if at[step] == nil {
				at[step] = selection{}
			}
			at = at[step]
		}
	}
	return root
}

func (s selection) pick(value any) any {
	if len(s) == 0 {
		return value
	}
	switch typed := value.(type) {
	case []any:
		picked := make([]any, 0, len(typed))
		for _, item := range typed {
			picked = append(picked, s.pick(item))
		}
		return picked
	case map[string]any:
		picked := map[string]any{}
		for name, below := range s {
			if field, has := typed[name]; has {
				picked[name] = below.pick(field)
			}
		}
		return picked
	}
	return value
}

// picks says which fields of an answer to show. An empty selection shows all of them.
type picks struct {
	outside selection
	row     selection
	hasRows bool
	isNamed bool
}

// pick reads the wanted fields. A field is looked for in the answer first and then in its rows, so that a caller can ask
// for id instead of orders.id. A name that is in neither is refused, so that nobody takes a missing field for an empty
// one.
func (e *entry) pick(schemas schemaSet, fields []string) (*picks, *Refusal) {
	if len(fields) == 0 {
		return &picks{hasRows: e.hasRows}, nil
	}
	if e.Answer == nil || e.Answer.Schema == nil {
		return nil, invalid("fields", "is only for answers with declared fields")
	}
	root, _ := schemas.expand(e.Answer.Schema)
	row := e.rowShape(schemas, root)
	var outside, inRow []string
	wantsRows := false
	for _, field := range fields {
		field = strings.ReplaceAll(field, "[]", "")
		below, isBelowRows := strings.CutPrefix(field, e.rows+".")
		switch {
		case e.hasRows && field == e.rows:
			wantsRows = true
		case e.hasRows && isBelowRows && schemas.hasField(row, below):
			inRow = append(inRow, below)
		case schemas.hasField(root, field):
			outside = append(outside, field)
		case e.hasRows && schemas.hasField(row, field):
			inRow = append(inRow, field)
		default:
			return nil, invalid("fields", "names a field that the answer does not have")
		}
	}
	wanted := &picks{row: newSelection(inRow), hasRows: wantsRows || len(inRow) > 0, isNamed: true}
	if wantsRows {
		wanted.row = nil
	}
	if len(outside) > 0 && wanted.hasRows {
		// The caller still needs the rows themselves and the way to the next page.
		outside = append(slices.Concat(outside, e.cursors), e.rows)
	}
	wanted.outside = newSelection(outside)
	return wanted, nil
}

// rowShape finds the schemas of one row.
func (e *entry) rowShape(schemas schemaSet, root shape) shape {
	if !e.hasRows {
		return nil
	}
	if e.rows != "" {
		for _, step := range strings.Split(e.rows, ".") {
			next, _ := root.field(step)
			root, _ = schemas.expand(next...)
		}
	}
	row, _ := schemas.expand(root.items()...)
	return row
}

// hasField reports whether a field like owner.name may be there. It goes through lists on the way.
func (set schemaSet) hasField(at shape, field string) bool {
	for _, step := range strings.Split(field, ".") {
		for at.allows("array") && !at.isFree() && !at.allows("object") {
			at, _ = set.expand(at.items()...)
		}
		next, kind := at.field(step)
		if kind == fieldUnknown || kind == fieldFree {
			return kind == fieldFree
		}
		at, _ = set.expand(next...)
	}
	return true
}
