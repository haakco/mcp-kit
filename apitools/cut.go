package apitools

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// rowSet is a long list that is shown in parts.
type rowSet struct {
	total int
	// bytes is the size of a row in the answer.
	bytes func(row int) int
	// text is the whole row as the caller may see it, before fields are picked. It identifies the row in a position.
	text func(row int) []byte
}

// part is one piece of a rowSet: the rows from first up to end, without the skipped ones.
type part struct {
	first, end int
	skipped    []skippedRow
}

// position says how many rows were shown. The hash of the last one shows whether the list is still the same.
func (rows *rowSet) position(shown int) string {
	hash := sha256.Sum256(rows.text(shown - 1))
	return strconv.Itoa(shown) + "." + hex.EncodeToString(hash[:8])
}

// start finds the first row after a position.
func (rows *rowSet) start(position string) (int, *Refusal) {
	if position == "" {
		return 0, nil
	}
	number, _, _ := strings.Cut(position, ".")
	shown, err := strconv.Atoi(number)
	if err != nil || shown < 1 {
		return 0, invalid("position", "must be the position of the last answer")
	}
	if shown > rows.total || rows.position(shown) != position {
		return 0, &Refusal{
			Category: CategoryStartAgain, Message: "The list has changed since the last part.",
			Next: "Read it again without position.",
		}
	}
	return shown, nil
}

// cut takes whole rows until the limit. Every row is either shown in one part or named as skipped in one.
func (rows *rowSet) cut(position string, limit int) (*part, *Refusal) {
	first, refusal := rows.start(position)
	if refusal != nil {
		return nil, refusal
	}
	taken := &part{first: first, end: first}
	used := 0
	for ; taken.end < rows.total; taken.end++ {
		size := rows.bytes(taken.end)
		if size > limit {
			taken.skipped = append(taken.skipped, skippedRow{Row: taken.end + 1, Bytes: size})
			continue
		}
		if used+size > limit {
			break
		}
		used += size
	}
	return taken, nil
}

func (p *part) isSkipped(row int) bool {
	for _, skipped := range p.skipped {
		if skipped.Row == row+1 {
			return true
		}
	}
	return false
}

// describe adds what is missing to the answer.
func (p *part) describe(shown *shownAnswer, rows *rowSet) {
	shown.Skipped = p.skipped
	if len(p.skipped) > 0 {
		shown.Note = "Rows in skippedRows are larger than maxBytes. Read this part again with fields or a larger maxBytes."
	}
	if p.end < rows.total {
		shown.More = &moreRows{
			Shown: p.end, Total: rows.total, Position: rows.position(p.end),
			Next: "Send the same call with this position.",
		}
	}
}

func tooLarge(size, limit int) *Refusal {
	return &Refusal{
		Category: CategoryTooLarge, Message: fmt.Sprintf("The answer has %d bytes and may have %d.", size, limit),
		Next: fmt.Sprintf("Name the fields you need in fields, or raise maxBytes up to %d.", MaxReadBytes),
	}
}
