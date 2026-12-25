package wordrank

import (
	"strings"
	"unicode"

	"github.com/kljensen/snowball/english"
)

// words cuts a text into words as they are compared, in lower case and without their endings. It drops those too common
// to help. A joined name such as "listIssues" or "GitHub" gives the whole name and each of its parts, because people
// write both.
func words(text string) []string {
	var found []string
	add := func(raw string) {
		if lower := strings.ToLower(raw); !stopWords[lower] {
			found = append(found, stem(lower))
		}
	}
	isBreak := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) }
	for name := range strings.FieldsFuncSeq(text, isBreak) {
		add(name)
		if parts := nameParts(name); len(parts) > 1 {
			for _, part := range parts {
				add(part)
			}
		}
	}
	return found
}

// nameParts cuts a name where a capital letter starts a new word: "HTTPServer" gives "HTTP" and "Server".
func nameParts(name string) []string {
	letters := []rune(name)
	var parts []string
	start := 0
	for i := 1; i < len(letters); i++ {
		if !unicode.IsUpper(letters[i]) {
			continue
		}
		endsAbbreviation := i+1 < len(letters) && unicode.IsLower(letters[i+1])
		if !unicode.IsUpper(letters[i-1]) || endsAbbreviation {
			parts = append(parts, string(letters[start:i]))
			start = i
		}
	}
	return append(parts, string(letters[start:]))
}

// stem removes the ending of an English word as PostgreSQL 18 does.
func stem(lower string) string {
	if strings.ContainsFunc(lower, unicode.IsDigit) {
		return lower
	}
	stemmed := english.Stem(lower, true)
	// Newer rules, which the library does not have yet, keep the double letter of add, egg, err and the like.
	if len(stemmed) == 2 && len(lower) > 2 && strings.ContainsRune("aeo", rune(lower[0])) && lower[1] == lower[2] {
		return lower[:3]
	}
	return stemmed
}
