// Package nameparts cuts identifiers into their words.
package nameparts

import "unicode"

// Split cuts a name where a capital letter starts a new word: "HTTPServer" gives "HTTP" and "Server".
func Split(name string) []string {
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
