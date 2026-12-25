package apitools

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/haakco/mcp-kit/internal/nameparts"
)

// removed takes the place of a value under a secret name in a free-form part of an answer.
const removed = "[removed]"

// secretParts name a secret wherever they stand, also inside a longer word such as PGPASSWORD, and when they are written
// as two words, such as api_key.
var secretParts = []string{
	"password", "passwd", "passphrase", "secret", "credential", "authorization", "cookie", "bearer", "jwt", "token",
	"apikey", "privatekey", "accesskey", "signingkey", "encryptionkey", "masterkey", "sessionkey",
}

// secretWords name a secret only as a whole word, and secretEndings also at the end of a longer one, such as SMTPPASS.
var (
	secretWords   = []string{"otp", "totp"}
	secretEndings = []string{"dsn", "pwd", "pass"}
)

// harmlessWords only look like a secret. A pass on its own is more often a test that passed.
var harmlessWords = []string{
	"tokenize", "tokenized", "tokenizer", "tokenization", "secretary", "secretariat",
	"pass", "bypass", "compass", "encompass", "overpass", "surpass", "trespass", "underpass",
}

// harmlessEndings turn the name of a secret into the name of something about it, such as passwordUpdatedAt.
var harmlessEndings = []string{"id", "ids", "uuid", "uuids", "name", "names", "count", "at", "type", "types", "status", "limit"}

// secretText matches values that are secrets whatever their field is called.
var secretText = regexp.MustCompile(strings.Join([]string{
	`-----BEGIN [A-Z ]*PRIVATE KEY`,
	`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`,
	`(?i:\bbearer +)[A-Za-z0-9._~+/-]{20,}`,
	`\b(?:ghp|gho|ghs|ghu|github_pat|glpat|xox[abpr]|sk_live|rk_live|sk-ant)[_-][A-Za-z0-9_-]{16,}`,
	`\bAKIA[A-Z0-9]{16}\b`,
}, "|"))

// SecretName reports whether a field of this name may hold a secret. The catalogue has to decide each such field, so a
// generator can use the same rule to list them.
func SecretName(name string) bool {
	parts := nameWords(name)
	if len(parts) == 0 || slices.Contains(harmlessEndings, parts[len(parts)-1]) {
		return false
	}
	for i, part := range parts {
		if isSecretWord(part) || i > 0 && isSecretPair(parts[i-1], part) {
			return true
		}
	}
	return false
}

func isSecretWord(word string) bool {
	if slices.Contains(harmlessWords, word) {
		return false
	}
	return slices.Contains(secretWords, word) ||
		slices.ContainsFunc(secretParts, func(part string) bool { return strings.Contains(word, part) }) ||
		slices.ContainsFunc(secretEndings, func(ending string) bool { return strings.HasSuffix(word, ending) })
}

// isSecretPair knows a secret in two words, such as api_key, pass_word and smtp_pass.
func isSecretPair(first, second string) bool {
	return second == "pass" || slices.Contains(secretParts, strings.TrimSuffix(first+second, "s"))
}

// nameWords cuts clientSecret, client_secret, Client-Secret and clientSecret2 into the same words.
func nameWords(name string) []string {
	isBreak := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
	var parts []string
	for word := range strings.FieldsFuncSeq(name, isBreak) {
		for _, part := range nameparts.Split(word) {
			if part = strings.TrimRightFunc(part, unicode.IsDigit); part != "" {
				parts = append(parts, strings.ToLower(part))
			}
		}
	}
	return parts
}

// holdsSecret reports whether a value under a free key has to stay hidden. Flags, and numbers of tokens, do not.
func holdsSecret(name string, value any) bool {
	switch value.(type) {
	case nil, bool:
		return false
	case json.Number:
		return SecretName(name) && !countsTokens(name)
	}
	return SecretName(name)
}

func countsTokens(name string) bool {
	parts := nameWords(name)
	return len(parts) > 0 && slices.Contains(parts, "tokens")
}

// mayHoldSecret is holdsSecret for a declared field, by its type.
func mayHoldSecret(name string, declared shape) bool {
	if !SecretName(name) {
		return false
	}
	for _, kind := range []string{"string", "object", "array"} {
		if declared.allows(kind) {
			return true
		}
	}
	return !countsTokens(name) && (declared.allows("integer") || declared.allows("number"))
}

// withoutSecrets replaces every value under a secret name, at any depth.
func withoutSecrets(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for name, field := range typed {
			if holdsSecret(name, field) {
				clean[name] = removed
			} else {
				clean[name] = withoutSecrets(field)
			}
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for i, item := range typed {
			clean[i] = withoutSecrets(item)
		}
		return clean
	}
	return value
}
