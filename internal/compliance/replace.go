package compliance

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// replacer puts a pseudonym in place of a person's identifiers: case
// ignored, whole words only (an identifier inside a longer word is left
// alone), the longest identifiers first.
type replacer struct {
	ids  [][]rune
	with string
}

func newReplacer(ids []string, with string) replacer {
	r := replacer{with: with}
	for _, id := range ids {
		if utf8.RuneCountInString(id) >= minIdentifier {
			r.ids = append(r.ids, lowerRunes(id))
		}
	}
	slices.SortFunc(r.ids, func(a, b []rune) int { return len(b) - len(a) })
	return r
}

func lowerRunes(s string) []rune {
	rs := []rune(s)
	for i, c := range rs {
		rs[i] = unicode.ToLower(c)
	}
	return rs
}

func isWord(c rune) bool { return unicode.IsLetter(c) || unicode.IsDigit(c) }

// patterns: ILIKE patterns finding the candidates (a superset).
func (r replacer) patterns() []string {
	out := make([]string, len(r.ids))
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	for i, id := range r.ids {
		out[i] = "%" + esc.Replace(string(id)) + "%"
	}
	return out
}

// str replaces in s and reports whether anything changed.
func (r replacer) str(s string) (string, bool) {
	if len(r.ids) == 0 || s == "" {
		return s, false
	}
	src := []rune(s)
	low := make([]rune, len(src))
	for i, c := range src {
		low[i] = unicode.ToLower(c)
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(src); {
		n := r.matchAt(low, i)
		if n == 0 {
			b.WriteRune(src[i])
			i++
			continue
		}
		b.WriteString(r.with)
		i += n
		changed = true
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func (r replacer) matchAt(low []rune, i int) int {
	if i > 0 && isWord(low[i-1]) {
		return 0
	}
	for _, id := range r.ids {
		end := i + len(id)
		if end > len(low) || !slices.Equal(low[i:end], id) {
			continue
		}
		if end < len(low) && isWord(low[end]) && isWord(id[len(id)-1]) {
			continue
		}
		return len(id)
	}
	return 0
}

// personalKeys are the attributes of a person in the objects recorded by
// the audit (directory.User): emptied in the events about the erased
// account, where a first or family name alone would not be found.
var personalKeys = map[string]bool{
	"given_name": true, "family_name": true, "initials": true, "phone": true, "mobile": true,
	"title": true, "department": true, "office": true, "city": true, "company": true,
	"country": true, "description": true, "employee_type": true, "manager": true,
}

// json replaces in the strings of a JSON document (not its keys); nil
// stays nil.
func (r replacer) json(doc *string) (*string, bool, error) {
	return r.jsonAbout(doc, false)
}

// jsonAbout is json; about: the document describes the erased account,
// whose personal attributes are emptied too.
func (r replacer) jsonAbout(doc *string, about bool) (*string, bool, error) {
	if doc == nil {
		return nil, false, nil
	}
	dec := json.NewDecoder(strings.NewReader(*doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return doc, false, err //nolint:wrapcheck // a stored document.
	}
	v, changed := r.walk(v, about)
	if !changed {
		return doc, false, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return doc, false, err //nolint:wrapcheck // values decoded above.
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	return &out, true, nil
}

func (r replacer) walk(v any, about bool) (any, bool) {
	switch t := v.(type) {
	case string:
		return r.str(t)
	case []any:
		changed := false
		for i, e := range t {
			var c bool
			if t[i], c = r.walk(e, about); c {
				changed = true
			}
		}
		return t, changed
	case map[string]any:
		changed := false
		for k, e := range t {
			if str, ok := e.(string); ok && about && personalKeys[k] && str != "" {
				t[k], changed = "", true
				continue
			}
			var c bool
			if t[k], c = r.walk(e, about); c {
				changed = true
			}
		}
		return t, changed
	}
	return v, false
}
