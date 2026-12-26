package aitools

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A parsed settings file is a tree of map[string]any, []any, string, json.Number, bool and nil. Objects are read
// in key order everywhere, so two runs over one file give the same records.

func validUTF8(b []byte) bool { return utf8.Valid(b) }

// decodeJSON parses one JSON document. Numbers keep their text, so a definition hashes the same however large its
// numbers are. The error never quotes the input.
func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errSyntax
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errSyntax
	}
	return v, nil
}

// parseJSONC parses JSON with comments and trailing commas (VS Code settings.json, Zed settings).
func parseJSONC(text string) (any, error) { return decodeJSON([]byte(stripJSONC(text))) }

// stripJSONC removes // and /* */ comments and trailing commas outside strings.
func stripJSONC(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	inStr := false
	for i := 0; i < len(text); {
		c := text[i]
		if inStr {
			if c == '\\' && i+1 < len(text) {
				out.WriteString(text[i : i+2])
				i += 2
				continue
			}
			if c == '"' {
				inStr = false
			}
			out.WriteByte(c)
			i++
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out.WriteByte(c)
			i++
		case c == '/' && i+1 < len(text) && text[i+1] == '/':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(text) && text[i+1] == '*':
			i += 2
			for i+1 < len(text) && !(text[i] == '*' && text[i+1] == '/') {
				i++
			}
			i = min(i+2, len(text))
		case c == ',':
			// A trailing comma: the next thing that is not white space closes the object or array.
			rest := strings.TrimLeftFunc(text[i+1:], unicode.IsSpace)
			if !strings.HasPrefix(rest, "}") && !strings.HasPrefix(rest, "]") {
				out.WriteByte(',')
			}
			i++
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

// get is one member of an object, nil when v is not an object or has no such member.
func get(v any, key string) any { return obj(v)[key] }

// at follows a path of members.
func at(v any, path ...string) any {
	for _, k := range path {
		v = get(v, k)
	}
	return v
}

func str(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

func isBool(v any, want bool) bool {
	b, ok := v.(bool)
	return ok && b == want
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// strings returns the string elements of an array.
func stringsOf(v any) []string {
	var out []string
	for _, x := range arr(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// pair is one name and value of an env or headers object.
type pair struct{ Name, Value string }

// pairsOf returns the members of an object that are strings, in key order.
func pairsOf(v any) []pair {
	var out []pair
	m := obj(v)
	for _, k := range sortedKeys(m) {
		if s, ok := m[k].(string); ok {
			out = append(out, pair{k, s})
		}
	}
	return out
}

// quoteJSON writes s as a JSON string, without the HTML escaping encoding/json adds by default.
func quoteJSON(out *strings.Builder, s string) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	out.Write(bytes.TrimRight(b.Bytes(), "\n"))
}

// canonicalJSON writes v with object keys sorted at every level and no white space: one text per value.
func canonicalJSON(out *strings.Builder, v any) {
	switch x := v.(type) {
	case map[string]any:
		out.WriteByte('{')
		for i, k := range sortedKeys(x) {
			if i > 0 {
				out.WriteByte(',')
			}
			quoteJSON(out, k)
			out.WriteByte(':')
			canonicalJSON(out, x[k])
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				out.WriteByte(',')
			}
			canonicalJSON(out, e)
		}
		out.WriteByte(']')
	case string:
		quoteJSON(out, x)
	case json.Number:
		out.WriteString(x.String())
	case bool:
		if x {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	default:
		out.WriteString("null")
	}
}

func canonical(v any) string {
	var b strings.Builder
	canonicalJSON(&b, v)
	return b.String()
}

// walkLeaves visits every leaf of a tree as ("dotted.key.path", value). Array elements share their array's path.
func walkLeaves(v any, prefix string, visit func(path string, leaf any)) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(x) {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			walkLeaves(x[k], p, visit)
		}
	case []any:
		for _, e := range x {
			walkLeaves(e, prefix, visit)
		}
	default:
		visit(prefix, v)
	}
}
