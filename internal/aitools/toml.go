package aitools

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

// parseTOML reads the TOML that agent settings files use (Codex config.toml) into the same tree a JSON file gives:
// tables and inline tables are objects, arrays are arrays, numbers are json.Number, dates and times are strings.
// It reads the whole language except that it does not check what TOML forbids (redefining a table, mixing array
// types): a settings file the tool itself accepts is always read.
func parseTOML(text string) (map[string]any, error) {
	p := &tomlParser{s: text}
	root := map[string]any{}
	cur := root
	for {
		p.skipBlank()
		if p.eof() {
			return root, nil
		}
		if p.peek() == '[' {
			p.i++
			isArray := !p.eof() && p.peek() == '['
			if isArray {
				p.i++
			}
			keys, err := p.keyPath()
			if err != nil {
				return nil, err
			}
			if !p.eat(']') || (isArray && !p.eat(']')) {
				return nil, errSyntax
			}
			parent, err := descend(root, keys[:len(keys)-1])
			if err != nil {
				return nil, err
			}
			last := keys[len(keys)-1]
			if isArray {
				list, _ := parent[last].([]any)
				if _, taken := parent[last]; taken && list == nil {
					return nil, errSyntax
				}
				cur = map[string]any{}
				parent[last] = append(list, cur)
			} else if cur, err = descend(parent, []string{last}); err != nil {
				return nil, err
			}
		} else if err := p.keyValue(cur, 0); err != nil {
			return nil, err
		}
		if !p.endOfLine() {
			return nil, errSyntax
		}
	}
}

// descend follows keys from m, creating tables on the way. An array of tables stands for its last table.
func descend(m map[string]any, keys []string) (map[string]any, error) {
	for _, k := range keys {
		switch next := m[k].(type) {
		case nil:
			if _, taken := m[k]; taken {
				return nil, errSyntax
			}
			created := map[string]any{}
			m[k] = created
			m = created
		case map[string]any:
			m = next
		case []any:
			if len(next) == 0 {
				return nil, errSyntax
			}
			last, ok := next[len(next)-1].(map[string]any)
			if !ok {
				return nil, errSyntax
			}
			m = last
		default:
			return nil, errSyntax
		}
	}
	return m, nil
}

// tomlDepth bounds nested arrays and inline tables.
const tomlDepth = 64

type tomlParser struct {
	s string
	i int
}

func (p *tomlParser) eof() bool  { return p.i >= len(p.s) }
func (p *tomlParser) peek() byte { return p.s[p.i] }

func (p *tomlParser) eat(c byte) bool {
	p.skipSpace()
	if !p.eof() && p.s[p.i] == c {
		p.i++
		return true
	}
	return false
}

func (p *tomlParser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *tomlParser) skipComment() {
	if !p.eof() && p.s[p.i] == '#' {
		for !p.eof() && p.s[p.i] != '\n' {
			p.i++
		}
	}
}

// skipBlank skips white space, line ends and comments.
func (p *tomlParser) skipBlank() {
	for {
		p.skipSpace()
		p.skipComment()
		if p.eof() || (p.s[p.i] != '\n' && p.s[p.i] != '\r') {
			return
		}
		p.i++
	}
}

// endOfLine consumes the rest of a line, which may hold only a comment.
func (p *tomlParser) endOfLine() bool {
	p.skipSpace()
	p.skipComment()
	if p.eof() {
		return true
	}
	if p.s[p.i] == '\r' {
		p.i++
	}
	if !p.eof() && p.s[p.i] == '\n' {
		p.i++
		return true
	}
	return p.eof()
}

func bareKeyChar(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func (p *tomlParser) keyPath() ([]string, error) {
	var keys []string
	for {
		p.skipSpace()
		if p.eof() {
			return nil, errSyntax
		}
		switch c := p.peek(); {
		case c == '"':
			p.i++
			k, err := p.basicString(false)
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		case c == '\'':
			p.i++
			k, err := p.literalString(false)
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		default:
			start := p.i
			for !p.eof() && bareKeyChar(p.peek()) {
				p.i++
			}
			if p.i == start {
				return nil, errSyntax
			}
			keys = append(keys, p.s[start:p.i])
		}
		if !p.eat('.') {
			return keys, nil
		}
	}
}

func (p *tomlParser) keyValue(into map[string]any, depth int) error {
	keys, err := p.keyPath()
	if err != nil {
		return err
	}
	if !p.eat('=') {
		return errSyntax
	}
	p.skipSpace()
	v, err := p.value(depth)
	if err != nil {
		return err
	}
	parent, err := descend(into, keys[:len(keys)-1])
	if err != nil {
		return err
	}
	parent[keys[len(keys)-1]] = v
	return nil
}

func (p *tomlParser) value(depth int) (any, error) {
	if p.eof() || depth > tomlDepth {
		return nil, errSyntax
	}
	rest := p.s[p.i:]
	switch c := p.peek(); {
	case strings.HasPrefix(rest, `"""`):
		p.i += 3
		return p.basicString(true)
	case c == '"':
		p.i++
		return p.basicString(false)
	case strings.HasPrefix(rest, `'''`):
		p.i += 3
		return p.literalString(true)
	case c == '\'':
		p.i++
		return p.literalString(false)
	case c == '[':
		p.i++
		list := []any{}
		for {
			p.skipBlank()
			if p.eat(']') {
				return list, nil
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			p.skipBlank()
			if p.eat(',') {
				continue
			}
			if !p.eat(']') {
				return nil, errSyntax
			}
			return list, nil
		}
	case c == '{':
		p.i++
		table := map[string]any{}
		if p.eat('}') {
			return table, nil
		}
		for {
			if err := p.keyValue(table, depth+1); err != nil {
				return nil, err
			}
			if p.eat(',') {
				continue
			}
			if !p.eat('}') {
				return nil, errSyntax
			}
			return table, nil
		}
	}
	start := p.i
	for !p.eof() && !strings.ContainsRune(",]}#\r\n", rune(p.peek())) {
		p.i++
	}
	return scalar(strings.TrimSpace(p.s[start:p.i]))
}

func scalar(tok string) (any, error) {
	switch tok {
	case "":
		return nil, errSyntax
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	num := strings.ReplaceAll(tok, "_", "")
	if n, err := strconv.ParseInt(num, 0, 64); err == nil {
		return json.Number(strconv.FormatInt(n, 10)), nil
	}
	if f, err := strconv.ParseFloat(num, 64); err == nil && !strings.ContainsAny(num, "iInN") {
		return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), nil
	}
	// Dates, times, inf and nan are kept as their text: nothing here reads them.
	switch strings.TrimLeft(tok, "+-") {
	case "inf", "nan":
		return tok, nil
	}
	if c := tok[0]; c >= '0' && c <= '9' && strings.Trim(tok, "0123456789-:.+TtZz ") == "" {
		return tok, nil
	}
	return nil, errSyntax
}

func (p *tomlParser) literalString(multi bool) (string, error) {
	if multi {
		p.skipFirstNewline()
		end := strings.Index(p.s[p.i:], `'''`)
		if end < 0 {
			return "", errSyntax
		}
		s := p.s[p.i : p.i+end]
		p.i += end + 3
		return s, nil
	}
	end := strings.IndexAny(p.s[p.i:], "'\n")
	if end < 0 || p.s[p.i+end] != '\'' {
		return "", errSyntax
	}
	s := p.s[p.i : p.i+end]
	p.i += end + 1
	return s, nil
}

func (p *tomlParser) skipFirstNewline() {
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
	} else if strings.HasPrefix(p.s[p.i:], "\n") {
		p.i++
	}
}

func (p *tomlParser) basicString(multi bool) (string, error) {
	if multi {
		p.skipFirstNewline()
	}
	var b strings.Builder
	for !p.eof() {
		c := p.peek()
		switch {
		case multi && strings.HasPrefix(p.s[p.i:], `"""`):
			p.i += 3
			return b.String(), nil
		case !multi && c == '"':
			p.i++
			return b.String(), nil
		case !multi && c == '\n':
			return "", errSyntax
		case c != '\\':
			b.WriteByte(c)
			p.i++
		default:
			p.i++
			if p.eof() {
				return "", errSyntax
			}
			e := p.peek()
			p.i++
			switch e {
			case 'b':
				b.WriteByte('\b')
			case 't':
				b.WriteByte('\t')
			case 'n':
				b.WriteByte('\n')
			case 'f':
				b.WriteByte('\f')
			case 'r':
				b.WriteByte('\r')
			case 'e':
				b.WriteByte(0x1b)
			case '"', '\\':
				b.WriteByte(e)
			case 'u', 'U':
				n := 4
				if e == 'U' {
					n = 8
				}
				if p.i+n > len(p.s) {
					return "", errSyntax
				}
				r, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
				if err != nil || !utf8.ValidRune(rune(r)) {
					return "", errSyntax
				}
				b.WriteRune(rune(r))
				p.i += n
			case ' ', '\t', '\r', '\n':
				// A backslash at the end of a line joins it with the next text.
				if !multi {
					return "", errSyntax
				}
				for !p.eof() && strings.ContainsRune(" \t\r\n", rune(p.peek())) {
					p.i++
				}
			default:
				return "", errSyntax
			}
		}
	}
	return "", errSyntax
}
