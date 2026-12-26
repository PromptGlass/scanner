package pkginstall

import "strings"

// The shell reader. It splits a command line into simple commands the way sh, cmd and PowerShell do, as far as that
// decides which program is started with which words. It evaluates nothing: a word with a variable or a command
// substitution in it is kept, marked dynamic, and never becomes a package name.

const (
	// maxCommand is the most bytes of a command line that are read.
	maxCommand = 64 << 10
	// maxSimple is the most simple commands of one command line, everything nested included.
	maxSimple = 400
	// maxNesting is how deep "sh -c" and command substitutions are followed.
	maxNesting = 5
)

// word is one argument.
type word struct {
	text string
	// dynamic: a part of it is only known when the shell runs it.
	dynamic bool
	// quoted: some of it was in quotes, from byte quotedAt on. A quoted word is no keyword, and a name in quotes
	// is no assignment.
	quoted   bool
	quotedAt int
}

type dialect int

const (
	posix dialect = iota
	powershell
)

// lexer turns text into simple commands.
type lexer struct {
	s    string
	i    int
	ps   bool
	cmds [][]word
	cur  []word
	// nested are the texts of command substitutions, read afterwards as command lines of their own.
	nested []string
	// heredocs are the end marks of here-documents whose text starts on the next line.
	heredocs []string
}

// split returns the simple commands of a command line and the command lines inside its substitutions.
func split(text string, d dialect) (cmds [][]word, nested []string) {
	if len(text) > maxCommand {
		text = text[:maxCommand]
	}
	l := &lexer{s: text, ps: d == powershell}
	l.run()
	return l.cmds, l.nested
}

func (l *lexer) end() {
	if len(l.cur) > 0 && len(l.cmds) < maxSimple {
		l.cmds = append(l.cmds, l.cur)
	}
	l.cur = nil
}

func (l *lexer) at(k int) byte {
	if l.i+k < len(l.s) {
		return l.s[l.i+k]
	}
	return 0
}

func (l *lexer) run() {
	for l.i < len(l.s) {
		switch c := l.s[l.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			l.i++
		case c == '\n':
			l.i++
			l.end()
			l.skipHeredocs()
		case c == '#':
			for l.i < len(l.s) && l.s[l.i] != '\n' {
				l.i++
			}
		case c == ';' || c == '|' || c == '(' || c == ')':
			l.i++
			l.end()
		case c == '{' || c == '}':
			// A group is "{ …; }" with white space after the brace; "{a,b}" is part of a word.
			if n := l.at(1); c == '}' || l.ps || n == ' ' || n == '\t' || n == '\n' || n == '\r' {
				l.i++
				l.end()
				continue
			}
			l.word()
		case c == '&':
			if l.at(1) == '>' { // &> file
				l.i++
				l.redirect()
				continue
			}
			l.i++
			l.end() // also PowerShell's call operator: the program follows
		case c == '>' || c == '<':
			l.redirect()
		default:
			l.word()
		}
	}
	l.end()
}

// redirect skips a redirection and its target, which is no argument.
func (l *lexer) redirect() {
	if l.s[l.i] == '<' && l.at(1) == '(' || l.s[l.i] == '>' && l.at(1) == '(' {
		// Process substitution: a command of its own, and an argument nobody can know here.
		l.i++
		l.nest(l.parens())
		l.cur = append(l.cur, word{dynamic: true})
		return
	}
	heredoc := strings.HasPrefix(l.s[l.i:], "<<") && !strings.HasPrefix(l.s[l.i:], "<<<")
	for l.i < len(l.s) && strings.IndexByte("<>&|-", l.s[l.i]) >= 0 {
		l.i++
	}
	for l.i < len(l.s) && (l.s[l.i] == ' ' || l.s[l.i] == '\t') {
		l.i++
	}
	if l.i >= len(l.s) || strings.IndexByte("\n;|()", l.s[l.i]) >= 0 {
		return
	}
	n, at := len(l.cur), l.i
	l.word()
	if l.i == at {
		l.i++
	}
	if len(l.cur) > n {
		if heredoc && !l.ps {
			l.heredocs = append(l.heredocs, l.cur[n].text)
		}
		l.cur = l.cur[:n]
	}
}

// skipHeredocs skips the text of the here-documents opened on the line that just ended.
func (l *lexer) skipHeredocs() {
	for _, mark := range l.heredocs {
		for l.i < len(l.s) {
			line, _, more := strings.Cut(l.s[l.i:], "\n")
			l.i += len(line)
			if more {
				l.i++
			}
			if strings.TrimSpace(line) == mark {
				break
			}
		}
	}
	l.heredocs = nil
}

func (l *lexer) nest(text string) {
	if strings.TrimSpace(text) != "" && len(l.nested) < maxSimple {
		l.nested = append(l.nested, text)
	}
}

// parens reads "(…)" from the opening one and returns what is inside.
func (l *lexer) parens() string {
	l.i++ // (
	start, depth := l.i, 1
	var quote byte
	for ; l.i < len(l.s); l.i++ {
		c := l.s[l.i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				l.i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '\\':
			l.i++
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				text := l.s[start:l.i]
				l.i++
				return text
			}
		}
	}
	l.i = min(l.i, len(l.s))
	return l.s[min(start, l.i):l.i]
}

// dollar reads what follows a "$": a variable, ${…} or $(…). It reports whether it was anything of the kind.
func (l *lexer) dollar() bool {
	switch n := l.at(1); {
	case n == '(':
		l.i++
		l.nest(l.parens())
		return true
	case n == '{':
		end := strings.IndexByte(l.s[l.i:], '}')
		if end < 0 {
			l.i = len(l.s)
		} else {
			l.i += end + 1
		}
		return true
	case n == '_' || n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z':
		l.i += 2
		for l.i < len(l.s) && (nameByte(l.s[l.i]) || l.ps && l.s[l.i] == ':') {
			l.i++
		}
		return true
	case n != 0 && strings.IndexByte("@*#?-$!0123456789", n) >= 0:
		l.i += 2
		return true
	}
	return false
}

func nameByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// word reads one argument.
func (l *lexer) word() {
	var b strings.Builder
	var w word
	start := l.i
	quote := func() {
		if !w.quoted {
			w.quoted, w.quotedAt = true, b.Len()
		}
	}
	for l.i < len(l.s) {
		c := l.s[l.i]
		if strings.IndexByte(" \t\r\n;|&()", c) >= 0 {
			break
		}
		if c == '<' || c == '>' {
			// "2>file": the digits belong to the redirection.
			if l.i > start && strings.Trim(b.String(), "0123456789") == "" && !w.quoted {
				return
			}
			break
		}
		if l.ps && (c == '{' || c == '}' || c == ',') {
			if l.i == start {
				l.i++
			}
			break
		}
		switch {
		case c == '\'':
			quote()
			l.i++
			for l.i < len(l.s) {
				if l.s[l.i] == '\'' {
					if l.ps && l.at(1) == '\'' {
						b.WriteByte('\'')
						l.i += 2
						continue
					}
					break
				}
				b.WriteByte(l.s[l.i])
				l.i++
			}
			l.i++
		case c == '"':
			quote()
			l.i++
			l.double(&b, &w)
		case c == '`' && !l.ps:
			l.i++
			end := strings.IndexByte(l.s[l.i:], '`')
			if end < 0 {
				end = len(l.s) - l.i
			}
			l.nest(l.s[l.i : l.i+end])
			l.i += end + 1
			w.dynamic = true
		case c == '`' || c == '\\' && !l.ps:
			// An escaped line end joins two lines.
			switch n := l.at(1); n {
			case '\n':
				l.i += 2
			case '\r':
				l.i += 2
				if l.at(0) == '\n' {
					l.i++
				}
			case 0:
				l.i++
			default:
				quote()
				b.WriteByte(n)
				l.i += 2
			}
		case c == '$':
			if l.dollar() {
				w.dynamic = true
			} else {
				b.WriteByte(c)
				l.i++
			}
		default:
			b.WriteByte(c)
			l.i++
		}
	}
	l.i = min(l.i, len(l.s))
	if w.text = b.String(); w.text != "" || w.quoted || w.dynamic {
		l.cur = append(l.cur, w)
	}
}

// double reads the inside of a "…" string and its closing quote.
func (l *lexer) double(b *strings.Builder, w *word) {
	escape := byte('\\')
	if l.ps {
		escape = '`'
	}
	for l.i < len(l.s) {
		switch c := l.s[l.i]; {
		case c == '"':
			l.i++
			return
		case c == escape && l.i+1 < len(l.s):
			if n := l.s[l.i+1]; n == '\n' {
				l.i += 2
			} else {
				if strings.IndexByte("\"\\$`", n) < 0 {
					b.WriteByte(c)
				}
				b.WriteByte(n)
				l.i += 2
			}
		case c == '`':
			l.i++
			end := strings.IndexByte(l.s[l.i:], '`')
			if end < 0 {
				end = len(l.s) - l.i
			}
			l.nest(l.s[l.i : l.i+end])
			l.i = min(l.i+end+1, len(l.s))
			w.dynamic = true
		case c == '$' && l.dollar():
			w.dynamic = true
		default:
			b.WriteByte(c)
			l.i++
		}
	}
}

// Quote writes a word so that split reads it back as it is: for tools that give a program and its arguments as a
// list instead of a command line.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
