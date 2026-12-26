// Package redact replaces secrets in the text that leaves the device: the commands and tool arguments the
// coding-agent hook sends, and the arguments of the MCP servers the inventory reports.
//
// It is a small set of patterns, not the detector (modules/detect). The hook runs before every tool call of a
// coding tool, and opening the detector alone takes longer than the whole hook may (../../README.md has the
// measurements). The patterns cover what has a fixed shape (cloud keys, access tokens, private keys, JSON web
// tokens) and what is named as a secret (Authorization headers, password=…, --token …, user:password@ in a URL).
// A secret with neither a known shape nor a telling name is not found.
package redact

import (
	"regexp"
	"strings"
	"sync"
)

// Mark is what a secret is replaced by.
const Mark = "<redacted>"

// shapes are secrets that are recognised by their form alone.
var shapes = []string{
	`-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|$)`,
	`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`,                        // AWS access key id
	`\bgh[pousr]_[A-Za-z0-9]{20,255}`,                                // GitHub
	`\bgithub_pat_[A-Za-z0-9_]{20,255}`,                              // GitHub, fine-grained
	`\bgl(?:pat|dt|rt|ptt|cbt|soat)-[A-Za-z0-9_.-]{16,}`,             // GitLab
	`\bxox[a-z]-[A-Za-z0-9-]{10,}`,                                   // Slack
	`\bxapp-[A-Za-z0-9-]{10,}`,                                       // Slack, app level
	`https://hooks\.slack\.com/(?:services|workflows)/[^\s"'\\]+`,    // Slack webhook
	`\bsk-[A-Za-z0-9_-]{20,}`,                                        // OpenAI, Anthropic and compatible APIs
	`\b[srp]k_(?:live|test)_[A-Za-z0-9]{10,}`,                        // Stripe
	`\bwhsec_[A-Za-z0-9+/=]{20,}`,                                    // Stripe webhook
	`\bAIza[0-9A-Za-z_-]{35}`,                                        // Google API key
	`\bya29\.[0-9A-Za-z_-]{20,}`,                                     // Google OAuth
	`\bGOCSPX-[0-9A-Za-z_-]{20,}`,                                    // Google client secret
	`\bnpm_[A-Za-z0-9]{30,}`,                                         // npm
	`\bpypi-[A-Za-z0-9_-]{40,}`,                                      // PyPI
	`\bhf_[A-Za-z0-9]{30,}`,                                          // Hugging Face
	`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`,                   // SendGrid
	`\bdo[opr]_v1_[a-f0-9]{40,}`,                                     // DigitalOcean
	`\bhv[sbr]\.[A-Za-z0-9_-]{20,}`,                                  // HashiCorp Vault
	`\bSK[0-9a-f]{32}\b`,                                             // Twilio
	`\blin_(?:api|oauth)_[A-Za-z0-9]{20,}`,                           // Linear
	`\b(?:secret|ntn)_[A-Za-z0-9]{40,}`,                              // Notion
	`\bdapi[a-f0-9]{32}\b`,                                           // Databricks
	`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?`, // JSON web token
	`\b[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{34}\b`,                   // Azure client secret
}

type patterns struct {
	shape, header, bearer, urlUser, assign, flag, curlUser, sshpass *regexp.Regexp
}

// value is the text of a value: quoted (with the quotes escaped when the text is itself inside a JSON string), or
// up to the next thing that ends a word.
const value = `(\\?"(?:[^"\\]|\\[^"])*\\?"|'[^']*'|[^\s"'&;|,)}\\]+)`

var compiled = sync.OnceValue(func() patterns {
	return patterns{
		shape: regexp.MustCompile(strings.Join(shapes, "|")),
		// A header with a credential in it, to the end of the quoted text or of the line.
		header:   regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|x-access-token|private-token|x-vault-token|set-cookie|cookie)(\\?["']?\s*[:=]\s*\\?["']?)((?:(?:bearer|basic|token|digest|negotiate|apikey)\s+)?)([^"'\r\n\\]+)`),
		bearer:   regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{12,})`),
		urlUser:  regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^\s/@"'<>\\]+)@`),
		assign:   regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.-]*)(\\?["']?\s?[=:]\s?)` + value),
		flag:     regexp.MustCompile(`(^|\s)(--?[A-Za-z][A-Za-z0-9_-]*)(\s+)` + value),
		curlUser: regexp.MustCompile(`(^|\s)(-u|--user|--proxy-user)([\s=]*)` + value),
		sshpass:  regexp.MustCompile(`\b((?:sshpass\s+-p|(?:mysql|mysqldump|mysqladmin|mariadb)\s(?:[^|;&\n]*\s)?-p))(\s?)` + value),
	}
})

// words are the parts of a name that say its value is a secret.
var words = []string{
	"password", "passwd", "passphrase", "passcode", "secret", "apikey", "accesskey", "privatekey", "credential",
	"connectionstring", "sharedaccesssignature", "accountkey", "bearer", "cookie",
}

// SecretName reports whether a variable, flag, member or header of this name holds a secret. A name that says it
// holds where the secret is (…_FILE, --password-stdin) or how many tokens there are does not.
func SecretName(name string) bool {
	if name == "PWD" || name == "OLDPWD" {
		return false
	}
	n := strings.ToLower(strings.TrimLeft(name, "-"))
	for _, end := range []string{"-stdin", "_stdin", "-file", "_file", "-path", "_path", "-url", "_url", "-name", "_name"} {
		if strings.HasSuffix(n, end) {
			return false
		}
	}
	flat := strings.NewReplacer("_", "", "-", "", ".", "").Replace(n)
	for _, w := range words {
		if strings.Contains(flat, w) {
			return true
		}
	}
	switch flat {
	case "pwd", "pass", "auth", "authorization", "pat", "jwt", "sas", "sig", "signature":
		return true
	}
	return strings.HasSuffix(flat, "token") || strings.HasSuffix(flat, "pwd") || strings.HasSuffix(flat, "authorization") ||
		strings.HasPrefix(flat, "token") && !strings.HasPrefix(flat, "tokens") && !strings.HasPrefix(flat, "tokeniz")
}

// reference reports whether a value only names where the secret comes from (a variable, a command), is empty or has
// been replaced already.
func reference(v string) bool {
	t := strings.Trim(v, `"'\`)
	switch strings.ToLower(t) {
	case "", "true", "false", "null", "none", "undefined",
		"bearer", "basic", "token", "digest", "negotiate": // the scheme of an Authorization header, whose value follows
		return true
	}
	return strings.HasPrefix(t, "$") || strings.HasPrefix(t, Mark) || strings.HasPrefix(t, "{env:") || strings.HasPrefix(t, "%") && strings.HasSuffix(t, "%")
}

// quoted keeps the quotes of v around the mark.
func quoted(v string) string {
	for _, q := range []string{`\"`, `"`, `'`} {
		if len(v) >= 2*len(q) && strings.HasPrefix(v, q) && strings.HasSuffix(v, q) {
			return q + Mark + q
		}
	}
	return Mark
}

// replace runs f over every match of re, with the submatches. f returns the new text and whether it replaced
// something.
func replace(re *regexp.Regexp, s string, n *int, f func(m []string) (string, bool)) string {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		m := make([]string, len(loc)/2)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		out, hit := f(m)
		if !hit {
			continue
		}
		*n++
		b.WriteString(s[last:loc[0]])
		b.WriteString(out)
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// Text replaces the secrets in a command or another text, and returns how many it replaced.
func Text(s string) (string, int) {
	if len(s) < 4 {
		return s, 0
	}
	p, n := compiled(), 0
	s = replace(p.shape, s, &n, func([]string) (string, bool) { return Mark, true })
	s = replace(p.urlUser, s, &n, func(m []string) (string, bool) {
		// "ssh://git@host" names an account, not a secret.
		if m[2] == Mark || !strings.Contains(m[2], ":") && len(m[2]) < 16 {
			return "", false
		}
		if user, pass, ok := strings.Cut(m[2], ":"); ok && user != "" && reference(pass) {
			return "", false
		}
		return m[1] + Mark + "@", true
	})
	s = replace(p.header, s, &n, func(m []string) (string, bool) {
		if reference(m[4]) {
			return "", false
		}
		return m[1] + m[2] + m[3] + Mark, true
	})
	s = replace(p.bearer, s, &n, func(m []string) (string, bool) { return m[1] + Mark, true })
	s = replace(p.sshpass, s, &n, func(m []string) (string, bool) {
		if reference(m[3]) || strings.HasPrefix(m[3], "-") {
			return "", false
		}
		return m[1] + m[2] + quoted(m[3]), true
	})
	s = replace(p.curlUser, s, &n, func(m []string) (string, bool) {
		user, pass, ok := strings.Cut(strings.Trim(m[4], `"'\`), ":")
		if !ok || user == "" && pass == "" || reference(pass) {
			return "", false
		}
		return m[1] + m[2] + m[3] + quoted(m[4]), true
	})
	s = replace(p.flag, s, &n, func(m []string) (string, bool) {
		if !SecretName(m[2]) || reference(m[4]) || strings.HasPrefix(m[4], "-") || strings.HasPrefix(m[4], "<") {
			return "", false
		}
		return m[1] + m[2] + m[3] + quoted(m[4]), true
	})
	s = assignments(p.assign, s, &n)
	return s, n
}

// assignments replaces name=value and "name": "value". It moves on by one name at a time, not by one match: in
// "a=token=x" the first match would hide the second.
func assignments(re *regexp.Regexp, s string, n *int) string {
	var b strings.Builder
	for {
		loc := re.FindStringSubmatchIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		name, v := s[loc[2]:loc[3]], s[loc[6]:loc[7]]
		if SecretName(name) && !reference(v) && !strings.HasPrefix(v, "//") {
			b.WriteString(s[:loc[6]])
			b.WriteString(quoted(v))
			*n++
			s = s[loc[7]:]
			continue
		}
		b.WriteString(s[:loc[5]])
		s = s[loc[5]:]
	}
}

// Value replaces the secrets in a decoded JSON value: every string that has one in it, and the whole value of a
// member whose name says it is a secret. The value is copied, never changed in place.
func Value(v any) (any, int) { return valueOf(v, 0) }

// maxDepth bounds nested values: anything deeper is replaced as a whole.
const maxDepth = 64

func valueOf(v any, depth int) (any, int) {
	if depth > maxDepth {
		return Mark, 1
	}
	switch x := v.(type) {
	case string:
		return Text(x)
	case []any:
		out, total := make([]any, len(x)), 0
		for i, e := range x {
			r, n := valueOf(e, depth+1)
			out[i], total = r, total+n
		}
		return out, total
	case map[string]any:
		out, total := make(map[string]any, len(x)), 0
		for k, e := range x {
			if s, ok := e.(string); ok && SecretName(k) && !reference(s) {
				out[k], total = Mark, total+1
				continue
			}
			r, n := valueOf(e, depth+1)
			out[k], total = r, total+n
		}
		return out, total
	}
	return v, 0
}

// Has reports whether text has a secret in it.
func Has(s string) bool {
	_, n := Text(s)
	return n > 0
}
