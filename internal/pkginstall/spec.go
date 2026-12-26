package pkginstall

import (
	"regexp"
	"strings"
	"sync"
)

// The two package registries.
const (
	NPM  = "npm"
	PyPI = "PyPI"
)

// maxName is the longest package name sent (npm's own limit) and maxVersion the longest version.
const (
	maxName    = 214
	maxVersion = 128
)

type specPatterns struct{ npmName, npmExact, pyName, pySpec, pyExact *regexp.Regexp }

var specs = sync.OnceValue(func() specPatterns {
	return specPatterns{
		npmName:  regexp.MustCompile(`^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_][A-Za-z0-9._~-]*$`),
		npmExact: regexp.MustCompile(`^[v=]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`),
		pyName:   regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`),
		// name, extras, then whatever says the version.
		pySpec:  regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`),
		pyExact: regexp.MustCompile(`^={2,3}\s*([0-9A-Za-z][0-9A-Za-z.!+_-]*)\s*$`),
	}
})

// npmSpec reads what follows "npm install": name, name@version, @scope/name@range, alias@npm:name@version. ok is
// false for anything that does not come from the registry: a folder, a tarball, a git repository, a URL.
func npmSpec(s string) (name, version string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s[:1], ".~/\\") || strings.HasSuffix(s, ".tgz") || strings.HasSuffix(s, ".tar.gz") {
		return "", "", false
	}
	at := strings.IndexByte(s[1:], '@') + 1
	name, want := s, ""
	if at > 0 {
		name, want = s[:at], s[at+1:]
	}
	if real, isAlias := strings.CutPrefix(want, "npm:"); isAlias {
		// "alias@npm:real@1.0.0", and "real@npm:^1" as yarn writes it.
		if n, v, ok := npmSpec(real); ok && real[0] != '^' && (real[0] < '0' || real[0] > '9') {
			return n, v, true
		}
		want = real
	}
	if real, isAlias := strings.CutPrefix(name, "npm:"); isAlias {
		name = real
	}
	if len(name) > maxName || !specs().npmName.MatchString(name) || strings.ContainsAny(want, "/:") {
		return "", "", false
	}
	return name, npmVersion(want), true
}

// npmVersion is an exact version without its "v" or "=", or "" for a range, a tag or nothing.
func npmVersion(s string) string {
	if m := specs().npmExact.FindStringSubmatch(s); m != nil && len(m[1]) <= maxVersion {
		return m[1]
	}
	return ""
}

// PyName is a Python package name in the form the index compares: lower case, with one "-" for every run of
// "-", "_" and ".".
func PyName(s string) string {
	var b strings.Builder
	sep := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// pySpec reads a requirement: name, name[extra]==1.2.3, name>=1; python_version<"3". tool also accepts
// name@version, as uvx, uv tool and poetry write it. ok is false for a path, a URL or a repository.
func pySpec(s string, tool bool) (name, version string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s[:1], "./\\~-") || strings.Contains(s, "://") {
		return "", "", false
	}
	for _, end := range []string{".whl", ".tar.gz", ".zip"} {
		if strings.HasSuffix(strings.ToLower(s), end) {
			return "", "", false
		}
	}
	s, _, _ = strings.Cut(s, ";") // an environment marker
	m := specs().pySpec.FindStringSubmatch(s)
	if m == nil || len(m[1]) > maxName || !specs().pyName.MatchString(m[1]) {
		return "", "", false
	}
	name, want := PyName(m[1]), strings.TrimSpace(m[2])
	if want == "" {
		return name, "", true
	}
	if rest, isAt := strings.CutPrefix(want, "@"); isAt {
		if !tool || strings.ContainsAny(rest, "/:") {
			return "", "", false // "name @ https://…"
		}
		if v := strings.TrimSpace(rest); specs().pyExact.MatchString("=="+v) && v != "" && v[0] >= '0' && v[0] <= '9' {
			return name, clipVersion(v), true
		}
		return name, "", true
	}
	if strings.IndexByte("=<>!~(", want[0]) < 0 {
		return "", "", false // "name something": not a requirement
	}
	if v := specs().pyExact.FindStringSubmatch(want); v != nil {
		return name, clipVersion(v[1]), true
	}
	return name, "", true
}

func clipVersion(v string) string {
	if len(v) > maxVersion {
		return ""
	}
	return v
}
