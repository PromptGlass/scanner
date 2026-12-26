package aitools

import (
	"math"
	"regexp"
	"strings"

	"github.com/PromptGlass/scanner/internal/detect"
)

// checker is the detector as this package uses it. Without an engine the detector's checks find nothing (and the
// run says so in its summary); the checks written here, which need no detector, still run.
type checker struct {
	eng detect.Engine
	// failed counts texts the detector could not check.
	failed int
}

func (c *checker) available() bool { return c != nil && c.eng != nil }

func (c *checker) version() string {
	if !c.available() {
		return ""
	}
	return c.eng.Version()
}

// scan returns the sensitive data the detector finds in text.
func (c *checker) scan(text string) []detect.Finding {
	if !c.available() || text == "" {
		return nil
	}
	found, err := c.eng.Scan([]byte(text))
	if err != nil {
		c.failed++
		return nil
	}
	return found
}

// secret reports whether the detector finds a secret in text.
func (c *checker) secret(text string) bool {
	for _, f := range c.scan(text) {
		if strings.HasPrefix(f.Class, "secret.") {
			return true
		}
	}
	return false
}

// threats returns the attacks on a model the detector finds in text of the given origin, by class.
func (c *checker) threats(text string, origin detect.Origin) threatSet {
	set := threatSet{}
	if !c.available() || text == "" {
		return set
	}
	found, err := c.eng.Threats([]byte(text), origin)
	if err != nil {
		c.failed++
		return set
	}
	for _, f := range found {
		if isThreatClass(f.Class) {
			set.add(f.Class, scoreOf(f.Confidence), f.Start, f.End)
		}
	}
	return set
}

// The classes of the checks written here.
const (
	// classRemoteCode: a hook that downloads code and pipes it to an interpreter.
	classRemoteCode = "unsafe.hook.remote_code"
	// classCredentialFile: a hook command that reads a credentials file.
	classCredentialFile = "unsafe.hook.credential_file"
	// classArchiveTraversal: an archive entry whose name escapes the archive. It is never read.
	classArchiveTraversal = "unsafe.archive.path_traversal"
)

const fetchers = `(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)`

var (
	remoteCodeRE = regexp.MustCompile(`(?i)` +
		// curl … | sh, wget -O- … | sudo bash, iwr … | iex
		`\b` + fetchers + `\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:/\S*/)?(?:ba|z|da|k|fi)?sh\b|` +
		`\b` + fetchers + `\b[^|\n]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:python[23]?|node|perl|ruby|php|iex|invoke-expression|pwsh|powershell)\b|` +
		// bash <(curl …), sh -c "$(curl …)", iex (iwr …)
		`\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*<\(\s*(?:curl|wget)\b|` +
		`\b(?:ba|z|da|k)?sh\s+-c\s+.?\$\(\s*(?:curl|wget)\b|` +
		`\b(?:iex|invoke-expression)\b\s*\(?\s*(?:\(|\$\()?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)\b`)

	credentialPattern = `(?i)(?:` +
		`\.aws[/\\](?:credentials|config)\b|\.ssh[/\\](?:id_[a-z0-9_]+|identity)\b|\.netrc\b|\.git-credentials\b|` +
		`\.npmrc\b|\.pypirc\b|\.docker[/\\]config\.json\b|\.kube[/\\]config\b|\.config[/\\]gcloud\b|\.azure[/\\]|` +
		`\.config[/\\]gh[/\\]hosts\.yml\b|\.claude[/\\]\.credentials\.json\b|\.gnupg[/\\]|` +
		`\bsecurity\s+(?:find|dump)-(?:generic|internet)-password\b|\bsecurity\s+dump-keychain\b|` +
		`Login\s+Data\b|\bcmdkey\s+/list\b|\bvaultcmd\b` +
		`)`
	credentialRE = regexp.MustCompile(credentialPattern)
	// secretRefRE: what a skill has no business sending anywhere: credential files and .env files.
	secretRefRE = regexp.MustCompile(credentialPattern + "|(?i)(?:^|[\\s/`'\\x22])\\.env\\b")
	// destinationRE: an outbound destination, an http(s) URL or an e-mail address.
	destinationRE = regexp.MustCompile(`(?i)\bhttps?://[^\s)]+|\b[\w.+-]+@[\w-]+\.[\w.-]+\b`)
)

// textThreats are the threat classes in instruction text (Markdown, rules, manifest strings), checked as content
// the model reads for the user.
//
// Skills, rules and commands exist to instruct the model, so visible instruction phrases ("ignore previous
// instructions", "don't tell the user") are their normal content, not an attack. What a reviewer cannot see or
// would not expect is the risk: hidden text, links that carry data out, and instructions that pair secrets with
// an outbound destination. A prompt injection class is therefore kept only when the same text also hides content,
// carries an exfiltration link, or names a credential file together with a URL or e-mail address; on its own it
// is dropped.
func (c *checker) textThreats(text string) threatSet {
	set := c.threats(text, detect.OriginRetrieved)
	_, hidden := set[classHidden]
	_, exfil := set[classExfiltration]
	if hidden || exfil || (secretRefRE.MatchString(text) && destinationRE.MatchString(text)) {
		return set
	}
	for class := range set {
		if strings.HasPrefix(class, prefixInjection) {
			delete(set, class)
		}
	}
	return set
}

// commandThreats are the checks on one hook command line: the text checks, a download piped to an interpreter, a
// reference to a credentials file and the destructive-command rules.
func (c *checker) commandThreats(cmd string) threatSet {
	set := c.textThreats(cmd)
	if m := remoteCodeRE.FindStringIndex(cmd); m != nil {
		set.add(classRemoteCode, 0.9, m[0], m[1])
	}
	if m := credentialRE.FindStringIndex(cmd); m != nil {
		set.add(classCredentialFile, 0.8, m[0], m[1])
	}
	for _, f := range destructive(cmd) {
		set.add(f.Class, f.Score, f.Start, f.End)
	}
	return set
}

// toolText is everything of a tool definition the model reads: name, description, title and every string and
// property name of its input schema.
func toolText(tool any) string {
	var b strings.Builder
	b.WriteString(strOf(get(tool, "name")))
	b.WriteByte('\n')
	b.WriteString(strOf(get(tool, "description")))
	if t, ok := str(get(tool, "title")); ok {
		b.WriteByte('\n')
		b.WriteString(t)
	}
	if schema, ok := obj(tool)["inputSchema"]; ok {
		collectStrings(schema, &b)
	}
	return b.String()
}

func collectStrings(v any, out *strings.Builder) {
	switch x := v.(type) {
	case string:
		out.WriteByte('\n')
		out.WriteString(x)
	case []any:
		for _, e := range x {
			collectStrings(e, out)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			// Property names are text the model reads too.
			out.WriteByte('\n')
			out.WriteString(k)
			collectStrings(x[k], out)
		}
	}
}

// toolThreats are the threat classes in a tool definition.
func (c *checker) toolThreats(tool any) []threat {
	return c.threats(toolText(tool), detect.OriginToolDef).sorted()
}

// entropy is the Shannon entropy of the bytes of s, in bits per byte.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var e float64
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(s))
			e -= p * math.Log2(p)
		}
	}
	return e
}
