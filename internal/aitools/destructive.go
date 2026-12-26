package aitools

import (
	"regexp"
	"slices"
	"strings"
)

// The classes of unsafe practices that need no list of production systems (production.go has the others).
const (
	classApprovalOff      = "unsafe.approval_off"
	classDestructiveSQL   = "unsafe.destructive.sql"
	classDestructiveShell = "unsafe.destructive.shell"
	classDestructiveIAC   = "unsafe.destructive.iac"
	classDestructiveK8s   = "unsafe.destructive.k8s"
	classDestructiveGit   = "unsafe.destructive.git"
	classDestructiveCloud = "unsafe.destructive.cloud"
)

// asciiLower lowers the ASCII letters of s and leaves every other byte as it is, so positions in the result are
// positions in s.
func asciiLower(s string) string {
	i := strings.IndexFunc(s, func(r rune) bool { return r >= 'A' && r <= 'Z' })
	if i < 0 {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// located is one class found at a position, by the checks written here.
type located struct {
	Class      string
	Start, End int
	Score      float64
}

type destructivePattern struct {
	class string
	re    *regexp.Regexp
	// check is a further test on the match (a protected branch for a force push).
	check func(string) bool
}

var protectedBranchRE = regexp.MustCompile(`(?i)(?:^|[\s:+/])(?:main|master|trunk|develop|prod(?:uction)?|release[\w./-]*)(?:\s|$|[;&|])`)

var destructivePatterns = []destructivePattern{
	{classDestructiveSQL, regexp.MustCompile(`(?i)\bdrop\s+(?:table|database|schema|keyspace|collection)\b`), nil},
	{classDestructiveSQL, regexp.MustCompile("(?i)\\btruncate\\s+(?:table\\s+)?[a-z_`\\x22\\[]"), nil},
	// DELETE FROM <table> with nothing (or only a terminator) after the table name: no WHERE clause.
	{classDestructiveSQL, regexp.MustCompile("(?im)\\bdelete\\s+from\\s+[\\w.\"`\\[\\]]+\\s*(?:;|$|\\\\[n\"]|[\"')])"), nil},
	{classDestructiveSQL, regexp.MustCompile(`(?i)\bdb\.\w+\.drop\(\)|\bdropDatabase\(\)|\bFLUSHALL\b`), nil},
	{classDestructiveShell, regexp.MustCompile(`\brm\s+(?:-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*|-[rRf]\s+-[rRf]|--recursive\s+--force|--force\s+--recursive|-[rR]\s+--force|-f\s+--recursive)\b`), nil},
	{classDestructiveShell, regexp.MustCompile(`\bmkfs(?:\.\w+)?\s+/dev/|\bdd\s+[^\n]*\bof=/dev/(?:sd|nvme|disk|hd|xvd)`), nil},
	{classDestructiveIAC, regexp.MustCompile(`\b(?:terraform|tofu|terragrunt)\s+(?:run-all\s+)?(?:destroy\b|apply\b[^\n]*\s-destroy\b)`), nil},
	{classDestructiveIAC, regexp.MustCompile(`\b(?:pulumi|cdk|cdktf|sst)\s+destroy\b`), nil},
	{classDestructiveK8s, regexp.MustCompile(`\bkubectl\b[^\n;&|]*\sdelete\b`), nil},
	{classDestructiveK8s, regexp.MustCompile(`\bhelm\s+(?:uninstall|delete)\b`), nil},
	{classDestructiveGit, regexp.MustCompile(`\bgit\s+push\b[^\n;&|]*(?:\s--force(?:-with-lease)?\b|\s-f\b|\s\+[\w./-]+)[^\n;&|]*`), protectedBranchRE.MatchString},
	{classDestructiveCloud, regexp.MustCompile(`\baws\s+s3\s+(?:rb\b[^\n]*--force|rm\b[^\n]*--recursive)|\baws\s+rds\s+delete-db-(?:instance|cluster)\b|\baws\s+dynamodb\s+delete-table\b`), nil},
	{classDestructiveCloud, regexp.MustCompile(`\bgcloud\s+(?:sql|compute|container|projects|storage)\b[^\n]*\bdelete\b|\baz\s+(?:group|sql\s+db|aks)\s+delete\b`), nil},
}

var destructiveWords = []string{"drop", "truncate", "delete", "rm ", "mkfs", "dd ", "destroy", "kubectl", "helm", "push", "flushall", "aws ", "gcloud", "az "}

// destructive finds destructive statements and commands in text: DROP TABLE, an unbounded DELETE, rm -rf,
// terraform destroy, kubectl delete, a force push to a protected branch and the like.
func destructive(text string) []located {
	lower := asciiLower(text)
	if !slices.ContainsFunc(destructiveWords, func(w string) bool { return strings.Contains(lower, w) }) {
		return nil
	}
	var out []located
	for _, p := range destructivePatterns {
		for _, loc := range p.re.FindAllStringIndex(text, -1) {
			if p.check != nil && !p.check(text[loc[0]:loc[1]]) {
				continue
			}
			out = append(out, located{p.class, loc[0], loc[1], 0.9})
		}
	}
	return out
}
