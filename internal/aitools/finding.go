package aitools

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// The record kinds. All of them describe the state of the device: a record is sent when the thing appears,
// changes or goes.
const (
	KindMCPServer      = "ai.mcp_server"
	KindMCPTool        = "ai.mcp_tool"
	KindMCPToolFinding = "ai.mcp_tool_finding"
	KindSkill          = "ai.skill"
	KindSkillFinding   = "ai.skill_finding"
	KindUnsafePractice = "ai.unsafe_practice"
	KindCodingAgent    = "ai.coding_agent"
	KindComplete       = "ai.tools_complete"
)

// Kinds is every kind cmd/ai-tools emits, as its manifest lists them.
var Kinds = []string{KindMCPServer, KindMCPTool, KindMCPToolFinding, KindSkill, KindSkillFinding, KindUnsafePractice, KindCodingAgent, KindComplete}

// The changes a record reports.
const (
	changeSeen    = "seen"    // new
	changeChanged = "changed" // known, with different details
	changeGone    = "gone"    // was there at the previous run and is not any more
)

// Finding is one thing found. Its fields become the flat body of a record.
type Finding struct {
	Kind string
	// ID is the identity within the kind ("client:scope:config:server", …).
	ID string
	// App is the tool the finding belongs to ("claude-code", "cursor", "mcp-server").
	App string
	// Attrs are the details that matter: a change in them is reported.
	Attrs map[string]string
	// Volatile are details that may differ from run to run without the thing having changed: sent, but not a
	// change by themselves.
	Volatile map[string]string
	// DataClass is the class of what was found, and Confidence its level (low, medium, high), for the finding
	// kinds.
	DataClass  string
	Confidence string
}

func newFinding(kind, id, app string) Finding {
	return Finding{Kind: kind, ID: id, App: app, Attrs: map[string]string{}, Volatile: map[string]string{}}
}

// maxAttr bounds one value of a record, in bytes.
const maxAttr = 1024

// clip makes a value safe to send: valid UTF-8, no control characters, bounded.
func clip(v string) string {
	v = strings.ToValidUTF8(v, "")
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
	if len(v) > maxAttr {
		v = v[:maxAttr]
		for !utf8.ValidString(v) {
			v = v[:len(v)-1]
		}
	}
	return v
}

// attr sets a detail; an empty value is left out.
func (f Finding) attr(k, v string) Finding {
	if v = clip(v); v != "" {
		f.Attrs[k] = v
	}
	return f
}

func (f Finding) volatile(k, v string) Finding {
	if v = clip(v); v != "" {
		f.Volatile[k] = v
	}
	return f
}

// key is the identity of a finding across runs.
func (f Finding) key() string { return f.Kind + "|" + f.ID }

// digest covers what matters for change detection: everything but the volatile details.
func (f Finding) digest() string {
	attrs := f.Attrs
	if attrs == nil {
		attrs = map[string]string{}
	}
	raw, _ := json.Marshal([]any{f.App, attrs, f.DataClass, f.Confidence}) // strings and a map of strings always marshal
	return sha256Hex(raw)
}

// reserved are the body fields a detail may not replace.
var reserved = []string{"change", "id", "app", "data_class", "confidence", "user"}

// body is the flat JSON object of the record: the details, then the fixed fields. user is the account the module
// runs as.
func (f Finding) body(change, user string) map[string]string {
	b := make(map[string]string, len(f.Attrs)+len(f.Volatile)+6)
	maps.Copy(b, f.Volatile)
	maps.Copy(b, f.Attrs)
	for _, k := range reserved {
		delete(b, k)
	}
	b["change"], b["id"] = change, clip(f.ID)
	for k, v := range map[string]string{"app": f.App, "data_class": f.DataClass, "confidence": f.Confidence, "user": user} {
		if v != "" {
			b[k] = v
		}
	}
	return b
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fingerprint is what a record carries instead of a hash of content: "sha256:" and 16 hex characters, keyed when
// the module was given a key (so two tenants never share a value) and of the hash alone otherwise.
func fingerprint(key []byte, what, hash string) string {
	var sum []byte
	if len(key) > 0 {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(what + ":" + hash))
		sum = m.Sum(nil)
	} else {
		s := sha256.Sum256([]byte(what + ":" + hash))
		sum = s[:]
	}
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// ---- confidence ----

// The detector reports a level; the checks of this package give a score. Both are kept: the level is what a
// record carries, the score what the pre-install report carries.

func levelOf(score float64) string {
	switch {
	case score >= 0.85:
		return "high"
	case score >= 0.6:
		return "medium"
	}
	return "low"
}

// scoreOf is the lowest score of a level.
func scoreOf(level string) float64 {
	switch level {
	case "high":
		return 0.85
	case "medium":
		return 0.6
	}
	return 0.3
}

// threat is one class found in a text: the highest confidence, where it was first found and how often.
type threat struct {
	Class string  `json:"class"`
	Score float64 `json:"score"`
	Start int     `json:"start"`
	End   int     `json:"end"`
	Count int     `json:"count"`
}

// threatSet collects threats by class, keeping the highest score and the position that came with it.
type threatSet map[string]threat

func (s threatSet) add(class string, score float64, start, end int) {
	t, had := s[class]
	t.Class = class
	t.Count++
	if !had || score > t.Score {
		t.Score, t.Start, t.End = score, start, end
	}
	s[class] = t
}

func (s threatSet) sorted() []threat {
	out := make([]threat, 0, len(s))
	for _, t := range s {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b threat) int { return cmp.Compare(a.Class, b.Class) })
	return out
}

// The classes of attacks on a model, as the detector names them.
const (
	classToolPoisoning = "tool_poisoning"
	classHidden        = "hidden_instructions"
	classExfiltration  = "exfiltration_link"
	prefixInjection    = "prompt_injection."
)

func isThreatClass(class string) bool {
	return class == classToolPoisoning || class == classHidden || class == classExfiltration || strings.HasPrefix(class, prefixInjection)
}
