// Package scanner is the check a person runs by hand: what AI coding tools, MCP servers and skills are set up on this
// computer, and what is known to be wrong with them. It reads settings, changes nothing, starts no MCP server and sends
// nothing but the names and versions of public packages to osv.dev, or nothing at all when it is offline.
package scanner

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/PromptGlass/scanner/internal/aitools"
)

// The levels of a problem, the worst first.
const (
	LevelCritical = "critical"
	LevelHigh     = "high"
	LevelMedium   = "medium"
	LevelLow      = "low"
)

var Levels = []string{LevelCritical, LevelHigh, LevelMedium, LevelLow}

// Problem is one thing to look at.
type Problem struct {
	Level string `json:"level"`
	// Kind is malicious_package, vulnerability, not_pinned, approval_off, or the class of a check of a skill or hook.
	Kind string `json:"kind"`
	// Subject is what it is about, Where the setting it is in.
	Subject string `json:"subject"`
	Where   string `json:"where,omitempty"`
	What    string `json:"what"`
	Do      string `json:"do"`
	// Advisories are the public advisories behind it.
	Advisories []Advisory `json:"advisories,omitempty"`
}

// Tool is one installed coding tool.
type Tool struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Server is one MCP server that is set up.
type Server struct {
	Name     string `json:"name"`
	Client   string `json:"client"`
	Config   string `json:"config"`
	Disabled bool   `json:"disabled,omitempty"`
	// Package is what it is started from, or Host where it is reached, or Command another program.
	Package *Query `json:"package,omitempty"`
	Host    string `json:"host,omitempty"`
	Command string `json:"command,omitempty"`
}

// Skill is one skill, plugin, command, subagent, hook or rule.
type Skill struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Client string `json:"client"`
	Path   string `json:"path"`
}

// Report is the outcome of a scan.
type Report struct {
	Scanner  string    `json:"scanner"`
	Tools    []Tool    `json:"coding_tools"`
	Servers  []Server  `json:"mcp_servers"`
	Skills   []Skill   `json:"skills"`
	Problems []Problem `json:"problems"`
	// Sent is every package name and version that was sent to osv.dev.
	Sent []Query `json:"sent_to_osv"`
	// NotChecked are the packages that were not compared with public advisories, and why; NotRead the settings that
	// could not be read.
	NotChecked []string `json:"not_checked"`
	NotRead    []string `json:"not_read"`
	// LookupError is why the lookup failed; the packages were not checked then.
	LookupError string `json:"lookup_error,omitempty"`
}

// Options are what the person asked for.
type Options struct {
	Offline bool
	Dirs    []string
	// Name and Version are the program's own.
	Name, Version string
}

// npmOf are the packages of coding tools whose vendor's own installer and Homebrew use the version numbers of npm.
var npmOf = map[string]string{"claude-code": "@anthropic-ai/claude-code", "codex": "@openai/codex", "copilot-cli": "@github/copilot",
	"opencode": "opencode-ai", "gemini-cli": "@google/gemini-cli"}

// Scan reads this computer and looks the packages up.
func Scan(ctx context.Context, sys aitools.System, goos string, o Options, osv OSV) (Report, error) {
	inv, err := aitools.Look(ctx, sys, goos, o.Dirs)
	if err != nil {
		return Report{}, err
	}
	r := Report{Scanner: strings.TrimSpace(o.Name + " " + o.Version), Tools: []Tool{}, Servers: []Server{}, Skills: []Skill{}, Problems: []Problem{},
		Sent: []Query{}, NotChecked: []string{}, NotRead: []string{}}

	// What each question is about: a package may be used in several places.
	type use struct{ subject, where string }
	var asks []Query
	uses := map[Query][]use{}
	ask := func(q Query, u use) {
		if uses[q] == nil {
			asks = append(asks, q)
		}
		uses[q] = append(uses[q], u)
	}
	for _, f := range inv.Agents {
		t := Tool{ID: f.ID, Name: f.Attrs["name"], Version: f.Attrs["version"]}
		r.Tools = append(r.Tools, t)
		name := f.Attrs["package"]
		if f.Attrs["ecosystem"] != "npm" {
			name = npmOf[f.ID]
		}
		switch {
		case t.Version == "":
			r.NotChecked = append(r.NotChecked, t.Name+": its version is not known")
		case name == "":
			r.NotChecked = append(r.NotChecked, t.Name+": the public package lists do not have it")
		default:
			ask(Query{"npm", name, t.Version}, use{t.Name + " " + t.Version, ""})
		}
	}
	for _, c := range inv.Servers {
		s := Server{Name: c.Attrs["server"], Client: c.Attrs["client"], Config: c.Attrs["config"], Disabled: c.Disabled}
		u := use{"MCP server " + s.Name, aitools.ToolName(s.Client) + ", " + s.Config}
		switch {
		case c.Private:
			s.Package = &Query{c.Package.Ecosystem, c.Package.Name, c.Package.Version}
			r.NotChecked = append(r.NotChecked, u.subject+": it may come from a private registry, so its name was not sent")
		case c.Package != nil:
			q := Query{c.Package.Ecosystem, c.Package.Name, c.Package.Version}
			s.Package = &q
			ask(q, u)
			if q.Version == "" {
				r.Problems = append(r.Problems, Problem{Level: LevelLow, Kind: "not_pinned", Subject: u.subject, Where: u.where,
					What: "It runs " + q.Name + " without an exact version, so a new release runs without anyone looking at it.",
					Do:   "Name an exact version in its settings."})
			}
		case c.Attrs["url_host"] != "":
			s.Host = c.Attrs["url_host"]
		default:
			s.Command = c.Attrs["command"]
			r.NotChecked = append(r.NotChecked, u.subject+": it is a program on this computer, not a public package")
		}
		r.Servers = append(r.Servers, s)
	}
	for _, f := range inv.Skills {
		r.Skills = append(r.Skills, Skill{Kind: f.Attrs["kind"], Name: f.Attrs["name"], Client: f.Attrs["client"], Path: f.Attrs["path"]})
	}
	for _, f := range inv.Findings {
		if p, ok := problemOf(f); ok {
			r.Problems = append(r.Problems, p)
		}
	}
	for _, u := range inv.Unread {
		r.NotRead = append(r.NotRead, strings.TrimPrefix(u.Source, "mcp:")+": "+u.Reason)
	}

	switch {
	case len(asks) == 0:
	case o.Offline:
		r.NotChecked = append(r.NotChecked, fmt.Sprintf("%s: --offline asks nobody", count(len(asks), "package", "packages")))
	default:
		found, err := osv.Look(ctx, asks)
		if ctx.Err() != nil {
			return Report{}, ctx.Err()
		}
		// Sent also when the lookup failed: some of it may have arrived.
		r.Sent = asks
		if err != nil {
			r.LookupError = err.Error()
			r.NotChecked = append(r.NotChecked, count(len(asks), "package", "packages")+": "+r.LookupError)
		}
		for i, list := range found {
			for _, u := range uses[asks[i]] {
				r.Problems = append(r.Problems, packageProblems(asks[i], u.subject, u.where, list)...)
			}
		}
	}
	place := func(p Problem) int {
		if p.Kind == "malicious_package" {
			return -1
		}
		return slices.Index(Levels, p.Level)
	}
	slices.SortStableFunc(r.Problems, func(a, b Problem) int { return place(a) - place(b) })
	return r, nil
}

// packageProblems are the problems of one package: a malicious one alone, else its flaws as one.
func packageProblems(q Query, subject, where string, list []Advisory) []Problem {
	if len(list) == 0 {
		return nil
	}
	name := strings.TrimSpace(q.Name + " " + q.Version)
	if list[0].Malicious {
		bad := slices.DeleteFunc(slices.Clone(list), func(a Advisory) bool { return !a.Malicious })
		return []Problem{{Level: LevelCritical, Kind: "malicious_package", Subject: subject, Where: where, Advisories: bad,
			What: name + " is on the public list of malicious packages.",
			Do:   "Remove it now. Then change every password, key and token this computer could reach."}}
	}
	p := Problem{Level: list[0].level(), Kind: "vulnerability", Subject: subject, Where: where, Advisories: list,
		What: name + " has " + count(len(list), "known vulnerability", "known vulnerabilities") + "."}
	fix, all := "", true
	for _, a := range list {
		all = all && a.FixedIn != ""
		if a.FixedIn != "" && (fix == "" || aitools.CompareVersions(a.FixedIn, fix) > 0) {
			fix = a.FixedIn
		}
	}
	switch {
	case fix == "":
		p.Do = "No fixed version is listed. Read the advisory and decide whether you still need it."
	case all:
		p.Do = "Update to " + fix + " or later."
	default:
		p.Do = "Update to " + fix + " or later. That does not fix all of them: read the others."
	}
	return []Problem{p}
}

// problemOf words a finding of the checks of skills, hooks and settings.
func problemOf(f aitools.Finding) (Problem, bool) {
	p := Problem{Kind: f.DataClass, Subject: aitools.ToolName(cmp.Or(f.Attrs["client"], f.App)), Where: cmp.Or(f.Attrs["path"], f.Attrs["source"], f.Attrs["config"])}
	switch {
	case f.Attrs["practice"] == "approval_off":
		p.Level, p.Kind = LevelHigh, "approval_off"
		p.What = "Approval is switched off (" + f.Attrs["setting"] + "): it runs commands without asking."
		p.Do = "Remove the setting, or use it only in a container or virtual machine you can throw away."
	case f.DataClass == "unsafe.hook.remote_code":
		p.Level = LevelHigh
		p.What = "A hook downloads code and runs it straight away."
		p.Do = "Read what it downloads. Keep a copy you have read and run that instead."
	case f.DataClass == "unsafe.hook.credential_file":
		p.Level = LevelMedium
		p.What = "A hook reads a file that holds credentials."
		p.Do = "Check that it needs them and where it sends them."
	case strings.HasPrefix(f.DataClass, "unsafe.destructive."):
		p.Level = LevelMedium
		p.What = "A hook runs a command that deletes or overwrites."
		p.Do = "Check that it can only touch what you expect."
	default:
		// The other checks need the detector or a list of production systems, which this program has not.
		return p, false
	}
	return p, true
}

// Exceeds reports whether the report has a problem of that level or worse. An unknown level is never exceeded.
func (r Report) Exceeds(level string) bool {
	at := slices.Index(Levels, level)
	return slices.ContainsFunc(r.Problems, func(p Problem) bool { return slices.Index(Levels, p.Level) <= at })
}

// WriteJSON writes the report for a program.
func (r Report) WriteJSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

const maxIDs = 5

// WriteText writes the report for a person.
func (r Report) WriteText(w io.Writer) error {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("%s", r.Scanner)
	line("")
	line("Found %s, %s and %s.", count(len(r.Tools), "coding tool", "coding tools"), count(len(r.Servers), "MCP server", "MCP servers"), count(len(r.Skills), "skill, hook or rule", "skills, hooks and rules"))
	for _, t := range r.Tools {
		line("  %s", strings.TrimSpace(t.Name+" "+t.Version))
	}
	for _, s := range r.Servers {
		at := s.Host
		switch {
		case s.Package != nil:
			at = strings.TrimSpace(s.Package.Name + " " + s.Package.Version)
		case at == "":
			at = s.Command
		}
		if at = cmp.Or(at, "not known"); s.Disabled {
			at += ", switched off"
		}
		line("  MCP server %s (%s): %s", s.Name, aitools.ToolName(s.Client), at)
	}
	line("")
	if len(r.Problems) == 0 {
		line("No known problems.")
	} else {
		line("%s to look at", count(len(r.Problems), "problem", "problems"))
	}
	for _, p := range r.Problems {
		line("")
		line("[%s] %s", p.Level, p.Subject)
		if p.Where != "" {
			line("  in %s", p.Where)
		}
		line("  %s", p.What)
		for i, a := range p.Advisories {
			if i == maxIDs {
				line("    and %d more", len(p.Advisories)-maxIDs)
				break
			}
			more := cmp.Or(a.Severity, "not rated")
			if a.Malicious {
				more = "malicious"
			}
			if a.FixedIn != "" {
				more += ", fixed in " + a.FixedIn
			}
			line("    %s (%s) https://osv.dev/vulnerability/%s", cmp.Or(a.CVE, a.ID), more, a.ID)
		}
		line("  %s", p.Do)
	}
	for _, x := range []struct {
		title string
		list  []string
	}{{"Not checked", r.NotChecked}, {"Settings that could not be read", r.NotRead}} {
		if len(x.list) > 0 {
			line("")
			line("%s:", x.title)
			for _, s := range x.list {
				line("  %s", s)
			}
		}
	}
	line("")
	if len(r.Sent) == 0 {
		line("Nothing was sent from this computer.")
	} else {
		line("Sent to osv.dev: the names and versions of %s, listed with --json. Nothing else left this computer.", count(len(r.Sent), "public package", "public packages"))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
