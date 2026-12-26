package aitools

import (
	"slices"
	"strconv"
	"strings"
)

// Skills, commands, rules, subagents, plugins and hooks of the coding tools other than Claude Code and Cursor
// (skills.go has those two): the same ai.skill record, found through a table of the places each tool documents.
// ../../README.md has the table with its sources.

// The kinds of items only these tools have.
const (
	itemRule = "rule"
)

// place is one folder or file of a tool.
type place struct {
	// rel is relative to the base folder of the layout, with "/".
	rel string
	// kind is the kind of item found there.
	kind string
	// ends are the file name endings that count; empty: a hook file or a single file, taken as it is.
	ends []string
	// whole: the hook file is the event map itself, without the "hooks" member around it.
	whole bool
}

var markdown = []string{".md", ".markdown", ".txt"}

// layout is where one tool keeps things below one folder.
type layout struct {
	client string
	base   string
	scope  string
	places []place
}

// shared is the folder several tools read skills from.
const sharedSkills = ".agents/skills"

// sharedClients are the tools that document sharedSkills.
var sharedClients = []string{"codex", "copilot-cli", "devin", "opencode", "cline"}

func opencodePlaces(prefix string) []place {
	var out []place
	for _, p := range []struct {
		dir, kind string
		ends      []string
	}{{"skill", itemSkill, nil}, {"command", itemCommand, markdown}, {"agent", itemSubagent, markdown}, {"plugin", itemPlugin, []string{".js", ".ts"}}} {
		out = append(out, place{rel: prefix + p.dir, kind: p.kind, ends: p.ends}, place{rel: prefix + p.dir + "s", kind: p.kind, ends: p.ends})
	}
	return out
}

func clinePlaces(prefix string) []place {
	return []place{
		{rel: prefix + "skills", kind: itemSkill},
		{rel: prefix + "agents", kind: itemSubagent, ends: []string{".md", ".yml", ".yaml"}},
		{rel: prefix + "rules", kind: itemRule, ends: markdown},
		{rel: prefix + "workflows", kind: itemCommand, ends: markdown},
		{rel: prefix + "plugins", kind: itemPlugin, ends: []string{".js", ".ts"}},
		{rel: prefix + "hooks", kind: itemHook, ends: clineHookEnds},
	}
}

// clineHookEnds: a Cline hook is a script named after its event.
var clineHookEnds = []string{"PreToolUse", "PostToolUse", "UserPromptSubmit", "TaskStart", "TaskResume", "TaskCancel", "TaskComplete", "TaskError", "PreCompact", "SessionShutdown",
	".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".ps1"}

// userLayouts are the folders of the user and of the machine.
func (h host) userLayouts() []layout {
	etc := func(unix, windows string) string {
		if h.goos == "windows" {
			return `C:\ProgramData\` + windows
		}
		return "/etc/" + unix
	}
	out := []layout{
		{"codex", etc("codex", `OpenAI\Codex`), "managed", []place{
			{rel: "skills", kind: itemSkill}, {rel: "hooks.json", kind: itemHook}, {rel: "requirements.toml", kind: itemHook}, {rel: "config.toml", kind: itemHook}}},
		{"copilot-cli", etc("github-copilot", `GitHub\Copilot`), "managed", []place{{rel: "policy.d", kind: itemHook, ends: []string{".json"}}}},
		{"opencode", h.opencodeManagedDir(), "managed", opencodePlaces("")},
	}
	if h.home == "" {
		return out
	}
	return append(out,
		layout{"codex", h.join(h.home, ".codex"), "user", []place{
			{rel: "prompts", kind: itemCommand, ends: markdown}, {rel: "agents", kind: itemSubagent, ends: []string{".toml"}},
			{rel: "AGENTS.md", kind: itemRule}, {rel: "hooks.json", kind: itemHook}, {rel: "config.toml", kind: itemHook}}},
		layout{"copilot-cli", h.join(h.home, ".copilot"), "user", []place{
			{rel: "skills", kind: itemSkill}, {rel: "agents", kind: itemSubagent, ends: markdown},
			{rel: "copilot-instructions.md", kind: itemRule}, {rel: "instructions", kind: itemRule, ends: markdown},
			{rel: "hooks", kind: itemHook, ends: []string{".json"}}, {rel: "settings.json", kind: itemHook}}},
		layout{"devin", h.devinDir(), "user", []place{
			{rel: "skills", kind: itemSkill}, {rel: "agents", kind: itemSubagent, ends: markdown},
			{rel: "AGENTS.md", kind: itemRule}, {rel: "config.json", kind: itemHook}}},
		layout{"devin", h.join(h.home, ".devin"), "user", []place{
			{rel: "rules", kind: itemRule, ends: markdown}, {rel: "global_rules.md", kind: itemRule}}},
		layout{"opencode", h.join(h.dotConfig(), "opencode"), "user", append(opencodePlaces(""), place{rel: "AGENTS.md", kind: itemRule})},
		layout{"cline", h.join(h.home, ".cline"), "user", clinePlaces("")},
		layout{"cline", h.join(h.home, "Documents/Cline"), "user", []place{
			{rel: "Rules", kind: itemRule, ends: markdown}, {rel: "Workflows", kind: itemCommand, ends: markdown},
			{rel: "Hooks", kind: itemHook, ends: clineHookEnds}, {rel: "Plugins", kind: itemPlugin, ends: []string{".js", ".ts"}}}},
	)
}

// projectFolders are the names the project walk looks for.
var projectFolders = []string{".codex", ".github", ".devin", ".opencode", ".cline", ".clinerules", ".agents"}

// projectLayouts are the places below one folder the project walk found.
func (h host) projectLayouts(path string) []layout {
	project := h.dir(path)
	one := func(client string, places ...place) []layout { return []layout{{client, project, "project", places}} }
	switch h.base(path) {
	case ".codex":
		return one("codex", place{rel: ".codex/agents", kind: itemSubagent, ends: []string{".toml"}}, place{rel: ".codex/hooks.json", kind: itemHook},
			place{rel: ".codex/config.toml", kind: itemHook})
	case ".github":
		return one("copilot-cli", place{rel: ".github/skills", kind: itemSkill}, place{rel: ".github/agents", kind: itemSubagent, ends: markdown},
			place{rel: ".github/copilot-instructions.md", kind: itemRule}, place{rel: ".github/instructions", kind: itemRule, ends: markdown},
			place{rel: ".github/hooks", kind: itemHook, ends: []string{".json"}},
			place{rel: ".github/copilot/settings.json", kind: itemHook}, place{rel: ".github/copilot/settings.local.json", kind: itemHook})
	case ".devin":
		return one("devin", place{rel: ".devin/skills", kind: itemSkill}, place{rel: ".devin/agents", kind: itemSubagent, ends: markdown},
			place{rel: ".devin/rules", kind: itemRule, ends: markdown}, place{rel: ".devin/global_rules.md", kind: itemRule},
			place{rel: ".devin/hooks.v1.json", kind: itemHook, whole: true},
			place{rel: ".devin/config.json", kind: itemHook}, place{rel: ".devin/config.local.json", kind: itemHook})
	case ".opencode":
		return one("opencode", opencodePlaces(".opencode/")...)
	case ".cline":
		return one("cline", clinePlaces(".cline/")...)
	case ".clinerules":
		// The older folder: rules lie in it directly, beside the folders of the other kinds.
		return one("cline", place{rel: ".clinerules/skills", kind: itemSkill}, place{rel: ".clinerules/workflows", kind: itemCommand, ends: markdown},
			place{rel: ".clinerules/hooks", kind: itemHook, ends: clineHookEnds}, place{rel: ".clinerules", kind: itemRule, ends: markdown})
	}
	return nil
}

// layoutItems reads the places of a layout. The paths of the items are relative to the layout's base.
func (h host) layoutItems(l layout, chk *checker) []Item {
	var out []Item
	taken := map[string]bool{} // a file belongs to the first place that has it
	for _, p := range l.places {
		b := newBundle()
		b.client = l.client
		full := h.join(l.base, p.rel)
		if h.isDir(full) {
			h.addDir(b, full, p.rel+"/")
		} else {
			h.addFile(b, full, p.rel)
		}
		if p.kind == itemSkill {
			for _, it := range chk.analyze(b) {
				if it.Kind == itemSkill {
					out = append(out, it)
				}
			}
			for _, rel := range b.paths() {
				taken[rel] = true
			}
			continue
		}
		for _, rel := range b.paths() {
			if taken[rel] || len(p.ends) > 0 && !slices.ContainsFunc(p.ends, func(e string) bool { return strings.HasSuffix(rel, e) }) {
				continue
			}
			taken[rel] = true
			out = append(out, chk.placeItems(l.client, p, rel, b.files[rel])...)
		}
	}
	return out
}

// placeItems are the items of one file.
func (c *checker) placeItems(client string, p place, rel string, data []byte) []Item {
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	file := relBase(rel)
	stem := file
	if i := strings.IndexByte(file, '.'); i > 0 {
		stem = file[:i] // reviewer.agent.md, api.instructions.md
	}
	item := Item{Kind: p.kind, Client: client, Path: rel, SHA256: sha256Hex(data), Size: int64(len(data)), Files: 1}
	switch {
	case p.kind == itemHook && !strings.HasSuffix(file, ".json") && !strings.HasSuffix(file, ".toml"):
		// A script: the whole file is the command.
		item.Name = cleanName(stem)
		item.Threats = nonNil(toThreats(c.commandThreats(text), "hook_command", ""))
		return []Item{item}
	case p.kind == itemHook:
		var v any
		var err error
		if strings.HasSuffix(file, ".toml") {
			v, err = parseTOML(text)
		} else {
			v, err = parseJSONC(text)
		}
		if err != nil {
			return nil
		}
		if !p.whole {
			v = get(v, "hooks")
		}
		var out []Item
		for i, hc := range hookCommands(v) {
			it := c.hookItem(rel+"#"+hc.Event+"/"+strconv.Itoa(i), "", hc)
			it.Client = client
			out = append(out, it)
		}
		return out
	}
	name, ok := frontName(text)
	if !ok && strings.HasSuffix(file, ".toml") {
		if v, err := parseTOML(text); err == nil {
			name = cleanName(strOf(v["name"]))
			ok = name != ""
		}
	}
	if dir := relBase(relDir(rel)); !ok && strings.EqualFold(stem, "agent") && dir != "" && p.kind == itemSubagent {
		name, ok = cleanName(dir), true // agents/<name>/AGENT.md
	}
	if !ok {
		name = cleanName(stem)
	}
	item.Name = name
	if p.kind == itemPlugin {
		item.Threats = nonNil(toThreats(c.commandThreats(text), "text", file))
	} else {
		item.Threats = nonNil(toThreats(c.textThreats(text), "text", file))
	}
	return []Item{item}
}

// scanLayouts is the inventory of the tools of this file. installed are the ids of the installed coding tools: the
// folder the tools share is reported once for each of them that reads it.
func (h host) scanLayouts(folders []string, installed []string, chk *checker) []Finding {
	layouts := h.userLayouts()
	shared := func(base, scope string) {
		for _, c := range sharedClients {
			if slices.Contains(installed, c) {
				layouts = append(layouts, layout{c, base, scope, []place{{rel: sharedSkills, kind: itemSkill}}})
			}
		}
	}
	if h.home != "" {
		shared(h.home, "user")
	}
	for _, f := range folders {
		if h.home != "" && h.dir(f) == h.home {
			continue // the user's own, already there
		}
		layouts = append(layouts, h.projectLayouts(f)...)
		if h.base(f) == ".agents" {
			shared(h.dir(f), "project")
		}
	}
	var out []Finding
	for _, l := range layouts {
		out = append(out, h.skillFindings(h.layoutItems(l, chk), l.base, l.scope)...)
	}
	return out
}
