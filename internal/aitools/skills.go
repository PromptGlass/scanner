package aitools

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Claude Code skills, plugins, slash commands, subagents and hooks, and Cursor rules and hooks: inventory and a
// content check (ai.skill, ai.skill_finding). The same analysis backs the pre-install check of cmd/ai-scan.
//
// Where they are found:
//
//	skill        ~/.claude/skills/<name>/SKILL.md (user), <project>/.claude/skills/<name>/SKILL.md (project),
//	             <managed dir>/.claude/skills/<name>/SKILL.md (managed), <plugin>/skills/<name>/SKILL.md
//	plugin       every install recorded in ~/.claude/plugins/installed_plugins.json (installPath, under the
//	             plugins root only), ~/.claude/plugins/synced/*, and any folder with .claude-plugin/plugin.json.
//	             Without installed_plugins.json: ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/
//	command      commands/**/*.md in ~/.claude, a project's .claude or a plugin
//	subagent     agents/**/*.md in the same places
//	hook         each hook command in .claude/settings.json, .claude/settings.local.json, Claude Code managed
//	             settings, a plugin's hooks/hooks.json or inline "hooks" in plugin.json, and Cursor hooks.json
//	             (user ~/.cursor, project .cursor, enterprise)
//	cursor_rule  .cursor/rules/**/*.mdc and .cursorrules in projects
//
// Marketplace clones (~/.claude/plugins/marketplaces/) are not installed plugins and are not reported.
//
// Per item: kind, client, name, scope (user | project | managed, or the plugin's install scope), the "~"-relative
// path, the plugin it belongs to, the SHA-256 of its contents (for a skill or plugin: of every file in its
// folder) and its size. Findings carry the class and never the text.

const (
	// maxFileBytes is the largest file read: bigger files are left out of the hash and the checks, and counted
	// as skipped.
	maxFileBytes = 1 << 20
	// maxBundleFiles and maxBundleBytes bound what is read of one folder or archive.
	maxBundleFiles = 2000
	maxBundleBytes = 64 << 20
	// maxZipEntries is the most entries an archive given to the pre-install check may have: more is refused.
	maxZipEntries = 5000
	// maxSkillDepth is how deep a folder is read.
	maxSkillDepth = 10
)

var skillSkipDirs = []string{"node_modules", ".git", "__pycache__", ".venv", "venv", "target", "dist", ".trash"}

// The kinds of items.
const (
	itemSkill      = "skill"
	itemPlugin     = "plugin"
	itemCommand    = "command"
	itemSubagent   = "subagent"
	itemHook       = "hook"
	itemCursorRule = "cursor_rule"
	// itemArchive is the archive itself, in the pre-install check only (entries that escape it).
	itemArchive = "archive"
)

// Threat is one class found in an item, as the pre-install report carries it.
type Threat struct {
	Class      string  `json:"class"`
	Confidence float64 `json:"confidence"`
	// Reason is text | hook_command | archive.
	Reason string `json:"reason"`

	// Where in the file named by file the class was first found, and how often: for the records, not the report.
	file       string
	start, end int
	count      int
}

// Item is one skill, plugin, command, subagent, hook or rule.
type Item struct {
	Kind string `json:"kind"`
	// Client is the agent id of the coding tool.
	Client string `json:"client"`
	Name   string `json:"name"`
	// Plugin is the plugin the item belongs to (the manifest's name), if any.
	Plugin string `json:"plugin,omitempty"`
	// Path is the path inside the scanned folder, with "/"; hooks add "#<event>/<n>".
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Files is how many files were hashed (the folder of a skill or plugin).
	Files   int      `json:"files"`
	Threats []Threat `json:"threats"`
}

// bundle is the files under one folder (or in one archive), by "/"-separated path relative to it.
type bundle struct {
	files map[string][]byte
	// skipped counts files left out (too large, unreadable, over the bundle caps).
	skipped int
	// traversal are the names of archive entries that escape the archive. They are never read.
	traversal []string
	bytes     int64
	// client is the coding tool the files belong to; empty: the path says it (clientOf).
	client string
}

func (b *bundle) clientOf(rel string) string {
	if b.client != "" {
		return b.client
	}
	return clientOf(rel)
}

func newBundle() *bundle { return &bundle{files: map[string][]byte{}} }

// add puts a file into the bundle; it reports false when the bundle is full.
func (b *bundle) add(rel string, data []byte) bool {
	if len(b.files) >= maxBundleFiles || b.bytes+int64(len(data)) > maxBundleBytes {
		b.skipped++
		return false
	}
	if old, had := b.files[rel]; had {
		b.bytes -= int64(len(old))
	}
	b.bytes += int64(len(data))
	b.files[rel] = data
	return true
}

func (b *bundle) paths() []string {
	out := make([]string, 0, len(b.files))
	for k := range b.files {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// under are the paths that start with prefix ("" or ending in "/"), in order.
func (b *bundle) under(prefix string) []string {
	var out []string
	for _, p := range b.paths() {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	return out
}

func toThreats(set threatSet, reason, file string) []Threat {
	var out []Threat
	for _, t := range set.sorted() {
		out = append(out, Threat{Class: t.Class, Confidence: t.Score, Reason: reason, file: file, start: t.Start, end: t.End, count: t.Count})
	}
	return out
}

func mergeThreats(into []Threat, more []Threat) []Threat {
	for _, t := range more {
		i := slices.IndexFunc(into, func(x Threat) bool { return x.Class == t.Class && x.Reason == t.Reason })
		if i < 0 {
			into = append(into, t)
			continue
		}
		count := into[i].count + t.count
		if t.Confidence > into[i].Confidence {
			into[i] = t
		}
		into[i].count = count
	}
	return into
}

func isText(rel string) bool {
	l := asciiLower(rel)
	for _, ext := range []string{".md", ".mdc", ".txt", ".markdown"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return l == ".cursorrules" || strings.HasSuffix(l, "/.cursorrules")
}

func relBase(rel string) string { return rel[strings.LastIndexByte(rel, '/')+1:] }

func relDir(rel string) string {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i]
	}
	return ""
}

// cleanName makes a name safe to report: no control, format (zero-width, bidi) or tag characters, at most 128
// characters.
func cleanName(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		invisible := unicode.IsControl(r) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2060 && r <= 0x2064) || r == 0xfeff || (r >= 0xe0000 && r <= 0xe007f)
		if invisible {
			continue
		}
		if n == 128 {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// frontName is "name:" from YAML front matter.
func frontName(text string) (string, bool) {
	t := strings.TrimPrefix(text, "\ufeff")
	t, ok := strings.CutPrefix(t, "---")
	if !ok {
		return "", false
	}
	end := strings.Index(t, "\n---")
	if end < 0 {
		return "", false
	}
	for _, l := range strings.Split(t[:end], "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "name:")
		if !ok {
			continue
		}
		if name := cleanName(strings.Trim(strings.TrimSpace(v), `"'`)); name != "" {
			return name, true
		}
	}
	return "", false
}

// dirDigest is the SHA-256 over a folder: every file's path and SHA-256, in path order. prefix is "" or ends
// with "/".
func (b *bundle) dirDigest(prefix string) (hash string, size int64, files int) {
	var canon strings.Builder
	for _, rel := range b.under(prefix) {
		data := b.files[rel]
		canon.WriteString(rel[len(prefix):])
		canon.WriteByte(0)
		canon.WriteString(sha256Hex(data))
		canon.WriteByte('\n')
		size += int64(len(data))
		files++
	}
	return sha256Hex([]byte(canon.String())), size, files
}

// jsonStrings appends every string value of a JSON document (the text check of a manifest).
func jsonStrings(v any, out *strings.Builder) {
	switch x := v.(type) {
	case string:
		out.WriteString(x)
		out.WriteByte('\n')
	case []any:
		for _, e := range x {
			jsonStrings(e, out)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			jsonStrings(x[k], out)
		}
	}
}

// hookCommand is one hook: the event it runs on, what it matches and its command line.
type hookCommand struct{ Event, Matcher, Line string }

// hookCommands are the hook commands in an event map: {"PreToolUse": [{"matcher": …, "hooks": [{"command": …,
// "args": […]}]}]} for Claude Code, Codex and Devin, {"beforeShellExecution": [{"command": …}]} for Cursor, and
// {"PreToolUse": [{"bash": …, "powershell": …}]} for GitHub Copilot CLI.
func hookCommands(events any) []hookCommand {
	var out []hookCommand
	m := obj(events)
	for _, event := range sortedKeys(m) {
		for _, g := range arr(m[event]) {
			matcher, ok := str(get(g, "matcher"))
			if !ok {
				matcher = "*"
			}
			handlers, nested := get(g, "hooks").([]any)
			if !nested {
				handlers = []any{g}
			}
			for _, h := range handlers {
				line := ""
				// GitHub Copilot CLI names the command by the shell that runs it, or gives a program in "exec".
				for _, k := range []string{"command", "bash", "exec", "powershell"} {
					if line == "" {
						line = strOf(get(h, k))
					}
				}
				for _, a := range stringsOf(get(h, "args")) {
					line += " " + a
				}
				for _, k := range []string{"url", "prompt"} {
					if s, ok := str(get(h, k)); ok && line == "" {
						line = s
					}
				}
				if strings.TrimSpace(line) != "" {
					out = append(out, hookCommand{event, matcher, line})
				}
			}
		}
	}
	return out
}

func clientOf(rel string) string {
	// ".cursor/…" in projects and homes; "Cursor/hooks.json" and "cursor/hooks.json" for the enterprise file.
	for _, p := range strings.Split(rel, "/") {
		if p == ".cursor" || strings.EqualFold(p, "cursor") {
			return "cursor"
		}
	}
	if relBase(rel) == ".cursorrules" {
		return "cursor"
	}
	return "claude-code"
}

func classifyItem(rel string, skillDirs []string) string {
	file := relBase(rel)
	var dirs []string
	for _, d := range strings.Split(relDir(rel), "/") {
		if d != "" {
			dirs = append(dirs, d)
		}
	}
	if file == "SKILL.md" {
		return itemSkill
	}
	// The supporting files of a skill are part of the skill.
	for _, d := range skillDirs {
		if strings.HasPrefix(rel, d) && len(rel) > len(d) && rel[len(d)] == '/' {
			return ""
		}
	}
	if file == ".cursorrules" || (strings.HasSuffix(file, ".mdc") && slices.Contains(dirs, "rules")) {
		return itemCursorRule
	}
	last := ""
	if len(dirs) > 0 {
		last = dirs[len(dirs)-1]
	}
	switch {
	case file == "hooks.json" && slices.Contains([]string{"hooks", ".cursor", "Cursor", "cursor"}, last),
		(file == "settings.json" || file == "settings.local.json") && last == ".claude",
		file == "managed-settings.json":
		return itemHook
	case strings.HasSuffix(file, ".md") && slices.Contains(dirs, "agents"):
		return itemSubagent
	case strings.HasSuffix(file, ".md") && slices.Contains(dirs, "commands"):
		return itemCommand
	}
	return ""
}

func (c *checker) hookItem(path, plugin string, hc hookCommand) Item {
	return Item{
		Kind: itemHook, Client: "claude-code", Name: cleanName(hc.Event + ":" + hc.Matcher), Plugin: plugin, Path: path,
		SHA256: sha256Hex([]byte(hc.Line)), Size: int64(len(hc.Line)),
		Threats: nonNil(toThreats(c.commandThreats(hc.Line), "hook_command", "")),
	}
}

func nonNil(t []Threat) []Threat {
	if t == nil {
		return []Threat{}
	}
	return t
}

// analyze finds the items in the files of one folder or archive and checks them.
func (c *checker) analyze(b *bundle) []Item {
	out := []Item{}
	// Plugin roots ("" or "dir/") and their names.
	type plugin struct{ root, name string }
	var plugins []plugin
	for _, rel := range b.paths() {
		root, ok := strings.CutSuffix(rel, ".claude-plugin/plugin.json")
		if !ok || (root != "" && !strings.HasSuffix(root, "/")) {
			continue
		}
		manifest, err := decodeJSON(b.files[rel])
		dirName := relBase(strings.TrimRight(root, "/"))
		name := ""
		if s, ok := str(get(manifest, "name")); ok {
			name = cleanName(s)
		}
		if name == "" {
			if name = cleanName(dirName); dirName == "" {
				name = "plugin"
			}
		}
		hash, size, files := b.dirDigest(root)
		var threats []Threat
		if err == nil {
			var text strings.Builder
			jsonStrings(manifest, &text)
			threats = mergeThreats(threats, toThreats(c.textThreats(text.String()), "text", ".claude-plugin/plugin.json"))
			// Inline hooks: the event map itself, without the "hooks" wrapper.
			if hooks := obj(get(manifest, "hooks")); hooks != nil {
				for i, hc := range hookCommands(hooks) {
					out = append(out, c.hookItem(rel+"#"+hc.Event+"/"+strconv.Itoa(i), name, hc))
				}
			}
		}
		out = append(out, Item{Kind: itemPlugin, Client: "claude-code", Name: name, Path: rel, SHA256: hash, Size: size, Files: files, Threats: nonNil(threats)})
		plugins = append(plugins, plugin{root, name})
	}
	// The plugin with the longest root owns a file.
	slices.SortStableFunc(plugins, func(a, b plugin) int { return cmp.Compare(len(b.root), len(a.root)) })
	owner := func(rel string) string {
		for _, p := range plugins {
			if strings.HasPrefix(rel, p.root) {
				return p.name
			}
		}
		return ""
	}

	var skillDirs []string
	for _, rel := range b.paths() {
		if relBase(rel) == "SKILL.md" {
			skillDirs = append(skillDirs, relDir(rel))
		}
	}
	for _, rel := range b.paths() {
		kind := classifyItem(rel, skillDirs)
		if kind == "" {
			continue
		}
		data := b.files[rel]
		text := strings.ToValidUTF8(string(data), "\uFFFD")
		plug := owner(rel)
		switch kind {
		case itemSkill:
			dir := relDir(rel)
			prefix := ""
			if dir != "" {
				prefix = dir + "/"
			}
			hash, size, files := b.dirDigest(prefix)
			var threats []Threat
			for _, r := range b.under(prefix) {
				if isText(r) {
					found := c.textThreats(strings.ToValidUTF8(string(b.files[r]), "\uFFFD"))
					threats = mergeThreats(threats, toThreats(found, "text", r[len(prefix):]))
				}
			}
			name, ok := frontName(text)
			if !ok {
				if name = cleanName(relBase(dir)); dir == "" {
					name = "skill"
				}
			}
			out = append(out, Item{Kind: kind, Client: b.clientOf(rel), Name: name, Plugin: plug, Path: rel, SHA256: hash, Size: size, Files: files, Threats: nonNil(threats)})
		case itemHook:
			v, err := parseJSONC(text)
			if err != nil {
				continue
			}
			for i, hc := range hookCommands(get(v, "hooks")) {
				it := c.hookItem(rel+"#"+hc.Event+"/"+strconv.Itoa(i), plug, hc)
				it.Client = clientOf(rel)
				out = append(out, it)
			}
		default:
			file := relBase(rel)
			stem := file
			if i := strings.LastIndexByte(file, '.'); i > 0 {
				stem = file[:i]
			}
			name, ok := frontName(text)
			if !ok {
				name = cleanName(stem)
			}
			out = append(out, Item{
				Kind: kind, Client: clientOf(rel), Name: name, Plugin: plug, Path: rel,
				SHA256: sha256Hex(data), Size: int64(len(data)), Files: 1,
				Threats: nonNil(toThreats(c.textThreats(text), "text", file)),
			})
		}
	}
	if len(b.traversal) > 0 {
		out = append(out, Item{
			Kind: itemArchive, Client: "claude-code", Name: strconv.Itoa(len(b.traversal)) + " entries escape the archive",
			SHA256: sha256Hex([]byte(strings.Join(b.traversal, "\n"))), Files: len(b.traversal),
			Threats: []Threat{{Class: classArchiveTraversal, Confidence: 0.95, Reason: "archive", count: len(b.traversal)}},
		})
	}
	return out
}

// ---- reading ----

// addDir adds a folder, and everything below it, to the bundle under prefix ("" or ending in "/"). Links are
// never followed.
func (h host) addDir(b *bundle, dir, prefix string) {
	if !h.isDir(dir) {
		return
	}
	h.walkInto(b, dir, prefix, 1)
}

// walkInto reports false when the bundle is full.
func (h host) walkInto(b *bundle, dir, prefix string, depth int) bool {
	entries, err := h.sys.ReadDir(dir)
	if err != nil {
		return true
	}
	// Files and folders are read in name order, a folder's contents where its name sorts.
	for _, e := range entries {
		path := h.join(dir, e.Name)
		switch {
		case e.Dir:
			if depth < maxSkillDepth && !slices.Contains(skillSkipDirs, e.Name) {
				if !h.walkInto(b, path, prefix+e.Name+"/", depth+1) {
					return false
				}
			}
		case e.Regular:
			data, err := h.sys.ReadFile(path, maxFileBytes)
			if err != nil {
				b.skipped++
			} else if !b.add(prefix+e.Name, data) {
				return false
			}
		}
	}
	return true
}

func (h host) addFile(b *bundle, path, rel string) {
	if !h.isFile(path) {
		return
	}
	if data, err := h.sys.ReadFile(path, maxFileBytes); err != nil {
		b.skipped++
	} else {
		b.add(rel, data)
	}
}

// claudeDirBundle is the parts of a .claude folder that hold skills, commands, subagents and hooks, as ".claude/…".
func (h host) claudeDirBundle(claude string) *bundle {
	b := newBundle()
	for _, sub := range []string{"skills", "commands", "agents"} {
		h.addDir(b, h.join(claude, sub), ".claude/"+sub+"/")
	}
	for _, f := range []string{"settings.json", "settings.local.json"} {
		h.addFile(b, h.join(claude, f), ".claude/"+f)
	}
	return b
}

func (h host) cursorDirBundle(cursor string) *bundle {
	b := newBundle()
	h.addDir(b, h.join(cursor, "rules"), ".cursor/rules/")
	h.addFile(b, h.join(cursor, "hooks.json"), ".cursor/hooks.json")
	return b
}

// claudeManagedDir is where Claude Code keeps managed settings (managed skills live in .claude/skills beside
// them).
func (h host) claudeManagedDir() string {
	switch h.goos {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		return `C:\Program Files\ClaudeCode`
	}
	return "/etc/claude-code"
}

// cursorManagedHooks is Cursor's enterprise hooks.json.
func (h host) cursorManagedHooks() string {
	switch h.goos {
	case "darwin":
		return "/Library/Application Support/Cursor/hooks.json"
	case "windows":
		return `C:\ProgramData\Cursor\hooks.json`
	}
	return "/etc/cursor/hooks.json"
}

// pluginInstall is one installed plugin folder and its install scope.
type pluginInstall struct{ Dir, Scope string }

// installedPlugins are the installed plugin folders. Only folders under the plugins root are returned: an
// installPath that leads elsewhere, or has ".." in it, is not read.
func (h host) installedPlugins(root string) []pluginInstall {
	var out []pluginInstall
	push := func(p, scope string) {
		rest, inside := h.under(p, root)
		if !inside || slices.Contains(strings.FieldsFunc(rest, func(r rune) bool { return r == '/' || r == '\\' }), "..") {
			return
		}
		if h.isDir(p) && !slices.ContainsFunc(out, func(x pluginInstall) bool { return x.Dir == p }) {
			out = append(out, pluginInstall{p, scope})
		}
	}
	var record any
	if data, err := h.sys.ReadFile(h.join(root, "installed_plugins.json"), maxFileBytes); err == nil {
		record, _ = decodeJSON(data)
	}
	if plugins := obj(get(record, "plugins")); plugins != nil {
		for _, name := range sortedKeys(plugins) {
			for _, inst := range arr(plugins[name]) {
				p, ok := str(get(inst, "installPath"))
				if !ok {
					continue
				}
				scope := strOf(get(inst, "scope"))
				if !slices.Contains([]string{"user", "project", "local", "managed"}, scope) {
					scope = "user"
				}
				push(p, scope)
			}
		}
	} else {
		// cache/<marketplace>/<plugin>/<version>/
		for _, d := range h.subdirs(h.join(root, "cache"), 3) {
			push(d, "user")
		}
	}
	for _, d := range h.subdirs(h.join(root, "synced"), 1) {
		push(d, "user")
	}
	return out
}

// subdirs are the real directories exactly depth levels below dir, in order.
func (h host) subdirs(dir string, depth int) []string {
	level := []string{dir}
	for ; depth > 0; depth-- {
		var next []string
		for _, d := range level {
			entries, _ := h.sys.ReadDir(d)
			for _, e := range entries {
				if e.Dir {
					next = append(next, h.join(d, e.Name))
				}
			}
		}
		level = next
	}
	return level
}

// ---- inventory ----

// skillFindings are the findings for the items of one bundle. base is the folder the item paths are relative to.
func (h host) skillFindings(items []Item, base, scope string) []Finding {
	var out []Finding
	for _, it := range items {
		file, anchor, _ := strings.Cut(it.Path, "#")
		shown := h.tilde(h.join(base, file))
		if h.goos == "windows" {
			shown = strings.ReplaceAll(shown, `\`, "/")
		}
		if anchor != "" {
			shown += "#" + anchor
		}
		id := it.Client + ":" + scope + ":" + it.Kind + ":" + shown
		f := newFinding(KindSkill, id, it.Client).
			attr("client", it.Client).
			attr("kind", it.Kind).
			attr("name", it.Name).
			attr("scope", scope).
			attr("path", shown).
			attr("plugin", it.Plugin).
			attr("sha256", it.SHA256).
			attr("size", strconv.FormatInt(it.Size, 10))
		if it.Files > 1 {
			f = f.attr("files", strconv.Itoa(it.Files))
		}
		out = append(out, f)
		for _, t := range it.Threats {
			tf := newFinding(KindSkillFinding, t.Reason+":"+id+":"+t.Class, it.Client).
				attr("client", it.Client).
				attr("skill", it.Name).
				attr("skill_kind", it.Kind).
				attr("plugin", it.Plugin).
				attr("reason", t.Reason).
				attr("sha256", it.SHA256).
				attr("scope", scope).
				attr("path", shown).
				// Where in the item the class was found: the file inside a skill's folder and the byte range in it.
				attr("file", t.file).
				attr("count", strconv.Itoa(t.count)).
				attr("start", strconv.Itoa(t.start)).
				attr("end", strconv.Itoa(t.end))
			if isThreatClass(t.Class) {
				tf = tf.attr("origin", "retrieved")
			}
			tf.DataClass, tf.Confidence = t.Class, levelOf(t.Confidence)
			out = append(out, tf)
		}
	}
	return out
}

// projectDirs are the folders the project walk found.
type projectDirs struct {
	claude      []string // <project>/.claude
	cursor      []string // <project>/.cursor
	cursorrules []string // <project>/.cursorrules
}

// scanSkills is the inventory of everything installed for the user and in the projects.
func (h host) scanSkills(projects projectDirs, chk *checker) []Finding {
	var out []Finding
	userClaude := ""
	if h.home != "" {
		userClaude = h.join(h.home, ".claude")
		out = append(out, h.skillFindings(chk.analyze(h.claudeDirBundle(userClaude)), h.home, "user")...)
		b := newBundle()
		h.addFile(b, h.join(h.home, ".cursor/hooks.json"), ".cursor/hooks.json")
		out = append(out, h.skillFindings(chk.analyze(b), h.home, "user")...)
		for _, p := range h.installedPlugins(h.join(userClaude, "plugins")) {
			b := newBundle()
			h.addDir(b, p.Dir, "")
			out = append(out, h.skillFindings(chk.analyze(b), p.Dir, p.Scope)...)
		}
	}
	// Managed: skills beside Claude Code's managed settings, the hooks of the managed settings, Cursor's
	// enterprise hooks.
	managed := h.claudeManagedDir()
	b := newBundle()
	h.addDir(b, h.join(managed, ".claude/skills"), ".claude/skills/")
	h.addFile(b, h.join(managed, "managed-settings.json"), "managed-settings.json")
	out = append(out, h.skillFindings(chk.analyze(b), managed, "managed")...)
	cursorManaged := h.cursorManagedHooks()
	dir := h.dir(cursorManaged)
	b = newBundle()
	h.addFile(b, cursorManaged, h.base(dir)+"/hooks.json")
	out = append(out, h.skillFindings(chk.analyze(b), h.dir(dir), "managed")...)

	for _, c := range projects.claude {
		if c != userClaude {
			out = append(out, h.skillFindings(chk.analyze(h.claudeDirBundle(c)), h.dir(c), "project")...)
		}
	}
	for _, c := range projects.cursor {
		if h.home == "" || c != h.join(h.home, ".cursor") {
			out = append(out, h.skillFindings(chk.analyze(h.cursorDirBundle(c)), h.dir(c), "project")...)
		}
	}
	for _, f := range projects.cursorrules {
		b := newBundle()
		h.addFile(b, f, ".cursorrules")
		out = append(out, h.skillFindings(chk.analyze(b), h.dir(f), "project")...)
	}
	// One finding per identity (a folder reached twice).
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(f Finding) bool {
		if seen[f.key()] {
			return true
		}
		seen[f.key()] = true
		return false
	})
}
