package aitools

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The installed AI coding tools and their versions (ai.coding_agent): one record per tool and person.
//
// A version is read from a file or from the name of a folder that the tool's installer writes (a package.json, a
// release folder, an application's Info.plist). No tool is ever run. A tool that is installed more than once is
// reported once, with its highest version: package managers and self-updaters leave older copies behind.

// How a tool was installed, as path_kind says it.
const (
	pathNPM    = "npm"
	pathBrew   = "brew"
	pathNative = "native" // the vendor's own installer
	pathApp    = "app"    // a desktop application
	pathOther  = "other"  // an extension of an editor
)

// codingTool is where one coding tool may be installed.
type codingTool struct {
	id, name string
	// npm are its npm packages, brew its Homebrew formula or cask.
	npm  []string
	brew []string
	// releases are folders of the vendor's installer with one entry per version ("1.2.3", "1.2.3-aarch64-apple-…").
	releases []string
	// programs are files of the vendor's installer that say nothing about a version.
	programs []string
	// app is the name of the desktop application.
	app string
	// extension is the id of the editor extension.
	extension string
}

func (h host) codingTools() []codingTool {
	home := func(p string) string { return h.join(h.home, p) }
	return []codingTool{
		{id: "claude-code", name: "Claude Code", npm: []string{"@anthropic-ai/claude-code"}, brew: []string{"claude-code", "claude-code@latest"},
			releases: []string{home(".local/share/claude/versions")}},
		{id: "cursor", name: "Cursor", app: "Cursor"},
		{id: "codex", name: "Codex", npm: []string{"@openai/codex"}, brew: []string{"codex"},
			releases: []string{home(".codex/packages/standalone/releases")}},
		{id: "copilot-cli", name: "GitHub Copilot CLI", npm: []string{"@github/copilot"}, brew: []string{"copilot-cli"},
			programs: []string{home(".local/bin/copilot"), "/usr/local/bin/copilot"}},
		{id: "devin", name: "Devin CLI", programs: []string{home(".local/bin/devin")}},
		{id: "opencode", name: "OpenCode", npm: []string{"@opencode/cli", "opencode-ai"}, brew: []string{"opencode"},
			programs: []string{home(".opencode/bin/opencode"), home(".opencode/bin/opencode.exe")}},
		{id: "cline", name: "Cline", npm: []string{"cline"}, extension: "saoudrizwan.claude-dev"},
		{id: "gemini-cli", name: "Gemini CLI", npm: []string{"@google/gemini-cli"}, brew: []string{"gemini-cli"}},
		{id: "windsurf", name: "Windsurf", app: "Windsurf"},
		{id: "roo-code", name: "Roo Code", extension: "rooveterinaryinc.roo-cline"},
	}
}

// npmRoots are the folders global npm packages are installed in: npm's own, those of the Node version managers, and
// those of Bun, pnpm and Yarn.
func (h host) npmRoots() []string {
	var out []string
	add := func(elem ...string) { out = append(out, h.join(elem...)) }
	// each adds <dir>/<version>/<rest> for every version there is.
	each := func(dir, rest string) {
		for _, d := range h.subdirs(dir, 1) {
			add(d, rest)
		}
	}
	add(h.home, ".bun/install/global/node_modules")
	if h.goos == "windows" {
		add(h.configDir(), "npm/node_modules")
		add(`C:\Program Files\nodejs\node_modules`)
		each(h.join(h.configDir(), "nvm"), "node_modules")
		local := h.localAppData()
		each(h.join(local, "pnpm/global"), "node_modules")
		add(local, "Yarn/Data/global/node_modules")
		each(h.join(h.configDir(), "fnm/node-versions"), "installation/node_modules")
		return out
	}
	for _, d := range []string{"/usr/local", "/usr", "/opt/homebrew", h.join(h.home, ".npm-global"), h.join(h.home, ".npm-packages"), h.join(h.home, ".local")} {
		add(d, "lib/node_modules")
	}
	each(h.join(h.home, ".nvm/versions/node"), "lib/node_modules")
	each(h.join(h.home, ".asdf/installs/nodejs"), "lib/node_modules")
	each(h.join(h.home, ".local/share/mise/installs/node"), "lib/node_modules")
	each(h.join(h.home, ".local/share/fnm/node-versions"), "installation/lib/node_modules")
	each(h.join(h.home, ".local/share/pnpm/global"), "node_modules")
	if h.goos == "darwin" {
		each(h.join(h.home, "Library/Application Support/fnm/node-versions"), "installation/lib/node_modules")
		each(h.join(h.home, "Library/pnpm/global"), "node_modules")
	}
	// Volta keeps every package in a folder of its own.
	each(h.join(h.home, ".volta/tools/image/packages"), "lib/node_modules")
	for _, d := range h.subdirs(h.join(h.home, ".volta/tools/image/packages"), 2) { // @scope/name
		add(d, "lib/node_modules")
	}
	add(h.home, ".config/yarn/global/node_modules")
	return out
}

func (h host) localAppData() string {
	if v := h.sys.Env("LOCALAPPDATA"); v != "" {
		return v
	}
	return h.join(h.home, `AppData\Local`)
}

// appVersions are the files that hold the version of an installed desktop application.
func (h host) appVersions(app string) []string {
	lower := strings.ToLower(app)
	switch h.goos {
	case "darwin":
		var out []string
		for _, d := range []string{"/Applications", h.join(h.home, "Applications")} {
			out = append(out, h.join(d, app+".app/Contents/Info.plist"))
		}
		return out
	case "windows":
		return []string{
			h.join(h.localAppData(), "Programs", lower, "resources/app/package.json"),
			h.join(h.localAppData(), "Programs", app, "resources/app/package.json"),
			h.join(`C:\Program Files`, app, "resources/app/package.json"),
		}
	}
	var out []string
	for _, d := range []string{"/usr/share/" + lower, "/usr/share/" + app, "/opt/" + app, "/opt/" + lower} {
		out = append(out, h.join(d, "resources/app/package.json"))
	}
	return out
}

// versionRE is a version as installers write it.
var versionRE = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^v?(\d{1,6}(?:\.\d{1,6}){1,3}(?:[-+][0-9A-Za-z.+-]{1,64})?)$`)
})

func cleanVersion(s string) string {
	if m := versionRE().FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return m[1]
	}
	return ""
}

// packageVersion reads "version" of a package.json, when its name is the one expected ("" = any).
func (h host) packageVersion(path, name string) string {
	data, err := h.sys.ReadFile(path, maxFileBytes)
	if err != nil {
		return ""
	}
	var v struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &v) != nil || name != "" && v.Name != name {
		return ""
	}
	return cleanVersion(v.Version)
}

var plistRE = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]{1,64})</string>`)
})

// plistVersion reads the version of an Info.plist in its XML form.
func (h host) plistVersion(path string) string {
	data, err := h.sys.ReadFile(path, maxFileBytes)
	if err != nil {
		return ""
	}
	if m := plistRE().FindSubmatch(data); m != nil {
		return cleanVersion(string(m[1]))
	}
	return ""
}

// compareVersions orders versions by their numbers; a pre-release comes before its release.
func compareVersions(a, b string) int {
	split := func(v string) (nums []int, pre string) {
		v, _, _ = strings.Cut(v, "+")
		v, pre, _ = strings.Cut(v, "-")
		for _, p := range strings.Split(v, ".") {
			n, _ := strconv.Atoi(p)
			nums = append(nums, n)
		}
		return nums, pre
	}
	an, ap := split(a)
	bn, bp := split(b)
	for i := range max(len(an), len(bn)) {
		x, y := 0, 0
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return strings.Compare(ap, bp)
}

// install is one copy of a tool.
type install struct{ version, kind, pkg, ecosystem string }

// installsOf are the copies of a tool on the device.
func (h host) installsOf(t codingTool, npmRoots []string) []install {
	var out []install
	add := func(i install, there bool) {
		if there {
			out = append(out, i)
		}
	}
	for _, pkg := range t.npm {
		for _, root := range npmRoots {
			file := h.join(root, pkg, "package.json")
			if h.isFile(file) {
				add(install{h.packageVersion(file, pkg), pathNPM, pkg, "npm"}, true)
			}
		}
	}
	if h.goos != "windows" {
		for _, prefix := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"} {
			for _, name := range t.brew {
				for _, dir := range []string{"Cellar", "Caskroom"} {
					for _, d := range h.subdirs(h.join(prefix, dir, name), 1) {
						// "1.2.3_1" is the first rebuild of 1.2.3, "1.2.3,abc" a cask's version and build.
						v, _, _ := strings.Cut(h.base(d), "_")
						v, _, _ = strings.Cut(v, ",")
						v = cleanVersion(v)
						add(install{v, pathBrew, name, "Homebrew"}, v != "")
					}
				}
			}
		}
	}
	for _, dir := range t.releases {
		entries, _ := h.sys.ReadDir(dir)
		for _, e := range entries {
			name := e.Name
			// "0.180.0-aarch64-apple-darwin": the platform is no part of the version.
			for _, arch := range []string{"-aarch64-", "-x86_64-", "-arm64-", "-x64-"} {
				if i := strings.Index(name, arch); i > 0 {
					name = name[:i]
				}
			}
			v := cleanVersion(name)
			add(install{version: v, kind: pathNative}, v != "")
		}
	}
	for _, p := range t.programs {
		add(install{kind: pathNative}, h.isFile(p))
	}
	if t.app != "" {
		for _, f := range h.appVersions(t.app) {
			if !h.isFile(f) {
				continue
			}
			v := ""
			if strings.HasSuffix(f, ".plist") {
				v = h.plistVersion(f)
			} else {
				v = h.packageVersion(f, "")
			}
			add(install{version: v, kind: pathApp}, true)
		}
	}
	if t.extension != "" {
		for _, editor := range []string{".vscode", ".vscode-insiders", ".cursor", ".windsurf"} {
			dir := h.join(h.home, editor, "extensions")
			entries, _ := h.sys.ReadDir(dir)
			for _, e := range entries {
				if rest, ok := strings.CutPrefix(strings.ToLower(e.Name), t.extension+"-"); ok && e.Dir {
					v := h.packageVersion(h.join(dir, e.Name, "package.json"), "")
					if v == "" {
						v = cleanVersion(rest)
					}
					add(install{version: v, kind: pathOther}, true)
				}
			}
		}
	}
	return out
}

// scanAgents is the inventory of the installed coding tools.
func (h host) scanAgents() []Finding {
	if h.home == "" {
		return nil
	}
	roots := h.npmRoots()
	var out []Finding
	for _, t := range h.codingTools() {
		found := h.installsOf(t, roots)
		if len(found) == 0 {
			continue
		}
		best := slices.MaxFunc(found, func(a, b install) int {
			// A command-line tool counts before the editor extension of the same name: their versions have nothing
			// to do with each other. Then the highest version; one that is not known comes last.
			return cmp.Or(-cmp.Compare(boolInt(a.kind == pathOther), boolInt(b.kind == pathOther)),
				cmp.Compare(boolInt(a.version != ""), boolInt(b.version != "")), compareVersions(a.version, b.version))
		})
		out = append(out, newFinding(KindCodingAgent, t.id, t.id).
			attr("name", t.name).
			attr("version", best.version).
			attr("path_kind", best.kind).
			attr("package", best.pkg).
			attr("ecosystem", best.ecosystem))
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
