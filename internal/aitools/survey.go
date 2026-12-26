package aitools

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/PromptGlass/scanner/internal/pkginstall"
)

// survey is what one pass over the device reads. Nothing is started but the programs of the table, and nothing is
// written.
type survey struct {
	servers []server
	// failed are the configuration files that could not be read.
	failed []failure
	unsafe []Finding
	agents []Finding
	skills []Finding
	// listed: the running processes could be read.
	listed bool
}

func (h host) survey(ctx context.Context, dirs []string, depth int, skills bool, m *matcher, chk *checker) (survey, error) {
	var s survey
	projects := h.walkProjects(dirs, depth)
	s.servers, s.failed = h.scanMCP(projects.mcp, chk)
	if err := ctx.Err(); err != nil {
		return s, err
	}
	var procs []process
	procs, s.listed = h.processes(ctx)
	s.unsafe = h.scanUnsafe(m, s.servers, projects.agent, procs, chk)
	s.agents = h.scanAgents()
	if skills {
		ids := make([]string, len(s.agents))
		for i, a := range s.agents {
			ids[i] = a.ID
		}
		s.skills = append(h.scanSkills(projects.skills, chk), h.scanLayouts(projects.folders, ids, chk)...)
	}
	return s, ctx.Err()
}

// Inventory is a survey for a program run by hand (internal/scanner): no detector, no list of production systems,
// nothing kept between runs.
type Inventory struct {
	Agents  []Finding
	Servers []ConfiguredServer
	// Skills are the skills, plugins, commands, subagents, hooks and rules; Findings what the checks say of them
	// and of the coding tools' settings.
	Skills   []Finding
	Findings []Finding
	// Unread are the coding tools with a configuration file that could not be read, and why.
	Unread []Unread
}

// Unread is one source that was not read.
type Unread struct{ Source, Reason string }

// ConfiguredServer is one MCP server and the package it is started from, if it is one.
type ConfiguredServer struct {
	Finding
	Disabled bool
	Package  *pkginstall.Package
	// Private: the package may come from a registry that is not the public one, so its name is not to be sent
	// anywhere.
	Private bool
}

// Look reads the coding tools of the person who runs it: the usual project folders, and dirs besides.
func Look(ctx context.Context, sys System, goos string, dirs []string) (Inventory, error) {
	h := newHost(sys, goos)
	var walk []string
	for _, d := range slices.Concat(defaultScanDirs, dirs) {
		walk = append(walk, h.expandHome(d))
	}
	s, err := h.survey(ctx, walk, defaultScanDepth, true, newMatcher(ProductionList{}), &checker{})
	if err != nil {
		return Inventory{}, err
	}
	inv := Inventory{Agents: s.agents, Findings: s.unsafe}
	for _, f := range s.skills {
		if f.Kind == KindSkill {
			inv.Skills = append(inv.Skills, f)
		} else {
			inv.Findings = append(inv.Findings, f)
		}
	}
	for _, f := range s.failed {
		inv.Unread = append(inv.Unread, Unread(f))
	}
	reg := h.registries()
	for _, x := range s.servers {
		c := ConfiguredServer{Finding: x.finding, Disabled: x.spec.Disabled}
		if x.spec.Transport == transportStdio {
			if p, ok := launchedPackage(x.spec.Command, x.spec.Args); ok {
				c.Package, c.Private = &p, reg.private(p, x.spec) || h.projectRegistries(x.spec.ProjectDir).private(p, serverSpec{})
			}
		}
		inv.Servers = append(inv.Servers, c)
	}
	return inv, nil
}

// launchedPackage is the package a server's command downloads and runs ("npx -y mcp-remote@0.1.15 …").
func launchedPackage(command string, args []string) (pkginstall.Package, bool) {
	words := append([]string{command}, args...)
	// Windows starts them through its shell: cmd /c npx …
	if base := asciiLower(command[strings.LastIndexAny(command, `/\`)+1:]); (base == "cmd" || base == "cmd.exe") && len(args) > 1 && asciiLower(args[0]) == "/c" {
		words = args[1:]
	}
	for i, w := range words {
		words[i] = "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	r := pkginstall.Find(strings.Join(words, " "), pkginstall.Options{})
	if len(r.Packages) == 0 {
		return pkginstall.Package{}, false
	}
	return r.Packages[0], true
}

// ---- registries ----

// registries is where npm and Python packages come from as far as the settings say, by "npm", "PyPI" or an npm
// scope ("@acme"): true for a registry that is not the public one.
type registries map[string]bool

const (
	ecoNPM  = "npm"
	ecoPyPI = "PyPI"
)

// publicRegistry reports whether an address is one of the public registries. Anything not understood is not.
func publicRegistry(raw string) bool {
	u, err := url.Parse(strings.Trim(strings.TrimSpace(raw), `"'`))
	if err != nil || u.User != nil {
		return false
	}
	switch asciiLower(u.Hostname()) {
	case "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org":
		return true
	}
	return false
}

// add notes one setting: the name of a variable or of a line of .npmrc, pip.conf or uv.toml. A public address says
// nothing about another setting, so it never clears one.
func (r registries) add(name, value string) {
	if value = strings.TrimSpace(value); value == "" || publicRegistry(value) {
		return
	}
	name = asciiLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, "npm_config_")
	switch {
	case name == "registry":
		r[ecoNPM] = true
	case strings.HasPrefix(name, "@") && strings.HasSuffix(name, ":registry"):
		r[strings.TrimSuffix(name, ":registry")] = true
	default:
		for _, p := range []string{"pip_", "uv_", "global.", "install."} {
			name = strings.TrimPrefix(name, p)
		}
		switch strings.ReplaceAll(name, "_", "-") {
		case "index-url", "extra-index-url", "default-index", "index", "find-links":
			r[ecoPyPI] = true
		}
	}
}

func (r registries) addFile(text string) {
	section := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[] ")
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if name = strings.TrimSpace(name); name == "url" && section == "index" {
			name = "index" // uv.toml: [[index]] url = "…"
		}
		r.add(name, value)
	}
}

// registries reads the person's and the machine's settings of npm, pip and uv.
func (h host) registries() registries {
	r := registries{}
	for _, name := range []string{"npm_config_registry", "NPM_CONFIG_REGISTRY", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL",
		"UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"} {
		r.add(name, h.sys.Env(name))
	}
	files := []string{h.join(h.home, ".npmrc"), h.join(h.home, ".pip/pip.conf"), h.join(h.home, ".config/pip/pip.conf"), h.join(h.home, ".config/uv/uv.toml")}
	switch h.goos {
	case "windows":
		files = append(files, h.join(h.configDir(), "npm/etc/npmrc"), h.join(h.configDir(), "pip/pip.ini"), h.join(h.configDir(), "uv/uv.toml"),
			`C:\ProgramData\pip\pip.ini`)
	case "darwin":
		files = append(files, h.join(h.home, "Library/Application Support/pip/pip.conf"), "/Library/Application Support/pip/pip.conf",
			"/opt/homebrew/etc/npmrc", "/usr/local/etc/npmrc", "/etc/pip.conf", "/etc/uv/uv.toml")
	default:
		files = append(files, "/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc", "/etc/pip.conf", "/etc/uv/uv.toml")
	}
	return h.readRegistries(r, files)
}

// projectRegistries are those of a project's own files.
func (h host) projectRegistries(dir string) registries {
	if dir == "" {
		return registries{}
	}
	return h.readRegistries(registries{}, []string{h.join(dir, ".npmrc"), h.join(dir, "uv.toml")})
}

func (h host) readRegistries(r registries, files []string) registries {
	for _, f := range files {
		if !h.isFile(f) {
			continue
		}
		text, err := h.readText(f)
		if err != nil {
			// What cannot be read may name a private registry.
			r[ecoNPM], r[ecoPyPI] = true, true
			continue
		}
		r.addFile(text)
	}
	return r
}

// private reports whether a package may come from another registry than the public one, by these settings or by the
// server's own arguments and variables.
func (r registries) private(p pkginstall.Package, s serverSpec) bool {
	own := registries{}
	for _, e := range s.Env {
		own.add(e.Name, e.Value)
	}
	for i, a := range s.Args {
		flag, value, joined := strings.Cut(a, "=")
		if !joined && i+1 < len(s.Args) {
			value = s.Args[i+1]
		}
		switch flag {
		case "--registry":
			own.add("registry", value)
		case "-i", "--index", "--index-url", "--extra-index-url", "--default-index", "-f", "--find-links":
			own.add("index", value)
		case "--userconfig", "--config-file":
			own[ecoNPM], own[ecoPyPI] = true, true // a settings file of its own
		}
	}
	scope, _, _ := strings.Cut(asciiLower(p.Name), "/")
	return r[p.Ecosystem] || own[p.Ecosystem] || strings.HasPrefix(scope, "@") && (r[scope] || own[scope])
}

// CompareVersions orders two versions by their numbers; a pre-release comes before its release.
func CompareVersions(a, b string) int { return compareVersions(a, b) }

// ToolName is the name of a coding tool by its id, or the id.
func ToolName(id string) string {
	for _, t := range (host{}).codingTools() {
		if t.id == id {
			return t.name
		}
	}
	return id
}
