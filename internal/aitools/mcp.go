package aitools

import (
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/PromptGlass/scanner/internal/redact"
)

// MCP server inventory from the configuration files of the known clients (user level and project level).
//
// Reported per server: client, scope, configuration path ("~"-relative), transport, command, redacted arguments,
// the host of its URL, and the names of its environment variables and headers. The values of environment
// variables and headers are never reported; they are used in memory for the production check and the probe, and
// then dropped.

const redacted = redact.Mark

type mcpFormat int

const (
	// fmtMCPServers: {"mcpServers": {...}} (Claude Desktop, Cursor, Windsurf, Gemini CLI, Cline, LM Studio, GitHub
	// Copilot CLI, Devin CLI, .mcp.json).
	fmtMCPServers mcpFormat = iota
	// fmtServers: {"servers": {...}} (VS Code mcp.json).
	fmtServers
	// fmtVSCodeSettings: VS Code settings.json, {"mcp": {"servers": {...}}}, with comments.
	fmtVSCodeSettings
	// fmtClaudeJSON: ~/.claude.json, "mcpServers" at the top and under "projects"."<path>".
	fmtClaudeJSON
	// fmtZed: Zed settings.json, "context_servers", with comments.
	fmtZed
	// fmtCodexTOML: Codex config.toml, [mcp_servers.<name>].
	fmtCodexTOML
	// fmtOpenCode: opencode.json, "mcp"."servers"."<name>" (OpenCode 2) or "mcp"."<name>" (1), with comments. The
	// command is a list that starts with the program, and environment variables are under "environment".
	fmtOpenCode
)

// mcpSource is one configuration file that may name MCP servers.
type mcpSource struct {
	Client string
	Scope  string // user | project | managed
	Path   string
	Format mcpFormat
}

// userMCPSources are the user-level configuration files of the operating system.
func (h host) userMCPSources() []mcpSource {
	if h.home == "" {
		return nil
	}
	cfg := h.configDir()
	s := func(client, path string, format mcpFormat) mcpSource {
		return mcpSource{Client: client, Scope: "user", Path: path, Format: format}
	}
	v := []mcpSource{
		s("claude-desktop", h.join(cfg, "Claude/claude_desktop_config.json"), fmtMCPServers),
		s("claude-code", h.join(h.home, ".claude.json"), fmtClaudeJSON),
		s("cursor", h.join(h.home, ".cursor/mcp.json"), fmtMCPServers),
		s("windsurf", h.join(h.home, ".codeium/windsurf/mcp_config.json"), fmtMCPServers),
		s("gemini-cli", h.join(h.home, ".gemini/settings.json"), fmtMCPServers),
		s("codex", h.join(h.home, ".codex/config.toml"), fmtCodexTOML),
		s("zed", h.join(h.home, ".config/zed/settings.json"), fmtZed),
		s("lm-studio", h.join(h.home, ".lmstudio/mcp.json"), fmtMCPServers),
		s("amazon-q", h.join(h.home, ".aws/amazonq/mcp.json"), fmtMCPServers),
	}
	for _, e := range [][2]string{{"vscode", "Code"}, {"vscode-insiders", "Code - Insiders"}, {"cursor", "Cursor"}, {"windsurf", "Windsurf"}} {
		user := h.join(cfg, e[1], "User")
		v = append(v,
			s(e[0], h.join(user, "mcp.json"), fmtServers),
			s(e[0], h.join(user, "settings.json"), fmtVSCodeSettings),
			s("cline", h.join(user, "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"), fmtMCPServers),
			s("roo-code", h.join(user, "globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json"), fmtMCPServers),
		)
	}
	if h.goos == "darwin" {
		v = append(v, s("zed", h.join(cfg, "Zed/settings.json"), fmtZed))
	}
	devin := h.devinDir()
	opencode := h.join(h.dotConfig(), "opencode")
	v = append(v,
		s("cline", h.join(h.home, ".cline/data/settings/cline_mcp_settings.json"), fmtMCPServers),
		s("copilot-cli", h.join(h.home, ".copilot/mcp-config.json"), fmtMCPServers),
		s("devin", h.join(devin, "mcp_config.json"), fmtMCPServers),
		s("devin", h.join(devin, "config.json"), fmtMCPServers), // before version 3000.3
		s("opencode", h.join(opencode, "opencode.json"), fmtOpenCode),
		s("opencode", h.join(opencode, "opencode.jsonc"), fmtOpenCode),
	)
	return v
}

// managedMCPSources are the machine-wide files an administrator manages.
func (h host) managedMCPSources() []mcpSource {
	s := func(client, path string, format mcpFormat) mcpSource {
		return mcpSource{Client: client, Scope: "managed", Path: path, Format: format}
	}
	opencode := h.opencodeManagedDir()
	return []mcpSource{
		s("claude-code", h.join(h.claudeManagedDir(), "managed-mcp.json"), fmtMCPServers),
		s("opencode", h.join(opencode, "opencode.json"), fmtOpenCode),
		s("opencode", h.join(opencode, "opencode.jsonc"), fmtOpenCode),
	}
}

// dotConfig is ~/.config (or $XDG_CONFIG_HOME) on every operating system: OpenCode keeps its settings there on
// macOS and Windows too.
func (h host) dotConfig() string {
	if v := h.sys.Env("XDG_CONFIG_HOME"); v != "" && h.goos != "windows" {
		return v
	}
	return h.join(h.home, ".config")
}

// devinDir is where the Devin CLI keeps its settings: ~/.config/devin on macOS too, %APPDATA%\devin on Windows.
func (h host) devinDir() string {
	if h.goos == "windows" {
		return h.join(h.configDir(), "devin")
	}
	return h.join(h.dotConfig(), "devin")
}

// opencodeManagedDir is OpenCode's machine-wide directory.
func (h host) opencodeManagedDir() string {
	switch h.goos {
	case "darwin":
		return "/Library/Application Support/opencode"
	case "windows":
		return `C:\ProgramData\opencode`
	}
	return "/etc/opencode"
}

// projectMCPSource is the project-level configuration file a path found by the project walk is, if it is one.
func (h host) projectMCPSource(path string) (mcpSource, bool) {
	name, parent := h.base(path), h.base(h.dir(path))
	var client string
	format := fmtMCPServers
	switch {
	case name == ".mcp.json":
		client = "claude-code"
	case parent == ".cursor" && name == "mcp.json":
		client = "cursor"
	case parent == ".vscode" && name == "mcp.json":
		client, format = "vscode", fmtServers
	case parent == ".gemini" && name == "settings.json":
		client = "gemini-cli"
	case parent == ".codex" && name == "config.toml":
		client, format = "codex", fmtCodexTOML
	case parent == ".github" && name == "mcp.json":
		client = "copilot-cli"
	case parent == ".devin" && (name == "mcp_config.json" || name == "mcp_config.local.json" || name == "config.json" || name == "config.local.json"):
		client = "devin"
	case name == "opencode.json" || name == "opencode.jsonc":
		client, format = "opencode", fmtOpenCode
	default:
		return mcpSource{}, false
	}
	return mcpSource{Client: client, Scope: "project", Path: path, Format: format}, true
}

// parseMCPRoot parses a configuration file's text: JSON with comments, or Codex TOML.
func parseMCPRoot(src mcpSource, text string) (any, error) {
	if src.Format == fmtCodexTOML {
		return parseTOML(text)
	}
	return parseJSONC(text) // comments are tolerated in files edited by hand
}

// serverGroup is one map of servers in a parsed configuration.
type serverGroup struct {
	Scope string
	// ProjectDir is the project's directory, for project-level servers.
	ProjectDir string
	Servers    map[string]any
}

func (h host) serverGroups(src mcpSource, root any) []serverGroup {
	// A project-level file's project is the directory holding it (.mcp.json) or that directory's parent
	// (.cursor/mcp.json, .opencode/opencode.json).
	own := ""
	if src.Scope == "project" {
		own = h.dir(src.Path)
		if h.base(src.Path) != ".mcp.json" && strings.HasPrefix(h.base(own), ".") {
			own = h.dir(own)
		}
	}
	one := func(servers any) []serverGroup { return []serverGroup{{src.Scope, own, obj(servers)}} }
	switch src.Format {
	case fmtServers:
		return one(get(root, "servers"))
	case fmtVSCodeSettings:
		return one(at(root, "mcp", "servers"))
	case fmtZed:
		return one(get(root, "context_servers"))
	case fmtCodexTOML:
		return one(get(root, "mcp_servers"))
	case fmtOpenCode:
		mcp := get(root, "mcp")
		// OpenCode 1 has the servers right under "mcp"; one of them may be called "servers", and then it has a type.
		if servers := obj(get(mcp, "servers")); servers != nil && strOf(servers["type"]) == "" {
			return one(servers)
		}
		return one(mcp)
	case fmtClaudeJSON:
		groups := []serverGroup{{"user", "", obj(get(root, "mcpServers"))}}
		projects := obj(get(root, "projects"))
		for _, p := range sortedKeys(projects) {
			groups = append(groups, serverGroup{"project:" + h.tilde(p), p, obj(get(projects[p], "mcpServers"))})
		}
		return groups
	}
	return one(get(root, "mcpServers"))
}

type transport int

const (
	transportStdio transport = iota
	transportHTTP            // streamable HTTP
	transportSSE             // HTTP+SSE (MCP 2024-11-05)
)

// label is "stdio" or "http" (both HTTP transports).
func (t transport) label() string {
	if t == transportStdio {
		return "stdio"
	}
	return "http"
}

// serverSpec is one configured MCP server with everything needed to start or reach it. It holds secrets (the
// values of environment variables and headers): it lives in memory for one run, and printing or logging it names
// the server only.
type serverSpec struct {
	Client string
	Scope  string
	// Config is the "~"-relative configuration path, as in the ai.mcp_server record.
	Config     string
	ConfigPath string
	Name       string
	Transport  transport
	Command    string
	Args       []string
	Env        []pair
	URL        string
	Headers    []pair
	// ProjectDir is the working directory of a project-level server.
	ProjectDir string
	Disabled   bool
	// Digest covers the server's configuration entry and project directory: a change triggers a new probe.
	Digest string
}

// id is the identity of the ai.mcp_server record.
func (s serverSpec) id() string { return s.Client + ":" + s.Scope + ":" + s.Config + ":" + s.Name }

func (s serverSpec) key() string { return sha256Hex([]byte(s.id())) }

func (s serverSpec) String() string {
	return "mcp server " + s.Client + ":" + s.Scope + ":" + s.Name + " (" + s.Transport.label() + ")"
}

// Format keeps every verb, %+v and %#v included, from printing the secrets.
func (s serverSpec) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }

func (s serverSpec) LogValue() slog.Value { return slog.StringValue(s.String()) }

// candidate is one value of a server's configuration that may be a secret or name a production system. It is
// never sent.
type candidate struct {
	// Name is the variable or header name; empty for an argument.
	Name  string
	Value string
}

// server is one entry of a configuration file: what is reported, what the probe needs, and the values to check.
type server struct {
	spec       serverSpec
	finding    Finding
	candidates []candidate
}

// parseMCPSource parses one configuration file into its servers.
func (h host) parseMCPSource(src mcpSource, text string, chk *checker) ([]server, error) {
	root, err := parseMCPRoot(src, text)
	if err != nil {
		return nil, err
	}
	var out []server
	for _, g := range h.serverGroups(src, root) {
		for _, name := range sortedKeys(g.Servers) {
			out = append(out, h.parseServer(src, g.Scope, g.ProjectDir, name, g.Servers[name], chk))
		}
	}
	return out, nil
}

func (h host) parseServer(src mcpSource, scope, projectDir, name string, s any, chk *checker) server {
	// Zed (older schema) nests the command: {"command": {"path", "args", "env"}}.
	command, args, env := strOf(get(s, "command")), get(s, "args"), get(s, "env")
	if nested := obj(get(s, "command")); nested != nil {
		command, args, env = strOf(nested["path"]), nested["args"], nested["env"]
	}
	if src.Format == fmtOpenCode {
		env = get(s, "environment")
		if list := arr(get(s, "command")); len(list) > 0 {
			command, args = strOf(list[0]), list[1:]
		}
	}
	_, hasCommand := str(get(s, "command"))
	hasCommand = hasCommand || strOf(at(s, "command", "path")) != ""

	httpURL, hasHTTPURL := str(get(s, "httpUrl"))
	rawURL, hasURL := str(get(s, "url"))
	if !hasURL {
		rawURL, hasURL = str(get(s, "serverUrl"))
	}
	if !hasURL {
		rawURL, hasURL = httpURL, hasHTTPURL
	}
	declared, hasDeclared := str(get(s, "type"))
	if !hasDeclared {
		declared, hasDeclared = str(get(s, "transport"))
	}
	kind := asciiLower(declared)
	tr := transportHTTP
	switch {
	case !hasURL:
		tr = transportStdio
	case strings.Contains(kind, "sse"):
		tr = transportSSE
	case hasHTTPURL || strings.Contains(kind, "http"):
	case src.Client == "gemini-cli":
		tr = transportSSE // Gemini CLI: "url" is the SSE transport, "httpUrl" the streamable one
	case strings.HasSuffix(strings.TrimRight(rawURL, "/"), "/sse"):
		tr = transportSSE
	}
	if kind == "stdio" && hasCommand {
		tr = transportStdio
	}
	shown := declared
	switch {
	case kind == "local": // OpenCode and GitHub Copilot CLI
		shown = "stdio"
	case kind == "remote":
		shown = "http"
	case !hasDeclared:
		shown = "stdio"
		if hasURL {
			shown = "http"
		}
	}

	argv := stringsOf(args)
	envPairs := pairsOf(env)
	headers := append(pairsOf(get(s, "headers")), pairsOf(get(s, "http_headers"))...)
	var cands []candidate
	for _, p := range envPairs {
		cands = append(cands, candidate{p.Name, p.Value})
	}
	for _, p := range headers {
		cands = append(cands, candidate{p.Name, p.Value})
	}
	for _, a := range argv {
		cands = append(cands, candidate{"", a})
	}
	// The names are reported for every member, also one whose value is not a string.
	envKeys := sortedKeys(obj(env))
	headerKeys := append(sortedKeys(obj(get(s, "headers"))), sortedKeys(obj(get(s, "http_headers")))...)
	disabled := isBool(get(s, "disabled"), true) || isBool(get(s, "enabled"), false)

	config := h.tilde(src.Path)
	var digestDir any
	if projectDir != "" {
		digestDir = projectDir
	}
	spec := serverSpec{
		Client: src.Client, Scope: scope, Config: config, ConfigPath: src.Path, Name: name, Transport: tr,
		Command: command, Args: argv, Env: envPairs, URL: rawURL, Headers: headers,
		ProjectDir: projectDir, Disabled: disabled,
		Digest: sha256Hex([]byte(canonical([]any{s, digestDir}))),
	}

	shownCommand, shownArgs := h.shownCommand(command, argv, chk)
	f := newFinding(KindMCPServer, spec.id(), "mcp-server").
		attr("client", src.Client).
		attr("scope", scope).
		attr("config", config).
		attr("server", name).
		attr("transport", shown).
		attr("command", shownCommand).
		attr("args", shownArgs).
		attr("url_host", urlHost(rawURL)).
		attr("env_keys", strings.Join(envKeys, ",")).
		attr("header_keys", strings.Join(headerKeys, ","))
	if disabled {
		f = f.attr("disabled", "true")
	}
	return server{spec: spec, finding: f, candidates: cands}
}

// shownCommand is a server's command and arguments as they are reported.
func (h host) shownCommand(command string, argv []string, chk *checker) (shown, args string) {
	if red := h.redactArgs(argv, chk); len(red) > 0 {
		list := make([]any, len(red))
		for i, a := range red {
			list[i] = a
		}
		args = canonical(list)
	}
	if command != "" {
		shown = h.redactArg(h.tilde(command), false, chk)
	}
	return shown, args
}

var sensitiveWords = []string{"key", "token", "secret", "password", "passwd", "pwd", "auth", "credential", "bearer", "cookie"}

func sensitiveName(name string) bool {
	n := asciiLower(name)
	for _, w := range sensitiveWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// maxArgs is how many arguments of a server are reported.
const maxArgs = 24

// redactArgs redacts arguments: the value after a sensitive flag, name=value with a sensitive name, URLs (query
// and user), anything the detector or the patterns of internal/redact call a secret, and long tokens of high entropy.
func (h host) redactArgs(args []string, chk *checker) []string {
	var out []string
	redactNext := false
	for i, a := range args {
		if i >= maxArgs {
			break
		}
		if redactNext {
			out = append(out, redacted)
			redactNext = false
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && (sensitiveName(a) || a == "-H" || a == "--header") {
			out = append(out, a)
			redactNext = true
			continue
		}
		out = append(out, h.redactArg(a, true, chk))
	}
	return out
}

func (h host) redactArg(a string, checkAssignment bool, chk *checker) string {
	if k, _, ok := strings.Cut(a, "="); ok && checkAssignment && sensitiveName(k) {
		return k + "=" + redacted
	}
	if strings.Contains(a, "://") {
		return urlRedacted(a)
	}
	if redact.Has(a) || chk.secret(a) {
		return redacted
	}
	looksPath := strings.ContainsAny(a, `/\`) || strings.HasPrefix(a, "@")
	if !looksPath && len(a) >= 24 && entropy(a) >= 4.0 {
		return redacted
	}
	t := h.tilde(a)
	if len(t) > 200 {
		t = t[:200]
		for !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
		t += "…"
	}
	return t
}

var defaultPorts = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}

// urlHost is "host[:port]" of a URL: user, path, query and fragment, which can carry tokens, are dropped.
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	host := asciiLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && p != defaultPorts[asciiLower(u.Scheme)] {
		return host + ":" + p
	}
	return host
}

func urlRedacted(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return redacted
	}
	out := asciiLower(u.Scheme) + "://" + urlHost(raw)
	if len(u.Path) > 1 || u.RawQuery != "" || u.ForceQuery {
		out += "/…"
	}
	return out
}

// failure is one source that could not be read, in the summary record.
type failure struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// scanMCP reads every user-level source and the project-level files the project walk found.
func (h host) scanMCP(projectFiles []string, chk *checker) (servers []server, failed []failure) {
	sources := append(h.userMCPSources(), h.managedMCPSources()...)
	for _, p := range projectFiles {
		if src, ok := h.projectMCPSource(p); ok {
			sources = append(sources, src)
		}
	}
	seen := map[string]bool{}
	for _, src := range sources {
		if !h.isFile(src.Path) {
			continue
		}
		text, err := h.readText(src.Path)
		var found []server
		if err == nil {
			found, err = h.parseMCPSource(src, text, chk)
		}
		if err != nil {
			failed = append(failed, failure{"mcp:" + src.Client, reason(err)})
			continue
		}
		for _, s := range found {
			if key := s.spec.key(); !seen[key] {
				seen[key] = true
				servers = append(servers, s)
			}
		}
	}
	return servers, failed
}
