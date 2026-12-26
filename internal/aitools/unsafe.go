package aitools

import (
	"slices"
	"strconv"
	"strings"
)

// Unsafe AI practices on the device, reported as ai.unsafe_practice:
//
//   - agent_production: an MCP server or an AI agent's configuration (Claude Code, Cursor, Codex, Continue,
//     Copilot / VS Code, Gemini CLI, Aider) points at a system on the production list. Class
//     unsafe.agent_production.
//   - production_credential: a credential for a production system in that configuration (a connection string
//     with a password, or a secret value next to a production host). Class unsafe.production_credential.
//   - approval_off: an agent configured to run without approval prompts. Class unsafe.approval_off.
//
// A finding carries the practice, the client, the configuration file ("~"-relative), the key path or flag, the
// kinds and names of the production entries and their owner, and never a value: hosts, URLs, credentials and
// command lines stay on the device.

// mcpKeys are the subtrees the MCP part handles; they are not read again as agent settings.
var mcpKeys = []string{"mcpServers", "mcp_servers", "context_servers", "servers", "mcp"}

type fileFormat int

const (
	formatJSON fileFormat = iota
	formatTOML
	// formatText is YAML or anything else: read as text.
	formatText
)

// agentFile is one configuration file of an AI agent.
type agentFile struct {
	Client string
	Path   string
	Format fileFormat
	// KeyPrefixes: only keys that start with one of these are AI settings (VS Code settings.json holds
	// unrelated settings too). Empty: every key.
	KeyPrefixes []string
}

var vscodeAIKeys = []string{"github.copilot", "chat.", "continue.", "cline.", "roo-cline.", "claude", "codex", "amazonq."}

// userAgentFiles are the user-level agent configuration files.
func (h host) userAgentFiles() []agentFile {
	if h.home == "" {
		return nil
	}
	cfg := h.configDir()
	f := func(client, path string, format fileFormat) agentFile {
		return agentFile{Client: client, Path: path, Format: format}
	}
	v := []agentFile{
		f("claude-code", h.join(h.home, ".claude/settings.json"), formatJSON),
		f("claude-code", h.join(h.home, ".claude/settings.local.json"), formatJSON),
		f("claude-code", h.join(h.home, ".claude.json"), formatJSON),
		f("codex", h.join(h.home, ".codex/config.toml"), formatTOML),
		f("cursor", h.join(h.home, ".cursor/cli-config.json"), formatJSON),
		f("cursor", h.join(cfg, "Cursor/User/settings.json"), formatJSON),
		f("continue", h.join(h.home, ".continue/config.json"), formatJSON),
		f("continue", h.join(h.home, ".continue/config.yaml"), formatText),
		f("gemini-cli", h.join(h.home, ".gemini/settings.json"), formatJSON),
		f("aider", h.join(h.home, ".aider.conf.yml"), formatText),
	}
	for _, e := range [][2]string{{"vscode", "Code"}, {"vscode-insiders", "Code - Insiders"}} {
		v = append(v, agentFile{Client: e[0], Path: h.join(cfg, e[1], "User/settings.json"), Format: formatJSON, KeyPrefixes: vscodeAIKeys})
	}
	return v
}

// projectAgentFile is the project-level agent configuration file a path found by the project walk is, if it is
// one.
func (h host) projectAgentFile(path string) (agentFile, bool) {
	name, parent := h.base(path), h.base(h.dir(path))
	f := agentFile{Path: path}
	switch {
	case parent == ".claude" && (name == "settings.json" || name == "settings.local.json"):
		f.Client = "claude-code"
	case parent == ".codex" && name == "config.toml":
		f.Client, f.Format = "codex", formatTOML
	case parent == ".continue" && name == "config.json":
		f.Client = "continue"
	case parent == ".continue" && name == "config.yaml":
		f.Client, f.Format = "continue", formatText
	case parent == ".vscode" && name == "settings.json":
		f.Client, f.KeyPrefixes = "vscode", vscodeAIKeys
	case name == ".aider.conf.yml":
		f.Client, f.Format = "aider", formatText
	default:
		return agentFile{}, false
	}
	return f, true
}

// shellFiles are the shell start-up files that hold aliases for agent command lines.
func (h host) shellFiles() []string {
	if h.home == "" {
		return nil
	}
	var v []string
	for _, p := range []string{
		".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".bash_aliases", ".profile", ".config/fish/config.fish",
		"Documents/PowerShell/Microsoft.PowerShell_profile.ps1", "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
	} {
		v = append(v, h.join(h.home, p))
	}
	return v
}

// approvalFlag is a command-line flag that switches approval off. Needs is a word the line must also hold (the
// name of the command), for flags other programs use too.
type approvalFlag struct{ Flag, Client, Needs string }

var approvalFlags = []approvalFlag{
	{"--dangerously-skip-permissions", "claude-code", ""},
	{"--permission-mode bypassPermissions", "claude-code", ""},
	{"--dangerously-bypass-approvals-and-sandbox", "codex", ""},
	{"--full-auto", "codex", "codex"},
	{"--ask-for-approval never", "codex", "codex"},
	{"-a never", "codex", "codex"},
	{"--yolo", "codex", "codex"},
	{"--yolo", "gemini-cli", "gemini"},
	{"--approval-mode yolo", "gemini-cli", "gemini"},
	{"--yes-always", "aider", ""},
	{"AIDER_YES_ALWAYS=true", "aider", ""},
	{"--allow-all-tools", "copilot-cli", ""},
	{"--force", "cursor-agent", "cursor-agent"},
}

func approvalFinding(client, source, setting string) Finding {
	f := newFinding(KindUnsafePractice, "approval_off:"+client+":"+source+":"+setting, client).
		attr("practice", "approval_off").
		attr("client", client).
		attr("source", source).
		attr("setting", setting)
	f.DataClass = classApprovalOff
	return f
}

// scanShellText finds approval-off flags in shell start-up lines (aliases, functions, exports).
func scanShellText(source, text string) []Finding {
	var out []Finding
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, fl := range approvalFlags {
			if !strings.Contains(line, fl.Flag) || (fl.Needs != "" && !strings.Contains(line, fl.Needs)) {
				continue
			}
			f := approvalFinding(fl.Client, source, fl.Flag)
			if !slices.ContainsFunc(out, func(x Finding) bool { return x.ID == f.ID }) {
				out = append(out, f)
			}
		}
	}
	return out
}

// process is one running process: its name and its first arguments. The rest of its command line is never read.
type process struct {
	Name string
	Argv []string
}

// maxArgv is how many arguments of a process are looked at.
const maxArgv = 3

// scanProcesses finds running agents started with an approval-off flag.
func scanProcesses(procs []process) []Finding {
	var out []Finding
	for _, p := range procs {
		argv := p.Argv
		if len(argv) > maxArgv {
			argv = argv[:maxArgv]
		}
		for _, f := range scanShellText("process", p.Name+" "+strings.Join(argv, " ")) {
			if !slices.ContainsFunc(out, func(x Finding) bool { return x.ID == f.ID }) {
				out = append(out, f)
			}
		}
	}
	return out
}

// approvalSettings are the approval-off settings in a parsed agent configuration.
func approvalSettings(file agentFile, root any, source string) []Finding {
	var out []Finding
	push := func(setting string) { out = append(out, approvalFinding(file.Client, source, setting)) }
	switch file.Client {
	case "claude-code":
		if strOf(at(root, "permissions", "defaultMode")) == "bypassPermissions" {
			push("permissions.defaultMode=bypassPermissions")
		}
		if isBool(get(root, "bypassPermissionsModeAccepted"), true) {
			push("bypassPermissionsModeAccepted")
		}
		allBash := slices.ContainsFunc(stringsOf(at(root, "permissions", "allow")), func(r string) bool {
			return slices.Contains([]string{"Bash", "Bash(*)", "Bash(**)", "Bash(:*)"}, strings.TrimSpace(r))
		})
		if allBash {
			push("permissions.allow=Bash(*)")
		}
	case "codex":
		check := func(prefix string, t any) {
			if strOf(get(t, "approval_policy")) == "never" {
				push(prefix + "approval_policy=never")
			}
			if strOf(get(t, "sandbox_mode")) == "danger-full-access" {
				push(prefix + "sandbox_mode=danger-full-access")
			}
		}
		check("", root)
		profiles := obj(get(root, "profiles"))
		for _, name := range sortedKeys(profiles) {
			check("profiles."+name+".", profiles[name])
		}
	case "cursor":
		walkLeaves(root, "", func(path string, v any) {
			k := asciiLower(path)
			if isBool(v, true) && (strings.Contains(k, "yolo") || strings.Contains(k, "autorun") || strings.Contains(k, "auto_run") || strings.HasSuffix(k, "autoapprove")) {
				push(path)
			}
			if s, ok := str(v); ok && strings.HasPrefix(k, "permissions.allow") && (s == "Shell(*)" || s == "Shell(**)" || s == "*") {
				push("permissions.allow=Shell(*)")
			}
		})
	case "gemini-cli":
		if isBool(get(root, "autoAccept"), true) {
			push("autoAccept")
		}
		for _, p := range [][]string{{"approvalMode"}, {"tools", "approvalMode"}, {"general", "approvalMode"}} {
			if strings.EqualFold(strOf(at(root, p...)), "yolo") {
				push(strings.Join(p, ".") + "=yolo")
			}
		}
	case "vscode", "vscode-insiders":
		walkLeaves(root, "", func(path string, v any) {
			k := asciiLower(path)
			// chat.tools.autoApprove and chat.tools.global.autoApprove (Copilot agent mode), and the auto-approve
			// switches of other assistants.
			isAI := slices.ContainsFunc(vscodeAIKeys, func(p string) bool { return strings.HasPrefix(k, asciiLower(p)) })
			if strings.Contains(k, "autoapprove") && isBool(v, true) && isAI {
				push(path)
			}
		})
	}
	return out
}

// located value: where a string of a configuration is (a key path, "args", "env:NAME", "line:N") and the string.
type value struct{ Where, Text string }

// agentValues are the strings of an agent configuration outside the MCP subtrees (and, for VS Code, only under
// AI keys).
func agentValues(file agentFile, root any) []value {
	var out []value
	top := obj(root)
	for _, k := range sortedKeys(top) {
		if slices.Contains(mcpKeys, k) || (file.Client == "claude-code" && k == "projects") {
			continue
		}
		if len(file.KeyPrefixes) > 0 && !slices.ContainsFunc(file.KeyPrefixes, func(p string) bool { return strings.HasPrefix(k, p) }) {
			continue
		}
		walkLeaves(top[k], k, func(path string, leaf any) {
			if s, ok := str(leaf); ok {
				out = append(out, value{path, s})
			}
		})
	}
	return out
}

func parseAgentFile(file agentFile, text string) (any, bool) {
	var root any
	var err error
	switch file.Format {
	case formatJSON:
		root, err = parseJSONC(text)
	case formatTOML:
		root, err = parseTOML(text)
	default:
		return nil, false
	}
	return root, err == nil
}

// textApproval finds Aider's "yes-always: true" in its YAML settings, read as text.
func textApproval(file agentFile, text, source string) []Finding {
	if file.Client != "aider" {
		return nil
	}
	for _, l := range strings.Split(text, "\n") {
		l, _, _ = strings.Cut(l, "#")
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "yes-always")
		if !ok {
			continue
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(rest), ":"); ok && strings.EqualFold(strings.TrimSpace(v), "true") {
			return []Finding{approvalFinding("aider", source, "yes-always=true")}
		}
	}
	return nil
}

// scanAgentFiles finds approval-off settings and production references in agent configuration files. Without a
// production list only the approval checks run.
func (h host) scanAgentFiles(files []agentFile, m *matcher, chk *checker) []Finding {
	var out []Finding
	for _, file := range files {
		if !h.isFile(file.Path) {
			continue
		}
		text, err := h.readText(file.Path)
		if err != nil {
			continue
		}
		source := h.tilde(file.Path)
		root, parsed := parseAgentFile(file, text)
		if parsed {
			out = append(out, approvalSettings(file, root, source)...)
		} else {
			out = append(out, textApproval(file, text, source)...)
		}
		if m.empty() {
			continue
		}
		var values []value
		switch {
		case parsed:
			values = agentValues(file, root)
		case file.Format == formatText:
			for i, l := range strings.Split(text, "\n") {
				values = append(values, value{"line:" + strconv.Itoa(i+1), l})
			}
		}
		attrs := []pair{{"via", "config"}, {"config", source}}
		out = append(out, m.productionFindings("config:"+file.Client+":"+source, file.Client, attrs, m.references(values, chk), nil)...)
	}
	return out
}

// scanUnsafe is the whole unsafe-practice scan.
func (h host) scanUnsafe(m *matcher, servers []server, agentProjectFiles []string, procs []process, chk *checker) []Finding {
	files := h.userAgentFiles()
	for _, p := range agentProjectFiles {
		if f, ok := h.projectAgentFile(p); ok {
			files = append(files, f)
		}
	}
	out := h.scanAgentFiles(files, m, chk)
	if !m.empty() {
		out = append(out, m.scanMCPProduction(servers, chk)...)
	}
	for _, p := range h.shellFiles() {
		if text, err := h.readText(p); err == nil {
			out = append(out, scanShellText(h.tilde(p), text)...)
		}
	}
	out = append(out, scanProcesses(procs)...)
	// One finding per identity (the same file can be listed twice, a project that is also the home directory).
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(f Finding) bool {
		if seen[f.ID] {
			return true
		}
		seen[f.ID] = true
		return false
	})
}
