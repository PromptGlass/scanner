package aitools

import "slices"

// The project walk looks through the folders the user keeps projects in for the project-level files of AI
// tools: MCP configurations, agent settings, .claude and .cursor folders and .cursorrules files. Links are never
// followed.

const (
	// defaultScanDepth is how deep below a scan folder a project file is looked for.
	defaultScanDepth = 4
	// maxWalkEntries bounds one run of the walk.
	maxWalkEntries = 500_000
)

// defaultScanDirs are the folders walked when the configuration names none.
var defaultScanDirs = []string{"~/code", "~/src", "~/projects", "~/Projects", "~/dev", "~/Developer", "~/work", "~/repos"}

var walkSkipDirs = []string{"node_modules", ".git", "target", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".next"}

// projectFiles is what the walk found.
type projectFiles struct {
	mcp    []string
	agent  []string
	skills projectDirs
	// folders are the folders of the other coding tools (layouts.go).
	folders []string
}

func (h host) walkProjects(dirs []string, maxDepth int) projectFiles {
	var pf projectFiles
	left := maxWalkEntries
	seen := map[string]bool{}
	for _, root := range dirs {
		if !seen[root] && h.isDir(root) {
			seen[root] = true
			h.walkProject(&pf, root, maxDepth+1, &left)
		}
	}
	return pf
}

func (h host) walkProject(pf *projectFiles, dir string, depth int, left *int) {
	entries, err := h.sys.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if *left <= 0 {
			return
		}
		*left--
		path := h.join(dir, e.Name)
		switch {
		case e.Dir:
			switch e.Name {
			case ".claude":
				pf.skills.claude = append(pf.skills.claude, path)
			case ".cursor":
				pf.skills.cursor = append(pf.skills.cursor, path)
			default:
				if slices.Contains(projectFolders, e.Name) {
					pf.folders = append(pf.folders, path)
				}
			}
			if depth > 1 && !slices.Contains(walkSkipDirs, e.Name) {
				h.walkProject(pf, path, depth-1, left)
			}
		case !e.Regular:
		case e.Name == ".cursorrules":
			pf.skills.cursorrules = append(pf.skills.cursorrules, path)
		default:
			// One file can be both (.codex/config.toml).
			if _, ok := h.projectMCPSource(path); ok {
				pf.mcp = append(pf.mcp, path)
			}
			if _, ok := h.projectAgentFile(path); ok {
				pf.agent = append(pf.agent, path)
			}
		}
	}
}
