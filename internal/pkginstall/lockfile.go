package pkginstall

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	// maxPackages is the most packages reported for one command.
	maxPackages = 1500
	// maxLocks is the most lock files one command makes the hook look for.
	maxLocks = 8
	// maxLockFile is the largest lock file read, and maxLockBytes the most read for one command.
	maxLockFile  = 16 << 20
	maxLockBytes = 32 << 20
	// maxParents is how many parent directories are searched for a lock file.
	maxParents = 12
	// maxIncludes is the most requirements files one of them may lead to ("-r other.txt").
	maxIncludes = 10
	// readBudget is the time after which no further file is read.
	readBudget = 400 * time.Millisecond
)

// Files is how lock files are read. Nothing else of the project is looked at.
type Files interface {
	// ReadFile returns a regular file of at most max bytes.
	ReadFile(path string, max int64) ([]byte, error)
	// IsFile reports whether path leads to a regular file.
	IsFile(path string) bool
}

// Options say where a command runs.
type Options struct {
	// Dir is the absolute directory the command starts in; empty when it is not known: no lock file is read then.
	Dir string
	// PowerShell: the command is PowerShell's, not a POSIX shell's.
	PowerShell bool
	Files      Files
	// Now is the clock of the time budget; nil means no budget.
	Now func() time.Time
}

// Result is the packages of a command.
type Result struct {
	Packages []Package
	// Truncated: there were more, or a lock file was too large or could not be read in time.
	Truncated bool
}

// Find returns the packages a command line would install.
func Find(command string, o Options) Result {
	d := posix
	if o.PowerShell {
		d = powershell
	}
	if len(command) > maxCommand {
		command = command[:maxCommand]
	}
	f := parse(command, d)
	r := &reader{o: o, dir: strings.ReplaceAll(o.Dir, `\`, "/"), left: maxLockBytes}
	if o.Now != nil {
		r.until = o.Now().Add(readBudget)
	}
	out := f.packages
	for _, l := range f.local {
		if !r.localBin(l) {
			out = append(out, l.pkg)
		}
	}
	for _, l := range f.locks {
		out = append(out, r.lock(l)...)
	}
	// The same package named twice is one; the order (command first, then lock files) is kept.
	seen := make(map[Package]bool, len(out))
	kept := out[:0:0]
	for _, p := range out {
		if !seen[p] {
			seen[p] = true
			kept = append(kept, p)
		}
	}
	if len(kept) > maxPackages {
		kept, r.truncated = kept[:maxPackages], true
	}
	return Result{Packages: kept, Truncated: r.truncated}
}

type reader struct {
	o         Options
	dir       string
	left      int64
	until     time.Time
	truncated bool
}

// abs is a directory of the command as an absolute path; ok is false when it cannot be known.
func (r *reader) abs(dir string) (string, bool) {
	if absolute(dir) {
		return path.Clean(dir), true
	}
	if r.o.Files == nil || !absolute(r.dir) {
		return "", false
	}
	return path.Join(r.dir, dir), true
}

// parents are a directory and the directories above it.
func parents(dir string) []string {
	out := []string{dir}
	for len(out) <= maxParents {
		up := path.Dir(dir)
		if up == dir || up == "." || strings.HasSuffix(up, ":") {
			break
		}
		out = append(out, up)
		dir = up
	}
	return out
}

func (r *reader) localBin(l localRun) bool {
	dir, ok := r.abs(l.dir)
	if !ok || r.o.Files == nil {
		return false
	}
	name := l.pkg.Name[strings.LastIndexByte(l.pkg.Name, '/')+1:]
	for _, d := range parents(dir) {
		if r.o.Files.IsFile(path.Join(d, "node_modules/.bin", name)) || r.o.Files.IsFile(path.Join(d, "node_modules/.bin", name+".cmd")) {
			return true
		}
	}
	return false
}

func (r *reader) read(file string) ([]byte, bool) {
	if !r.until.IsZero() && r.o.Now().After(r.until) || r.left <= 0 {
		r.truncated = true
		return nil, false
	}
	data, err := r.o.Files.ReadFile(file, min(maxLockFile, r.left))
	if err != nil {
		r.truncated = true
		return nil, false
	}
	r.left -= int64(len(data))
	return data, true
}

func (r *reader) lock(l lockRead) []Package {
	dir, ok := r.abs(l.dir)
	if !ok || r.o.Files == nil {
		return nil
	}
	dirs := []string{dir}
	if l.up {
		dirs = parents(dir)
	}
	for _, d := range dirs {
		for _, name := range l.names {
			file := path.Join(d, name)
			if !r.o.Files.IsFile(file) {
				continue
			}
			if known(name) == nil {
				return r.requirements(file, l.manager, map[string]bool{})
			}
			data, ok := r.read(file)
			if !ok {
				return nil
			}
			return finish(known(name)(string(data)), l.manager)
		}
	}
	return nil
}

// known is the parser of a lock file by its name, nil for a requirements file.
func known(name string) func(string) []Package {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json":
		return packageLock
	case "yarn.lock":
		return yarnLock
	case "pnpm-lock.yaml":
		return pnpmLock
	case "bun.lock":
		return bunLock
	case "uv.lock", "poetry.lock":
		return tomlLock
	}
	return nil
}

// finish puts the packages of a lock file in order and names their manager.
func finish(list []Package, manager string) []Package {
	for i := range list {
		list[i].Manager, list[i].From = manager, FromLockfile
	}
	slices.SortFunc(list, func(a, b Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
	return slices.Compact(list)
}

func npmPackage(name, version string) (Package, bool) {
	n, _, ok := npmSpec(name)
	v := npmVersion(version)
	return Package{Ecosystem: NPM, Name: n, Version: v}, ok && n == name && v != ""
}

// fromRegistry reports whether a "resolved" address is a registry's tarball (or is missing), not a repository or a
// file.
func fromRegistry(resolved string) bool {
	return !strings.HasPrefix(resolved, "git") && !strings.HasPrefix(resolved, "file:") && !strings.HasPrefix(resolved, "link:") &&
		!strings.HasPrefix(resolved, "ssh:") && !strings.Contains(resolved, "codeload.github.com")
}

type npmDependency struct {
	Version      string                   `json:"version"`
	Resolved     string                   `json:"resolved"`
	Dependencies map[string]npmDependency `json:"dependencies"`
}

// packageLock reads package-lock.json, versions 1 to 3.
func packageLock(text string) []Package {
	var v struct {
		Packages map[string]struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Resolved string `json:"resolved"`
			Link     bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmDependency `json:"dependencies"`
	}
	if json.Unmarshal([]byte(text), &v) != nil {
		return nil
	}
	var out []Package
	for key, e := range v.Packages {
		i := strings.LastIndex(key, "node_modules/")
		if i < 0 || e.Link || !fromRegistry(e.Resolved) {
			continue // the project itself, or a workspace of it
		}
		name := key[i+len("node_modules/"):]
		if e.Name != "" {
			name = e.Name // an alias
		}
		if p, ok := npmPackage(name, e.Version); ok {
			out = append(out, p)
		}
	}
	if len(v.Packages) > 0 {
		return out
	}
	var walk func(map[string]npmDependency, int)
	walk = func(m map[string]npmDependency, depth int) {
		if depth > 100 {
			return
		}
		for name, e := range m {
			version := e.Version
			if real, ok := strings.CutPrefix(version, "npm:"); ok {
				if n, v, ok := npmSpec(real); ok {
					name, version = n, v
				}
			}
			if p, ok := npmPackage(name, version); ok && fromRegistry(e.Resolved) {
				out = append(out, p)
			}
			walk(e.Dependencies, depth+1)
		}
	}
	walk(v.Dependencies, 0)
	return out
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// yarnLock reads yarn.lock of Yarn 1 and of later versions.
func yarnLock(text string) []Package {
	var out []Package
	name, version, skip := "", "", false
	flush := func() {
		if p, ok := npmPackage(name, version); ok && !skip {
			out = append(out, p)
		}
		name, version, skip = "", "", false
	}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != ' ' {
			flush()
			// "a@^1, a@^2": every descriptor of an entry is the same package.
			first, _, _ := strings.Cut(strings.TrimSuffix(line, ":"), ",")
			first = strings.Trim(first, `"`)
			n, _, ok := npmSpec(first)
			name, skip = n, !ok || first == "__metadata"
			continue
		}
		if len(line) < 3 || line[2] == ' ' {
			continue // the dependencies of an entry
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		switch strings.TrimSuffix(key, ":") {
		case "version":
			version = unquote(value)
		case "resolved":
			skip = skip || !fromRegistry(unquote(value))
		case "resolution":
			// "real@npm:1.2.3"; anything but npm: is a workspace, a patch, a repository.
			r := unquote(value)
			i := strings.LastIndex(r, "@npm:")
			if i <= 0 {
				skip = true
				continue
			}
			name = r[:i]
		}
	}
	flush()
	return out
}

// pnpmLock reads the keys of "packages:" in pnpm-lock.yaml: "/a/1.0.0", "/a@1.0.0(peer)", "'@s/a@1.0.0'".
func pnpmLock(text string) []Package {
	var out []Package
	in := false
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			in = line == "packages:"
			continue
		}
		if !in || !strings.HasPrefix(line, "  ") || len(line) < 4 || line[2] == ' ' {
			continue
		}
		key, _, ok := strings.Cut(line[2:], ": ")
		if !ok {
			key = strings.TrimSuffix(line[2:], ":")
		}
		key = strings.TrimPrefix(unquote(key), "/")
		key, _, _ = strings.Cut(key, "(")
		at := strings.LastIndexByte(key, '@')
		if at <= 0 {
			at = strings.LastIndexByte(key, '/') // the older form
			if at > 0 {
				v, _, _ := strings.Cut(key[at+1:], "_") // "1.0.0_peer@2.0.0"
				key = key[:at+1] + v
			}
		} else if i := strings.IndexByte(key, '_'); i > 0 && strings.LastIndexByte(key[:i], '/') > 0 && at > i {
			key = key[:i]
			at = strings.LastIndexByte(key, '/')
		}
		if at <= 0 {
			continue
		}
		if p, ok := npmPackage(key[:at], key[at+1:]); ok {
			out = append(out, p)
		}
	}
	return out
}

// bunLock reads bun.lock: one line per package in "packages", as "key": ["name@version", …].
func bunLock(text string) []Package {
	var out []Package
	in := false
	for line := range strings.Lines(text) {
		t := strings.TrimSpace(line)
		if !in {
			in = strings.HasPrefix(t, `"packages"`)
			continue
		}
		_, rest, ok := strings.Cut(t, `": ["`)
		if !ok {
			continue
		}
		spec, _, ok := strings.Cut(rest, `"`)
		at := strings.LastIndexByte(spec, '@')
		if !ok || at <= 0 {
			continue
		}
		if p, ok := npmPackage(spec[:at], spec[at+1:]); ok {
			out = append(out, p)
		}
	}
	return out
}

// tomlLock reads the [[package]] tables of uv.lock and poetry.lock.
func tomlLock(text string) []Package {
	var out []Package
	name, version, in, skip := "", "", false, false
	flush := func() {
		if in && !skip && version != "" && len(version) <= maxVersion && len(name) <= maxName && specs().pyName.MatchString(name) {
			if v := specs().pyExact.FindStringSubmatch("==" + version); v != nil {
				out = append(out, Package{Ecosystem: PyPI, Name: PyName(name), Version: v[1]})
			}
		}
		name, version, skip = "", "", false
	}
	sub := ""
	for line := range strings.Lines(text) {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && !strings.HasPrefix(line, " ") {
			if t == "[[package]]" {
				flush()
				in, sub = true, ""
				continue
			}
			if sub = strings.Trim(t, "[]"); !strings.HasPrefix(sub, "package.") {
				flush()
				in = false
			}
			continue
		}
		key, value, ok := strings.Cut(t, " = ")
		if !in || !ok || strings.HasPrefix(line, " ") {
			continue
		}
		switch {
		case sub == "" && key == "name":
			name = unquote(value)
		case sub == "" && key == "version":
			version = unquote(value)
		case sub == "" && key == "source":
			// uv: { registry = "…" }, or virtual, editable, directory, path, git, url.
			skip = !strings.Contains(value, "registry")
		case sub == "package.source" && key == "type":
			// poetry: "legacy" is another index; git, url, file and directory are not.
			skip = unquote(value) != "legacy"
		}
	}
	flush()
	return out
}

// requirements reads a requirements file and the files it includes.
func (r *reader) requirements(file, manager string, seen map[string]bool) []Package {
	if seen[file] {
		return nil
	}
	if len(seen) >= maxIncludes {
		r.truncated = true
		return nil
	}
	seen[file] = true
	if !r.o.Files.IsFile(file) {
		return nil
	}
	data, ok := r.read(file)
	if !ok {
		return nil
	}
	list, includes := requirementsText(string(data))
	out := finish(list, manager)
	for _, inc := range includes {
		inc = strings.ReplaceAll(inc, `\`, "/")
		if !absolute(inc) {
			inc = path.Join(path.Dir(file), inc)
		}
		out = append(out, r.requirements(inc, manager, seen)...)
	}
	return out
}

// requirementsText reads the lines of a requirements file: its packages and the files it includes with -r.
func requirementsText(text string) (list []Package, includes []string) {
	text = strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(text)
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '-' {
			for _, f := range []string{"--requirement", "-r"} {
				if rest, ok := strings.CutPrefix(line, f); ok {
					if rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), "=")); rest != "" && !strings.Contains(rest, "://") {
						includes = append(includes, unquote(rest))
					}
					break
				}
			}
			continue // -c, -e, --index-url, …
		}
		line, _, _ = strings.Cut(line, " --") // --hash=…
		if n, v, ok := pySpec(line, false); ok {
			list = append(list, Package{Ecosystem: PyPI, Name: n, Version: v})
		}
	}
	return list, includes
}
