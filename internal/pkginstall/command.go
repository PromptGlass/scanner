// Package pkginstall finds the packages a shell command would install: named in the command (npm install x@1, pip
// install x==1, npx x, uvx x) or, for an install that names none, listed in the project's lock file. It runs
// nothing and asks no registry: it reads the command's text and, for a lock file, one file of the project.
//
// What it cannot see: a name that only exists when the shell runs the command (a variable, a command
// substitution), an install inside a script or a Makefile the command starts, and the packages the named ones pull
// in themselves.
package pkginstall

import (
	"path"
	"strings"
)

// Package is one package an install names.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Version is exact, or empty when none or a range was given.
	Version string `json:"version"`
	// Manager is npm, npx, pnpm, yarn, bun, bunx, pip, pipx, uv, uvx or poetry.
	Manager string `json:"manager"`
	// From is command or lockfile.
	From string `json:"from"`
}

const (
	FromCommand  = "command"
	FromLockfile = "lockfile"
)

// lockRead is a lock or requirements file an install reads.
type lockRead struct {
	manager string
	// dir is the directory the command runs in, relative to where the command line starts ("" = there). unknown
	// directories never get here.
	dir string
	// names are the files to look for, the first that exists is read; up says to look in the parent directories
	// too, as the tool does.
	names []string
	up    bool
}

// localRun is a program npx or bunx takes from the project when it is installed there: then nothing is downloaded.
type localRun struct {
	dir string
	pkg Package
}

type found struct {
	packages []Package
	locks    []lockRead
	local    []localRun
}

// parse reads a whole command line.
func parse(text string, d dialect) found {
	p := &parser{}
	p.line(text, d, "", true, 0)
	return p.out
}

type parser struct {
	out    found
	simple int
}

// line reads a command line that starts in dir (known says whether the directory is known). It returns nothing:
// a nested shell's "cd" ends with it.
func (p *parser) line(text string, d dialect, dir string, known bool, depth int) {
	if depth > maxNesting {
		return
	}
	cmds, nested := split(text, d)
	for _, words := range cmds {
		if p.simple++; p.simple > maxSimple {
			return
		}
		dir, known = p.command(words, d, dir, known, depth)
	}
	for _, n := range nested {
		p.line(n, d, dir, known, depth+1)
	}
}

var keywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "!": true, "time": true,
	"foreach-object": true,
}

func assignment(w word) bool {
	name, _, ok := strings.Cut(w.text, "=")
	if !ok || name == "" || w.quoted && w.quotedAt <= len(name) || name[0] >= '0' && name[0] <= '9' {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !nameByte(name[i]) {
			return false
		}
	}
	return true
}

// program is the name of a program without its folder and its Windows extension, in lower case.
func program(w word) string {
	if w.dynamic && w.text == "" {
		return ""
	}
	name := w.text[strings.LastIndexAny(w.text, `/\`)+1:]
	name = strings.ToLower(name)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

// flags drops the leading flags of a wrapper program; valued are those that take the next word.
func flags(w []word, valued string) []word {
	for len(w) > 0 && len(w[0].text) > 1 && w[0].text[0] == '-' {
		f := w[0].text
		w = w[1:]
		if f == "--" {
			return w
		}
		if len(w) > 0 && has(valued, f) {
			w = w[1:]
		}
	}
	return w
}

// has reports whether a space-separated list has the flag.
func has(list, flag string) bool {
	for f := range strings.FieldsSeq(list) {
		if f == flag {
			return true
		}
	}
	return false
}

// command reads one simple command and returns the directory the next one starts in.
func (p *parser) command(w []word, d dialect, dir string, known bool, depth int) (string, bool) {
	for range 32 { // wrappers in wrappers
		for len(w) > 0 && (assignment(w[0]) || !w[0].quoted && keywords[strings.ToLower(w[0].text)]) {
			w = w[1:]
		}
		if len(w) == 0 {
			return dir, known
		}
		name, rest := program(w[0]), w[1:]
		switch name {
		case "sudo":
			w = flags(rest, "-u -g -h -p -C -D -R -T -U -r -t --user --group --host --prompt --chdir --chroot --other-user --role --type --close-from --command-timeout")
		case "doas":
			w = flags(rest, "-u -C")
		case "env":
			w = rest
			for len(w) > 0 && (strings.HasPrefix(w[0].text, "-") || assignment(w[0])) {
				f := w[0].text
				w = w[1:]
				switch {
				case (f == "-S" || f == "--split-string") && len(w) > 0:
					p.line(w[0].text, d, dir, known, depth+1)
					return dir, known
				case (f == "-C" || f == "--chdir") && len(w) > 0:
					dir, known = join(dir, w[0], known)
					w = w[1:]
				case has("-u --unset", f) && len(w) > 0:
					w = w[1:]
				}
			}
		case "command", "exec", "nohup", "builtin", "setsid", "caffeinate", "winpty", "corepack":
			w = flags(rest, "-a")
		case "nice":
			w = flags(rest, "-n --adjustment")
		case "ionice":
			w = flags(rest, "-c -n --class --classdata")
		case "stdbuf":
			w = flags(rest, "-i -o -e")
		case "timeout", "gtimeout":
			if w = flags(rest, "-k -s --kill-after --signal"); len(w) > 0 {
				w = w[1:]
			}
		case "xargs":
			w = flags(rest, "-I -n -P -L -d -E -s -a --max-args --max-procs --delimiter --replace --arg-file")
		case "start-process", "start":
			w = flags(rest, "-ArgumentList -FilePath")
		case "cd", "pushd", "set-location", "chdir", "push-location":
			rest = flags(rest, "")
			if len(rest) == 0 || rest[0].text == "-" {
				return dir, false
			}
			return join(dir, rest[0], known)
		case "popd", "pop-location":
			return dir, false
		case "sh", "bash", "zsh", "dash", "ksh", "ash", "fish":
			p.shell(rest, posix, dir, known, depth, func(f string) bool {
				return len(f) > 1 && f[0] == '-' && f[1] != '-' && strings.Contains(f, "c") || f == "--command"
			})
			return dir, known
		case "powershell", "pwsh":
			p.shell(rest, powershell, dir, known, depth, func(f string) bool {
				f = strings.ToLower(f)
				return len(f) > 1 && (strings.HasPrefix("-command", f) || strings.HasPrefix("/command", f))
			})
			return dir, known
		case "cmd":
			for i, a := range rest {
				if f := strings.ToLower(a.text); f == "/c" || f == "/k" {
					p.line(joined(rest[i+1:]), posix, dir, known, depth+1)
					break
				}
			}
			return dir, known
		case "eval", "invoke-expression", "iex":
			p.line(joined(rest), d, dir, known, depth+1)
			return dir, known
		default:
			p.install(name, rest, dir, known)
			return dir, known
		}
	}
	return dir, known
}

// shell follows "sh -c '…'". Everything after the text is the arguments of that text.
func (p *parser) shell(w []word, d dialect, dir string, known bool, depth int, isCommand func(string) bool) {
	for i, a := range w {
		if isCommand(a.text) {
			rest := w[i+1:]
			if d == powershell {
				p.line(joined(rest), d, dir, known, depth+1) // PowerShell joins what follows
			} else if rest = flags(rest, "-o"); len(rest) > 0 {
				p.line(rest[0].text, d, dir, known, depth+1)
			}
			return
		}
		if !strings.HasPrefix(a.text, "-") && d == posix {
			return // a script: its text is not read
		}
	}
}

func joined(w []word) string {
	parts := make([]string, len(w))
	for i, a := range w {
		parts[i] = a.text
	}
	return strings.Join(parts, " ")
}

// join is the directory after "cd w". A directory that cannot be known here (a variable, "~", "cd -") makes the
// following lock files unknown.
func join(dir string, w word, known bool) (string, bool) {
	t := strings.ReplaceAll(w.text, `\`, "/")
	if w.dynamic || t == "" || strings.HasPrefix(t, "~") {
		return "", false
	}
	if absolute(t) {
		return t, true
	}
	return path.Join(dir, t), known
}

// absolute reports an absolute path of either system, with "/" for every separator.
func absolute(p string) bool {
	return strings.HasPrefix(p, "/") || len(p) > 2 && p[1] == ':' && p[2] == '/'
}

func (p *parser) add(eco, name, version, manager string) {
	if len(p.out.packages) <= maxPackages {
		p.out.packages = append(p.out.packages, Package{Ecosystem: eco, Name: name, Version: version, Manager: manager, From: FromCommand})
	}
}

func (p *parser) npm(w word, manager string) {
	if w.dynamic {
		return
	}
	if n, v, ok := npmSpec(w.text); ok {
		p.add(NPM, n, v, manager)
	}
}

func (p *parser) py(w word, manager string, tool bool) {
	if w.dynamic {
		return
	}
	if n, v, ok := pySpec(w.text, tool); ok {
		p.add(PyPI, n, v, manager)
	}
}

func (p *parser) lock(manager, dir string, known, up bool, names ...string) {
	if known && len(p.out.locks) < maxLocks {
		p.out.locks = append(p.out.locks, lockRead{manager: manager, dir: dir, names: names, up: up})
	}
}

// args is a command's words with its flags taken apart.
type args struct {
	// pos are the words that are no flags.
	pos []word
	// flags are the flags as written, without "=value".
	flags []string
	// values are the values of flags, in order.
	values map[string][]word
}

// parseArgs separates flags from words. valued are the flags that take the next word. With stop, everything after
// the first word belongs to that word (npx pkg --its-own-flag).
func parseArgs(w []word, valued string, stop bool) args {
	a := args{values: map[string][]word{}}
	for i := 0; i < len(w); i++ {
		t := w[i].text
		if len(t) < 2 || t[0] != '-' || w[i].dynamic && t == "" {
			a.pos = append(a.pos, w[i])
			if stop {
				a.pos = append(a.pos, w[i+1:]...)
				return a
			}
			continue
		}
		if t == "--" {
			a.pos = append(a.pos, w[i+1:]...)
			return a
		}
		name, value, inline := strings.Cut(t, "=")
		a.flags = append(a.flags, name)
		switch {
		case inline:
			a.values[name] = append(a.values[name], word{text: value, dynamic: w[i].dynamic})
		case has(valued, name) && i+1 < len(w):
			i++
			a.values[name] = append(a.values[name], w[i])
		}
	}
	return a
}

func (a args) has(names string) bool {
	for _, f := range a.flags {
		if has(names, f) {
			return true
		}
	}
	return false
}

func (a args) all(names string) []word {
	var out []word
	for n := range strings.FieldsSeq(names) {
		out = append(out, a.values[n]...)
	}
	return out
}

// in is the directory a command works in when a flag names it.
func (a args) in(names, dir string, known bool) (string, bool) {
	for _, w := range a.all(names) {
		dir, known = join(dir, w, known)
	}
	return dir, known
}

const (
	npmValued = "--prefix -C --registry --tag --workspace -w --cache --userconfig --globalconfig --omit --include --only " +
		"--loglevel --access --otp --install-strategy --before --save-prefix --script-shell --os --cpu --libc --audit-level " +
		"--package -p --call -c --location --node-options --scope --auth-type --min-release-age " +
		"--filter -F --dir --cwd --reporter --network-concurrency --modules-dir --store-dir --virtual-store-dir " +
		"--lockfile-dir --modules-folder --cache-folder --mutex --proxy --https-proxy --config --backend --allow-build " +
		"--save-catalog-name --changed-files-ignore-pattern --test-pattern --child-concurrency --fetch-timeout --cafile --ca"
	npmInstall = "install i in ins inst insta instal isnt isnta isntal isntall add a install-test it"
	npmClean   = "ci clean-install ic install-clean isntall-clean install-ci-test cit clean-install-test sit"
	npmDirs    = "--prefix -C --dir --cwd"
	npmGlobal  = "-g --global"

	pipValued = "-r --requirement -c --constraint -e --editable -t --target -i --index-url --extra-index-url -f --find-links " +
		"--no-binary --only-binary --platform --python-version --implementation --abi --root --prefix --src --upgrade-strategy " +
		"--progress-bar --proxy --retries --timeout --trusted-host --cert --client-cert --cache-dir --log --report " +
		"--config-settings -C --config-setting --global-option --hash --group --python --use-feature --use-deprecated " +
		"--exists-action --root-user-action --keyring-provider -d --dest -w --wheel-dir --uploaded-prior-to --build-constraint"
	uvValued = pipValued + " --directory --project --config-file -p --index --default-index --color --extra --package --script --with " +
		"--with-editable --with-requirements --from --env-file --resolution --prerelease --exclude-newer --link-mode --tag --branch " +
		"--rev --bounds -m --marker --constraints --override --overrides --torch-backend --optional --allow-insecure-host " +
		"--no-group --only-group --no-extra --refresh-package --upgrade-package -P --reinstall-package --python-platform --python-preference -b --build-constraints --excludes --fork-strategy --no-build-package --no-binary-package"
	pipxValued   = "--python --pip-args --index-url -i --suffix --preinstall --spec --backend"
	poetryValued = "-G --group -E --extras --python --platform --source -C --directory -P --project --markers --with --without --only -m --optional-group"
)

// install reads a package manager's command.
func (p *parser) install(name string, w []word, dir string, known bool) {
	switch name {
	case "npm":
		p.npmCommand(w, dir, known)
	case "npx", "pnpx", "bunx":
		p.runner(name, w, dir, known)
	case "pnpm":
		p.pnpm(w, dir, known)
	case "yarn", "yarnpkg":
		p.yarn(w, dir, known)
	case "bun":
		p.bun(w, dir, known)
	case "pipx":
		p.pipx(w)
	case "uv":
		p.uv(w, dir, known)
	case "uvx":
		p.uvTool("uvx", w)
	case "poetry":
		p.poetry(w, dir, known)
	case "py":
		p.python(w, dir, known)
	default:
		if rest, ok := strings.CutPrefix(name, "pip"); ok && version(rest) {
			p.pip("pip", w, dir, known)
		} else if rest, ok := strings.CutPrefix(name, "python"); ok && version(strings.TrimSuffix(rest, "w")) {
			p.python(w, dir, known)
		} else if rest, ok := strings.CutPrefix(name, "pypy"); ok && version(rest) {
			p.python(w, dir, known)
		}
	}
}

// version reports "", "3" or "3.12": the end of pip3 and python3.12.
func version(s string) bool { return strings.Trim(s, "0123456789.") == "" }

// names adds every word as a package of the registry and reports whether there was any word at all.
func (p *parser) names(pos []word, manager string) bool {
	for _, w := range pos {
		p.npm(w, manager)
	}
	return len(pos) > 0
}

func (p *parser) npmCommand(w []word, dir string, known bool) {
	a := parseArgs(w, npmValued, false)
	if len(a.pos) == 0 {
		return
	}
	dir, known = a.in(npmDirs, dir, known)
	sub, pos := strings.ToLower(a.pos[0].text), a.pos[1:]
	switch {
	case has(npmInstall, sub):
		if !p.names(pos, "npm") && !a.has(npmGlobal) {
			p.lock("npm", dir, known, true, "npm-shrinkwrap.json", "package-lock.json")
		}
	case has(npmClean, sub):
		p.lock("npm", dir, known, true, "npm-shrinkwrap.json", "package-lock.json")
	case has("update up upgrade udpate", sub):
		p.names(pos, "npm")
	case has("exec x", sub):
		p.runner("npm", after(w, sub), dir, known)
	case has("init create innit", sub):
		p.create(pos, "npm")
	}
}

// after is the words behind the first one that is sub.
func after(w []word, sub string) []word {
	for i, a := range w {
		if strings.EqualFold(a.text, sub) {
			return w[i+1:]
		}
	}
	return nil
}

// create reads "npm init x" and "yarn create x": they run the package create-x.
func (p *parser) create(pos []word, manager string) {
	if len(pos) == 0 || pos[0].dynamic {
		return
	}
	n, v, ok := npmSpec(pos[0].text)
	if !ok {
		return
	}
	scope, rest, scoped := strings.Cut(n, "/")
	switch {
	case scoped:
		if !strings.HasPrefix(rest, "create-") && rest != "create" {
			rest = "create-" + rest
		}
		n = scope + "/" + rest
	case strings.HasPrefix(n, "@"): // cannot be: a scope alone is no name
		return
	case !strings.HasPrefix(n, "create-"):
		n = "create-" + n
	}
	p.add(NPM, n, v, manager)
}

// runner reads npx, bunx, "npm exec" and "pnpm dlx": the packages of --package, or the first word.
func (p *parser) runner(manager string, w []word, dir string, known bool) {
	a := parseArgs(w, "--package -p --call -c --registry --cache --userconfig --prefix -C --workspace -w --allow-build --reporter", true)
	dir, known = a.in(npmDirs, dir, known)
	pkgs := a.all("--package -p")
	if len(pkgs) > 0 {
		for _, w := range pkgs {
			p.npm(w, manager)
		}
		return
	}
	if len(a.pos) == 0 || a.pos[0].dynamic {
		return
	}
	n, v, ok := npmSpec(a.pos[0].text)
	if !ok {
		return
	}
	pkg := Package{Ecosystem: NPM, Name: n, Version: v, Manager: manager, From: FromCommand}
	// "npx tsc" runs the project's own tsc when it has one, and nothing is downloaded.
	if known && !strings.Contains(a.pos[0].text[1:], "@") && has("npx npm bunx bun", manager) && len(p.out.local) < maxLocks {
		p.out.local = append(p.out.local, localRun{dir: dir, pkg: pkg})
		return
	}
	p.out.packages = append(p.out.packages, pkg)
}

func (p *parser) pnpm(w []word, dir string, known bool) {
	a := parseArgs(w, npmValued, false)
	if len(a.pos) == 0 {
		return
	}
	dir, known = a.in(npmDirs, dir, known)
	sub, pos := a.pos[0].text, a.pos[1:]
	switch {
	case has("install i add install-test it", sub):
		if !p.names(pos, "pnpm") && !a.has(npmGlobal) && sub != "add" {
			p.lock("pnpm", dir, known, true, "pnpm-lock.yaml")
		}
	case has("update up upgrade", sub):
		p.names(pos, "pnpm")
	case sub == "ci" || sub == "clean-install":
		p.lock("pnpm", dir, known, true, "pnpm-lock.yaml")
	case sub == "dlx" || sub == "dlx@":
		p.runner("pnpm", after(w, sub), dir, known)
	case sub == "create":
		p.create(pos, "pnpm")
	}
}

func (p *parser) yarn(w []word, dir string, known bool) {
	// Yarn 1 has -p for --production; only dlx has "-p package".
	a := parseArgs(w, strings.ReplaceAll(npmValued, " -p ", " "), false)
	dir, known = a.in(npmDirs, dir, known)
	pos := a.pos
	if len(pos) > 0 && pos[0].text == "global" {
		pos = pos[1:]
	}
	if len(pos) > 1 && pos[0].text == "workspace" {
		pos = pos[2:]
		if len(pos) == 0 {
			return
		}
	}
	if len(pos) == 0 {
		if !a.has("--version -v --help -h") {
			p.lock("yarn", dir, known, true, "yarn.lock")
		}
		return
	}
	switch sub := pos[0].text; sub {
	case "install", "workspaces":
		if sub == "install" || len(pos) > 1 && pos[1].text == "focus" {
			p.lock("yarn", dir, known, true, "yarn.lock")
		}
	case "add", "up", "upgrade", "upgrade-interactive":
		p.names(pos[1:], "yarn")
	case "dlx":
		p.runner("yarn", after(w, sub), dir, known)
	case "create", "init":
		if sub == "create" {
			p.create(pos[1:], "yarn")
		}
	}
}

func (p *parser) bun(w []word, dir string, known bool) {
	a := parseArgs(w, npmValued, false)
	if len(a.pos) == 0 {
		return
	}
	dir, known = a.in("--cwd", dir, known)
	sub, pos := a.pos[0].text, a.pos[1:]
	switch sub {
	case "install", "i", "add", "a":
		if !p.names(pos, "bun") && !a.has(npmGlobal) && sub[0] == 'i' {
			p.lock("bun", dir, known, true, "bun.lock")
		}
	case "ci":
		p.lock("bun", dir, known, true, "bun.lock")
	case "update":
		p.names(pos, "bun")
	case "x":
		p.runner("bun", after(w, sub), dir, known)
	case "create", "c":
		p.create(pos, "bun")
	}
}

// python follows "python -m pip …" (and pipx, uv).
func (p *parser) python(w []word, dir string, known bool) {
	for i := 0; i < len(w); i++ {
		t := w[i].text
		switch {
		case t == "-m" && i+1 < len(w):
			if name := w[i+1].text; name == "pip" || name == "pipx" || name == "uv" || name == "poetry" {
				p.install(name, w[i+2:], dir, known)
			}
			return
		case t == "-W" || t == "-X":
			i++
		case !strings.HasPrefix(t, "-"):
			return // a script
		}
	}
}

func (p *parser) requirements(manager string, files []word, dir string, known bool) {
	for _, f := range files {
		if full, ok := join(dir, f, known); ok && !strings.Contains(f.text, "://") {
			p.lock(manager, path.Dir(full), true, false, path.Base(full))
		}
	}
}

func (p *parser) pip(manager string, w []word, dir string, known bool) {
	a := parseArgs(w, pipValued, false)
	if len(a.pos) == 0 || !has("install download wheel", a.pos[0].text) {
		return
	}
	for _, w := range a.pos[1:] {
		p.py(w, manager, false)
	}
	files := a.all("-r --requirement")
	for _, f := range a.flags {
		if rest, ok := strings.CutPrefix(f, "-r"); ok && rest != "" {
			files = append(files, word{text: rest}) // -rrequirements.txt
		}
	}
	p.requirements(manager, files, dir, known)
}

func (p *parser) pipx(w []word) {
	a := parseArgs(w, pipxValued, false)
	if len(a.pos) == 0 {
		return
	}
	for _, w := range a.all("--preinstall") {
		p.py(w, "pipx", false)
	}
	sub := a.pos[0].text
	if sub == "run" {
		a = parseArgs(after(w, "run"), pipxValued, true)
	} else {
		a.pos = a.pos[1:]
	}
	if spec := a.all("--spec"); len(spec) > 0 {
		for _, w := range spec {
			p.py(w, "pipx", false)
		}
		return
	}
	pos := a.pos
	switch sub {
	case "install", "upgrade", "reinstall":
	case "run":
		pos = pos[:min(1, len(pos))]
	case "inject":
		if len(pos) > 0 {
			pos = pos[1:] // the environment
		}
	default:
		return
	}
	for _, w := range pos {
		p.py(w, "pipx", false)
	}
}

func (p *parser) uv(w []word, dir string, known bool) {
	a := parseArgs(w, uvValued, false)
	if len(a.pos) == 0 {
		return
	}
	dir, known = a.in("--directory --project", dir, known)
	sub, pos := a.pos[0].text, a.pos[1:]
	second := ""
	if len(pos) > 0 {
		second = pos[0].text
	}
	extras := func() {
		for _, w := range a.all("--with") {
			for part := range strings.SplitSeq(w.text, ",") {
				p.py(word{text: part, dynamic: w.dynamic}, "uv", true)
			}
		}
		p.requirements("uv", a.all("--with-requirements"), dir, known)
	}
	switch {
	case sub == "pip" && second == "install":
		for _, w := range pos[1:] {
			p.py(w, "uv", false)
		}
		p.requirements("uv", a.all("-r --requirement --requirements"), dir, known)
	case sub == "pip" && second == "sync":
		p.requirements("uv", pos[1:], dir, known)
	case sub == "add":
		for _, w := range pos {
			p.py(w, "uv", true)
		}
		p.requirements("uv", a.all("-r --requirement --requirements"), dir, known)
	case sub == "sync":
		p.lock("uv", dir, known, true, "uv.lock")
	case sub == "tool" && has("install upgrade", second):
		for _, w := range pos[1:] {
			p.py(w, "uv", true)
		}
		extras()
	case sub == "tool" && second == "run":
		p.uvTool("uv", after(after(w, "tool"), "run"))
	case sub == "run":
		run := parseArgs(after(w, "run"), uvValued, true)
		a = run
		extras()
	}
}

// uvTool reads uvx and "uv tool run".
func (p *parser) uvTool(manager string, w []word) {
	a := parseArgs(w, uvValued, true)
	for _, w := range a.all("--with") {
		for part := range strings.SplitSeq(w.text, ",") {
			p.py(word{text: part, dynamic: w.dynamic}, manager, true)
		}
	}
	if from := a.all("--from"); len(from) > 0 {
		for _, w := range from {
			p.py(w, manager, true)
		}
		return
	}
	if len(a.pos) > 0 {
		p.py(a.pos[0], manager, true)
	}
}

func (p *parser) poetry(w []word, dir string, known bool) {
	a := parseArgs(w, poetryValued, false)
	pos := a.pos
	if len(pos) > 0 && pos[0].text == "self" {
		pos = pos[1:]
	}
	if len(pos) == 0 {
		return
	}
	dir, known = a.in("-C --directory -P --project", dir, known)
	switch pos[0].text {
	case "add":
		for _, w := range pos[1:] {
			p.py(w, "poetry", true)
		}
	case "install", "sync":
		if len(pos) == len(a.pos) {
			p.lock("poetry", dir, known, false, "poetry.lock")
		}
	}
}
