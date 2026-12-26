package pkginstall

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// project is the files of a project, by absolute path.
type project map[string]string

func (p project) IsFile(path string) bool { _, ok := p[path]; return ok }

func (p project) ReadFile(path string, max int64) ([]byte, error) {
	text, ok := p[path]
	if !ok || int64(len(text)) > max {
		return nil, errors.New("no")
	}
	return []byte(text), nil
}

// short writes packages as "npm:name@version" (manager and origin in front when they are asked for).
func short(r Result) string {
	var out []string
	for _, p := range r.Packages {
		out = append(out, strings.ToLower(p.Ecosystem)+":"+p.Name+"@"+p.Version+"/"+p.Manager)
	}
	return strings.Join(out, " ")
}

func TestPackagesNamedInACommand(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"npm install left-pad": "npm:left-pad@/npm",
		"npm i -D left-pad@1.3.0 @types/node@^20 --registry https://r.example": "npm:left-pad@1.3.0/npm npm:@types/node@/npm",
		"npm --prefix web add a@latest b@=1.0.0":                               "npm:a@/npm npm:b@1.0.0/npm",
		"npm install -g typescript":                                            "npm:typescript@/npm",
		"npm i alias@npm:real@2.0.0":                                           "npm:real@2.0.0/npm",
		"npm i ./x ../y /z ~/a file:b git+https://g.example/a.git user/repo github:u/r https://x.example/a.tgz a.tgz": "",
		"npm run install left-pad":                          "",
		"npm test && npm i a; npm i b || npm i c | tee log": "npm:a@/npm npm:b@/npm npm:c@/npm",
		"npx -y cowsay@1.6.0 hello left-pad":                "npm:cowsay@1.6.0/npx",
		"npx cowsay":                                        "npm:cowsay@/npx",
		"npx -p a -p b@1.0.0 a --flag":                      "npm:a@/npx npm:b@1.0.0/npx",
		"npx --package=a -c 'a | b'":                        "npm:a@/npx",
		"npm exec -- cowsay hi":                             "npm:cowsay@/npm",
		"npm init vite@5.0.0 my-app":                        "npm:create-vite@5.0.0/npm",
		"npm create @scope/app":                             "npm:@scope/create-app@/npm",
		"npm init -y":                                       "",
		"pnpm add a b@2.0.0 -w":                             "npm:a@/pnpm npm:b@2.0.0/pnpm",
		"pnpm --filter web add a":                           "npm:a@/pnpm",
		"pnpm dlx create-app x":                             "npm:create-app@/pnpm",
		"pnpx a":                                            "npm:a@/pnpx",
		"yarn add a@1.0.0 --dev":                            "npm:a@1.0.0/yarn",
		"yarn global add a":                                 "npm:a@/yarn",
		"yarn workspace web add a":                          "npm:a@/yarn",
		"yarn dlx -p a b":                                   "npm:a@/yarn",
		"yarn create react-app x":                           "npm:create-react-app@/yarn",
		"yarn build":                                        "",
		"bun add a":                                         "npm:a@/bun",
		"bun i a":                                           "npm:a@/bun",
		"bun x a@1.0.0":                                     "npm:a@1.0.0/bun",
		"bunx a@1.0.0 b":                                    "npm:a@1.0.0/bunx",
		"bun run dev":                                       "",
		"pip install requests":                              "pypi:requests@/pip",
		"pip3 install 'Flask_Login[x]==0.6.3' \"b>=1\" c~=2 -i https://i.example": "pypi:flask-login@0.6.3/pip pypi:b@/pip pypi:c@/pip",
		"pip install a>=1": "pypi:a@/pip",
		"pip install . -e ../x ./dist/a.whl git+https://g.example/a a@https://x.example/a.zip b.whl": "",
		"pip list":                     "",
		"python -m pip install a==1.*": "pypi:a@/pip",
		"python3.12 -I -m pip install -U a==1.0rc1":               "pypi:a@1.0rc1/pip",
		"py -3 -m pip install a":                                  "pypi:a@/pip",
		"python setup.py -m pip install a":                        "",
		"pipx install black==24.1.0":                              "pypi:black@24.1.0/pipx",
		"pipx run --spec a==1.0 b c":                              "pypi:a@1.0/pipx",
		"pipx run a b c":                                          "pypi:a@/pipx",
		"pipx inject env a b":                                     "pypi:a@/pipx pypi:b@/pipx",
		"uv pip install a==1.0 --python 3.12":                     "pypi:a@1.0/uv",
		"uv add 'a>=1' b":                                         "pypi:a@/uv pypi:b@/uv",
		"uv tool install ruff@0.6.0":                              "pypi:ruff@0.6.0/uv",
		"uv tool run --from a==1 b":                               "pypi:a@1/uv",
		"uv run --with a,b==2 script.py install c":                "pypi:a@/uv pypi:b@2/uv",
		"uvx ruff@latest check .":                                 "pypi:ruff@/uvx",
		"uvx --with x mcp-server-git --repository y":              "pypi:x@/uvx pypi:mcp-server-git@/uvx",
		"poetry add a@^1.0 b@2.0 --group dev":                     "pypi:a@/poetry pypi:b@2.0/poetry",
		"poetry self add p":                                       "pypi:p@/poetry",
		"FOO=1 BAR='x y' sudo -u root -E npm i a":                 "npm:a@/npm",
		"env -u X A=b npm i a":                                    "npm:a@/npm",
		"timeout -k 5 60 nice -n 10 npm i a":                      "npm:a@/npm",
		"/usr/local/bin/npm i a":                                  "npm:a@/npm",
		`C:\\nodejs\\npm.cmd i a`:                                 "npm:a@/npm",
		`"C:\Program Files\nodejs\npm.cmd" i a`:                   "npm:a@/npm",
		"sh -c 'npm i a && pip install b'":                        "npm:a@/npm pypi:b@/pip",
		`bash -lc "cd x && npm i a"`:                              "npm:a@/npm",
		`cmd /c npm i a`:                                          "npm:a@/npm",
		`powershell -NoProfile -Command "npm i a; pip install b"`: "npm:a@/npm pypi:b@/pip",
		`eval "npm i a"`:                                          "npm:a@/npm",
		"if true; then npm i a; fi":                               "npm:a@/npm",
		"(cd x; { npm i a; })":                                    "npm:a@/npm",
		"echo $(npm i a) `npm i b`":                               "npm:a@/npm npm:b@/npm",
		"npm i $PKG a ${B}@1.0.0 \"$(cat list)\"":                 "npm:a@/npm",
		"echo npm i a # npm i b":                                  "",
		"npm i a \\\n  b 2>&1 >log </dev/null":                    "npm:a@/npm npm:b@/npm",
		"cat > x.sh <<'EOF'\nnpm i a\nEOF\nnpm i b":               "npm:b@/npm",
		"npm i a a a":                                             "npm:a@/npm",
		"corepack pnpm add a":                                     "npm:a@/pnpm",
		"xargs -n 1 npm i a < list":                               "npm:a@/npm",
	} {
		if got := short(Find(in, Options{})); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"npm i a; & npm i 'b@1.0.0'":          "npm:a@/npm npm:b@1.0.0/npm",
		"npm i `\n a":                         "npm:a@/npm",
		`Set-Location C:\x; npm.cmd i a`:      "npm:a@/npm",
		"if ($true) { npm i a }":              "npm:a@/npm",
		`$env:X = 'y'; npm i "a"`:             "npm:a@/npm",
		`Get-Content x | % { pip install b }`: "pypi:b@/pip",
	} {
		if got := short(Find(in, Options{PowerShell: true})); got != want {
			t.Errorf("PowerShell %q\n got %q\nwant %q", in, got, want)
		}
	}
}

const (
	packageLockV3 = `{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/a":{"version":"1.0.0","resolved":"https://r.example/a.tgz"},
		"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/alias":{"name":"real","version":"3.0.0"},"node_modules/w":{"resolved":"packages/w","link":true},
		"packages/w":{"version":"9.9.9"},"node_modules/g":{"version":"1.0.0","resolved":"git+ssh://git@github.com/x/g.git#abc"}}}`
	packageLockV1 = `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"c":{"version":"npm:real@3.0.0"},"g":{"version":"git+https://x"}}}`
	yarnV1        = "# yarn lockfile v1\n\n\"@s/a@^1.0.0\", \"@s/a@^1.1.0\":\n  version \"1.2.0\"\n  resolved \"https://r.example/a.tgz#x\"\n  dependencies:\n    b \"^1\"\n    version \"^9\"\n\nb@^1:\n  version \"1.0.1\"\n\ng@git+https://x/y:\n  version \"1.0.0\"\n"
	yarnBerry     = "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.2.0\n  resolution: \"a@npm:1.2.0\"\n\n\"x@npm:real@^2\":\n  version: 2.0.0\n  resolution: \"real@npm:2.0.0\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n"
	pnpmV9        = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      a:\n        version: 1.0.0\n\npackages:\n\n  '@s/b@2.0.0':\n    resolution: {integrity: x}\n\n  a@1.0.0:\n    resolution: {integrity: x}\n\n  g@https://codeload.github.com/x/g/tar.gz/abc:\n    resolution: {tarball: x}\n\nsnapshots:\n\n  z@1.0.0: {}\n"
	pnpmV6        = "packages:\n\n  /@s/b@2.0.0(react@18.0.0):\n    dev: true\n  /a@1.0.0:\n    dev: true\n"
	pnpmV5        = "packages:\n\n  /@s/b/2.0.0_react@18.0.0:\n    dev: true\n  /a/1.0.0:\n    dev: true\n"
	bunText       = "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"app\",\n    },\n  },\n  \"packages\": {\n    \"@s/b\": [\"@s/b@2.0.0\", \"\", {}, \"sha512-x\"],\n\n    \"a\": [\"a@1.0.0\", \"\", { \"dependencies\": { \"c\": \"^1\" } }, \"sha512-x\"],\n\n    \"w\": [\"w@workspace:packages/w\"],\n  }\n}\n"
	uvText        = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n    { name = \"a\" },\n]\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://x\", hash = \"sha256:x\" }\n\n[package.metadata]\nname = \"zzz\"\n"
	poetryText    = "[[package]]\nname = \"Foo_Bar\"\nversion = \"1.0.0\"\ndescription = \"\"\n\n[package.dependencies]\nname = \"^9\"\n\n[[package]]\nname = \"g\"\nversion = \"2.0.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://x\"\n\n[metadata]\nversion = \"9.9.9\"\n"
	requirements  = "# comment\n--index-url https://i.example\n-r more/base.txt\n-c constraints.txt\n-e ./local\nDjango==5.0.1 \\\n    --hash=sha256:x\nb>=2 # why\nc[x]==1.0 ; python_version < \"3\"\nhttps://x.example/a.whl\nd @ https://x.example/d.whl\n"
)

func TestPackagesOfLockFiles(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		command string
		files   project
		want    string
	}{
		"npm ci, version 3":          {"npm ci", project{"/p/package-lock.json": packageLockV3}, "npm:@s/b@2.0.0/npm npm:a@1.0.0/npm npm:real@3.0.0/npm"},
		"npm install, version 1":     {"npm install", project{"/p/package-lock.json": packageLockV1}, "npm:a@1.0.0/npm npm:b@2.0.0/npm npm:real@3.0.0/npm"},
		"a shrinkwrap comes first":   {"npm i", project{"/p/package-lock.json": packageLockV3, "/p/npm-shrinkwrap.json": packageLockV1}, "npm:a@1.0.0/npm npm:b@2.0.0/npm npm:real@3.0.0/npm"},
		"a named package reads none": {"npm i x", project{"/p/package-lock.json": packageLockV3}, "npm:x@/npm"},
		"a global install":           {"npm i -g", project{"/p/package-lock.json": packageLockV3}, ""},
		"in a folder":                {"cd web && npm ci", project{"/p/web/package-lock.json": packageLockV1}, "npm:a@1.0.0/npm npm:b@2.0.0/npm npm:real@3.0.0/npm"},
		"--prefix":                   {"npm --prefix web ci", project{"/p/web/package-lock.json": packageLockV1}, "npm:a@1.0.0/npm npm:b@2.0.0/npm npm:real@3.0.0/npm"},
		"an unknown folder":          {"cd $X && npm ci", project{"/p/package-lock.json": packageLockV1}, ""},
		"in the parent folder":       {"cd a/b && pnpm install", project{"/p/pnpm-lock.yaml": pnpmV9}, "npm:@s/b@2.0.0/pnpm npm:a@1.0.0/pnpm"},
		"pnpm 6":                     {"pnpm i --frozen-lockfile", project{"/p/pnpm-lock.yaml": pnpmV6}, "npm:@s/b@2.0.0/pnpm npm:a@1.0.0/pnpm"},
		"pnpm 5":                     {"pnpm i", project{"/p/pnpm-lock.yaml": pnpmV5}, "npm:@s/b@2.0.0/pnpm npm:a@1.0.0/pnpm"},
		"yarn 1":                     {"yarn", project{"/p/yarn.lock": yarnV1}, "npm:@s/a@1.2.0/yarn npm:b@1.0.1/yarn"},
		"yarn --version":             {"yarn --version", project{"/p/yarn.lock": yarnV1}, ""},
		"yarn 4":                     {"yarn install --immutable", project{"/p/yarn.lock": yarnBerry}, "npm:a@1.2.0/yarn npm:real@2.0.0/yarn"},
		"bun":                        {"bun install", project{"/p/bun.lock": bunText}, "npm:@s/b@2.0.0/bun npm:a@1.0.0/bun"},
		"uv sync":                    {"uv sync", project{"/p/uv.lock": uvText}, "pypi:a@1.0.0/uv"},
		"poetry":                     {"poetry install", project{"/p/poetry.lock": poetryText}, "pypi:foo-bar@1.0.0/poetry"},
		"requirements": {"pip install -r requirements.txt e", project{"/p/requirements.txt": requirements, "/p/more/base.txt": "a==1\n-r ../requirements.txt\n"},
			"pypi:e@/pip pypi:b@/pip pypi:c@1.0/pip pypi:django@5.0.1/pip pypi:a@1/pip"},
		"-rfile":                 {"pip install -rreq.txt", project{"/p/req.txt": "a==1"}, "pypi:a@1/pip"},
		"uv pip sync":            {"uv pip sync req.txt", project{"/p/req.txt": "a==1"}, "pypi:a@1/uv"},
		"npx of a local program": {"npx tsc -v", project{"/p/node_modules/.bin/tsc": ""}, ""},
		"npx with a version":     {"npx tsc@1.0.0", project{"/p/node_modules/.bin/tsc": ""}, "npm:tsc@1.0.0/npx"},
		"not JSON":               {"npm ci", project{"/p/package-lock.json": "{"}, ""},
	} {
		r := Find(tc.command, Options{Dir: "/p", Files: tc.files})
		if got := short(r); got != tc.want || r.Truncated {
			t.Errorf("%s\n got %q (%v)\nwant %q", name, got, r.Truncated, tc.want)
		}
		for _, p := range r.Packages {
			if strings.Contains(tc.want, p.Version) && len(tc.files) == 1 && p.From != FromLockfile && p.Version != "" && !strings.Contains(tc.command, p.Version) {
				t.Errorf("%s: %+v is not from the lock file", name, p)
			}
		}
	}
	// Windows folders.
	if got := short(Find("npm ci", Options{Dir: `C:\p\web`, Files: project{"C:/p/package-lock.json": packageLockV1}})); !strings.HasPrefix(got, "npm:a@1.0.0") {
		t.Errorf("Windows: %q", got)
	}
}

func TestBounds(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&b, "p%d==1.0.%d\n", i, i)
	}
	big := project{"/p/requirements.txt": b.String()}
	if r := Find("pip install -r requirements.txt", Options{Dir: "/p", Files: big}); len(r.Packages) != maxPackages || !r.Truncated {
		t.Errorf("%d packages, truncated %v", len(r.Packages), r.Truncated)
	}
	if r := Find("npm ci", Options{Dir: "/p", Files: project{"/p/package-lock.json": strings.Repeat(" ", maxLockFile+1)}}); len(r.Packages) != 0 || !r.Truncated {
		t.Errorf("a lock file that is too large: %+v", r)
	}
	// The clock runs past the budget after the first look.
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { now = now.Add(readBudget + 1); return now }
	if r := Find("npm ci", Options{Dir: "/p", Files: project{"/p/package-lock.json": packageLockV1}, Now: clock}); len(r.Packages) != 0 || !r.Truncated {
		t.Errorf("no time left: %+v", r)
	}
	nested := "npm i deep"
	for range maxNesting + 2 { // every level triples the quotes
		nested = "sh -c " + Quote(nested)
	}
	if r := Find(nested, Options{}); len(r.Packages) != 0 {
		t.Errorf("nesting is followed without end: %+v", r)
	}
	if r := Find(strings.Repeat("npm i a;", 10_000), Options{}); len(r.Packages) != 1 {
		t.Errorf("%d packages", len(r.Packages))
	}
}

func TestQuote(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "a b", "it's", `$x "y" \z`, "a\nb"} {
		cmds, _ := split("p "+Quote(s), posix)
		if len(cmds) != 1 || len(cmds[0]) != 2 || cmds[0][1].text != s || cmds[0][1].dynamic {
			t.Errorf("%q: %+v", s, cmds)
		}
	}
}

func FuzzFind(f *testing.F) {
	for _, s := range []string{"npm i a@1.0.0", "sh -c 'pip install \"b\"'", "npx -p a b <<E\nx\nE", "a $(b `c`) ${d", "\\", "\"", "$(", "<(", "2>", "{a,b}", "cmd /c x", "npm i \xff"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	files := project{"/p/package-lock.json": packageLockV3, "/p/requirements.txt": requirements}
	f.Fuzz(func(t *testing.T, s string, ps bool) {
		r := Find(s, Options{Dir: "/p", PowerShell: ps, Files: files})
		if len(r.Packages) > maxPackages {
			t.Fatalf("%d packages", len(r.Packages))
		}
		for _, p := range r.Packages {
			if p.Name == "" || len(p.Name) > maxName+len("create-") || len(p.Version) > maxVersion || (p.Ecosystem != NPM && p.Ecosystem != PyPI) || p.Manager == "" {
				t.Fatalf("%+v", p)
			}
		}
	})
}

func FuzzLockFiles(f *testing.F) {
	for _, s := range []string{packageLockV3, packageLockV1, yarnV1, yarnBerry, pnpmV9, pnpmV6, pnpmV5, bunText, uvText, poetryText, requirements} {
		f.Add(s)
	}
	names := []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "uv.lock"}
	f.Fuzz(func(t *testing.T, s string) {
		var all []Package
		for _, n := range names {
			all = append(all, known(n)(s)...)
		}
		list, _ := requirementsText(s)
		for _, p := range slices.Concat(all, list) {
			if p.Name == "" || len(p.Name) > maxName || len(p.Version) > maxVersion || strings.ContainsAny(p.Name+p.Version, " \n\"'") {
				t.Fatalf("%+v", p)
			}
		}
	})
}
