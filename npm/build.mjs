// Builds the npm packages into npm/dist: one with the program for each kind of computer, and "promptglass", which
// starts the right one. No package has an install script.
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const dist = join(here, 'dist')
const version = process.argv[2] ?? ''
if (!/^\d+\.\d+\.\d+(-[0-9a-z.]+)?$/.test(version)) {
  console.error('usage: node npm/build.mjs <version>')
  process.exit(2)
}

const TARGETS = [
  ['darwin', 'arm64'],
  ['darwin', 'x64'],
  ['linux', 'arm64'],
  ['linux', 'x64'],
  ['win32', 'arm64'],
  ['win32', 'x64'],
]
const common = {
  version,
  license: 'Apache-2.0',
  homepage: 'https://promptglass.ai',
  repository: { type: 'git', url: 'git+https://github.com/PromptGlass/scanner.git' },
  bugs: 'https://github.com/PromptGlass/scanner/issues',
}

function write(dir, pkg) {
  writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
  for (const f of ['README.md', 'LICENSE']) if (existsSync(join(root, f))) copyFileSync(join(root, f), join(dir, f))
}

rmSync(dist, { recursive: true, force: true })
const platforms = {}
for (const [os, cpu] of TARGETS) {
  const name = `@promptglass/scan-${os}-${cpu}`
  const dir = join(dist, `scan-${os}-${cpu}`)
  mkdirSync(join(dir, 'bin'), { recursive: true })
  execFileSync(
    'go',
    ['build', '-trimpath', '-buildvcs=false', '-ldflags', `-s -w -X main.name=promptglass -X main.version=${version} -X main.about=https://promptglass.ai`, '-o', join(dir, 'bin', os === 'win32' ? 'promptglass.exe' : 'promptglass'), './cmd/promptglass'],
    { cwd: root, stdio: 'inherit', env: { ...process.env, CGO_ENABLED: '0', GOOS: os === 'win32' ? 'windows' : os, GOARCH: cpu === 'x64' ? 'amd64' : cpu } },
  )
  write(dir, { name, ...common, description: `The PromptGlass scanner for ${os} ${cpu}. Install "promptglass" instead.`, os: [os], cpu: [cpu], files: ['bin'] })
  platforms[name] = version
}

const main = join(dist, 'promptglass')
mkdirSync(join(main, 'bin'), { recursive: true })
copyFileSync(join(here, 'promptglass.js'), join(main, 'bin/promptglass.js'))
write(main, {
  name: 'promptglass',
  ...common,
  description: 'Lists the AI coding tools, MCP servers, skills and hooks on a computer and checks them for known problems.',
  keywords: ['mcp', 'mcp-server', 'security', 'scanner', 'ai-security', 'claude-code', 'cursor', 'codex', 'copilot', 'vulnerabilities'],
  bin: { promptglass: 'bin/promptglass.js' },
  files: ['bin'],
  engines: { node: '>=20' },
  optionalDependencies: platforms,
})
console.log(`npm/dist: promptglass ${version} and ${TARGETS.length} platform packages`)
