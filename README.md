# PromptGlass scanner

Lists the AI coding tools, MCP servers, skills and hooks set up on your computer and what is known to be wrong with them.
Free, no account. Made by [PromptGlass](https://promptglass.ai).

```sh
npx promptglass scan
```

It looks for:

- MCP servers and coding tools whose package is on the public list of malicious packages, or has known vulnerabilities
- MCP servers that run whatever version is newest
- coding tools set to run commands without asking you
- hooks that download and run code, read credential files or delete things

It reads the settings of Claude Code, Claude Desktop, Cursor, Codex, GitHub Copilot CLI, Devin CLI, OpenCode, Cline, Gemini
CLI, Windsurf, VS Code, Zed and others, in your home folder and in the usual project folders below it. `--dir` adds a folder.

## What it does with what it finds

- It changes nothing and starts no MCP server.
- It sends the names and versions of public packages to [osv.dev](https://osv.dev), and nothing else to anyone. The report
  lists them (`--json`). `--offline` sends nothing.
- A package from a private registry is not sent. It knows them by your `.npmrc`, `pip.conf` and `uv.toml`, by variables and
  by the server's own arguments. A private package kept on npmjs.org itself looks like a public one: use `--offline` if you
  have some and the name is a secret.
- No telemetry, and no install script.

## What it does not do

It shows known problems, once. A package nobody has reported is not found, nor is a skill with misleading instructions. It
does not stop a coding tool from doing anything.

To see every device of a company and stop a call before it runs, there is [PromptGlass](https://promptglass.ai), which is a
paid product.

## In a pipeline

`npx promptglass scan --json --fail-on high` ends with 1 when there is a problem of that level or worse and with 2 when
the scan or the lookup failed.

## Check what you run

Each release is built by this repository's workflow, with npm provenance. In an empty folder:

```sh
npm init -y && npm install --ignore-scripts promptglass && npm audit signatures
```

## Code

The code is developed with the rest of PromptGlass and copied here for every release, so a pull request is taken over by
hand. `go test ./...` runs the tests; `node npm/build.mjs <version>` builds the packages into `npm/dist`.

Report a security problem with "Report a vulnerability" under the repository's Security tab, not in an issue.

[Apache License 2.0](LICENSE). The license does not cover the PromptGlass name and logo.
