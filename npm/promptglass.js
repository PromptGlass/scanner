#!/usr/bin/env node
// Starts the scanner built for this computer. npm installed only that one (optionalDependencies).
'use strict'
const { spawnSync } = require('node:child_process')

const name = `@promptglass/scan-${process.platform}-${process.arch}`
let program
try {
  program = require.resolve(`${name}/bin/promptglass${process.platform === 'win32' ? '.exe' : ''}`)
} catch {
  console.error(
    `promptglass: ${name} is not installed. There is a scanner for macOS, Linux and Windows on x64 and arm64.\n` +
      'If this is one of them, install again without --omit=optional.',
  )
  process.exit(2)
}
const r = spawnSync(program, process.argv.slice(2), { stdio: 'inherit' })
if (r.error) console.error(`promptglass: the scanner did not start: ${r.error.message}`)
process.exit(r.status ?? 2)
