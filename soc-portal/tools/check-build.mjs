import { existsSync } from 'node:fs'
import { lstat, readdir, readFile, realpath } from 'node:fs/promises'
import { basename, join, relative, resolve, sep } from 'node:path'

const markers = [
  'rbac-preview-bar',
  'session_lead',
  'soc.agent_events_recent',
  'KB-50341-BACKPORT',
  'CVE-DEMO-001',
  'lab-east',
  'lab-west',
  'portal-lab/ingestion.json',
  'SANDBOX_UNBLOCKABLE_VIPS',
  'mockServiceWorker',
  'x-mock',
  'session_analyst',
  'line_L3',
  'expected_uncited_decisions',
  '/node_modules/msw/',
  '"openapi":"3.1',
  '3f0c2a7e-5a51-4b0e-9a43-0d3c5b1f7a10',
  'linh.tran@x509',
  '9f8e7d6c5b4a3f2e',
  '172.16.0.10',
]

const forbiddenPackages = [
  'msw',
  'vitest',
  'playwright',
  'playwright-core',
  '@playwright/test',
  '@axe-core/playwright',
  'openapi-typescript',
  'json-schema-to-typescript',
  'ajv',
  'prettier',
  'typescript',
]

const secretNameRe = /^(?:\.env(?:\.(?!example$).+)?|secrets\.yaml|site\.env|ingestion\.json|probe\.json|id_(?:rsa|ed25519|ecdsa|dsa))$/i
const secretSuffixRe = /\.(?:pem|key|p12|pfx|jks|keystore)$/i
const pemHeaderRe = new RegExp('-{5}BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-{5}')
const providerTokenRe = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b|\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{20,}\b/

async function checkTextFile(fullPath, displayPath) {
  const text = await readFile(fullPath, 'utf8')
  const hit = markers.find((marker) => text.includes(marker))
  if (hit) throw Error('Development data or tooling in ' + displayPath + ' (' + hit + ')')
  if (pemHeaderRe.test(text) || providerTokenRe.test(text))
    throw Error('Credential material in ' + displayPath)
}

async function scanBuildDir(root) {
  for (const file of await readdir(root, { recursive: true })) {
    if (file.endsWith('.map')) throw Error('Source map in ' + file)
    if (!/\.(js|mjs|cjs|json|html|rsc|txt)$/.test(file)) continue
    const full = join(root, file)
    if (!(await lstat(full)).isFile()) continue
    await checkTextFile(full, join(root, file))
  }
}

function isForbiddenPackagePath(relPath) {
  const posix = relPath.split(sep).join('/')
  for (const pkg of forbiddenPackages) {
    if (posix === 'node_modules/' + pkg || posix.startsWith('node_modules/' + pkg + '/')) return pkg
    const flat = pkg.replace('/', '+')
    if (posix.startsWith('node_modules/.pnpm/' + flat + '@')) return pkg
  }
  return ''
}

async function walkStandalone(dir, baseReal) {
  const stack = [dir]
  while (stack.length) {
    const current = stack.pop()
    for (const entry of await readdir(current)) {
      const full = join(current, entry)
      const rel = relative(dir, full)
      const info = await lstat(full)
      if (secretNameRe.test(entry) || secretSuffixRe.test(entry))
        throw Error('Forbidden secret or local state file in standalone output: ' + rel)
      if (info.isSymbolicLink()) {
        const target = await realpath(full)
        if (target !== baseReal && !target.startsWith(baseReal + sep))
          throw Error('Symlink escapes standalone root: ' + rel)
        continue
      }
      const badPkg = isForbiddenPackagePath(rel)
      if (badPkg) throw Error('Forbidden development package in standalone output: ' + badPkg + ' (' + rel + ')')
      if (info.isDirectory()) {
        if (entry === '.scratch' || entry === '.aletheia-portal' || (!rel.includes(sep) && (entry === 'src' || entry === 'tests' || entry === 'tools')))
          throw Error('Forbidden workspace or source directory in standalone output: ' + rel)
        stack.push(full)
      } else if (info.isFile()) {
        const inNodeModules = rel === 'node_modules' || rel.startsWith('node_modules' + sep)
        if (!inNodeModules && entry.endsWith('.map')) throw Error('Source map in standalone output: ' + rel)
        if (!inNodeModules && /\.(?:ts|tsx)$/.test(entry))
          throw Error('Raw TypeScript source file in standalone output: ' + rel)
        if (!inNodeModules && /\.(js|mjs|cjs|json|html|rsc|txt)$/.test(entry)) await checkTextFile(full, rel)
      }
    }
  }
}

async function checkStandalone(dir, requireStatic) {
  const resolved = resolve(dir)
  for (const needed of ['server.js', 'package.json', '.next/BUILD_ID', '.next/server', 'node_modules']) {
    if (!existsSync(join(resolved, needed)))
      throw Error('Standalone output missing required entry: ' + needed)
  }
  if (requireStatic) {
    const staticDir = join(resolved, '.next/static')
    if (!existsSync(staticDir)) throw Error('Standalone output missing required .next/static assets')
    const staticEntries = await readdir(staticDir, { recursive: true })
    if (!staticEntries.some((item) => /\.(js|css|woff2?)$/.test(item)))
      throw Error('Standalone .next/static holds no static web assets')
  }
  const baseReal = await realpath(resolved)
  await walkStandalone(resolved, baseReal)
}

const args = process.argv.slice(2)
if (args[0] === '--standalone') {
  if (!args[1] || args.length !== 2) throw Error('Usage: node tools/check-build.mjs --standalone <dir>')
  await checkStandalone(args[1], true)
  console.log('Standalone production bundle checked:', args[1])
} else if (args.length === 0) {
  for (const root of ['.next/static', '.next/server']) await scanBuildDir(root)
  if (existsSync('.next/standalone')) await checkStandalone('.next/standalone', false)
  console.log('Production server and static bundles checked')
} else {
  throw Error('Unexpected arguments: ' + args.join(' '))
}
