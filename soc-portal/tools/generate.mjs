import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { compile } from 'json-schema-to-typescript'
import openapiTS, { astToString } from 'openapi-typescript'

const dir = '../.aletheia-portal/review/'
const bundleReady = ['openapi', 'analyst', 'fixtures'].every((key) => existsSync(dir + key + '.json'))
const needsSamples =
  existsSync('src/lib/mock.ts') && (await readFile('src/lib/mock.ts', 'utf8')).includes('samples.json')

const loadFromSource = () => {
  const python = process.env.PYTHON || 'python3'
  const code = [
    'import json, sys',
    "sys.path[:0] = ['python', 'scripts']",
    'import portal_review_contract as rc, portal_analyst_review as ar',
    'api = rc.openapi()',
    'bad = rc.verify(api)',
    "if bad: raise SystemExit('; '.join(bad))",
    "print(json.dumps({'api': api, 'schema': ar.ReviewDraft.model_json_schema(), 'version': rc.VERSION}))",
  ].join('\n')
  return JSON.parse(execFileSync(python, ['-B', '-c', code], { cwd: '..', encoding: 'utf8' }))
}

let api
let reviewSchema
let local = null
let mock = null

if (bundleReady) {
  ;[api, local, mock] = await Promise.all(
    ['openapi', 'analyst', 'fixtures'].map(async (key) =>
      JSON.parse(await readFile(dir + key + '.json', 'utf8')),
    ),
  )
  if (
    !local.local_only ||
    !mock.synthetic ||
    [local, mock].some((doc) => doc.contract_version !== api.info.version)
  )
    throw Error('Inconsistent contract bundle')
  reviewSchema = local.schema
} else if (
  !needsSamples &&
  existsSync('../scripts/portal_review_contract.py') &&
  existsSync('../scripts/portal_analyst_review.py')
) {
  const generated = loadFromSource()
  if (generated.version !== generated.api.info.version) throw Error('Inconsistent contract version')
  api = generated.api
  reviewSchema = generated.schema
} else {
  throw Error('Missing contract bundle under ../.aletheia-portal/review/; build Portal contracts first')
}

const routes = {}
for (const [path, item] of Object.entries(api.paths)) {
  if (item.get?.['x-release'] !== 1 || item.get['x-plane'] !== 'read') {
    delete api.paths[path]
    continue
  }
  api.paths[path] = { get: item.get }
  routes[item.get.operationId] = path
}
if (Object.keys(routes).length !== 9) throw Error('Review the release 1 routes')
await mkdir('src/generated', { recursive: true })
const save = async (name, data) => {
  const path = 'src/generated/' + name
  if (!existsSync(path) || (await readFile(path, 'utf8')) !== data) await writeFile(path, data)
}
await save('api.d.ts', astToString(await openapiTS(api)))
await save('routes.ts', 'export const routes = ' + JSON.stringify(routes, null, 2) + ' as const\n')
await save(
  'review.d.ts',
  await compile(reviewSchema, 'ReviewDraft', { unknownAny: true, additionalProperties: false }),
)
if (local && mock) {
  await save(
    'samples.json',
    JSON.stringify(
      Object.fromEntries(Object.entries(mock.fixtures).filter(([, f]) => Object.hasOwn(routes, f.operation))),
    ),
  )
  await save('expectations.json', JSON.stringify(local))
  console.log(
    'Portal',
    api.info.version,
    '·',
    Object.keys(routes).length,
    'GET ·',
    Object.keys(mock.fixtures).length,
    'HTTP samples in source',
  )
} else {
  console.log('Portal', api.info.version, '·', Object.keys(routes).length, 'GET · contract generated from source')
}
