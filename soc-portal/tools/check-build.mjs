import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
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
for (const root of ['.next/static', '.next/server']) {
  for (const file of await readdir(root, { recursive: true })) {
    if (file.endsWith('.map')) throw Error('Source map in ' + file)
    if (!/\.(js|json|html|rsc|txt)$/.test(file)) continue
    const text = await readFile(join(root, file), 'utf8')
    const hit = markers.find((marker) => text.includes(marker))
    if (hit) throw Error('Development data or tooling in ' + file + ' (' + hit + ')')
  }
}
console.log('Production server and static bundles checked')
