import { readFile } from 'node:fs/promises'
import { isIP } from 'node:net'
import { routes } from '../generated/routes'

// Only server-side configuration. The ingress must overwrite X-Real-IP on every request.
export function signInUrl() {
  try {
    const login = new URL(process.env.IRIS_SIGN_IN_URL ?? '')
    const portal = new URL(process.env.PORTAL_ORIGIN ?? '')
    if (
      login.hostname === portal.hostname &&
      login.protocol === 'https:' &&
      portal.protocol === 'https:' &&
      portal.href === portal.origin + '/' &&
      login.pathname === '/login' &&
      !login.username &&
      !login.password &&
      !login.search &&
      !login.hash &&
      login.origin !== portal.origin &&
      process.env.PORTAL_BACKEND_URL &&
      process.env.PORTAL_CREDENTIAL_FILE
    )
      return login.href
  } catch {
    /* Unconfigured deployment */
  }
  return ''
}

const allowed = Object.values(routes).map(
  (route) =>
    new RegExp('^' + route.replace('{case_id}', '[A-Za-z0-9_-]+').replace('{ref}', '[A-Za-z0-9_-]+') + '$'),
)
const noStore = { 'Cache-Control': 'private, no-store' }
function empty(status: number) {
  return new Response(null, { status, headers: noStore })
}

export async function forward(request: Request) {
  const { pathname, search } = new URL(request.url)
  if (request.method !== 'GET') return empty(405)
  if (!allowed.some((pattern) => pattern.test(pathname))) return empty(404)
  if (!signInUrl()) return empty(503)
  if (request.headers.get('host') !== new URL(process.env.PORTAL_ORIGIN!).host) return empty(403)
  const address = request.headers.get('x-real-ip') ?? ''
  if (!isIP(address)) return empty(502)
  const sessions = (request.headers.get('cookie') ?? '')
    .split(';')
    .map((v) => v.trim())
    .filter((v) => v.startsWith('session='))
  const headers = new Headers({ 'X-Portal-Client-Address': address })
  if (sessions.length === 1 && /^session=[A-Za-z0-9_.-]+$/.test(sessions[0]!))
    headers.set('Cookie', sessions[0]!)
  try {
    const base = new URL(process.env.PORTAL_BACKEND_URL!)
    if (
      !['http:', 'https:'].includes(base.protocol) ||
      base.pathname !== '/' ||
      base.username ||
      base.password ||
      base.search ||
      base.hash
    )
      return empty(502)
    const credential = (await readFile(process.env.PORTAL_CREDENTIAL_FILE!, 'utf8')).trim()
    if (!/^[\x21-\x7e]{32,512}$/.test(credential)) return empty(502)
    headers.set('Authorization', 'Bearer ' + credential)
    const upstream = await fetch(base.origin + pathname + search, {
      headers,
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(30000)]),
    })
    const type = upstream.headers.get('content-type') ?? ''
    if (!/^application\/json(?:\s*;|$)/i.test(type)) {
      await upstream.body?.cancel()
      return empty(upstream.status === 403 ? 403 : 502)
    }
    return new Response(await upstream.arrayBuffer(), {
      status: upstream.status,
      headers: { ...noStore, 'Content-Type': type },
    })
  } catch {
    return empty(502)
  }
}
