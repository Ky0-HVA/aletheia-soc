import createClient from 'openapi-fetch'
import type { paths } from '../generated/api'
import { routes } from '../generated/routes'
import type { Model } from './contracts'

export class Failure extends Error {
  constructor(
    public status: number,
    public info?: Model['SourceUnreadable'] | Model['TooManyRequests'] | Model['Invalid'],
  ) {
    super('read failed')
  }
}
export function reader(mock: string, signedOut: () => void) {
  const api = createClient<paths>({
    cache: 'no-store',
    credentials: 'same-origin',
    headers: process.env.NODE_ENV === 'development' && mock ? { 'x-mock': mock } : {},
  })
  async function read<T>(req: Promise<{ response: Response; data?: T; error?: unknown }>) {
    const { response, data, error } = await req.catch((error: unknown) => {
      if (error instanceof Error && error.name === 'AbortError') throw error
      throw new Failure(502)
    })
    if (response.status === 401) signedOut()
    if (!response.headers.get('content-type')?.includes('application/json')) throw new Failure(502)
    if (!response.ok || !data) throw new Failure(response.status, error as Failure['info'])
    return data
  }
  const byId = (id: number, signal: AbortSignal) => ({ params: { path: { case_id: id } }, signal })
  // Reserve capacity for session and Case reads while the matrix loads cited lines.
  const pending: (() => void)[] = []
  let free = 3
  async function line(id: number, run_id: string, ref: string, signal: AbortSignal) {
    if (free > 0) free--
    else await new Promise<void>((resolve) => pending.push(resolve))
    try {
      signal.throwIfAborted()
      return await read(
        api.GET(routes.getCitedLine, { params: { path: { case_id: id, ref }, query: { run_id } }, signal }),
      )
    } finally {
      const next = pending.shift()
      if (next) next()
      else free++
    }
  }
  return {
    session: (signal: AbortSignal) => read(api.GET(routes.getSession, { signal })),
    detail: (id: number, signal: AbortSignal) => read(api.GET(routes.getCase, byId(id, signal))),
    group: (id: number, signal: AbortSignal) => read(api.GET(routes.getCaseGroup, byId(id, signal))),
    matrix: (id: number, signal: AbortSignal) => read(api.GET(routes.getMatrix, byId(id, signal))),
    report: (id: number, signal: AbortSignal) => read(api.GET(routes.getReport, byId(id, signal))),
    line,
    cases: (signal: AbortSignal, cursor?: string, waiting?: boolean) =>
      read(api.GET(routes.listCases, { params: { query: { cursor, limit: 50, waiting } }, signal })),
    alerts: (signal: AbortSignal, cursor?: string) =>
      read(api.GET(routes.listAlerts, { params: { query: { cursor, limit: 50 } }, signal })).then((page) => ({
        ...page,
        items: page.items.map((row) => ('case' in row ? row : { ...row, case: null })),
      })),
    audit: (signal: AbortSignal, cursor?: string) =>
      read(api.GET(routes.listAccessLog, { params: { query: { cursor, limit: 50 } }, signal })),
  }
}
