import { useQuery } from '@tanstack/react-query'
import type { Answer } from '@/lib/contracts'
import { Failure } from '@/lib/read'
import { usePortal } from './shell'
import { Problem, Wait, useText } from './common'

export type CaseRow = Answer<'listCases'>['items'][number]
// Aggregate views only. The full lists expose the continuation to the analyst.
const pageBudget = 4
export async function collect<T>(
  load: (cursor?: string) => Promise<{ items: T[]; next: string | null; left_out?: number }>,
  allowed: (row: T) => boolean,
) {
  const seen = new Set<string>()
  const rows: T[] = []
  let omitted = 0,
    cursor: string | undefined
  do {
    const page = await load(cursor)
    if (!page.items.every(allowed)) throw new Failure(403)
    rows.push(...page.items)
    omitted += page.left_out ?? 0
    if (page.next === null) return { rows, omitted, partial: false }
    if (!page.next || seen.has(page.next)) throw new Failure(502)
    if (seen.size + 1 >= pageBudget) return { rows, omitted, partial: true }
    seen.add(page.next)
    cursor = page.next
  } while (true)
}
export function useAlerts(refetchInterval: number | false = false) {
  const { api, prefix, user } = usePortal()
  return useQuery({
    queryKey: [...prefix, 'inventory', 'alerts'],
    refetchInterval,
    queryFn: ({ signal }) =>
      collect(
        (cursor) => api.alerts(signal, cursor),
        (row) => user.tenants.includes(row.tenant_id) && (!row.case || row.tenant_id === row.case.tenant_id),
      ),
  })
}
export function useCases() {
  const { api, prefix, user } = usePortal()
  return useQuery({
    queryKey: [...prefix, 'inventory', 'cases'],
    queryFn: ({ signal }) =>
      collect(
        (cursor) => api.cases(signal, cursor),
        (row) => user.tenants.includes(row.case.tenant_id),
      ),
  })
}
export function Status({
  query,
  name,
}: {
  query: ReturnType<typeof useAlerts> | ReturnType<typeof useCases>
  name: string
}) {
  const t = useText()
  if (query.isError)
    return (
      <div className="line">
        {name} · UNKNOWN <Problem error={query.error} retry={query.refetch} />
      </div>
    )
  if (query.isPending) return <Wait />
  if (query.data.partial)
    return (
      <small className="warn">
        {name} · {query.data.rows.length} {t('đã tải · Còn trang chưa đọc', 'loaded · More pages available')}
      </small>
    )
  return query.data.omitted ? (
    <small className="warn">
      {query.data.omitted} {name} {t('bị lược', 'omitted')}
    </small>
  ) : null
}
