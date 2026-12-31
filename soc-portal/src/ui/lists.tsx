'use client'
import { isOpenCaseState } from '@/lib/contracts'
import { useInfiniteQuery } from '@tanstack/react-query'
import { useSearchParams } from 'next/navigation'
import {
  UserCheck,
  KeyRound,
  ShieldCheck,
  ArrowRight,
  Clock3,
  FolderOpen,
  RefreshCw,
  Radio,
  History,
  TriangleAlert,
  BrainCircuit,
} from 'lucide-react'
import { usePortal } from './shell'
import { Failure } from '@/lib/read'
import { Wait, Problem, State, Verdict, utc, useText, visible } from './common'
import { AlertQueue } from './alert-queue'
import type { Scope } from '@/lib/contracts'
export function CaseLink({ scope, children }: { scope: Scope; children?: React.ReactNode }) {
  const { href } = usePortal()
  return (
    <a
      className="link"
      href={href('/cases/' + scope.case_id + '?epoch=' + encodeURIComponent(scope.iris_epoch))}
    >
      {children ?? '#' + scope.case_id}
      <ArrowRight />
    </a>
  )
}
export function Lists({ kind }: { kind: 'cases' | 'alerts' | 'audit' }) {
  const { prefix, api, user, href, mock } = usePortal()
  const waiting = useSearchParams().get('waiting') === 'true'
  const t = useText()
  const Icon = { cases: FolderOpen, alerts: Radio, audit: History }[kind]
  const title = {
    cases: t('Hàng đợi Case và Alert', 'Cases & Alerts'),
    alerts: t('Luồng Alert · Triage', 'Alert Stream · Triage'),
    audit: t('Nhật ký truy cập', 'Access log'),
  }[kind]
  const list = useInfiniteQuery({
    queryKey: [...prefix, kind, waiting],
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ signal, pageParam }) => {
      const page = await api[kind](signal, pageParam, waiting || undefined)
      const ok = page.items.every((row) => {
        if ('pivot' in row) return user.tenants.includes(row.case.tenant_id)
        if ('alert_json' in row)
          return user.tenants.includes(row.tenant_id) && (!row.case || row.tenant_id === row.case.tenant_id)
        if ('kind' in row && row.kind === 'no_tenant' && user.role === 'soc_analyst') return false
        if ('kind' in row && row.kind === 'tenant') return user.tenants.includes(row.tenant_id)
        return true
      })
      if (!ok) throw new Failure(403)
      return page
    },
    getNextPageParam: (r) => r.next,
  })
  const pages = list.data?.pages ?? []
  const rows = pages.flatMap((p) => [...p.items])
  const leftOut = pages.reduce((n, p) => n + ('left_out' in p ? p.left_out : 0), 0)

  const caseStats =
    kind === 'cases' && list.isSuccess
      ? {
          open: rows.filter((r) => 'pivot' in r && isOpenCaseState(r.state)).length,
          waitingCount: rows.filter((r) => 'pivot' in r && isOpenCaseState(r.state) && r.waiting).length,
          critHigh: rows.filter((r) => 'pivot' in r && ['Critical', 'High', 'Fatal'].includes(r.severity))
            .length,
        }
      : undefined
  const alertStats =
    kind === 'alerts' && list.isSuccess
      ? {
          open: rows.filter((r) => 'alert_json' in r && r.state === 'open').length,
          linked: rows.filter((r) => 'alert_json' in r && 'case' in r && Boolean(r.case)).length,
          critHigh: rows.filter(
            (r) => 'alert_json' in r && ['Critical', 'High', 'Fatal'].includes(r.severity),
          ).length,
        }
      : undefined

  return (
    <div className="queue-page">
      <div className="pagehead">
        <div className="line">
          <h1>
            <Icon />
            {title}
          </h1>
          <span className="pill-meta">DFIR-IRIS · UTC</span>
        </div>
        <div className="line">
          {caseStats && (
            <div className="queue-kpis">
              <span className="kpi-chip">
                <b>{rows.length}</b> {t('Case đã tải', 'Loaded')}
              </span>
              <span className="kpi-chip">
                <b>{caseStats.open}</b> {t('Đang mở', 'Open')}
              </span>
              <span className="kpi-chip warn-chip">
                <b>{caseStats.waitingCount}</b> {t('Chờ analyst', 'Waiting')}
              </span>
              <span className="kpi-chip crit-chip">
                <b>{caseStats.critHigh}</b> Critical/High
              </span>
            </div>
          )}
          {alertStats && (
            <div className="queue-kpis">
              <span className="kpi-chip">
                <b>{rows.length}</b> Alert
              </span>
              <span className="kpi-chip">
                <b>{alertStats.open}</b> {t('Đang mở', 'Open')}
              </span>
              <span className="kpi-chip">
                <b>{alertStats.linked}</b> {t('Đã gắn với Case', 'Linked Case')}
              </span>
              <span className="kpi-chip crit-chip">
                <b>{alertStats.critHigh}</b> Critical/High
              </span>
            </div>
          )}
          <button onClick={() => list.refetch()}>
            <RefreshCw />
            {t('Tải lại', 'Reload')}
          </button>
        </div>
      </div>
      <section className="list">
        {(kind === 'cases' || kind === 'alerts') && (
          <div className="bar">
            <div className="filters" role="navigation" aria-label={t('Bộ lọc hàng đợi', 'Queue switcher')}>
              <a aria-current={kind === 'cases' && !waiting ? 'page' : undefined} href={href('/cases')}>
                <FolderOpen />
                {t('Hàng đợi Case', 'Case Queue')}
              </a>
              <a
                aria-current={kind === 'cases' && waiting ? 'page' : undefined}
                href={href('/cases?waiting=true')}
              >
                <Clock3 />
                {t('Chờ analyst', 'Waiting for analyst')}
              </a>
              <a aria-current={kind === 'alerts' ? 'page' : undefined} href={href('/alerts')}>
                <Radio />
                {t('Luồng Alert', 'Alert Stream')}
              </a>
            </div>
            <small>{t('Chỉ đọc', 'Read-only')}</small>
          </div>
        )}
        {kind === 'audit' && (
          <div className="bar">
            <div
              className="filters"
              role="navigation"
              aria-label={t('Quản trị và phân quyền', 'Admin & RBAC')}
            >
              <a aria-current="page" href={href('/admin/audit')}>
                <History />
                {t('Nhật ký truy cập', 'Access log')}
              </a>
              {mock && (
                <>
                  <a href={href('/admin/access')}>
                    <UserCheck />
                    {t('Phân quyền RBAC', 'RBAC permissions')}
                  </a>
                  <a href={href('/admin/privileged-audit')}>
                    <KeyRound />
                    {t('Nhật ký đặc quyền', 'Privileged audit')}
                  </a>
                  <a href={href('/admin/environment')}>
                    <ShieldCheck />
                    {t('Duyệt môi trường', 'Environment approvals')}
                  </a>
                </>
              )}
            </div>
          </div>
        )}
        {list.isPending ? (
          <Wait />
        ) : list.isError ? (
          <Problem error={list.error} retry={list.refetch} />
        ) : (
          <>
            {kind === 'cases' && (
              <div className="case-row labels">
                <span>Case</span>
                <span>Rule / Pivot</span>
                <span>{t('Mức độ', 'Severity')}</span>
                <span>{t('Tiến độ và trạng thái', 'Progress and state')}</span>
                <span>{t('Verdict AI', 'AI Verdict')}</span>
                <span>{t('Nhận Alert đầu tiên', 'First alert')}</span>
              </div>
            )}
            {kind === 'alerts' && rows.length > 0 && (
              <AlertQueue
                alerts={rows.filter((row) => 'alert_json' in row)}
                caseLink={(scope) => <CaseLink scope={scope} />}
              />
            )}
            {rows.map((row, i) => {
              if ('pivot' in row)
                return (
                  <a
                    className="case-row"
                    key={JSON.stringify(row.case)}
                    href={href(
                      '/cases/' + row.case.case_id + '?epoch=' + encodeURIComponent(row.case.iris_epoch),
                    )}
                  >
                    <strong>
                      #{row.case.case_id}
                      <small>{row.case.tenant_id}</small>
                    </strong>
                    <div>
                      <b>{visible(row.rule_id)}</b>
                      <small>{visible(row.pivot)}</small>
                    </div>
                    <span className={'severity ' + row.severity}>
                      <TriangleAlert />
                      {row.severity}
                    </span>
                    <div className="queue-state-col">
                      <State value={row.state} />
                      {row.waiting && (
                        <small className="waiting-badge">
                          <Clock3 />
                          {t('Chờ analyst', 'Waiting for analyst')}
                        </small>
                      )}
                    </div>
                    <div>
                      <span
                        className={
                          'verdict-pill ' +
                          (row.platform_verdict === 'TP'
                            ? 'negative'
                            : row.platform_verdict === 'FP'
                              ? 'positive'
                              : row.platform_verdict === 'REVIEW'
                                ? 'warn'
                                : 'muted')
                        }
                      >
                        <BrainCircuit />
                        <Verdict value={row.platform_verdict} />
                      </span>
                    </div>
                    <div className="line">
                      {utc(row.opened_at)}
                      <ArrowRight />
                    </div>
                  </a>
                )
              if ('alert_json' in row) return null
              return row.kind === 'gap' ? (
                <article className="warn" key={i}>
                  {t('Thiếu nhật ký', 'Access log gap')} · {utc(row.since)} – {utc(row.until)}
                </article>
              ) : (
                <article key={i} className="line audit-row">
                  <b>{visible(row.login)}</b>
                  <span className="pill-meta">{row.action}</span>
                  <span className={row.outcome === 'allowed' ? 'positive' : 'warn'}>{row.outcome}</span>
                  <span>
                    {row.kind === 'tenant'
                      ? row.tenant_id + ' ' + (row.case_id ? '#' + row.case_id : '')
                      : t('Không có Tenant', 'No tenant') + ' #' + row.asked_case_id}
                  </span>
                  <small className="end">
                    <code>{visible(row.address)}</code> · {utc(row.at)}
                  </small>
                </article>
              )
            })}
            {leftOut > 0 && (
              <p>
                {leftOut} {t('Alert bị lược', 'omitted Alerts')}
              </p>
            )}
            {!rows.length && !list.hasNextPage && !leftOut && (
              <p>
                {waiting
                  ? t('Không có Case nào chờ analyst', 'No cases waiting')
                  : t('Chưa có dữ liệu cho', 'No entries for') + ' ' + title}
              </p>
            )}
            {list.hasNextPage && (
              <div className="footer">
                <button onClick={() => list.fetchNextPage()} disabled={list.isFetchingNextPage}>
                  {t('Tải tiếp', 'Load more')}
                </button>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  )
}
