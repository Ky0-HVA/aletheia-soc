'use client'
import { isOpenCaseState } from '@/lib/contracts'
import { useState } from 'react'
import {
  ArrowRight,
  CalendarDays,
  ChartColumn,
  Clock3,
  DatabaseZap,
  FolderOpen,
  LayoutDashboard,
  Monitor,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { alertEvents, tactics, type Alert, type AlertEvent } from '@/lib/observations'
import { Status, useAlerts, useCases, type CaseRow } from './inventory'
import { CaseLink } from './lists'
import { usePortal } from './shell'
import { Drawer, useText, visible, utc } from './common'
import { AlertDetail, AlertResult, Stages } from './stages'

const severity = ['Fatal', 'Critical', 'High', 'Medium', 'Low', 'Informational', 'UNKNOWN']
const day = (at: string) => at.slice(0, 10)
function Trend({ cases, events }: { cases: CaseRow[]; events: AlertEvent[] }) {
  const t = useText()
  const times = [...cases.map((c) => c.opened_at), ...events.map((e) => e.alert.received_at)]
  const bins = [...new Set(times.filter((at) => at !== 'UNKNOWN').map((at) => at.slice(0, 13)))].sort()
  const data = bins.map((hour) => ({
    hour,
    cases: cases.filter((c) => c.opened_at.startsWith(hour)).length,
    alerts: events.filter((e) => e.alert.received_at.startsWith(hour)).length,
  }))
  const max = Math.max(1, ...data.flatMap((d) => [d.cases, d.alerts]))
  return (
    <section className="activity">
      <div className="bar">
        <h2>
          <ChartColumn />
          {t('Giờ có hoạt động', 'Active hours')} · UTC
        </h2>
        <small>
          <i />
          Case <i />
          Alert
        </small>
      </div>
      <div className="plot">
        {data.map((d) => (
          <div className="bin" key={d.hour}>
            <div className="pair">
              {[d.cases, d.alerts].map((n, i) => (
                <span
                  key={i}
                  style={{ height: (n * 100) / max + '%' }}
                  aria-label={(i ? 'Alert ' : 'Case ') + n}
                >
                  <b>{n}</b>
                </span>
              ))}
            </div>
            <small>
              {d.hour.slice(8, 10)}/{d.hour.slice(5, 7)} · {d.hour.slice(11)}:00
            </small>
          </div>
        ))}
        {!data.length && <small>{t('Chưa có mốc thời gian', 'No timestamps available')}</small>}
      </div>
    </section>
  )
}
function Exposure({ events, showAlert }: { events: AlertEvent[]; showAlert: (row: Alert) => void }) {
  const t = useText()
  const groups = new Map<string, { kind: string; value: string; rows: AlertEvent[] }>()
  for (const e of events) {
    const nodes = [...e.destinations, ...(e.source ? [{ kind: 'source', value: e.source }] : [])]
    for (const n of nodes) {
      const key = JSON.stringify([e.alert.tenant_id, n.kind, n.value])
      const group = groups.get(key) ?? { ...n, rows: [] }
      group.rows.push(e)
      groups.set(key, group)
    }
  }
  const labels: Record<string, string> = {
    source: t('IP nguồn', 'Source IP'),
    ip: t('IP đích', 'Target IP'),
    host: 'Endpoint',
    workload: 'Workload',
  }
  return (
    <section className="targets">
      <div className="bar">
        <h2>
          <Monitor />
          {t('IP và Endpoint liên quan', 'Observed IPs and endpoints')}
        </h2>
        <small>Alert</small>
      </div>
      {[...groups]
        .sort((a, b) => b[1].rows.length - a[1].rows.length)
        .slice(0, 10)
        .map(([id, g]) => (
          <details key={id}>
            <summary>
              <span>{labels[g.kind]}</span>
              <b>{visible(g.value)}</b>
              <strong>{g.rows.length}</strong>
              <ArrowRight />
            </summary>
            {g.rows.map((e) => (
              <AlertResult key={e.id} row={e.alert} showAlert={showAlert} />
            ))}
          </details>
        ))}
      {!groups.size && <p>{t('Chưa xác định được IP hoặc Endpoint', 'No IP or endpoint identified')}</p>}
    </section>
  )
}
export function Dashboard() {
  const t = useText()
  const { href, mock } = usePortal()
  const a = useAlerts(),
    c = useCases()
  const [date, filter] = useState('')
  const [row, show] = useState<Alert>()
  const [level, setLevel] = useState('')
  const { events, unreadable } = alertEvents(a.isSuccess ? a.data.rows : [])
  const cases = c.isSuccess ? c.data.rows : []
  const times = [...cases.map((c) => c.opened_at), ...events.map((e) => e.alert.received_at)]
  const days = [...new Set(times.filter((at) => at !== 'UNKNOWN').map(day))].sort().reverse()
  const undated = times.filter((d) => d === 'UNKNOWN').length
  const inRange = (at: string) => !date || date === day(at)
  const alerts = events.filter((e) => inRange(e.alert.received_at))
  const selected = cases.filter((c) => inRange(c.opened_at))
  const open = selected
    .filter((c) => isOpenCaseState(c.state))
    .sort(
      (a, b) =>
        severity.indexOf(a.severity) - severity.indexOf(b.severity) || Number(b.waiting) - Number(a.waiting),
    )
  const filtered = open.filter((c) => !level || c.severity === level)
  const both = a.isSuccess && c.isSuccess

  const tpCount = selected.filter((x) => x.platform_verdict === 'TP').length
  const reviewCount = selected.filter((x) => x.platform_verdict === 'REVIEW').length
  const fpCount = selected.filter((x) => x.platform_verdict === 'FP').length
  const withoutVerdict = selected.length - tpCount - reviewCount - fpCount
  const activeTactics = tactics.filter(([id]) => alerts.some((e) => e.tactics.includes(id))).length

  return (
    <div className="dashboard">
      <div className="pagehead">
        <div className="line">
          <h1>
            <LayoutDashboard />
            {t('Tổng quan SOC', 'SOC overview')}
          </h1>
        </div>
        <div className="line">
          <a className="search-link" href={href(mock ? '/search' : '/alerts')}>
            <Search />
            {t('Tìm Case, IP, Rule…', 'Find case, IP, rule…')}
          </a>
          <label className="dates">
            <CalendarDays />
            <select
              value={date}
              aria-label={t('Ngày nhận Alert (UTC)', 'Alert receipt day UTC')}
              onChange={(e) => {
                filter(e.target.value)
                setLevel('')
              }}
            >
              <option value="">
                {days.length
                  ? days[days.length - 1] + (days.length > 1 ? ' – ' + days[0] : '')
                  : t('Tất cả', 'All')}
              </option>
              {days.map((d) => (
                <option key={d}>{d}</option>
              ))}
              {undated > 0 && <option>UNKNOWN</option>}
            </select>
          </label>
          <button
            aria-label={t('Tải lại', 'Reload')}
            onClick={() => {
              setLevel('')
              filter('')
              c.refetch()
              a.refetch()
            }}
          >
            <RefreshCw />
          </button>
        </div>
      </div>

      <div className="scope-line">
        <Status query={c} name="Case" />
        <Status query={a} name="Alert" />
        {unreadable > 0 && <small className="warn">{unreadable} Alert · UNKNOWN</small>}
        {both && !date && undated > 0 && (
          <small>
            {undated} {t('bản ghi thiếu thời gian', 'undated records')}
          </small>
        )}
        {a.isSuccess && (
          <small className="end">{t('Đã loại Alert trùng', 'Duplicate alerts excluded')}</small>
        )}
      </div>

      <section className="exec-kpis" aria-label={t('Chỉ số điều hành SOC', 'SOC overview KPIs')}>
        <article className="kpi-card">
          <small>{t('Case đang mở', 'Open Cases')}</small>
          <strong>{c.isSuccess ? open.length : '—'}</strong>
          <span>{c.isSuccess ? `${selected.length} ${t('Case đã tải', 'total loaded')}` : '—'}</span>
        </article>
        <article className="kpi-card warn-card">
          <small>{t('Chờ analyst', 'Waiting for analyst')}</small>
          <strong>{c.isSuccess ? open.filter((x) => x.waiting).length : '—'}</strong>
        </article>
        <article className="kpi-card">
          <small>{t('Alert sau khi loại trùng', 'Unique alerts')}</small>
          <strong>{a.isSuccess ? alerts.length : '—'}</strong>
        </article>
        <article className="kpi-card">
          <small>{t('AI · TP / REVIEW / FP', 'AI · TP / REVIEW / FP')}</small>
          <strong>{c.isSuccess ? `${tpCount} / ${reviewCount} / ${fpCount}` : '—'}</strong>
          {c.isSuccess && withoutVerdict > 0 && (
            <span>
              {withoutVerdict} {t('chưa có kết luận', 'no verdict')}
            </span>
          )}
        </article>
        <article className="kpi-card">
          <small>{t('Tactic đã ghi nhận', 'Tagged tactics')}</small>
          <strong>{a.isSuccess ? `${activeTactics} / ${tactics.length}` : '—'}</strong>
        </article>
      </section>

      {mock && (
        <section
          className="ingest-strip"
          aria-label={t('Giám sát nguồn log và điều chỉnh Rule/SOP', 'Log Pipeline & Rule Operations')}
        >
          <div className="ingest-strip-item">
            <DatabaseZap />
            <div>
              <b>{t('Nguồn log và Parser', 'Log sources and parsers')}</b>
              <small>{t('Lưu lượng và chất lượng · 7 ngày', 'Volume and quality · 7 days')}</small>
            </div>
            <a className="link" href={href('/ingestion')}>
              {t('Kiểm tra log', 'Inspect logs')}
              <ArrowRight />
            </a>
          </div>
          <div className="ingest-strip-item">
            <ShieldCheck />
            <div>
              <b>{t('Sigma, Playbook và SOP', 'Sigma, Playbooks and SOPs')}</b>
              <small>{t('Mô phỏng tác động của bản nháp', 'Simulate draft impact')}</small>
            </div>
            <a className="link" href={href('/detections')}>
              {t('So sánh', 'Compare')}
              <ArrowRight />
            </a>
          </div>
        </section>
      )}

      <div className="dashboard-grid">
        {both && <Trend cases={selected} events={alerts} />}
        {c.isSuccess && (
          <section className="load">
            <div className="bar">
              <h2>
                <ShieldAlert />
                {t('Case đang mở theo mức độ nghiêm trọng', 'Open Cases by Severity')}
              </h2>
              <a className="link" href={href('/cases?waiting=true')}>
                <Clock3 />
                {t('Hàng đợi', 'Queue')}
                <ArrowRight />
              </a>
            </div>
            <div className="breakdown">
              {severity.map((s) => {
                const n = open.filter((c) => c.severity === s).length
                return (
                  n > 0 && (
                    <button key={s} aria-pressed={level === s} onClick={() => setLevel(level === s ? '' : s)}>
                      <span className={'severity ' + s}>{s}</span>
                      <span className="severity-track" aria-hidden="true">
                        <i className={s} style={{ width: (100 * n) / open.length + '%' }} />
                      </span>
                      <b>{n}</b>
                    </button>
                  )
                )
              })}
              {!open.length && <small>{t('Chưa thấy Case mở', 'No open cases in view')}</small>}
            </div>
          </section>
        )}
      </div>

      {a.isSuccess && <Stages key={date} events={alerts} showAlert={show} />}

      <div className="dashboard-grid">
        {c.isSuccess && (
          <section className="priorities">
            <div className="bar">
              <h2>
                <FolderOpen />
                {t('Case ưu tiên', 'Priority cases')}
              </h2>
              <small>
                {level || t('Đang mở', 'Open')} · {filtered.length}
              </small>
            </div>
            {filtered.slice(0, 10).map((item) => (
              <CaseLink key={JSON.stringify(item.case)} scope={item.case}>
                <b>#{item.case.case_id}</b>
                <span className={'severity ' + item.severity}>{item.severity}</span>
                <span>{visible(item.rule_id)}</span>
                <small>{item.waiting ? t('Chờ analyst', 'Waiting') : utc(item.opened_at)}</small>
              </CaseLink>
            ))}
            {!filtered.length && (
              <p>{t('Chưa thấy Case mở trong khoảng đã chọn', 'No open case in this selection')}</p>
            )}
          </section>
        )}
        {a.isSuccess && <Exposure key={date} events={alerts} showAlert={show} />}
      </div>
      {row && (
        <Drawer title={t('Alert gốc', 'Original alert')} close={() => show(undefined)}>
          <AlertDetail row={row} link />
        </Drawer>
      )}
    </div>
  )
}
