'use client'
import { useMemo, useState, type ReactNode } from 'react'
import { ArrowRight, BrainCircuit, UserRound, Crosshair, Monitor, Radio, Search } from 'lucide-react'
import { alertEvents, type Alert } from '@/lib/observations'
import type { Scope } from '@/lib/contracts'
import { Fold, SafeMarkdown, State, stateLabel, useText, utc, visible } from './common'
import { analyzeAlertScoring } from './case-brief'

const id = (row: Alert) => JSON.stringify([row.tenant_id, row.alert_key])
export function AlertQueue({ alerts, caseLink }: { alerts: Alert[]; caseLink: (scope: Scope) => ReactNode }) {
  const t = useText()
  const [term, search] = useState('')
  const [severity, filter] = useState('')
  const [chosen, select] = useState('')
  const query = term.trim().toLowerCase()
  const events = useMemo(
    () => new Map(alertEvents(alerts, undefined, true).events.map((event) => [event.id, event])),
    [alerts],
  )
  const rows = alerts.filter(
    (row) =>
      (!severity || row.severity === severity) &&
      (!query ||
        [
          row.tenant_id,
          row.rule_id,
          row.alert_key,
          row.case?.case_id,
          events.get(id(row))?.source,
          events.get(id(row))?.account,
          ...(events.get(id(row))?.destinations.map((d) => d.value) ?? []),
        ].some((value) =>
          String(value ?? '')
            .toLowerCase()
            .includes(query),
        )),
  )
  const active = rows.find((row) => id(row) === chosen) ?? rows[0]
  const label = t('Tìm trong Alert đã tải', 'Search loaded alerts')
  return (
    <>
      <div className="triage-filter">
        <label>
          <Search />
          <input
            aria-label={label}
            type="search"
            placeholder={t(
              'IP, host, tài khoản, Rule, Tenant hoặc mã',
              'IP, host, account, rule, tenant or ID',
            )}
            value={term}
            onChange={(e) => search(e.target.value)}
          />
        </label>
        <select
          aria-label={t('Mức độ', 'Severity')}
          value={severity}
          onChange={(e) => filter(e.target.value)}
        >
          <option value="">{t('Mọi mức độ', 'All severities')}</option>
          {[...new Set(alerts.map((a) => a.severity))].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <small role="status">
          {rows.length}/{alerts.length} {t('đã tải', 'loaded')}
        </small>
      </div>
      {!active ? (
        <p>{t('Không khớp Alert đã tải', 'No matching loaded alerts')}</p>
      ) : (
        <div className="triage-grid">
          <div className="triage-list" role="group" aria-label={label}>
            {rows.map((row) => (
              <div className="triage-row" key={id(row)} data-selected={active === row}>
                <button
                  type="button"
                  aria-pressed={active === row}
                  aria-controls="triage-detail"
                  onClick={() => select(id(row))}
                >
                  <span className={'severity ' + row.severity}>{row.severity}</span>
                  <span>
                    <b>{visible(row.rule_id)}</b>
                    <small>
                      {visible(row.tenant_id)} · {utc(row.received_at)}
                    </small>
                  </span>
                  <span className="triage-status">{stateLabel(row.state, t)}</span>
                </button>
                {row.case && caseLink(row.case)}
              </div>
            ))}
          </div>
          <AlertDetail key={id(active)} row={active} event={events.get(id(active))} />
        </div>
      )}
    </>
  )
}
function AlertDetail({
  row,
  event,
}: {
  row: Alert
  event: ReturnType<typeof alertEvents>['events'][number] | undefined
}) {
  const t = useText()
  const scoring = analyzeAlertScoring(row)
  const triage = row.triage
  return (
    <article
      id="triage-detail"
      className="stack triage-detail"
      aria-label={t('Chi tiết Alert', 'Alert detail')}
    >
      <div className="line alert-card-head">
        <Radio />
        <b>{t(scoring.engineVi, scoring.engineEn)}</b>
        <State value={row.state} />
        {scoring.usesThreatScore && (
          <span className="pill-meta">ThreatScore: {scoring.recordedScore ?? 'UNKNOWN'}</span>
        )}
      </div>
      <h2>{visible(row.rule_id)}</h2>
      <small>
        {visible(row.tenant_id)} · {utc(row.received_at)} · {visible(row.reason_code)}
      </small>
      <div className="triage-path">
        <div>
          <small>
            <Crosshair />
            {t('IP nguồn', 'Source IP')}
          </small>
          <code>{visible(event?.source ?? 'UNKNOWN')}</code>
        </div>
        {event?.source && event.destinations.length ? <ArrowRight /> : <span aria-hidden="true">·</span>}
        <div>
          <small>
            <Monitor />
            {t('Đích ghi nhận', 'Observed target')}
          </small>
          {event?.destinations.length ? (
            event.destinations.map((d) => <code key={d.kind + d.value}>{visible(d.value)}</code>)
          ) : (
            <code>UNKNOWN</code>
          )}
        </div>
      </div>
      {event?.account && (
        <div className="line">
          <UserRound />
          <code>{visible(event.account)}</code>
        </div>
      )}
      {(scoring.usesThreatScore || scoring.hasRawSensorScoreOnly) && (
        <p>{t(scoring.whyAlertSummaryVi, scoring.whyAlertSummaryEn)}</p>
      )}
      <div className="triage-decision">
        <div className="line">
          <BrainCircuit />
          <b>TORA</b>
          <span className="pill-meta">
            {triage.state === 'ok' ? triage.verdict + ' · ' + triage.confidence : stateLabel(triage.state, t)}
          </span>
        </div>
        <SafeMarkdown text={triage.why} plain />
      </div>
      <Fold title="Alert JSON">
        <code>{visible(row.alert_key)}</code>
        <pre>{visible(row.alert_json)}</pre>
      </Fold>
    </article>
  )
}
