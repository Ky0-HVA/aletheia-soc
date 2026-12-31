import { useState } from 'react'
import { Calculator, ChevronDown, ChevronUp, FileSearch, Layers3, Radio } from 'lucide-react'
import { tactics, type Alert, type AlertEvent } from '@/lib/observations'
import { analyzeAlertScoring } from './case-brief'
import { CaseLink } from './lists'
import { SafeMarkdown, State, useText, visible, utc } from './common'

export function AlertDetail({ row, link = false }: { row: Alert; link?: boolean }) {
  const t = useText()
  const scoring = analyzeAlertScoring(row)
  return (
    <>
      <h3>
        <FileSearch />
        {visible(row.rule_id)}
      </h3>
      <div className="line">
        <span className={'severity ' + row.severity}>{row.severity}</span>
        <State value={row.state} /> · {utc(row.received_at)}
        {link && row.case && <CaseLink scope={row.case} />}
      </div>
      <div className="alert-scoring-box">
        <div className="line">
          <Calculator />
          <b>{t(scoring.engineVi, scoring.engineEn)}</b>
          <span className={scoring.usesThreatScore ? 'pill-meta score-active' : 'pill-meta'}>
            {scoring.usesThreatScore
              ? typeof scoring.recordedScore === 'number'
                ? `ThreatScore: ${scoring.recordedScore}`
                : 'ThreatScore: UNKNOWN'
              : 'ThreatScore · UNKNOWN'}
          </span>
        </div>
        <p>{t(scoring.whyAlertSummaryVi, scoring.whyAlertSummaryEn)}</p>
        {scoring.contributors.length > 0 && (
          <ul className="score-contrib-list">
            {scoring.contributors.map((c) => (
              <li key={c.key}>
                <code>{visible(c.key)}</code>
                <b>+{String(c.weight)}</b>
              </li>
            ))}
          </ul>
        )}
      </div>
      <small>{visible(row.alert_key)}</small>
      <pre className="alert-raw" aria-label={t('Alert gốc', 'Original alert')} tabIndex={0}>
        <SafeMarkdown text={row.alert_json} plain />
      </pre>
    </>
  )
}
type Show = { showAlert: (row: Alert) => void }
export function AlertResult({ row, showAlert, link = true }: Show & { row: Alert; link?: boolean }) {
  return (
    <article className="result">
      <Radio />
      <button className="quiet" onClick={() => showAlert(row)}>
        {visible(row.rule_id)}
        <FileSearch />
      </button>
      <span className={'severity ' + row.severity}>{row.severity}</span>
      <small>
        <State value={row.state} /> · {utc(row.received_at)}
      </small>
      {link && row.case && <CaseLink scope={row.case} />}
    </article>
  )
}
export function Stages({
  events,
  compact = false,
  onChain,
  showAlert,
}: Show & { events: AlertEvent[]; compact?: boolean; onChain?: () => void }) {
  const t = useText()
  const [all, expand] = useState(!compact)
  const [active, select] = useState<string>()
  const groups = tactics.map(([id, label]) => ({
    id,
    label,
    hits: events.filter((e) => e.tactics.includes(id)),
  }))
  const untagged = events.filter((e) => !e.tactics.length)
  const selected =
    active === 'untagged'
      ? { label: t('Chưa gắn tactic', 'Untagged'), hits: untagged }
      : groups.find((g) => g.id === active)
  const displayed = all ? groups : groups.filter((g) => g.hits.length)
  function toggle(id: string) {
    select(active === id ? undefined : id)
  }
  return (
    <section className={'stages' + (compact ? ' compact' : '')}>
      <div className="stage-head">
        <h2>
          <Layers3 />
          MITRE ATT&amp;CK
        </h2>
        {onChain && (
          <button className="quiet chain-button" onClick={onChain}>
            Cyber Kill Chain
          </button>
        )}
        {!compact && <small>{t('Số Alert theo Tactic', 'Alerts by tactic')}</small>}
        {untagged.length > 0 && (
          <button className="quiet" aria-pressed={active === 'untagged'} onClick={() => toggle('untagged')}>
            {untagged.length} {t('chưa gắn tactic', 'untagged')}
          </button>
        )}
        {compact && (
          <button
            className="quiet"
            aria-expanded={all}
            onClick={() => {
              expand(!all)
              select(undefined)
            }}
          >
            {all ? (
              <>
                {t('Thu gọn', 'Collapse')} <ChevronUp />
              </>
            ) : (
              <>
                {t('Xem đủ', 'Show all')} {groups.length}
                <ChevronDown />
              </>
            )}
          </button>
        )}
      </div>
      {compact && !events.length && (
        <small className="partial">{t('Chưa có Alert liên kết đọc được', 'No readable linked alerts')}</small>
      )}
      {displayed.length > 0 && (
        <div className={'stage-strip' + (all ? ' full' : '')}>
          {displayed.map(({ id, label, hits }) => (
            <button
              key={id}
              className={'stage' + (hits.length ? ' tagged' : '')}
              aria-pressed={active === id}
              data-tactic={id}
              title={id + ' · ' + label}
              onClick={() => toggle(id)}
            >
              <span className="stage-top">
                <span className="stage-id">{id}</span>
                <strong>{hits.length || '—'}</strong>
              </span>
              <span className="stage-name">{label}</span>
            </button>
          ))}
        </div>
      )}
      {selected && (
        <div className="stage-results">
          <small>
            {selected.label} {active !== 'untagged' && ' · ' + active} ·{' '}
            {selected.hits.length
              ? selected.hits.length + ' alert'
              : t('Chưa thấy nhãn này trong Alert đã đọc', 'No matching tag in available alerts')}
          </small>
          {selected.hits.map(({ id, alert }) => (
            <AlertResult key={id} row={alert} showAlert={showAlert} link={!compact} />
          ))}
        </div>
      )}
    </section>
  )
}
