import { useEffect, useState } from 'react'
import { Layers3 } from 'lucide-react'
import type { Line } from '@/lib/contracts'
import { lineEvent, timeline, type Alert, type AlertEvent } from '@/lib/observations'
import { RefButton, useText, utc, visible } from './common'
import { Stages } from './stages'

const phases = [
  'Reconnaissance',
  'Weaponization',
  'Delivery',
  'Exploitation',
  'Installation',
  'Command and Control',
  'Actions on Objectives',
]

// ATT&CK tags on an alert do not assign phases to individual log events.
// Keep the analyst's working labels in this investigation only, keyed by the cited line.
export function CaseStages({
  shown,
  events,
  lines,
  showAlert,
  open,
  partial,
}: {
  shown: boolean
  events?: AlertEvent[]
  lines: Line[]
  partial: boolean
  showAlert: (row: Alert) => void
  open: (ref: string) => void
}) {
  const t = useText()
  const [manual, switchMode] = useState(false)
  const [labels, assign] = useState<Record<string, string>>({})
  const [filter, select] = useState('')
  useEffect(() => {
    const clear = () => assign({})
    window.addEventListener('pagehide', clear)
    return () => window.removeEventListener('pagehide', clear)
  }, [])
  if (!shown) return null
  if (!manual && events)
    return <Stages compact events={events} showAlert={showAlert} onChain={() => switchMode(true)} />
  const ordered = timeline(lines.map(lineEvent))
  const displayed = ordered.filter((e) => !filter || labels[e.id] === filter)
  return (
    <section className="stages phase-review">
      <div className="stage-head">
        <h2>
          <Layers3 />
          Cyber Kill Chain
        </h2>
        {events && (
          <button className="quiet" onClick={() => switchMode(false)}>
            MITRE ATT&amp;CK
          </button>
        )}
      </div>
      <div className="stage-strip full">
        {phases.map((phase, i) => {
          const count = ordered.filter((e) => labels[e.id] === phase).length
          return (
            <button
              key={phase}
              className={'stage' + (count ? ' tagged' : '')}
              aria-pressed={phase === filter}
              onClick={() => select(phase === filter ? '' : phase)}
            >
              <span className="stage-top">
                <span className="stage-id">0{i + 1}</span>
                <strong>{count || '—'}</strong>
              </span>
              <span className="stage-name">{phase}</span>
            </button>
          )
        })}
      </div>
      <div className="phase-note">
        <small>
          {t(
            'Analyst gắn tạm theo dòng log · Mất khi rời Case',
            'Analyst labels by line · Lost on leaving the case',
          )}
        </small>
        {partial && <small className="warn">{t('Thiếu bằng chứng', 'Incomplete evidence')}</small>}
        {filter && (
          <button className="quiet" onClick={() => select('')}>
            {t('Bỏ lọc', 'Clear filter')}
          </button>
        )}
      </div>
      {!displayed.length && (
        <p>
          {filter
            ? t('Chưa gắn dòng nào cho giai đoạn này', 'No lines assigned to this phase')
            : t('Chưa có dòng đọc được', 'No readable lines')}
        </p>
      )}
      {displayed.map((e) => {
        const ref = e.line!.ref
        return (
          <article key={e.id} className="phase-line">
            <RefButton name={ref} onOpen={open} />
            <div>
              <b>{visible(e.action)}</b>
              <small>{utc(e.at)}</small>
            </div>
            <select
              aria-label={t('Giai đoạn', 'Phase') + ' ' + ref}
              value={labels[e.id] ?? ''}
              onChange={(ev) => {
                const value = ev.target.value
                assign((prev) => ({ ...prev, [e.id]: value }))
                select('')
              }}
            >
              <option value="">{t('Chưa gắn', 'Unassigned')}</option>
              {phases.map((label) => (
                <option key={label}>{label}</option>
              ))}
            </select>
          </article>
        )
      })}
    </section>
  )
}
