'use client'
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useAlerts, Status } from './inventory'

import {
  Activity,
  Bell,
  FileText,
  ClockAlert,
  Boxes,
  Cloud,
  FileSearch,
  HelpCircle,
  Network,
  Monitor,
  FolderOpen,
  UserRound,
  FilterX,
} from 'lucide-react'
import {
  type AlertEvent,
  buildAttackGraph,
  lineEvent,
  mapRows,
  timeline,
  type GraphNode,
  type Observation,
} from '@/lib/observations'
import type { Line } from '@/lib/contracts'
import { useText, RefButton, utc, visible } from './common'

type Actions = { open: (ref: string) => void; showAlert: (alert: NonNullable<Observation['alert']>) => void }
type Coord = {
  x1: number
  y1: number
  x2: number
  y2: number
  confirmed: boolean
  id: string
  from: string
  to: string
}

function obsMatchesNode(obs: Observation, nodeKey: string | null) {
  if (!nodeKey) return false
  if (nodeKey.startsWith('event:')) return obs.id === nodeKey.slice(6)
  if (nodeKey.startsWith('src:') && obs.source === nodeKey.slice(4)) return true
  if (nodeKey.startsWith('act:unknown:')) return obs.id === nodeKey.slice(12)
  if (nodeKey.startsWith('act:')) return obs.account === nodeKey.slice(4)
  if (nodeKey.startsWith('tgt:unknown:')) return obs.id === nodeKey.slice(12)
  if (nodeKey.startsWith('tgt:')) {
    return obs.destinations.some((d) => 'tgt:' + d.kind + ':' + d.value === nodeKey)
  }
  return false
}

function NodeRefs({ observations, open, showAlert }: Actions & { observations: Observation[] }) {
  const [all, expand] = useState(false)
  const t = useText()
  const limit = 3
  return (
    <div className="gnode-refs">
      {(all ? observations : observations.slice(0, limit)).map((o) => (
        <button
          key={o.id}
          className={'node-ref' + (o.alert ? ' is-alert' : '')}
          title={visible(o.action) + ' · ' + utc(o.at)}
          onClick={() => (o.line ? open(o.line.ref) : o.alert && showAlert(o.alert))}
        >
          {o.line?.ref ?? 'Alert'}
        </button>
      ))}
      {observations.length > limit && (
        <button className="node-ref" aria-expanded={all} onClick={() => expand(!all)}>
          {all ? t('Thu gọn', 'Collapse') : '+' + (observations.length - limit)}
        </button>
      )}
    </div>
  )
}

function NodeCard({
  node,
  selectedEntity,
  onSelect,
  open,
  showAlert,
}: Actions & {
  node: GraphNode
  selectedEntity: string | null
  onSelect: () => void
}) {
  const t = useText()
  const active = selectedEntity === node.id
  const related = selectedEntity
    ? node.observations.filter((obs) => obsMatchesNode(obs, selectedEntity))
    : node.observations
  const dimmed = selectedEntity !== null && related.length === 0
  const Icon =
    node.kind === 'ip'
      ? Cloud
      : node.kind === 'actor'
        ? UserRound
        : node.kind === 'workload'
          ? Boxes
          : node.kind === 'unknown'
            ? HelpCircle
            : Monitor

  const displayLabel =
    node.kind !== 'unknown'
      ? visible(node.label)
      : node.column === 'actor'
        ? t('Chưa rõ tài khoản', 'Unknown account')
        : t('Chưa rõ đích', 'Unknown target')

  return (
    <div
      data-node-id={node.id}
      className={
        'gnode ' +
        node.column +
        (!node.confirmed ? ' unconfirmed' : '') +
        (selectedEntity && !dimmed ? ' linked' : '') +
        (active ? ' active' : '') +
        (dimmed ? ' dimmed' : '')
      }
      title={displayLabel + ' · ' + node.observations.length + ' ' + t('quan sát', 'observations')}
    >
      <button type="button" className="gnode-head" aria-pressed={active} onClick={onSelect}>
        <span className="gnode-symbol">
          <Icon />
        </span>
        <span className="gnode-title">
          <BreakableLabel text={displayLabel} />
        </span>
      </button>
      {active && node.actions.length > 0 && (
        <div className="gnode-actions">
          {node.actions.map((act) => (
            <span key={act} className="gnode-act">
              {visible(act)}
            </span>
          ))}
        </div>
      )}
      {(node.kind === 'unknown' || (selectedEntity && !selectedEntity.startsWith('event:'))) &&
        related.length > 0 && <NodeRefs observations={related} open={open} showAlert={showAlert} />}
    </div>
  )
}

// A Case groups records. Only the path view connects entities within a single observation.
function CaseBranches({
  caseId,
  events,
  selected,
  select,
  open,
  showAlert,
  alertGap,
  logGap,
}: Actions & {
  caseId: number
  events: Observation[]
  selected: string | null
  select: (key: string | null) => void
  alertGap: boolean
  logGap: boolean
}) {
  const t = useText()
  const [expanded, expand] = useState(false)
  const groups = [
    { name: 'Alert', Icon: Bell, rows: events.filter((e) => e.alert), gap: alertGap },
    { name: 'Log', Icon: FileText, rows: timeline(events.filter((e) => e.line)), gap: logGap },
  ]
  const limit = 4
  const inPreview = (e: Observation, i: number) => i < limit || obsMatchesNode(e, selected)
  const remainder = groups.reduce((sum, { rows }) => sum + rows.length - rows.filter(inPreview).length, 0)
  return (
    <div className="case-tree" role="group" aria-label={t('Bản ghi thuộc Case', 'Records in this Case')}>
      <div className="tree-root">
        <FolderOpen />#{caseId}
      </div>
      <div className="tree-groups">
        {groups.map(({ name, Icon, rows, gap }) => (
          <div className="tree-branch" key={name}>
            <span className="tree-count">
              <Icon />
              {name} <b>{rows.length || (gap ? 'UNKNOWN' : 0)}</b>
              {gap && rows.length > 0 && (
                <span className="warn" title={t('Dữ liệu chưa đủ', 'Partial data')}>
                  *
                </span>
              )}
            </span>
            <div className="tree-leaves">
              {rows
                .filter((e, i) => expanded || inPreview(e, i))
                .map((e) => {
                  const key = 'event:' + e.id
                  const related = obsMatchesNode(e, selected)
                  return (
                    <div key={e.id} className={'tree-leaf' + (related ? ' related' : '')}>
                      <button
                        className="tree-event"
                        type="button"
                        aria-pressed={selected === key}
                        title={t('Chọn mốc trên Timeline', 'Select on timeline')}
                        onClick={() => select(selected === key ? null : key)}
                      >
                        <BreakableLabel text={visible(e.action)} />
                      </button>
                      {e.line ? (
                        <RefButton name={e.line.ref} onOpen={open} />
                      ) : (
                        e.alert && (
                          <button
                            type="button"
                            className="ref"
                            aria-label={t('Mở Alert gốc', 'Open original alert') + ' · ' + visible(e.action)}
                            onClick={() => e.alert && showAlert(e.alert)}
                          >
                            <FileSearch />
                          </button>
                        )
                      )}
                    </div>
                  )
                })}
            </div>
          </div>
        ))}
        {remainder > 0 && (
          <button className="quiet" aria-expanded={expanded} onClick={() => expand(!expanded)}>
            {expanded
              ? t('Thu gọn', 'Collapse')
              : t(`Xem thêm ${remainder} bản ghi`, `Show ${remainder} more`)}
          </button>
        )}
      </div>
    </div>
  )
}

function AttackGraphCard({
  caseId,
  loadingLines,
  alerts,
  lines,
  failed,
  unreadable,
  omittedAlerts,
  omittedReport,
  selectedEntity,
  onSelectEntity,
  open,
  showAlert,
  alertsLoaded,
  alertsStatus,
  byCase,
  setByCase,
}: Actions & {
  caseId: number
  loadingLines: boolean
  alerts: Observation[]
  lines: Line[]
  failed: boolean
  unreadable: number
  omittedAlerts: number
  omittedReport: number
  selectedEntity: string | null
  onSelectEntity: (id: string | null) => void
  alertsLoaded: boolean
  alertsStatus: React.ReactNode
  byCase: boolean
  setByCase: (on: boolean) => void
}) {
  const t = useText()
  const allEvents = [...alerts, ...lines.map(lineEvent)]
  const withEndpoints = mapRows(allEvents)
  const graph = buildAttackGraph(withEndpoints)
  const alertRefs = new Map(alerts.map((e, i) => [e.id, 'A' + (i + 1)]))
  const edgeRefs = new Map(
    graph.edges.map((edge) => [
      edge.id,
      edge.observations
        .filter((e) => !selectedEntity || obsMatchesNode(e, selectedEntity))
        .map((e) => e.line?.ref ?? alertRefs.get(e.id))
        .filter((ref): ref is string => Boolean(ref)),
    ]),
  )
  const eventSelected = selectedEntity?.startsWith('event:')
  const selectionExists =
    !selectedEntity ||
    (eventSelected
      ? allEvents.some((event) => obsMatchesNode(event, selectedEntity))
      : [...graph.sources, ...graph.actors, ...graph.targets].some((node) => node.id === selectedEntity))
  const missingPath = eventSelected && !withEndpoints.some((event) => obsMatchesNode(event, selectedEntity))
  const graphKey = JSON.stringify(graph.edges.map((e) => e.id))
  const canvasRef = useRef<HTMLDivElement>(null)
  const [coords, setCoords] = useState<Coord[]>([])

  const hasNodes = graph.sources.length + graph.actors.length + graph.targets.length > 0

  useLayoutEffect(() => {
    const el = canvasRef.current
    if (byCase || !el || !hasNodes) {
      setCoords([])
      return
    }
    const compute = () => {
      const box = el.getBoundingClientRect()
      if (!box.width || !box.height) return
      const next: Coord[] = []
      for (const edge of graph.edges) {
        const fromEl = el.querySelector<HTMLElement>(`[data-node-id="${CSS.escape(edge.from)}"]`)
        const toEl = el.querySelector<HTMLElement>(`[data-node-id="${CSS.escape(edge.to)}"]`)
        if (!fromEl || !toEl) continue
        const f = fromEl.querySelector('.gnode-symbol')?.getBoundingClientRect()
        const to = toEl.querySelector('.gnode-symbol')?.getBoundingClientRect()
        if (!f || !to) continue
        const x1 = f.right - box.left
        const y1 = f.top + f.height / 2 - box.top
        const x2 = to.left - box.left
        const y2 = to.top + to.height / 2 - box.top
        next.push({
          id: edge.id,
          from: edge.from,
          to: edge.to,
          confirmed: edge.confirmed,
          x1,
          y1,
          x2,
          y2,
        })
      }
      setCoords(next)
    }
    compute()
    const observer = new ResizeObserver(compute)
    observer.observe(el)
    el.querySelectorAll('.gnode').forEach((n) => observer.observe(n))
    return () => observer.disconnect()
  }, [hasNodes, graphKey, byCase])

  useEffect(() => {
    if (!selectionExists) onSelectEntity(null)
  }, [selectionExists, onSelectEntity])

  // Follow both legs only when they share an observation. A common account alone cannot link two IPs.
  const renderColumn = (title: string, nodes: GraphNode[], emptyLabel: string) => (
    <div className="graph-col">
      <div className="graph-col-head">
        <span>{title}</span>
      </div>
      <div className="graph-col-nodes">
        {nodes.length ? (
          nodes.map((node) => (
            <NodeCard
              key={node.id}
              node={node}
              selectedEntity={selectedEntity}
              onSelect={() => onSelectEntity(selectedEntity === node.id ? null : node.id)}
              open={open}
              showAlert={showAlert}
            />
          ))
        ) : (
          <div className="gnode empty-col">{emptyLabel}</div>
        )}
      </div>
    </div>
  )

  return (
    <section className="attack-map">
      <div className="bar map-toolbar">
        <h2>
          <Network />
          Attack map
        </h2>
        <div className="map-switch" role="group" aria-label={t('Góc nhìn', 'Map view')}>
          <button aria-pressed={!byCase} onClick={() => setByCase(false)}>
            {t('Đường đi', 'Path')}
          </button>
          <button aria-pressed={byCase} onClick={() => setByCase(true)}>
            {t('Theo Case', 'By Case')}
          </button>
        </div>
        <div className="line">
          {selectedEntity && (
            <button className="quiet" onClick={() => onSelectEntity(null)}>
              <FilterX />
              {t('Bỏ lọc', 'Clear filter')}
            </button>
          )}
          {!byCase && <span className="pill-meta">{t('Tác động chưa rõ', 'Impact unconfirmed')}</span>}
        </div>
      </div>
      {!byCase && missingPath && (
        <div className="map-gap" role="status">
          <HelpCircle />
          {t('Mốc này thiếu IP và đích', 'No source IP or target for this event')}
        </div>
      )}
      {!alertsLoaded && alertsStatus}
      {byCase ? (
        <CaseBranches
          caseId={caseId}
          events={allEvents}
          selected={selectedEntity}
          select={onSelectEntity}
          open={open}
          showAlert={showAlert}
          alertGap={!alertsLoaded || unreadable > 0 || omittedAlerts > 0}
          logGap={loadingLines || failed || omittedReport > 0}
        />
      ) : hasNodes ? (
        <div className="graph-wrap" ref={canvasRef}>
          {coords.length > 0 && (
            <svg className="graph-svg" aria-hidden="true">
              <defs>
                <marker id="arrow-solid" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                  <path d="M0,1 L7,4 L0,7 Z" fill="var(--blue)" />
                </marker>
                <marker id="arrow-dashed" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                  <path d="M0,1 L7,4 L0,7 Z" fill="var(--amber)" />
                </marker>
              </defs>
              {coords.map((c) => {
                if (c.x2 <= c.x1 + 8) return null
                const dx = (c.x2 - c.x1) * 0.48
                const path = `M ${c.x1},${c.y1} C ${c.x1 + dx},${c.y1} ${c.x2 - dx},${c.y2} ${c.x2},${c.y2}`
                const refs = edgeRefs.get(c.id) ?? []
                const highlighted = refs.length > 0
                // Print matching record IDs on both legs, away from a shared account.
                const f = c.from.startsWith('src:') ? 0.32 : 0.68
                const x = c.x1 + (c.x2 - c.x1) * (f * f * (3 - 2 * f) + 3 * f * (1 - f) * (1 - 2 * f) * 0.48)
                const y = c.y1 + (c.y2 - c.y1) * f * f * (3 - 2 * f)
                const label = refs.length > 2 ? refs[0] + ' +' + (refs.length - 1) : refs.join('·')
                return (
                  <Fragment key={c.id}>
                    <path
                      d={path}
                      className={
                        'graph-edge ' +
                        (c.confirmed ? 'confirmed' : 'unconfirmed') +
                        (highlighted ? ' active' : ' dimmed')
                      }
                      markerEnd={c.confirmed ? 'url(#arrow-solid)' : 'url(#arrow-dashed)'}
                    />
                    {highlighted && (
                      <text
                        className={'edge-ref' + (c.confirmed ? '' : ' uncertain')}
                        x={x}
                        y={y}
                        textAnchor="middle"
                        dominantBaseline="central"
                      >
                        {label}
                      </text>
                    )}
                  </Fragment>
                )
              })}
            </svg>
          )}
          <div className="graph-cols">
            {renderColumn(t('IP nguồn', 'Source IP'), graph.sources, t('Không rõ IP nguồn', 'No source IP'))}
            {renderColumn(t('Tài khoản', 'Account'), graph.actors, 'UNKNOWN')}
            {renderColumn(t('Đích', 'Target'), graph.targets, t('Chưa rõ đích', 'Unknown target'))}
          </div>
        </div>
      ) : (
        alertsLoaded && <p>{t('Chưa xác định được nguồn hoặc đích', 'Source and target unknown')}</p>
      )}
      <div className="graph-legend">
        {byCase ? (
          <span>{t('Cùng Case · Chỉ đếm bản ghi đã tải', 'Same Case · Loaded records only')}</span>
        ) : (
          <>
            <span className="legend-item">
              <i className="leg-solid" />
              {t('Cùng mã · Cùng bản ghi', 'Same ID · Same record')}
            </span>
            <span className="legend-item">
              <i className="leg-dashed" />
              {t('Thiếu trường', 'Missing field')}
            </span>
          </>
        )}
        {!byCase && allEvents.length > withEndpoints.length && (
          <small>
            {allEvents.length - withEndpoints.length}{' '}
            {t('mốc thiếu IP và đích', 'events without IP or target')}
          </small>
        )}
        {(failed || unreadable > 0) && (
          <small className="warn">{t('Thiếu dữ liệu đối chiếu', 'Incomplete evidence')}</small>
        )}
        {omittedAlerts > 0 && (
          <small>
            {omittedAlerts} {t('Alert chưa tải trong danh sách', 'alerts omitted from list')}
          </small>
        )}
        {omittedReport > 0 && (
          <small className="warn">
            {omittedReport} {t('dòng khác trong báo cáo AI', 'other report lines')}
          </small>
        )}
      </div>
    </section>
  )
}

function formatDelta(ms: number) {
  if (!Number.isFinite(ms) || ms < 0) return 'UNKNOWN'
  if (!ms) return '0s'
  const h = Math.floor(ms / 3600000)
  const m = Math.floor(ms / 60000) % 60
  const sec = (ms % 60000) / 1000
  return [h && h + 'h', m && m + 'm', sec && sec + 's'].filter(Boolean).join('')
}

function BreakableLabel({ text }: { text: string }) {
  return text.split(/(?<=[_.:/-])/).map((part, index) => (
    <Fragment key={index}>
      {index > 0 && <wbr />}
      {part}
    </Fragment>
  ))
}

function Events({
  incomplete,
  lines,
  open,
  showAlert,
  alerts,
  selectedEntity,
  onSelectEntity,
}: Actions & {
  incomplete: boolean
  lines: Line[]
  alerts: Observation[]
  selectedEntity: string | null
  onSelectEntity: (id: string | null) => void
}) {
  const t = useText()
  const [full, setFull] = useState(false)
  // Keep alert receipt separate from event time; a report timestamp is not an attack timestamp.
  const validTs = (s?: string) => (s && s.endsWith('Z') && Number.isFinite(Date.parse(s)) ? s : 'UNKNOWN')
  const events = timeline([
    ...lines.map((l) => ({ ...lineEvent(l), at: validTs(l.event_at) })),
    ...alerts.map((e) => ({ ...e, at: validTs(e.alert?.received_at) })),
  ])
  const dated = events.filter((e) => e.at !== 'UNKNOWN')
  const dates = new Set(dated.map((e) => e.at.slice(0, 10)))
  const day = dates.size === 1 ? [...dates][0] : undefined
  const firstMs = dated.length ? Date.parse(dated[0]!.at) : NaN
  const lastMs = dated.length ? Date.parse(dated[dated.length - 1]!.at) : NaN
  const unplaced = events.filter((e) => e.at === 'UNKNOWN')
  const showAll = full || !!selectedEntity
  const shown = showAll ? dated : dated.slice(0, 8)
  const unknown = showAll ? unplaced : unplaced.slice(0, 1)
  const omitted = events.length - shown.length - unknown.length

  function eventNode(event: Observation, index: number) {
    const missingTime = event.at === 'UNKNOWN'
    const matched = obsMatchesNode(event, selectedEntity)
    const selected = selectedEntity === 'event:' + event.id
    const previous = dated[index - 1]
    const delta = !missingTime && previous ? Date.parse(event.at) - Date.parse(previous.at) : null
    const Icon = missingTime ? ClockAlert : event.alert ? Bell : FileText
    const label = event.alert
      ? t('Nhận Alert', 'Alert received')
      : event.action === 'UNKNOWN'
        ? t('Dòng trích', 'Cited line')
        : visible(event.action)
    return (
      <li
        key={event.id}
        className={
          (missingTime ? 'unknown' : 'dated') +
          (event.alert ? ' receipt' : '') +
          (matched ? ' matched' : '') +
          (selectedEntity && !matched ? ' dimmed' : '')
        }
      >
        <button
          type="button"
          className="event-node"
          aria-pressed={selected}
          title={t('Xem trên Attack Map', 'Locate on Attack Map') + ' · ' + utc(event.at)}
          onClick={() => onSelectEntity(selected ? null : 'event:' + event.id)}
        >
          <time>{missingTime ? 'UNKNOWN' : day ? event.at.slice(11, -1) : utc(event.at)}</time>
          <span className="event-icon">
            <Icon />
          </span>
          <span className="event-action">
            <BreakableLabel text={label} />
          </span>
          {delta !== null && <span className="event-delta">+{formatDelta(delta)}</span>}
        </button>
        {event.line ? (
          <RefButton name={event.line.ref} onOpen={open} />
        ) : (
          event.alert && (
            <button className="ref" onClick={() => event.alert && showAlert(event.alert)}>
              <FileSearch />
              Alert A{alerts.findIndex((a) => a.id === event.id) + 1}
            </button>
          )
        )}
        {(full || (matched && !event.source && !event.destinations.length)) && (
          <div className="tl-entities">
            {event.alert && event.action !== 'UNKNOWN' && (
              <span className="tl-ent">{visible(event.action)}</span>
            )}
            {event.source && <span className="tl-ent src">{visible(event.source)}</span>}
            {event.account && <span className="tl-ent actor">{visible(event.account)}</span>}
            {event.destinations.map((d) => (
              <span className="tl-ent dst" key={d.kind + d.value}>
                {visible(d.value)}
              </span>
            ))}
            {event.tactics?.map((tag) => (
              <span className="tl-tactic" key={tag}>
                {tag}
              </span>
            ))}
          </div>
        )}
      </li>
    )
  }
  return (
    <section className="chronology">
      <div className="bar">
        <h2>
          <Activity />
          Attack timeline
        </h2>
        <div className="line">
          {day && <small>{day} UTC</small>}
          {dated.length >= 2 && <span className="pill-meta">{formatDelta(lastMs - firstMs)}</span>}
        </div>
      </div>
      {!events.length && (
        <p>
          {incomplete
            ? t('UNKNOWN · Chưa đủ dữ liệu Timeline', 'UNKNOWN · Incomplete timeline data')
            : t('Chưa có mốc sự kiện', 'No recorded events')}
        </p>
      )}
      {shown.length > 0 && (
        <ol
          className={day && shown.length <= 5 && !full ? 'event-path' : 'event-list'}
          aria-label={t('Theo thời gian', 'Chronological')}
        >
          {shown.map(eventNode)}
        </ol>
      )}
      {unknown.length > 0 && (
        <ol className="event-list undated" aria-label={t('Chưa rõ thời gian', 'Undated')}>
          {unknown.map(eventNode)}
        </ol>
      )}
      {events.length > 0 && (
        <button className="more" aria-expanded={full} onClick={() => setFull(!full)}>
          {full
            ? t('Thu gọn', 'Collapse')
            : omitted
              ? t(`Xem thêm ${omitted} mốc`, `Show ${omitted} more`)
              : t('Chi tiết', 'Details') + ' (' + events.length + ')'}
        </button>
      )}
    </section>
  )
}

export function AttackView({
  caseId,
  loadingLines,
  alerts,
  unreadable,
  lines,
  failed,
  omitted,
  open,
  showAlert,
  byCase,
  setByCase,
}: Actions & {
  caseId: number
  loadingLines: boolean
  alerts: AlertEvent[]
  unreadable: number
  lines: Line[]
  failed: boolean
  omitted: number
  byCase: boolean
  setByCase: (on: boolean) => void
}) {
  const [selectedEntity, setSelectedEntity] = useState<string | null>(null)
  const pages = useAlerts()

  return (
    <>
      <div className="visuals">
        <AttackGraphCard
          caseId={caseId}
          loadingLines={loadingLines}
          alerts={alerts}
          lines={lines}
          failed={failed}
          unreadable={unreadable}
          omittedAlerts={pages.data?.omitted ?? 0}
          omittedReport={omitted}
          selectedEntity={selectedEntity}
          onSelectEntity={setSelectedEntity}
          open={open}
          showAlert={showAlert}
          alertsLoaded={pages.isSuccess && !pages.data.partial}
          alertsStatus={<Status query={pages} name="Alert" />}
          byCase={byCase}
          setByCase={setByCase}
        />
        <Events
          incomplete={
            loadingLines ||
            failed ||
            omitted > 0 ||
            unreadable > 0 ||
            !pages.isSuccess ||
            pages.data.partial ||
            !!pages.data.omitted
          }
          lines={lines}
          alerts={alerts}
          open={open}
          showAlert={showAlert}
          selectedEntity={selectedEntity}
          onSelectEntity={setSelectedEntity}
        />
      </div>
    </>
  )
}
