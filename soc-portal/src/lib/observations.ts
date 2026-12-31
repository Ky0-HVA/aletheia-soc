import { sameCase, type Answer, type Line, type Scope } from './contracts'

export type Alert = Answer<'listAlerts'>['items'][number]
export type Endpoint = { kind: 'ip' | 'host' | 'workload'; value: string }
export type Observation = {
  id: string
  at: string
  action: string
  account?: string
  source?: string
  destinations: Endpoint[]
  line?: Line
  alert?: Alert
  tactics?: string[]
}

export type GraphNode = {
  id: string
  label: string
  column: 'source' | 'actor' | 'target'
  kind: 'ip' | 'actor' | 'workload' | 'host' | 'unknown'
  confirmed: boolean
  observations: Observation[]
  actions: string[]
}

export type GraphEdge = {
  id: string
  from: string
  to: string
  confirmed: boolean
  observations: Observation[]
  labels: string[]
}

export type AttackGraph = {
  sources: GraphNode[]
  actors: GraphNode[]
  targets: GraphNode[]
  edges: GraphEdge[]
}

function field(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() && value !== 'UNKNOWN' ? value : undefined
}
function record(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}
function ip(value: unknown) {
  const text = field(value)
  if (!text || !(/^[0-9]+(\.[0-9]+){3}$/.test(text) || /^[\da-f:]+:[\da-f:]+$/i.test(text))) return
  try {
    const host = new URL('http://' + (text.includes(':') ? '[' + text + ']' : text)).hostname
    return text.includes(':') || host === text ? text : undefined
  } catch {
    return
  }
}
function endpoints(row: Record<string, unknown>): Endpoint[] {
  const dst = record(row.dst_endpoint)
  const result: Endpoint[] = []
  const address = ip(row.dst_ip) ?? ip(dst.ip)
  const target = field(row.dst_hostname) ?? field(dst.hostname)
  const workload = field(row.workload)
  if (address) result.push({ kind: 'ip', value: address })
  if (target) result.push({ kind: 'host', value: target })
  if (workload) result.push({ kind: 'workload', value: workload })
  return result
}
// MITRE ATT&CK Enterprise columns in the supplied dashboard. Order is not a timeline.
export const tactics = [
  ['TA0043', 'Reconnaissance'],
  ['TA0042', 'Resource Development'],
  ['TA0001', 'Initial Access'],
  ['TA0002', 'Execution'],
  ['TA0003', 'Persistence'],
  ['TA0004', 'Privilege Escalation'],
  ['TA0005', 'Defense Evasion'],
  ['TA0006', 'Credential Access'],
  ['TA0007', 'Discovery'],
  ['TA0008', 'Lateral Movement'],
  ['TA0009', 'Collection'],
  ['TA0011', 'Command and Control'],
  ['TA0010', 'Exfiltration'],
  ['TA0040', 'Impact'],
] as const

export const tacticLabel = new Map<string, string>(tactics)

export type AlertEvent = Observation & { alert: Alert; tactics: string[] }
// Only one structured record per observation. Never join two events on account, text or proximity.
export function alertEvents(rows: Alert[], scope?: Scope, includeDuplicates = false) {
  const events: AlertEvent[] = []
  let unreadable = 0
  const seen = new Set<string>()
  for (const row of rows) {
    if (scope && (!row.case || !sameCase(row.case, scope) || row.tenant_id !== scope.tenant_id)) continue
    const id = JSON.stringify([row.tenant_id, row.alert_key])
    if ((!includeDuplicates && row.state === 'duplicate') || seen.has(id)) continue
    seen.add(id)
    let raw: Record<string, unknown>
    try {
      raw = record(JSON.parse(row.alert_json))
    } catch {
      raw = {}
    }
    if (raw.tenant_id !== undefined && raw.tenant_id !== row.tenant_id) {
      unreadable++
      continue
    }
    if (!Object.keys(raw).length) unreadable++
    const hit = record(raw.hunt_match)
    const source = ip(raw.src_ip) ?? ip(record(raw.src_endpoint).ip) ?? ip(hit.src_ip)
    const at = field(hit.first_seen) ?? (raw.time_is_discovery ? undefined : field(raw.time))
    const tags = raw.mitre_tactics
    events.push({
      id,
      alert: row,
      source,
      account: field(raw.user_name) ?? field(hit.user_name),
      tactics: tactics.flatMap(([tag]) => (Array.isArray(tags) && tags.includes(tag) ? [tag] : [])),
      destinations: endpoints(raw),
      action: row.rule_id,
      at: at?.endsWith('Z') && Number.isFinite(Date.parse(at)) ? at : 'UNKNOWN',
    })
  }
  return { events, unreadable }
}

const KNOWN_KEYS =
  /^(time|first_seen|last_seen|user_name|rule_id|src_ip|dst_ip|dst_hostname|workload|event_id)=(.+)$/
const ISO_TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?$/
const SAFE_VALUE = /^[^\s"'`<>]+$/

function unwrapTicks(token: string) {
  return token.startsWith('`') && token.endsWith('`') && token.length >= 2 ? token.slice(1, -1) : token
}

// Display hints for delimited rows emitted by mock/report builders. Stop at payloads, free text or ambiguity.
// A check's search scope is not its target. Unstructured lines can always be opened unchanged.
function lineFields(text: string) {
  const cells = new Map<string, string>()
  let stopped = false
  for (const segment of text.split(' · ')) {
    if (stopped) break
    const trimmed = segment.trim()
    if (!trimmed) {
      stopped = true
      break
    }
    const tokens = trimmed.split(/\s+/)
    for (const rawToken of tokens) {
      const unwrapped = unwrapTicks(rawToken)
      const match = KNOWN_KEYS.exec(rawToken)
      if (match) {
        const key = match[1]!
        const value = unwrapTicks(match[2]!)
        if (!value || !SAFE_VALUE.test(value) || cells.has(key)) return {}
        cells.set(key, value)
        continue
      }
      if (tokens.length === 1 && rawToken !== unwrapped && ISO_TS.test(unwrapped) && !cells.has('time')) {
        cells.set('time', unwrapped)
        continue
      }
      if (
        tokens.length === 1 &&
        rawToken !== unwrapped &&
        SAFE_VALUE.test(unwrapped) &&
        !cells.has('rule_id') &&
        cells.has('time')
      ) {
        cells.set('rule_id', unwrapped)
        continue
      }
      stopped = true
      break
    }
  }
  return Object.fromEntries(cells)
}

export function inspectFields(text: string): Array<[string, string]> {
  return Object.entries(lineFields(text))
}

export function lineEvent(line: Line): Observation {
  const fields = lineFields(line.text)
  const detection = line.collected_from.find((s) => s.kind === 'detection')
  return {
    id: 'line:' + line.ref,
    line,
    at: line.event_at,
    action: field(fields.rule_id) ?? detection?.rule_id ?? 'UNKNOWN',
    account: field(fields.user_name),
    source: ip(fields.src_ip),
    destinations: endpoints(fields),
  }
}

export function timeline(events: Observation[]) {
  return [...events].sort((a, b) => {
    if (a.at === 'UNKNOWN' || b.at === 'UNKNOWN')
      return Number(a.at === 'UNKNOWN') - Number(b.at === 'UNKNOWN')
    return Date.parse(a.at) - Date.parse(b.at)
  })
}

export function mapRows(events: Observation[]) {
  return timeline(events.filter((item) => item.source || item.destinations.length))
}

export function buildAttackGraph(events: Observation[]): AttackGraph {
  const relevant = timeline(events).filter((e) => e.source || e.account || e.destinations.length)
  const sourceMap = new Map<string, GraphNode>()
  const actorMap = new Map<string, GraphNode>()
  const targetMap = new Map<string, GraphNode>()
  const edgeMap = new Map<string, GraphEdge>()

  function touchNode(
    map: Map<string, GraphNode>,
    id: string,
    label: string,
    column: GraphNode['column'],
    kind: GraphNode['kind'],
    confirmed: boolean,
    obs: Observation,
  ) {
    const existing = map.get(id) ?? {
      id,
      label,
      column,
      kind,
      confirmed,
      observations: [],
      actions: [],
    }
    if (!existing.observations.some((o) => o.id === obs.id)) existing.observations.push(obs)
    if (obs.action && obs.action !== 'UNKNOWN' && !existing.actions.includes(obs.action))
      existing.actions.push(obs.action)
    existing.confirmed = existing.confirmed || confirmed
    map.set(id, existing)
  }

  function touchEdge(from: string, to: string, confirmed: boolean, obs: Observation) {
    const id = JSON.stringify([from, to, confirmed])
    const existing = edgeMap.get(id) ?? { id, from, to, confirmed, observations: [], labels: [] }
    if (!existing.observations.some((o) => o.id === obs.id)) existing.observations.push(obs)
    const refTag = obs.line?.ref ?? (obs.alert ? 'Alert' : undefined)
    const tag = [obs.action !== 'UNKNOWN' ? obs.action : undefined, refTag].filter(Boolean).join(' · ')
    if (tag && !existing.labels.includes(tag)) existing.labels.push(tag)
    edgeMap.set(id, existing)
  }

  for (const obs of relevant) {
    const srcId = obs.source ? 'src:' + obs.source : undefined
    const actConfirmed = Boolean(obs.account)
    const actLabel = obs.account ?? 'UNKNOWN'
    // Never merge two unrelated unattributed events on UNKNOWN (UNKNOWN != UNKNOWN).
    const actId = obs.account ? 'act:' + obs.account : 'act:unknown:' + obs.id
    const actKind: GraphNode['kind'] = actConfirmed ? 'actor' : 'unknown'

    if (srcId && obs.source) {
      touchNode(sourceMap, srcId, obs.source, 'source', 'ip', true, obs)
    }

    if (obs.account || srcId || obs.destinations.length) {
      touchNode(actorMap, actId, actLabel, 'actor', actKind, actConfirmed, obs)
    }

    if (srcId) {
      touchEdge(srcId, actId, actConfirmed, obs)
    }

    if (obs.destinations.length > 0) {
      for (const dst of obs.destinations) {
        const tgtId = 'tgt:' + dst.kind + ':' + dst.value
        touchNode(targetMap, tgtId, dst.value, 'target', dst.kind, true, obs)
        touchEdge(actId, tgtId, actConfirmed, obs)
      }
    } else if (obs.source || obs.account) {
      const tgtId = 'tgt:unknown:' + obs.id
      touchNode(targetMap, tgtId, 'UNKNOWN', 'target', 'unknown', false, obs)
      touchEdge(actId, tgtId, false, obs)
    }
  }

  return {
    sources: [...sourceMap.values()],
    actors: [...actorMap.values()],
    targets: [...targetMap.values()],
    edges: [...edgeMap.values()],
  }
}
