'use client'
import {
  AlertTriangle,
  ArrowRight,
  Calculator,
  CheckCircle2,
  Flame,
  GitBranch,
  Layers,
  Milestone,
  Play,
  Radio,
  ShieldAlert,
  Sparkles,
} from 'lucide-react'
import { sameCase, type Answer } from '../lib/contracts'
import { formatMetricCount, type CaseSafetySummary } from '../lib/case-metrics'
import type { Alert } from '../lib/observations'
import { Fold, SafeMarkdown, State, stateLabel, citationLabels, useText, utc, visible } from './common'

type Detail = Answer<'getCase'>
type Group = Answer<'getCaseGroup'>

export type AlertScoringSummary = {
  pillar: 'threat_score' | 'hunt' | 'sigma' | 'cep' | 'ueba' | 'vendor_verdict' | 'ti' | 'unknown'
  engineVi: string
  engineEn: string
  usesThreatScore: boolean
  hasRawSensorScoreOnly: boolean
  recordedScore: number | 'UNKNOWN' | null
  recordedThreshold: number | null
  contributors: Array<{ key: string; weight: number | string }>
  contributorsOmitted: number
  entityKind?: string
  entityValue?: string
  uebaPromoted?: { entity?: string; deviation?: string | number }
  tactics: string[]
  rawParsedOk: boolean
  whyAlertSummaryVi: string
  whyAlertSummaryEn: string
}

export type CaseOriginAnalysis = {
  alertsState: 'ready' | 'loading' | 'UNMEASURED'
  groupState: 'ready' | 'loading' | 'UNMEASURED'
  openDirectAlerts: Alert[]
  duplicateDirectAlerts: Alert[]
  allUniqueAlerts: Alert[]
  absorbedAlertsCount: number
  duplicateGroupAlertsCount: number
  mergedCasesCount: number
  foldedIntoCases: number[]
  linkedCasesCount: number
  leftOutCount: number
  alertsOmittedCount: number
  totalRelatedCount: number | 'loading' | 'UNMEASURED'
  usesThreatScore: boolean
  directHunt: boolean
  primaryScoring?: AlertScoringSummary
  escalationPathVi: string
  escalationPathEn: string
  threatScoreStatusVi: string
  threatScoreStatusEn: string
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(text)
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
    return null
  } catch {
    return null
  }
}

export function compressRepeatedText(text: string): {
  summary: string
  compressed: boolean
} {
  const tokens = text.split(',')
  if (tokens.length < 4) return { summary: text, compressed: false }
  const firstHead = tokens[0] ?? ''
  const parts = firstHead.split(';')
  const prefix = parts.length > 1 ? parts.slice(0, -1).join(';').trim() : ''
  const candidateFirst = (parts.length > 1 ? parts[parts.length - 1] : firstHead)?.trim() ?? ''
  if (!candidateFirst) return { summary: text, compressed: false }
  const rest = [candidateFirst, ...tokens.slice(1).map((x) => x.trim())]
  const counts = new Map<string, number>()
  const order: string[] = []
  for (const item of rest) {
    if (!item) continue
    if (!counts.has(item)) order.push(item)
    counts.set(item, (counts.get(item) ?? 0) + 1)
  }
  const hasRepeats = [...counts.values()].some((n) => n >= 3)
  if (!hasRepeats) return { summary: text, compressed: false }
  const merged = order
    .map((item) => {
      const n = counts.get(item) ?? 1
      return n > 1 ? `${item} (×${n})` : item
    })
    .join(', ')
  return {
    summary: prefix ? `${prefix}; ${merged}` : merged,
    compressed: true,
  }
}

export function analyzeAlertScoring(alert: Alert): AlertScoringSummary {
  const raw = parseJsonObject(alert.alert_json)
  const rawParsedOk = raw !== null
  const obj = raw ?? {}
  const aletheia =
    typeof obj.aletheia === 'object' && obj.aletheia !== null ? (obj.aletheia as Record<string, unknown>) : {}
  const pillarRaw = String(obj.detection_pillar ?? aletheia.detection_pillar ?? '').toLowerCase()
  const ruleLower = String(alert.rule_id || obj.rule_id || obj.alert_type || '').toLowerCase()

  let pillar: AlertScoringSummary['pillar'] = 'unknown'
  if (
    pillarRaw === 'threat_score' ||
    ruleLower.startsWith('threat-score') ||
    ruleLower.startsWith('threat_score') ||
    typeof obj.threat_score === 'number'
  ) {
    pillar = 'threat_score'
  } else if (
    pillarRaw === 'hunt' ||
    Boolean(obj.hunt_name) ||
    String(obj.alert_type ?? '').toUpperCase() === 'HUNT'
  ) {
    pillar = 'hunt'
  } else if (pillarRaw === 'sigma' || pillarRaw === 'sigma_realtime' || pillarRaw === 'base_rule') {
    pillar = 'sigma'
  } else if (pillarRaw === 'cep' || ruleLower.startsWith('cep-')) {
    pillar = 'cep'
  } else if (pillarRaw === 'ueba' || ruleLower.startsWith('ueba')) {
    pillar = 'ueba'
  } else if (pillarRaw === 'vendor_verdict' || ruleLower.startsWith('vendor-verdict:')) {
    pillar = 'vendor_verdict'
  } else if (pillarRaw === 'threat_intel' || pillarRaw === 'ti' || ruleLower.startsWith('ioc-match:')) {
    pillar = 'ti'
  }

  const engineLabels: Record<AlertScoringSummary['pillar'], [string, string]> = {
    threat_score: [
      'ThreatScore (Flink tích lũy điểm rủi ro theo thực thể)',
      'ThreatScore (Flink entity risk score)',
    ],
    hunt: ['Threat Hunt', 'Threat Hunt'],
    sigma: ['Sigma Rule (Khớp Rule phát hiện hành vi)', 'Sigma Rule (Detection match)'],
    cep: ['Aletheia CEP (Flink chuỗi sự kiện)', 'Aletheia CEP (Flink event sequence)'],
    ueba: ['UEBA (Bất thường so với baseline)', 'UEBA (Baseline deviation)'],
    vendor_verdict: ['Vendor Verdict (Cảnh báo trực tiếp từ EDR/Sensor)', 'Vendor Verdict (Sensor alert)'],
    ti: ['Threat Intel (Khớp IOC)', 'Threat Intel (IOC match)'],
    unknown: ['UNKNOWN (Không ghi nhận engine phát hiện)', 'UNKNOWN (Detector unrecorded)'],
  }

  const numericScore =
    typeof obj.threat_score === 'number' && Number.isFinite(obj.threat_score)
      ? obj.threat_score
      : typeof obj.score === 'number' && Number.isFinite(obj.score)
        ? obj.score
        : null
  const threshold = typeof obj.threshold === 'number' && Number.isFinite(obj.threshold) ? obj.threshold : null

  const rawContrib =
    typeof obj.contributors === 'object' && obj.contributors !== null && !Array.isArray(obj.contributors)
      ? (obj.contributors as Record<string, unknown>)
      : {}
  const contributors = Object.entries(rawContrib)
    .map(([key, val]) => ({
      key,
      weight: typeof val === 'number' || typeof val === 'string' ? val : String(val),
    }))
    .sort((a, b) => Number(b.weight) - Number(a.weight))

  const uebaPromoted =
    typeof aletheia.ueba_promoted === 'object' && aletheia.ueba_promoted !== null
      ? {
          entity:
            typeof (aletheia.ueba_promoted as Record<string, unknown>).entity === 'string'
              ? String((aletheia.ueba_promoted as Record<string, unknown>).entity)
              : undefined,
          deviation: (aletheia.ueba_promoted as Record<string, unknown>).deviation as
            string | number | undefined,
        }
      : undefined

  const usesThreatScore = pillar === 'threat_score'
  const hasRawSensorScoreOnly = !usesThreatScore && numericScore !== null
  const recordedScore: AlertScoringSummary['recordedScore'] = usesThreatScore
    ? (numericScore ?? 'UNKNOWN')
    : null
  const tactics = Array.isArray(obj.mitre_tactics)
    ? obj.mitre_tactics.filter((x): x is string => typeof x === 'string')
    : []

  const entityKind = typeof obj.entity_kind === 'string' ? obj.entity_kind : undefined
  const entityValue = typeof obj.entity_value === 'string' ? obj.entity_value : undefined
  const contributorsOmitted = typeof obj.contributors_omitted === 'number' ? obj.contributors_omitted : 0

  let whyAlertSummaryVi = ''
  let whyAlertSummaryEn = ''
  if (pillar === 'threat_score') {
    whyAlertSummaryVi =
      numericScore !== null
        ? `Flink ThreatScore chấm ${numericScore}${threshold !== null ? ` / ngưỡng ${threshold}` : ''} điểm rủi ro cho ${entityKind ?? 'thực thể'} ${entityValue ?? ''}.`
        : `Alert không ghi điểm ThreatScore cho ${entityKind ?? 'thực thể'} ${entityValue ?? 'UNKNOWN'} (UNKNOWN).`
    whyAlertSummaryEn =
      numericScore !== null
        ? `Flink ThreatScore recorded ${numericScore}${threshold !== null ? ` / threshold ${threshold}` : ''} for ${entityKind ?? 'entity'} ${entityValue ?? ''}.`
        : `No ThreatScore value for ${entityKind ?? 'entity'} ${entityValue ?? 'UNKNOWN'} in this alert (UNKNOWN).`
  } else if (pillar === 'hunt') {
    whyAlertSummaryVi = `Threat Hunt khớp Rule ${alert.rule_id}.`
    whyAlertSummaryEn = `Threat Hunt matched rule ${alert.rule_id}.`
  } else if (pillar === 'sigma') {
    whyAlertSummaryVi = `Sự kiện khớp Sigma Rule \`${alert.rule_id}\`.`
    whyAlertSummaryEn = `Event matched Sigma rule \`${alert.rule_id}\`.`
  } else {
    whyAlertSummaryVi =
      `Phát hiện từ ${engineLabels[pillar][0]} với Rule \`${alert.rule_id}\`.` +
      (hasRawSensorScoreOnly ? ` (Điểm thô từ nguồn gửi: ${numericScore})` : '')
    whyAlertSummaryEn =
      `Raised by ${engineLabels[pillar][1]} under Rule \`${alert.rule_id}\`.` +
      (hasRawSensorScoreOnly ? ` (Raw vendor score: ${numericScore})` : '')
  }

  return {
    pillar,
    engineVi: engineLabels[pillar][0],
    engineEn: engineLabels[pillar][1],
    usesThreatScore,
    hasRawSensorScoreOnly,
    recordedScore,
    recordedThreshold: threshold,
    contributors,
    contributorsOmitted,
    entityKind,
    entityValue,
    uebaPromoted,
    tactics,
    rawParsedOk,
    whyAlertSummaryVi,
    whyAlertSummaryEn,
  }
}

export function analyzeCaseOrigin(
  detail: Detail,
  allAlerts: Alert[] | undefined,
  group: Group | undefined,
  opts: {
    alertsPending?: boolean
    alertsError?: boolean
    alertsPartial?: boolean
    alertsOmitted?: number
    groupPending?: boolean
    groupError?: boolean
  } = {},
): CaseOriginAnalysis {
  const alertsState: CaseOriginAnalysis['alertsState'] = opts.alertsError
    ? 'UNMEASURED'
    : opts.alertsPending || !allAlerts
      ? 'loading'
      : 'ready'
  const groupState: CaseOriginAnalysis['groupState'] = opts.groupError
    ? 'UNMEASURED'
    : opts.groupPending || !group
      ? 'loading'
      : 'ready'

  const caseAlertsRaw =
    alertsState === 'ready' && allAlerts
      ? allAlerts.filter(
          (a) => a.case && sameCase(a.case, detail.case) && a.tenant_id === detail.case.tenant_id,
        )
      : []

  const dedupedDirect = new Map<string, Alert>()
  for (const al of caseAlertsRaw) {
    if (!dedupedDirect.has(al.alert_key)) dedupedDirect.set(al.alert_key, al)
  }
  const allUniqueAlerts = [...dedupedDirect.values()]
  const openDirectAlerts = allUniqueAlerts.filter((a) => a.state !== 'duplicate')
  const duplicateDirectAlerts = allUniqueAlerts.filter((a) => a.state === 'duplicate')

  const seenGroupAlerts = new Set<string>(dedupedDirect.keys())
  let absorbedAlertsCount = 0
  let duplicateGroupAlertsCount = duplicateDirectAlerts.length
  let mergedCasesCount = 0
  let linkedCasesCount = 0
  const foldedIntoCases: number[] = []
  let leftOutCount = 0

  if (groupState === 'ready' && group) {
    leftOutCount = group.left_out
    for (const e of group.entries) {
      if (e.subject.kind === 'alert') {
        if (seenGroupAlerts.has(e.subject.alert_key)) continue
        seenGroupAlerts.add(e.subject.alert_key)
        if (e.relation === 'duplicate') duplicateGroupAlertsCount++
        else absorbedAlertsCount++
      } else {
        if (e.relation === 'merged') mergedCasesCount++
        else if (e.relation === 'folded_into') foldedIntoCases.push(e.subject.case_id)
        else if (e.relation === 'linked') linkedCasesCount++
      }
    }
  }

  const totalRelatedCount: CaseOriginAnalysis['totalRelatedCount'] =
    opts.alertsPartial || alertsState === 'UNMEASURED' || groupState === 'UNMEASURED'
      ? 'UNMEASURED'
      : alertsState === 'loading' || groupState === 'loading'
        ? 'loading'
        : openDirectAlerts.length + absorbedAlertsCount + duplicateGroupAlertsCount

  const scorings = allUniqueAlerts.map(analyzeAlertScoring)
  const tsScoring = scorings.find((s) => s.usesThreatScore)
  const primaryScoring = tsScoring ?? scorings[0]
  const originRuleText = detail.origin.rule.state === 'known' ? detail.origin.rule.text.toLowerCase() : ''
  const whyCaseText = detail.origin.why_case.state === 'known' ? detail.origin.why_case.text : ''

  const usesThreatScore =
    Boolean(tsScoring) || originRuleText.includes('threat score') || originRuleText.includes('threat_score')

  // A missing score alone cannot establish that the case bypassed scoring.
  const directHunt =
    !usesThreatScore &&
    whyCaseText.toLowerCase().includes('hunt finding') &&
    openDirectAlerts.length > 0 &&
    openDirectAlerts.every((a) => analyzeAlertScoring(a).pillar === 'hunt')

  let escalationPathVi = whyCaseText || 'UNKNOWN'
  let escalationPathEn = whyCaseText || 'UNKNOWN'
  if (whyCaseText.toLowerCase().includes('hunt finding')) {
    escalationPathVi = 'Nguồn Case ghi nhận kết quả từ Threat Hunt.'
    escalationPathEn = 'The case origin cites a Threat Hunt finding.'
  } else if (whyCaseText.toLowerCase().includes('by hand') || whyCaseText.toLowerCase().includes('manual')) {
    escalationPathVi = 'Case được mở thủ công.'
    escalationPathEn = 'Case opened manually.'
  } else if (whyCaseText.toLowerCase().includes('tora escalated')) {
    escalationPathVi = `TORA chuyển Alert sang điều tra (${whyCaseText}).`
    escalationPathEn = `TORA Triage analyzed the alert and escalated it to open a Case (${whyCaseText}).`
  } else if (whyCaseText.toLowerCase().includes('without triage')) {
    escalationPathVi = `Alert mở Case trực tiếp khi TORA chưa Triage (${detail.severity}).`
    escalationPathEn = `Opened directly into a Case without TORA triage (${detail.severity}).`
  }

  let threatScoreStatusVi = ''
  let threatScoreStatusEn = ''
  if (usesThreatScore) {
    if (
      primaryScoring &&
      primaryScoring.recordedScore !== null &&
      primaryScoring.recordedScore !== 'UNKNOWN'
    ) {
      threatScoreStatusVi = `Chấm điểm ThreatScore: ${primaryScoring.recordedScore}${primaryScoring.recordedThreshold !== null ? ` / ngưỡng ${primaryScoring.recordedThreshold}` : ''} điểm.`
      threatScoreStatusEn = `ThreatScore: ${primaryScoring.recordedScore}${primaryScoring.recordedThreshold !== null ? ` / threshold ${primaryScoring.recordedThreshold}` : ''}.`
    } else {
      threatScoreStatusVi = 'Alert không ghi điểm ThreatScore cụ thể (UNKNOWN).'
      threatScoreStatusEn = 'No numeric ThreatScore in the alert (UNKNOWN).'
    }
  } else if (directHunt) {
    threatScoreStatusVi = 'Threat Hunt mở Case trực tiếp, không qua ThreatScore.'
    threatScoreStatusEn = 'The Threat Hunt opened this case directly without ThreatScore.'
  } else {
    threatScoreStatusVi = 'Chưa thấy ThreatScore trong dữ liệu đã đọc.'
    threatScoreStatusEn = 'No ThreatScore found in the available data.'
  }

  return {
    alertsState,
    groupState,
    openDirectAlerts,
    duplicateDirectAlerts,
    allUniqueAlerts,
    absorbedAlertsCount,
    duplicateGroupAlertsCount,
    mergedCasesCount,
    foldedIntoCases,
    linkedCasesCount,
    leftOutCount,
    alertsOmittedCount: opts.alertsOmitted ?? 0,
    totalRelatedCount,
    usesThreatScore,
    primaryScoring,
    directHunt,
    escalationPathVi,
    escalationPathEn,
    threatScoreStatusVi,
    threatScoreStatusEn,
  }
}

export function shortAlertSuffix(alertKey: string): string {
  const idx = alertKey.lastIndexOf(':')
  return idx >= 0 && idx + 1 < alertKey.length ? alertKey.slice(idx + 1) : alertKey
}

export function CaseOriginFunnel({
  detail,
  analysis,
  onSelectAlert,
}: {
  detail: Detail
  analysis: CaseOriginAnalysis
  onSelectAlert: (alert: Alert) => void
}) {
  const t = useText()
  const score = analysis.primaryScoring
  const whyAlert =
    detail.origin.why_alert.state === 'known' ? detail.origin.why_alert.text : detail.origin.why_alert.why
  const ruleText = detail.origin.rule.state === 'known' ? detail.origin.rule.text : detail.origin.rule.why
  const hasKnownScore = score && score.recordedScore !== null && score.recordedScore !== 'UNKNOWN'

  return (
    <section
      className="funnel-card"
      aria-label={t('Nguồn Alert và lý do mở Case', 'Alert source and why the case was opened')}
    >
      <div className="bar">
        <h2>
          <Milestone />
          {t('Từ Alert đến Case', 'From alert to case')}
        </h2>
        <div className="line">
          <span className={analysis.usesThreatScore ? 'pill-meta score-active' : 'pill-meta'}>
            <Calculator />
            {analysis.usesThreatScore
              ? hasKnownScore
                ? `ThreatScore: ${String(score.recordedScore)}`
                : 'ThreatScore (UNKNOWN)'
              : analysis.directHunt
                ? t('Không qua ThreatScore', 'ThreatScore bypassed')
                : 'ThreatScore · UNKNOWN'}
          </span>
        </div>
      </div>

      <div className="funnel-steps">
        <div className="funnel-step">
          <div className="funnel-step-head">
            <Radio />
            <span>{t('1. Alert liên quan', '1. Related Alerts')}</span>
            <strong className={analysis.totalRelatedCount === 'UNMEASURED' ? 'warn' : 'funnel-num'}>
              {analysis.totalRelatedCount === 'loading'
                ? '…'
                : analysis.totalRelatedCount === 'UNMEASURED'
                  ? 'UNMEASURED'
                  : `${analysis.openDirectAlerts.length} ${t('mở', 'open')}${
                      analysis.absorbedAlertsCount > 0
                        ? ` · ${analysis.absorbedAlertsCount} ${t('gộp thêm', 'absorbed')}`
                        : ''
                    }${
                      analysis.duplicateGroupAlertsCount > 0
                        ? ` · ${analysis.duplicateGroupAlertsCount} ${t('trùng', 'dup')}`
                        : ''
                    }`}
            </strong>
          </div>
          <div className="funnel-detail">
            <SafeMarkdown text={ruleText} plain />
          </div>
          <div className="funnel-sub">
            <SafeMarkdown text={whyAlert} plain />
          </div>
          {analysis.allUniqueAlerts.length > 0 && (
            <div className="funnel-alert-pills">
              {analysis.allUniqueAlerts.map((al) => (
                <button
                  type="button"
                  key={al.alert_key}
                  className="alert-pill-btn"
                  onClick={() => onSelectAlert(al)}
                >
                  <Flame />
                  <span>
                    {visible(al.rule_id)} · {visible(shortAlertSuffix(al.alert_key))}
                  </span>
                  <State value={al.state} />
                  <code>{al.triage.state === 'ok' ? al.triage.verdict : stateLabel(al.triage.state, t)}</code>
                  <small>{utc(al.received_at).slice(11, 16)} UTC</small>
                </button>
              ))}
            </div>
          )}
          {analysis.alertsOmittedCount > 0 && (
            <small className="warn">
              {t('Danh sách Alert chưa tải hết:', 'Additional omitted alerts in feed:')}{' '}
              {analysis.alertsOmittedCount}
            </small>
          )}
        </div>

        <div className="funnel-arrow" aria-hidden="true">
          <ArrowRight />
        </div>

        <div className="funnel-step">
          <div className="funnel-step-head">
            <Calculator />
            <span>{t('2. ThreatScore', '2. ThreatScore')}</span>
            <strong className={analysis.usesThreatScore ? 'warn' : ''}>
              {analysis.usesThreatScore
                ? score?.recordedScore !== null && score?.recordedScore !== undefined
                  ? String(score.recordedScore)
                  : 'UNKNOWN'
                : analysis.directHunt
                  ? t('Bỏ qua', 'Bypassed')
                  : 'UNKNOWN'}
            </strong>
          </div>
          <p className="funnel-detail">{t(analysis.threatScoreStatusVi, analysis.threatScoreStatusEn)}</p>
          {score && score.contributors.length > 0 ? (
            <ul className="score-contrib-list">
              {score.contributors.map((c) => (
                <li key={c.key}>
                  <code>{visible(c.key)}</code>
                  <b>+{String(c.weight)}</b>
                </li>
              ))}
            </ul>
          ) : (
            <Fold title={t('Cách tính điểm ThreatScore (Flink engine)', 'How Flink ThreatScore scores')}>
              <small className="funnel-sub">
                {t(
                  'Flink cộng điểm theo thực thể. Xem điểm, ngưỡng và từng tín hiệu trong Alert gốc nếu có.',
                  'Flink aggregates scores per entity. Check the original alert for its recorded threshold and contributing signals.',
                )}
              </small>
            </Fold>
          )}
        </div>

        <div className="funnel-arrow" aria-hidden="true">
          <ArrowRight />
        </div>

        <div className="funnel-step">
          <div className="funnel-step-head">
            <ShieldAlert />
            <span>{t('3. Mở và nhóm Case', '3. Why Case Opened & Grouping')}</span>
            <strong>{detail.severity}</strong>
          </div>
          <p className="funnel-detail">{t(analysis.escalationPathVi, analysis.escalationPathEn)}</p>
          <div className="funnel-group-chips">
            {analysis.groupState === 'UNMEASURED' ? (
              <span className="warn-chip-inline">
                <AlertTriangle />
                {t('Nhóm liên kết UNMEASURED', 'Linked group UNMEASURED')}
              </span>
            ) : (
              <>
                {analysis.mergedCasesCount > 0 && (
                  <span className="kpi-chip">
                    <GitBranch />
                    {analysis.mergedCasesCount} {t('Case gộp vào', 'Merged in')}
                  </span>
                )}
                {analysis.foldedIntoCases.map((cid) => (
                  <span key={cid} className="kpi-chip">
                    <GitBranch />
                    {t(`Đã gộp vào #${cid}`, `Folded into #${cid}`)}
                  </span>
                ))}
                {analysis.linkedCasesCount > 0 && (
                  <span className="kpi-chip">
                    <Layers />
                    {analysis.linkedCasesCount} {t('Case liên kết', 'Linked cases')}
                  </span>
                )}
                {analysis.leftOutCount > 0 && (
                  <span className="kpi-chip warn-chip">
                    +{analysis.leftOutCount} {t('bị lược do giới hạn trang', 'omitted')}
                  </span>
                )}
                {analysis.mergedCasesCount +
                  analysis.foldedIntoCases.length +
                  analysis.linkedCasesCount +
                  analysis.absorbedAlertsCount +
                  analysis.duplicateGroupAlertsCount ===
                  0 && (
                  <span className="kpi-chip">
                    <CheckCircle2 />
                    {t('Case độc lập', 'Standalone case')}
                  </span>
                )}
              </>
            )}
          </div>
          {score && score.tactics.length > 0 && (
            <div className="funnel-tactics">
              {score.tactics.map((tac) => (
                <span key={tac} className="tl-tactic">
                  <Sparkles />
                  {tac}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

export function caseOriginLabel(detail: Detail, t: ReturnType<typeof useText>, compact = false) {
  const why = detail.origin.why_case
  if (why.state !== 'known') return 'UNKNOWN'
  const raw = why.text.toLowerCase()
  if (raw.includes('hunt finding'))
    return compact ? 'Threat Hunt' : t('Threat Hunt mở trực tiếp', 'Direct Threat Hunt match')
  if (raw.includes('by hand') || raw.includes('manual')) return t('Mở thủ công', 'Manual case')
  if (raw.includes('tora escalated')) return t('TORA chuyển điều tra', 'TORA escalated')
  if (raw.includes('without triage')) return t('Mở trực tiếp', 'Direct opening')
  return compact ? t('Nguồn Case', 'Case origin') : visible(why.text)
}

export function CaseStoryRibbon({
  detail,
  analysis,
  agentStats,
  truthStats,
  safety,
  onSelectAlert,
  onOpenProgress,
  onOpenMatrix,
  onOpenReport,
  onToggleReplay,
  replayActive,
}: {
  detail: Detail
  analysis: CaseOriginAnalysis
  agentStats: {
    matrixAvailable: boolean
    total: number
    ran: number
    matched: number
    empty: number
    blind: number
    queued: number
  }
  truthStats: {
    groundedCount: number
    hallucinatedCount: number
    hallucinatedPreview: string
    uncitedCount: number
    caveatedCount: number
  }
  safety: CaseSafetySummary
  onSelectAlert: (alert: Alert) => void
  onOpenProgress: () => void
  onOpenMatrix: () => void
  onOpenReport: () => void
  onToggleReplay: () => void
  replayActive: boolean
}) {
  const t = useText()
  const score = analysis.primaryScoring
  const hasKnownScore = score && score.recordedScore !== null && score.recordedScore !== 'UNKNOWN'
  const primaryAlert = analysis.allUniqueAlerts[0]

  const alertSummaryText =
    analysis.totalRelatedCount === 'loading'
      ? '…'
      : analysis.totalRelatedCount === 'UNMEASURED'
        ? 'UNMEASURED'
        : [
            `${analysis.openDirectAlerts.length} ${t('mở', 'open')}`,
            analysis.absorbedAlertsCount > 0 ? `${analysis.absorbedAlertsCount} ${t('gộp', 'absorbed')}` : '',
            analysis.duplicateGroupAlertsCount > 0
              ? `${analysis.duplicateGroupAlertsCount} ${t('trùng', 'dup')}`
              : '',
            analysis.leftOutCount > 0 ? `+${analysis.leftOutCount} ${t('lược', 'omitted')}` : '',
          ]
            .filter(Boolean)
            .join(' · ')

  const whyCaseShort = caseOriginLabel(detail, t)

  const matrixReady = safety.matrixState === 'stored' && agentStats.matrixAvailable
  const ranPct = matrixReady && agentStats.total ? Math.round((agentStats.ran * 100) / agentStats.total) : 0
  const claimsReady = safety.claimsState === 'read'
  const claimsBadgeText =
    safety.claimsState === 'loading'
      ? '…'
      : claimsReady
        ? `${String(safety.claimsToVerifyCount)} ${t('cần kiểm', 'to verify')}`
        : 'UNKNOWN'

  return (
    <section className="story-ribbon" aria-label={t('Tóm tắt Case', 'Case summary')}>
      <div className="ribbon-card">
        <div className="rc-head">
          <span className="rc-step">1</span>
          <strong>{t('Lý do mở Case', 'Case origin')}</strong>
          <span className={analysis.usesThreatScore ? 'rc-badge is-score' : 'rc-badge'}>
            {analysis.usesThreatScore
              ? hasKnownScore
                ? `Score ${String(score.recordedScore)}`
                : 'ThreatScore: UNKNOWN'
              : analysis.directHunt
                ? t('Không qua ThreatScore', 'ThreatScore bypassed')
                : 'ThreatScore · UNKNOWN'}
          </span>
        </div>
        <div className="rc-main-row">
          <span className="rc-inline-lead">{whyCaseShort}</span>
          <small>·</small>
          <b className={analysis.totalRelatedCount === 'UNMEASURED' ? 'warn' : ''}>{alertSummaryText}</b>
        </div>
        {primaryAlert && (
          <div className="rc-actions">
            <button type="button" className="alert-pill-mini" onClick={() => onSelectAlert(primaryAlert)}>
              {visible(primaryAlert.rule_id)} · {visible(shortAlertSuffix(primaryAlert.alert_key))}
              {analysis.allUniqueAlerts.length > 1 ? ` (+${analysis.allUniqueAlerts.length - 1})` : ''}
            </button>
          </div>
        )}
      </div>

      <div className="ribbon-card">
        <div className="rc-head">
          <span className="rc-step">2</span>
          <strong>{t('Tiến độ Agent', 'Agent progress')}</strong>
          <span className={matrixReady ? 'rc-badge is-blue' : 'rc-badge is-warn'}>
            {matrixReady
              ? `${agentStats.ran}/${agentStats.total} (${ranPct}%)`
              : safety.matrixState === 'loading'
                ? '…'
                : 'UNKNOWN'}
          </span>
        </div>
        <div
          className="rc-bar"
          title={
            matrixReady
              ? t(
                  `${agentStats.matched} có log · ${agentStats.empty} không có kết quả · ${agentStats.blind} BLIND · ${agentStats.queued} chưa chạy`,
                  `${agentStats.matched} found · ${agentStats.empty} no matches · ${agentStats.blind} BLIND · ${agentStats.queued} not run`,
                )
              : t(
                  'Ma trận chưa lưu hoặc chưa đọc được (UNKNOWN)',
                  'Matrix not stored or unreadable (UNKNOWN)',
                )
          }
          aria-hidden="true"
        >
          {matrixReady && (
            <>
              <span
                className="seg-rows"
                style={{
                  width: agentStats.total ? (agentStats.matched * 100) / agentStats.total + '%' : '0%',
                }}
              />
              <span
                className="seg-empty"
                style={{ width: agentStats.total ? (agentStats.empty * 100) / agentStats.total + '%' : '0%' }}
              />
              <span
                className="seg-blind"
                style={{ width: agentStats.total ? (agentStats.blind * 100) / agentStats.total + '%' : '0%' }}
              />
            </>
          )}
        </div>
        <div className="rc-main-row">
          {matrixReady ? (
            <small>
              {agentStats.matched} {t('có log', 'found')} · {agentStats.empty}{' '}
              {t('không có kết quả', 'no matches')} ·{' '}
              <span className="warn">
                {agentStats.blind} {t('phép kiểm BLIND', 'BLIND checks')}
              </span>{' '}
              · {agentStats.queued} {t('chưa chạy', 'not run')}
            </small>
          ) : (
            <small className="warn">
              {safety.matrixState === 'loading'
                ? t('Đang tải ma trận…', 'Loading matrix…')
                : safety.matrixState === 'error'
                  ? t(
                      'Không đọc được ma trận — phép kiểm BLIND: UNKNOWN',
                      'Matrix unreadable — BLIND checks: UNKNOWN',
                    )
                  : t(
                      'Ma trận chưa lưu — phép kiểm BLIND: UNKNOWN',
                      'Matrix not stored — BLIND checks: UNKNOWN',
                    )}
            </small>
          )}
        </div>
        <div className="rc-actions">
          <button
            type="button"
            className="quiet"
            disabled={!matrixReady || agentStats.total === 0}
            onClick={onToggleReplay}
          >
            {replayActive ? (
              t('Đóng Replay', 'Close replay')
            ) : (
              <>
                <Play aria-hidden="true" /> {t('Replay tiến trình', 'Replay trace')}
              </>
            )}
          </button>
          <button type="button" className="quiet" onClick={onOpenProgress}>
            {t('Tiến độ →', 'Progress →')}
          </button>
          <button type="button" className="quiet" onClick={onOpenMatrix}>
            {t('Ma trận →', 'Matrix →')}
          </button>
        </div>
      </div>

      <div className="ribbon-card">
        <div className="rc-head">
          <span className="rc-step">3</span>
          <strong>{t('Tin cậy & Kiểm chứng AI', 'AI confidence & verify')}</strong>
          <span
            className={
              claimsReady && safety.claimsToVerifyCount === 0 ? 'rc-badge is-blue' : 'rc-badge is-warn'
            }
          >
            {claimsBadgeText}
          </span>
        </div>
        <div className="rc-truth-pills">
          {claimsReady ? (
            <>
              <span className="tpill ok">
                ✓ {truthStats.groundedCount} {citationLabels(t).matched}
              </span>
              {truthStats.hallucinatedCount > 0 && (
                <span className="tpill bad">
                  ✕ {truthStats.hallucinatedCount}{' '}
                  {truthStats.hallucinatedPreview
                    ? `${citationLabels(t).unsupported} ${visible(truthStats.hallucinatedPreview)}`
                    : citationLabels(t).unsupported}
                </span>
              )}
              {truthStats.uncitedCount > 0 && (
                <span className="tpill warn">
                  ! {truthStats.uncitedCount} {citationLabels(t).uncited}
                </span>
              )}
              {truthStats.caveatedCount > 0 && (
                <span className="tpill warn">
                  ~ {truthStats.caveatedCount} {citationLabels(t).caveat}
                </span>
              )}
            </>
          ) : (
            <span className="tpill warn">
              {safety.reportState === 'interim'
                ? t('Bản tạm · Nhận định UNKNOWN', 'Interim · Claims UNKNOWN')
                : safety.claimsState === 'not_written'
                  ? t('Chưa có báo cáo', 'No report')
                  : t('Nhận định: UNKNOWN', 'Claims: UNKNOWN')}
            </span>
          )}
          <span className="tpill gap">
            ∅ {formatMetricCount(safety.stageGapCount)} {t('giai đoạn thiếu log', 'stage gaps')}
            {typeof safety.holdingDismissalCount === 'number' && safety.holdingDismissalCount > 0
              ? ` · ${safety.holdingDismissalCount} ${t('chặn kết luận FP', 'block FP')}`
              : safety.holdingDismissalCount === 'UNKNOWN'
                ? ` · ${t('chặn: UNKNOWN', 'block: UNKNOWN')}`
                : ''}
          </span>
        </div>
        <div className="rc-actions">
          <button type="button" className="quiet" onClick={onOpenReport}>
            {t('Xem báo cáo AI →', 'Report, Challenge & Verdict →')}
          </button>
        </div>
      </div>
    </section>
  )
}
