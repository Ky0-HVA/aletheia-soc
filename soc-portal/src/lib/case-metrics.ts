import {
  coverage,
  type Answer,
  type Cell,
  type Claim,
  type Line,
  type Matrix,
  type Report,
} from './contracts'
import { lineEvent, type AlertEvent } from './observations'
import type { PortalRole } from './rbac'

export const AGENT_COMMAND_KINDS = [
  'rerun_claim',
  'recheck_hypothesis',
  'verify_blind_stage',
  'inspect_workload_lineage',
  'inspect_identity_mfa',
  'check_known_env_match',
  'check_network_egress',
  'check_persistence_autorun',
  'confirm_benign_context',
  'reconcile_case_scope',
] as const

export type AgentCommandKind = (typeof AGENT_COMMAND_KINDS)[number]

// C1: Closed-enum challenge/veto choices only for tenant_ops (never pass raw customer strings to Kira LLM prompt).
export const CLOSED_TENANT_ISSUE_KINDS = [
  'NOT_MY_ASSET',
  'AUTHORIZED_MAINTENANCE_WINDOW',
  'KNOWN_SCANNER_OR_ADMIN_TOOL',
  'FALSE_TIMING_CORRELATION',
  'REQUEST_FURTHER_LOG_CHECK',
] as const

export type ClosedTenantIssueKind = (typeof CLOSED_TENANT_ISSUE_KINDS)[number]

export type AnalystVerdictKind = 'TP_CONFIRMED' | 'TP_NO_IMPACT' | 'FP_PROVEN' | 'FP_MONITOR'

export type ResponseConnectorMode = 'dedicated_tenant' | 'shared_mssp'

export type MetricCount = number | 'UNKNOWN' | 'loading'

export type MatrixReadState = 'loading' | 'stored' | 'not_stored' | 'error'
export type ReportReadState = 'loading' | 'final' | 'interim' | 'not_written' | 'error'
export type ClaimsReadState = 'loading' | 'read' | 'unknown' | 'not_written' | 'error'

export type ObservedTarget = {
  value: string
  sources: string[]
}

export type CaseObservedTargets = {
  ips: ObservedTarget[]
  hosts: ObservedTarget[]
}

export type MatrixColumnSummary = {
  totalCols: number
  ranCols: number
  matched: number
  empty: number
  blind: number
  notRun: number
  toraCols: number
  veraCols: number
  checkCols: number
}

export type CaseSafetySummary = {
  matrixState: MatrixReadState
  reportState: ReportReadState
  claimsState: ClaimsReadState
  stageGapCount: MetricCount
  holdingDismissalCount: MetricCount
  holdingDismissalUnknown: boolean
  blindCheckCount: MetricCount
  queuedCheckCount: MetricCount
  ranCheckCount: MetricCount
  totalCheckCount: MetricCount
  matchedCheckCount: MetricCount
  emptyCheckCount: MetricCount
  totalClaimsCount: MetricCount
  groundedClaimsCount: MetricCount
  hallucinatedClaimsCount: MetricCount
  uncitedClaimsCount: MetricCount
  caveatedClaimsCount: MetricCount
  claimsToVerifyCount: MetricCount
  unsupportedValues: string[]
  missingDecisionCount: MetricCount
  blockedDecisionCount: MetricCount
  fpProvenLocked: boolean
  fpProvenReasonsVi: string[]
  fpProvenReasonsEn: string[]
}

export type CaseOpsDraftState = {
  cmdKind: AgentCommandKind
  tenantIssueKind: ClosedTenantIssueKind
  tenantTicketRef: string
  socWhy: string
  draftV2Active: boolean
  challengeStatus: '' | { kind: ClosedTenantIssueKind; ticket: string }
  selectedVerdict: AnalystVerdictKind | ''
  missingSourcesNote: string
  flipCondition: string
  verdictWhy: string
  verdictReceipt: AnalystVerdictKind | ''
  targetInput: string
  hostTargetInput: string
  connectorMode: ResponseConnectorMode
  ttlMinutes: number
  vetoedActions: Record<string, ClosedTenantIssueKind>
  actionStatus: '' | { verb: string; target: string; ttl: number }
  simulatedRole: PortalRole | null
  platformOwnerClaim: boolean
}

export function createInitialCaseOpsDraft(): CaseOpsDraftState {
  return {
    cmdKind: 'verify_blind_stage',
    tenantIssueKind: 'AUTHORIZED_MAINTENANCE_WINDOW',
    tenantTicketRef: '',
    socWhy: '',
    draftV2Active: false,
    challengeStatus: '',
    selectedVerdict: '',
    missingSourcesNote: '',
    flipCondition: '',
    verdictWhy: '',
    verdictReceipt: '',
    targetInput: '',
    hostTargetInput: '',
    connectorMode: 'dedicated_tenant',
    ttlMinutes: 60,
    vetoedActions: {},
    actionStatus: '',
    simulatedRole: null,
    platformOwnerClaim: false,
  }
}

export function hasCaseOpsDraftContent(draft: CaseOpsDraftState): boolean {
  return Boolean(
    draft.draftV2Active ||
    draft.socWhy.trim() ||
    draft.tenantTicketRef.trim() ||
    draft.verdictWhy.trim() ||
    draft.missingSourcesNote.trim() ||
    draft.flipCondition.trim() ||
    draft.targetInput.trim() ||
    draft.hostTargetInput.trim() ||
    Object.keys(draft.vetoedActions).length > 0,
  )
}

export function formatMetricCount(value: MetricCount): string {
  return value === 'loading' ? '…' : String(value)
}

export function formatVerdictLabel(
  reportState: ReportReadState,
  platformVerdict: string | undefined,
  t: (vi: string, en: string) => string,
): string {
  if (reportState === 'loading') return '…'
  if (reportState === 'error') return 'UNKNOWN'
  if (reportState === 'not_written') return t('Chưa có báo cáo', 'No report')
  if (reportState === 'interim') {
    if (platformVerdict === 'FP') return t('Bản tạm · Chưa xác nhận FP', 'Interim · FP unconfirmed')
    if (!platformVerdict || platformVerdict === 'none') {
      return t('Bản tạm, chưa kết luận', 'Interim, no verdict')
    }
    return t(`Bản tạm · ${platformVerdict}`, `Interim · ${platformVerdict}`)
  }
  if (platformVerdict === 'REVIEW') return t('Chưa kết luận được (REVIEW)', 'Inconclusive (REVIEW)')
  if (!platformVerdict || platformVerdict === 'none') return t('Chưa có kết luận', 'No verdict')
  return platformVerdict
}

export function summarizeMatrixColumns(matrix?: Matrix): MatrixColumnSummary | null {
  if (!matrix) return null
  const byCol = new Map<string, Cell['reading']>()
  const rank: Record<Cell['reading'], number> = { rows: 4, searched_empty: 3, blind: 2, not_run: 1 }
  let toraCols = 0
  let veraCols = 0
  let checkCols = 0
  const seen = new Set<string>()
  for (const c of matrix.cells) {
    const prev = byCol.get(c.column_key)
    if (!prev || rank[c.reading] > rank[prev]) byCol.set(c.column_key, c.reading)
    if (seen.has(c.column_key)) continue
    seen.add(c.column_key)
    if (c.answered_by.kind === 'tora_task') toraCols++
    else if (c.answered_by.kind === 'vera_test') veraCols++
    else checkCols++
  }
  const vals = [...byCol.values()]
  const matched = vals.filter((v) => v === 'rows').length
  const empty = vals.filter((v) => v === 'searched_empty').length
  const blind = vals.filter((v) => v === 'blind').length
  const notRun = vals.filter((v) => v === 'not_run').length
  return {
    totalCols: vals.length,
    ranCols: matched + empty,
    matched,
    empty,
    blind,
    notRun,
    toraCols,
    veraCols,
    checkCols,
  }
}

export function extractObservedCaseTargets(lines: Line[], alerts: AlertEvent[]): CaseObservedTargets {
  const ipMap = new Map<string, string[]>()
  const hostMap = new Map<string, string[]>()

  const add = (map: Map<string, string[]>, value: string | undefined, sourceLabel: string) => {
    if (!value) return
    const existing = map.get(value) ?? []
    if (!existing.includes(sourceLabel)) existing.push(sourceLabel)
    map.set(value, existing)
  }

  for (const line of lines) {
    const obs = lineEvent(line)
    add(ipMap, obs.source, line.ref)
    for (const dst of obs.destinations) {
      if (dst.kind === 'ip') add(ipMap, dst.value, line.ref)
      else if (dst.kind === 'host') add(hostMap, dst.value, line.ref)
    }
  }

  for (const ev of alerts) {
    const label = `Alert (${ev.action})`
    add(ipMap, ev.source, label)
    for (const dst of ev.destinations) {
      if (dst.kind === 'ip') add(ipMap, dst.value, label)
      else if (dst.kind === 'host') add(hostMap, dst.value, label)
    }
  }

  const toList = (map: Map<string, string[]>): ObservedTarget[] =>
    [...map.entries()].map(([value, srcs]) => ({ value, sources: srcs }))

  return {
    ips: toList(ipMap),
    hosts: toList(hostMap),
  }
}

export function deriveReportState(
  report: Answer<'getReport'> | undefined,
  opts: { pending?: boolean; error?: boolean } = {},
): ReportReadState {
  if (opts.error) return 'error'
  if (opts.pending || !report) return 'loading'
  return report.state
}

export function deriveClaimsState(
  report: Answer<'getReport'> | undefined,
  opts: { pending?: boolean; error?: boolean } = {},
): ClaimsReadState {
  if (opts.error) return 'error'
  if (opts.pending || !report) return 'loading'
  if (report.state === 'not_written') return 'not_written'
  return report.claims.state === 'read' ? 'read' : 'unknown'
}

export function deriveMatrixState(
  matrixResponse: Answer<'getMatrix'> | undefined,
  opts: { pending?: boolean; error?: boolean } = {},
): MatrixReadState {
  if (opts.error) return 'error'
  if (opts.pending || !matrixResponse) return 'loading'
  return matrixResponse.state
}

export type ClaimAuditBucket = 'hallucinated_value' | 'uncited' | 'caveated' | 'grounded'

export type ClaimCaveatKind = 'unreadable_ref' | 'not_printed' | 'not_printed_unknown' | 'empty_on_line'

type ClaimGroups = {
  hallucinated: Array<{ index: number; claim: Claim; unsupportedValues: string[] }>
  uncited: Array<{ index: number; claim: Claim }>
  caveated: Array<{ index: number; claim: Claim; reason: string; caveatKind: ClaimCaveatKind }>
  grounded: Array<{ index: number; claim: Claim }>
  bucketOf: (index: number) => ClaimAuditBucket
}

// The report, priority checks and FP lock must classify a citation the same way.
export function groupClaims(claims: Claim[], readableRefs: Set<string>): ClaimGroups {
  const hallucinated: ClaimGroups['hallucinated'] = []
  const uncited: ClaimGroups['uncited'] = []
  const caveated: ClaimGroups['caveated'] = []
  const grounded: ClaimGroups['grounded'] = []
  const bucketMap = new Map<number, ClaimAuditBucket>()

  claims.forEach((claim, index) => {
    if (claim.kind === 'uncited' || !claim.refs.length) {
      uncited.push({ index, claim })
      bucketMap.set(index, 'uncited')
      return
    }
    if (Array.isArray(claim.not_on_line) && claim.not_on_line.length > 0) {
      hallucinated.push({ index, claim, unsupportedValues: claim.not_on_line })
      bucketMap.set(index, 'hallucinated_value')
      return
    }
    const allRefsReadable = claim.refs.every((r) => readableRefs.has(r))
    const notPrintedUnknown = claim.not_printed === 'UNKNOWN'
    const hasNotPrinted = Array.isArray(claim.not_printed) && claim.not_printed.length > 0
    if (!allRefsReadable || notPrintedUnknown || hasNotPrinted || !Array.isArray(claim.on_line) || !claim.on_line.length) {
      const caveatKind: ClaimCaveatKind = !allRefsReadable
        ? 'unreadable_ref'
        : notPrintedUnknown
          ? 'not_printed_unknown'
          : hasNotPrinted
            ? 'not_printed'
            : 'empty_on_line'
      caveated.push({
        index,
        claim,
        caveatKind,
        reason:
          caveatKind === 'unreadable_ref'
            ? 'Citation unreadable / denied'
            : caveatKind === 'not_printed_unknown'
              ? 'Unprinted values unknown'
              : caveatKind === 'not_printed'
                ? 'Values held in record but omitted from printed line'
                : 'No checked values printed on line',
      })
      bucketMap.set(index, 'caveated')
      return
    }
    grounded.push({ index, claim })
    bucketMap.set(index, 'grounded')
  })
  return { grounded, hallucinated, uncited, caveated, bucketOf: (idx) => bucketMap.get(idx) ?? 'uncited' }
}

export function computeCaseSafety(params: {
  matrix?: Matrix
  matrixState: MatrixReadState
  report?: Answer<'getReport'>
  reportState: ReportReadState
  claimsState: ClaimsReadState
  readableRefs: Set<string>
  linesPending?: boolean
  linesErrorCount?: number
  omittedReportRefsCount?: number
}): CaseSafetySummary {
  const {
    matrix,
    matrixState,
    report,
    reportState,
    claimsState,
    readableRefs,
    linesPending = false,
    linesErrorCount = 0,
    omittedReportRefsCount = 0,
  } = params

  const cols = matrixState === 'stored' ? summarizeMatrixColumns(matrix) : null
  const fallbackMatrixCount: MetricCount = matrixState === 'loading' ? 'loading' : 'UNKNOWN'

  const stageGapCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixState === 'stored' && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.length
        : 'UNKNOWN'

  const holdingDismissalCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixState === 'stored' && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.filter((g) => g.holds_dismissal === true).length
        : 'UNKNOWN'

  const holdingDismissalUnknown =
    holdingDismissalCount === 'UNKNOWN' ||
    holdingDismissalCount === 'loading' ||
    Boolean(
      matrixState === 'stored' &&
      matrix &&
      Array.isArray(matrix.scope_gaps) &&
      matrix.scope_gaps.some((g) => g.holds_dismissal === 'UNKNOWN'),
    )

  const blindCheckCount: MetricCount = cols ? cols.blind : fallbackMatrixCount
  const queuedCheckCount: MetricCount = cols ? cols.notRun : fallbackMatrixCount
  const ranCheckCount: MetricCount = cols ? cols.ranCols : fallbackMatrixCount
  const totalCheckCount: MetricCount = cols ? cols.totalCols : fallbackMatrixCount
  const matchedCheckCount: MetricCount = cols ? cols.matched : fallbackMatrixCount
  const emptyCheckCount: MetricCount = cols ? cols.empty : fallbackMatrixCount

  const decisionCov = matrixState === 'stored' && matrix ? coverage(matrix.cells, readableRefs) : null
  const missingDecisionCount: MetricCount = decisionCov ? decisionCov.missing.length : fallbackMatrixCount
  const blockedDecisionCount: MetricCount = decisionCov
    ? linesPending
      ? 'loading'
      : decisionCov.blocked.length
    : fallbackMatrixCount

  const r: Report | undefined = report && report.state !== 'not_written' ? report : undefined
  const fallbackClaimsCount: MetricCount = claimsState === 'loading' ? 'loading' : 'UNKNOWN'
  const claimStats =
    claimsState === 'read' && r && r.claims.state === 'read'
      ? groupClaims(r.claims.items, readableRefs)
      : null

  const totalClaimsCount: MetricCount =
    claimStats && r && r.claims.state === 'read' ? r.claims.items.length : fallbackClaimsCount
  const groundedClaimsCount: MetricCount = claimStats ? claimStats.grounded.length : fallbackClaimsCount
  const hallucinatedClaimsCount: MetricCount = claimStats
    ? claimStats.hallucinated.length
    : fallbackClaimsCount
  const uncitedClaimsCount: MetricCount = claimStats ? claimStats.uncited.length : fallbackClaimsCount
  const caveatedClaimsCount: MetricCount = claimStats ? claimStats.caveated.length : fallbackClaimsCount
  const claimsToVerifyCount: MetricCount = claimStats
    ? claimStats.hallucinated.length + claimStats.uncited.length + claimStats.caveated.length
    : fallbackClaimsCount
  const unsupportedValues = [
    ...new Set(claimStats?.hallucinated.flatMap((item) => item.unsupportedValues).filter(Boolean)),
  ]

  const reasonsVi: string[] = []
  const reasonsEn: string[] = []
  const addReason = (vi: string, en: string) => {
    reasonsVi.push(vi)
    reasonsEn.push(en)
  }

  if (reportState === 'interim') {
    addReason(
      'Báo cáo đang ở bản tạm, còn việc cần kiểm tra',
      'Interim report, checks remain open',
    )
  } else if (reportState === 'not_written') {
    addReason('Chưa có báo cáo AI cho Case này', 'No AI report written for this case')
  } else if (reportState !== 'final') {
    addReason('Báo cáo AI chưa đọc được (UNKNOWN)', 'AI report is unreadable or loading (UNKNOWN)')
  }

  if (claimsState !== 'read') {
    addReason('Danh sách nhận định AI là UNKNOWN (chưa đo được)', 'AI claims list is UNKNOWN (unmeasured)')
  }

  if (matrixState === 'not_stored') {
    addReason('Ma trận giả thuyết chưa lưu (UNKNOWN)', 'Hypothesis matrix is not stored (UNKNOWN)')
  } else if (matrixState !== 'stored') {
    addReason(
      'Ma trận giả thuyết chưa đọc được (UNKNOWN)',
      'Hypothesis matrix is unreadable or loading (UNKNOWN)',
    )
  }

  if (matrixState === 'stored' && matrix?.cells.some((cell) => cell.holds_dismissal)) {
    addReason('Còn dấu hiệu tấn công chặn kết luận FP', 'An attack indication still blocks an FP verdict')
  }
  if (stageGapCount === 'UNKNOWN' && matrixState === 'stored') {
    addReason('Số giai đoạn thiếu log là UNKNOWN', 'Stage scope gaps are UNKNOWN')
  }
  if (typeof holdingDismissalCount === 'number' && holdingDismissalCount > 0) {
    addReason(
      `${holdingDismissalCount} giai đoạn thiếu log cần thiết để kết luận FP`,
      `${holdingDismissalCount} stage gap(s) block an FP verdict`,
    )
  } else if (holdingDismissalUnknown && matrixState === 'stored' && stageGapCount !== 'UNKNOWN') {
    addReason(
      'Chưa rõ có thể kết luận FP hay không (UNKNOWN)',
      'It is unknown whether an FP verdict is possible (UNKNOWN)',
    )
  }

  if (typeof blindCheckCount === 'number' && blindCheckCount > 0) {
    addReason(`Còn ${blindCheckCount} phép kiểm BLIND`, `${blindCheckCount} BLIND check(s) remain`)
  }
  if (typeof queuedCheckCount === 'number' && queuedCheckCount > 0) {
    addReason(`Còn ${queuedCheckCount} phép kiểm chưa chạy`, `${queuedCheckCount} check(s) not run`)
  }

  if (typeof hallucinatedClaimsCount === 'number' && hallucinatedClaimsCount > 0) {
    addReason(
      `Còn ${hallucinatedClaimsCount} nhận định có giá trị ngoài bản ghi đã đọc`,
      `${hallucinatedClaimsCount} claim(s) contain values absent from read records`,
    )
  }
  if (typeof uncitedClaimsCount === 'number' && uncitedClaimsCount > 0) {
    addReason(
      `Còn ${uncitedClaimsCount} nhận định chưa có dòng trích [L]`,
      `${uncitedClaimsCount} claim(s) have no cited [L] line`,
    )
  }
  if (typeof caveatedClaimsCount === 'number' && caveatedClaimsCount > 0) {
    addReason(
      `Còn ${caveatedClaimsCount} nhận định chưa đọc đủ dòng trích hoặc có giá trị chưa in`,
      `${caveatedClaimsCount} claim(s) have unreadable cited lines or unprinted values`,
    )
  }

  if (typeof missingDecisionCount === 'number' && missingDecisionCount > 0) {
    addReason(
      `Còn ${missingDecisionCount} ô quyết định chưa có dòng trích [L]`,
      `${missingDecisionCount} deciding cell(s) have no cited [L] line`,
    )
  }
  if (typeof blockedDecisionCount === 'number' && blockedDecisionCount > 0) {
    addReason(
      `Còn ${blockedDecisionCount} ô quyết định không đọc được dòng [L]`,
      `${blockedDecisionCount} deciding cell(s) have unreadable [L] citations`,
    )
  }
  if (linesPending || linesErrorCount > 0 || omittedReportRefsCount > 0) {
    addReason(
      'Còn dòng bằng chứng [L] chưa đọc được đủ',
      'Some cited [L] evidence lines are unreadable or omitted',
    )
  }

  // Require at least one verified deciding cell or complete stored matrix evidence before allowing FP_PROVEN.
  if (matrixState === 'stored' && matrix && matrix.cells.length === 0) {
    addReason('Ma trận chưa có ô kiểm chứng nào', 'Matrix holds no check cells')
  }

  return {
    matrixState,
    reportState,
    claimsState,
    stageGapCount,
    holdingDismissalCount,
    holdingDismissalUnknown,
    blindCheckCount,
    queuedCheckCount,
    ranCheckCount,
    totalCheckCount,
    matchedCheckCount,
    emptyCheckCount,
    totalClaimsCount,
    groundedClaimsCount,
    hallucinatedClaimsCount,
    uncitedClaimsCount,
    caveatedClaimsCount,
    claimsToVerifyCount,
    unsupportedValues,
    missingDecisionCount,
    blockedDecisionCount,
    fpProvenLocked: reasonsVi.length > 0,
    fpProvenReasonsVi: reasonsVi,
    fpProvenReasonsEn: reasonsEn,
  }
}
