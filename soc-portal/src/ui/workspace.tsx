'use client'
import { useQueries, useQuery } from '@tanstack/react-query'
import { useState, useEffect, useRef, type ComponentType, type ReactNode } from 'react'
import { useSearchParams } from 'next/navigation'
import {
  ArrowLeft,
  ChevronRight,
  RefreshCw,
  Grid2X2,
  FileText,
  Network,
  MessageSquarePlus,
  MessageSquareText,
  TriangleAlert,
  ShieldQuestion,
  Milestone,
  CheckCircle2,
  Clock3,
  EyeOff,
  ChevronDown,
  CirclePlay,
  CircleStop,
  LockKeyhole,
} from 'lucide-react'
import { usePortal } from './shell'
import { alertEvents, type AlertEvent } from '@/lib/observations'
import { useAlerts } from './inventory'
import { CaseLink } from './lists'
import { Failure } from '@/lib/read'
import {
  belongs,
  coverage,
  matrixExcerpt,
  pending,
  sameCase,
  sameRun,
  sources,
  type Answer,
  type Matrix,
  type Report,
} from '@/lib/contracts'
import {
  computeCaseSafety,
  createInitialCaseOpsDraft,
  deriveClaimsState,
  deriveMatrixState,
  deriveReportState,
  extractObservedCaseTargets,
  formatMetricCount,
  formatVerdictLabel,
  hasCaseOpsDraftContent,
  summarizeMatrixColumns,
  type CaseOpsDraftState,
  type CaseSafetySummary,
  type MatrixReadState,
  type ReportReadState,
} from '@/lib/case-metrics'
import type { ReviewDraft } from '@/generated/review'
import {
  Drawer,
  Fold,
  Problem,
  SafeMarkdown,
  State,
  Verdict,
  Wait,
  utc,
  citationLabels,
  useText,
  visible,
} from './common'
import {
  type Anchor,
  type LineState,
  type OriginField,
  type PreservedDraftText,
  type ReviewControls,
  Challenge,
  CopyIrisButton,
  Draft,
  Evidence,
  PreservedReviewBanner,
  anchorKey,
  buildIrisRequest,
  stripDraftToPreserved,
} from './review'
import { CaseStages } from './case-stages'
import { AttackView } from './chronology'
import { AlertDetail } from './stages'
import { Attention } from './attention'
import { MatrixPanel } from './matrix'
import {
  CaseOriginFunnel,
  CaseStoryRibbon,
  analyzeCaseOrigin,
  caseOriginLabel,
  compressRepeatedText,
} from './case-brief'
import { LiveAgentPanel, buildAgentTasks } from './agent-live'
import type { CaseOperationsWorkbenchProps } from './case-actions'
import {
  ClaimList,
  TruthAuditScorecard,
  classifyTruthAudit,
  type ClaimAuditBucket,
  type QuickVerifyStatus,
} from './truth-audit'

type Detail = Answer<'getCase'>
type ViewTab = 'progress' | 'all' | 'graph' | 'matrix' | 'report'
type Panel =
  | { kind: 'alert'; alert: Answer<'listAlerts'>['items'][number] }
  | { kind: 'evidence'; ref: string; anchor?: Anchor }
  | { kind: 'note'; anchor: Anchor }
const reload = () => window.location.reload()

function CaseProgressPipeline({
  details: d,
  m,
  report,
  safety,
  verified,
  decisionTotal,
  pendingRefs,
  matrixPending,
  linked,
}: {
  details: Detail
  m?: Matrix
  report?: Answer<'getReport'>
  safety: CaseSafetySummary
  verified: number
  decisionTotal: number
  pendingRefs: boolean
  matrixPending: boolean
  linked: AlertEvent[]
}) {
  const t = useText()
  const r = report && report.state !== 'not_written' ? report : undefined
  const stats = safety.matrixState === 'stored' ? summarizeMatrixColumns(m) : null
  const person = report?.person_verdict

  const triaged = linked.filter((e) => e.alert.triage.state === 'ok').length
  const failed = linked.some((e) => e.alert.triage.state === 'failed')
  const s1Status = Object.values(d.origin).every((item) => item.state === 'known') ? 'done' : 'partial'
  const s2Status = !linked.length
    ? 'idle'
    : triaged === linked.length
      ? 'done'
      : failed || triaged
        ? 'partial'
        : 'idle'
  const s3Status = !stats?.totalCols ? 'idle' : stats.notRun > 0 || stats.blind > 0 ? 'partial' : 'done'
  const s4Status = !r
    ? 'idle'
    : r.state === 'final' &&
        safety.claimsState === 'read' &&
        !pendingRefs &&
        verified === decisionTotal &&
        decisionTotal > 0
      ? 'done'
      : 'partial'
  const s5Status =
    person?.state === 'none'
      ? 'waiting'
      : person?.state === 'recorded' || person?.state === 'given_in_iris'
        ? 'done'
        : 'idle'

  const steps = [
    {
      num: '1',
      label: t('Nguồn Alert', 'Alert & Origin'),
      metric: d.severity,
      sub:
        d.origin.system.state === 'UNKNOWN' ? t('Nguồn log UNKNOWN', 'Log source UNKNOWN') : utc(d.opened_at),
      status: s1Status,
    },
    {
      num: '2',
      label: t('TORA Triage', 'TORA Triage'),
      metric: !linked.length
        ? 'UNKNOWN'
        : failed
          ? t('Lỗi Triage', 'Triage failed')
          : triaged
            ? triaged + ' / ' + linked.length + ' Alert'
            : t('Chưa Triage', 'Not triaged'),
      sub: stats ? stats.toraCols + ' ' + t('tác vụ trong ma trận', 'tasks in matrix') : 'UNKNOWN',
      status: s2Status,
    },
    {
      num: '3',
      label: t('Kiểm tra theo Playbook', 'Playbook checks'),
      metric: stats ? `${stats.ranCols} / ${stats.totalCols}` : matrixPending ? '…' : 'UNKNOWN',
      sub: stats
        ? `${stats.matched} ${t('có log', 'found')} · ${stats.blind} BLIND · ${stats.notRun} ${t('chưa chạy', 'not run')}`
        : matrixPending
          ? '…'
          : safety.matrixState === 'not_stored'
            ? t('Chưa lưu ma trận (BLIND: UNKNOWN)', 'Matrix not stored (BLIND: UNKNOWN)')
            : t('Không đọc được ma trận (UNKNOWN)', 'Matrix unreadable (UNKNOWN)'),
      status: s3Status,
    },
    {
      num: '4',
      label: t('VERA · Ma trận ACH', 'VERA · ACH matrix'),
      metric: pendingRefs
        ? '…'
        : safety.matrixState === 'stored' && decisionTotal
          ? `${verified} / ${decisionTotal} ${t('có nguồn', 'cited')}`
          : safety.claimsState === 'read'
            ? `${formatMetricCount(safety.groundedClaimsCount)} / ${formatMetricCount(safety.totalClaimsCount)} [L]`
            : 'UNKNOWN',
      sub: r
        ? r.state === 'interim'
          ? `${formatVerdictLabel(r.state, r.platform_verdict, t)} · ${visible(r.run_id)}`
          : `${visible(r.run_id)} · ${r.state}${stats?.veraCols ? ` · ${stats.veraCols} VERA` : ''}`
        : report
          ? t('Chưa có báo cáo', 'No report')
          : 'UNKNOWN',
      status: s4Status,
    },
    {
      num: '5',
      label: t('Verdict của analyst', 'Analyst Verdict'),
      metric:
        person?.state === 'recorded'
          ? person.judgement.verdict
          : person?.state === 'given_in_iris'
            ? person.label
            : person?.state === 'none'
              ? t('Chờ xác nhận', 'Waiting')
              : 'UNKNOWN',
      sub:
        safety.stageGapCount === 'UNKNOWN' || safety.stageGapCount === 'loading'
          ? t('Giai đoạn thiếu log · UNKNOWN', 'Stage gaps: UNKNOWN')
          : safety.stageGapCount > 0
            ? `${safety.stageGapCount} ${t('giai đoạn thiếu log', 'stage gaps')} · ${formatMetricCount(safety.holdingDismissalCount)} ${t('chặn kết luận FP', 'block FP')}`
            : t('Phản biện hoặc chốt IRIS', 'Challenge or record IRIS'),
      status: s5Status,
    },
  ]

  return (
    <section className="pipeline" aria-label={t('Tiến độ xử lý Case', 'Case investigation progress')}>
      {steps.map((st) => (
        <div key={st.num} className={'pipe-step ' + st.status}>
          <div className="pipe-top">
            <span className="pipe-num">{st.num}</span>
            <span className="pipe-label">{st.label}</span>
            {st.status === 'done' && <CheckCircle2 />}
            {st.status === 'partial' && <EyeOff />}
            {st.status === 'waiting' && <Clock3 />}
          </div>
          <strong className="pipe-metric">{st.metric}</strong>
          <small className="pipe-sub">{st.sub}</small>
        </div>
      ))}
    </section>
  )
}

export function Workspace({ id }: { id: string }) {
  const { api, prefix, user, href } = usePortal()
  const query = useSearchParams()
  const epoch = query.get('epoch')
  const t = useText()
  const [livePoll, setLivePoll] = useState(false)
  const num = Number(id)
  const valid = /^[1-9]\d*$/.test(id) && Number.isSafeInteger(num)
  const detail = useQuery({
    queryKey: [...prefix, 'case', id, epoch],
    enabled: valid,
    queryFn: ({ signal }) => api.detail(num, signal),
    refetchInterval: livePoll ? 5000 : false,
  })
  const data = detail.data
  const refused =
    !valid ||
    (data &&
      (data.case.case_id !== num ||
        !user.tenants.includes(data.case.tenant_id) ||
        (epoch !== null && data.case.iris_epoch !== epoch)))
  return (
    <div className="workspace">
      <div className="case-title">
        <div className="case-title-left">
          <div className="line">
            <a className="back" href={href('/cases')} aria-label={t('Danh sách Case', 'Case list')}>
              <ArrowLeft />
            </a>
            {valid && <h1>Case #{num}</h1>}
            {data && !refused && (
              <>
                <State value={data.state} />
                <span className={'severity ' + data.severity}>
                  <TriangleAlert />
                  {data.severity}
                </span>
                <span className="pill-meta tenant-badge">{data.case.tenant_id}</span>
                <span className="pill-meta">{utc(data.opened_at)}</span>
              </>
            )}
          </div>
        </div>
        <button title={t('Tải lại', 'Reload')} aria-label={t('Tải lại', 'Reload')} onClick={reload}>
          <RefreshCw />
        </button>
      </div>
      {refused ? (
        <Problem error={new Failure(404)} />
      ) : detail.isError ? (
        <Problem error={detail.error} retry={detail.refetch} />
      ) : !data ? (
        <Wait />
      ) : (
        <Current
          key={JSON.stringify(data.case)}
          data={data}
          livePoll={livePoll}
          onToggleLivePoll={() => setLivePoll((v) => !v)}
        />
      )}
    </div>
  )
}
function Current({
  data: d,
  livePoll,
  onToggleLivePoll,
}: {
  data: Detail
  livePoll: boolean
  onToggleLivePoll: () => void
}) {
  const { api, prefix } = usePortal()
  // Navigation belongs to the case. Evidence and drafts below remain bound to a single revision.
  const [viewTab, setViewTab] = useState<ViewTab>('graph')
  const [mapByCase, setMapByCase] = useState(false)
  const [hasWorkingEdits, setHasWorkingEdits] = useState(false)
  const [preservedNotes, setPreservedNotes] = useState<PreservedDraftText[]>([])
  const id = d.case.case_id
  useEffect(() => {
    const clear = () => setPreservedNotes([])
    window.addEventListener('pagehide', clear)
    return () => window.removeEventListener('pagehide', clear)
  }, [])
  // Keep this subscription across report and matrix revisions, scoped to the session.
  const alertsQuery = useAlerts(livePoll ? 5000 : false)
  const keys = [...prefix, d.case]
  const matrix = useQuery({
    queryKey: [...keys, 'matrix'],
    queryFn: ({ signal }) => api.matrix(id, signal),
    refetchInterval: livePoll ? 5000 : false,
  })
  const report = useQuery({
    queryKey: [...keys, 'report'],
    queryFn: ({ signal }) => api.report(id, signal),
    refetchInterval: livePoll ? 5000 : 300000,
  })
  const group = useQuery({
    queryKey: [...keys, 'group'],
    queryFn: ({ signal }) => api.group(id, signal),
    refetchInterval: livePoll ? 5000 : false,
  })
  const available = report.isSuccess ? report.data : undefined
  const m = matrix.isSuccess && matrix.data.state === 'stored' ? matrix.data : undefined
  const r = available && available.state !== 'not_written' ? available : undefined
  const [version, setVersion] = useState<string>()
  const rev = available ? JSON.stringify([available.stamp, r?.run_id]) : undefined
  useEffect(() => {
    if (rev && (!version || (livePoll && !hasWorkingEdits && rev !== version))) {
      setVersion(rev)
    }
  }, [rev, version, livePoll, hasWorkingEdits])
  const crossCase = [matrix.data, report.data, group.data].some(
    (item) => item && !sameCase(item.case, d.case),
  )
  const stampChanged =
    !crossCase && (Boolean(r && m && !sameRun(r, m)) || Boolean(rev && version && rev !== version))
  const denied = [matrix, report, group].find(
    (q) => q.error instanceof Failure && [403, 404].includes(q.error.status),
  )
  useEffect(() => {
    if (denied || crossCase) setPreservedNotes([])
  }, [denied, crossCase])
  if (denied || crossCase) return <Problem error={denied?.error ?? new Failure(409)} retry={reload} />
  if (stampChanged) {
    return (
      <>
        <Problem error={new Failure(409)} retry={reload} />
        {preservedNotes.length > 0 && (
          <PreservedReviewBanner notes={preservedNotes} onDiscard={() => setPreservedNotes([])} />
        )}
      </>
    )
  }
  const latestDataMs = Math.max(
    report.dataUpdatedAt || 0,
    matrix.dataUpdatedAt || 0,
    group.dataUpdatedAt || 0,
  )
  const lastUpdatedAt = latestDataMs > 0 ? new Date(latestDataMs).toISOString() : undefined
  const matrixState = deriveMatrixState(matrix.data, { pending: matrix.isPending, error: matrix.isError })
  const reportState = deriveReportState(available, { pending: report.isPending, error: report.isError })
  const scopeKey = JSON.stringify([
    d.case,
    available?.stamp ?? null,
    r?.run_id ?? null,
    r?.state ?? null,
    matrix.data?.state ?? null,
    m?.stamp ?? null,
    m?.run_id ?? null,
  ])
  return (
    <Investigation
      key={scopeKey}
      alertsQuery={alertsQuery}
      livePoll={livePoll}
      onToggleLivePoll={onToggleLivePoll}
      lastUpdatedAt={lastUpdatedAt}
      onWorkingEditsChange={setHasWorkingEdits}
      onPreservedChange={setPreservedNotes}
      viewTab={viewTab}
      setViewTab={setViewTab}
      mapByCase={mapByCase}
      setMapByCase={setMapByCase}
      details={d}
      m={m}
      matrixState={matrixState}
      report={available}
      reportState={reportState}
      reportPending={report.isPending}
      reportStatus={
        report.isError ? (
          <Problem error={report.error} retry={report.refetch} />
        ) : report.isPending ? (
          <Wait />
        ) : null
      }
      matrixStatus={
        matrix.isError ? (
          <Problem error={matrix.error} retry={matrix.refetch} />
        ) : matrix.isPending ? (
          <Wait />
        ) : null
      }
      matrixPending={matrix.isPending}
      groupPending={group.isPending}
      groupError={group.isError}
      groupData={group.data}
      groupStatus={
        group.isError ? (
          <Problem error={group.error} retry={group.refetch} />
        ) : group.isPending ? (
          <Wait />
        ) : null
      }
    />
  )
}
function Origin({ details: d, controls }: { details: Detail; controls?: ReviewControls }) {
  const t = useText()
  const labels: Record<OriginField, string> = {
    system: t('Từ hệ thống nào?', 'Which system?'),
    rule: t('Rule nào?', 'Which rule?'),
    why_alert: t('Vì sao có Alert?', 'Why this alert?'),
    why_case: t('Vì sao mở Case?', 'Why this case?'),
  }
  return (
    <details className="origin-card" id="origin">
      <summary>
        <ChevronRight />
        <Milestone />
        {t('Vì sao mở Case?', 'Why this case?')}
        {d.origin.system.state === 'UNKNOWN' && (
          <span className="warn">{t('Nguồn UNKNOWN', 'Source UNKNOWN')}</span>
        )}
      </summary>
      <dl className="origin-grid">
        {(Object.keys(labels) as OriginField[]).map((k) => {
          const item = d.origin[k]
          return (
            <div key={k}>
              <dt>{labels[k]}</dt>
              <dd className={item.state === 'known' ? '' : 'warn'}>
                <SafeMarkdown text={item.state === 'known' ? item.text : item.why} />
                {controls && (
                  <div className="origin-challenge">
                    <Challenge anchor={{ kind: 'origin', field: k, answer: item }} controls={controls} />
                  </div>
                )}
              </dd>
            </div>
          )
        })}
      </dl>
      <Fold title={t('Tên Case đầy đủ', 'Full case title')}>
        <div className="pad-body">
          <SafeMarkdown text={d.title} plain />
        </div>
      </Fold>
    </details>
  )
}
function Group({ group, controls }: { group: Answer<'getCaseGroup'>; controls?: ReviewControls }) {
  const t = useText()
  return (
    <details className="group-card" id="group">
      <summary>
        <ChevronRight />
        <Network />
        <b>{t('Nhóm và liên kết', 'Groups and links')}</b>
        <small>
          {group.entries.length} {t('mục', 'items')}
          {group.left_out > 0 && ` · ${group.left_out} ${t('bị lược', 'omitted')}`}
        </small>
      </summary>
      {group.entries.length === 0 && !group.left_out && <p>{t('Case độc lập', 'Standalone case')}</p>}
      {group.entries.map((entry, i) => {
        const { subject: s, ...e } = entry
        const compactBasis = compressRepeatedText(e.basis)
        return (
          <article key={i}>
            <div className="line">
              <strong>{e.relation}</strong>
              {s.kind === 'case' ? (
                e.may_open ? (
                  <CaseLink scope={{ ...group.case, ...s }} />
                ) : (
                  <span>
                    #{s.case_id} · {t('Không có quyền xem', 'Access denied')}
                  </span>
                )
              ) : (
                <code>
                  {visible(s.rule_id)} · {visible(s.alert_key)}
                </code>
              )}
              <small>
                {e.reason_code} · {utc(e.event_at)}
              </small>
            </div>
            <div className="scrolltext basis-box" tabIndex={0}>
              <SafeMarkdown text={compactBasis.summary} plain />
            </div>
            {compactBasis.compressed && (
              <Fold title={t('Xem nguyên văn basis', 'Raw basis text')}>
                <div className="scrolltext basis-box" tabIndex={0}>
                  <SafeMarkdown text={e.basis} plain />
                </div>
              </Fold>
            )}
            {controls && (
              <Challenge
                anchor={{ kind: 'group', index: i, entry, total: group.entries.length }}
                controls={controls}
              />
            )}
          </article>
        )
      })}
      {group.left_out > 0 && (
        <p className="warn">
          {group.left_out} {t('thành viên bị lược', 'members omitted')}
        </p>
      )}
      {controls && (
        <div className="pad-body">
          <Challenge
            anchor={{ kind: 'group', index: null, total: group.entries.length }}
            controls={controls}
            label={t('Phản biện việc gộp nhóm', 'Challenge case grouping')}
          />
        </div>
      )}
    </details>
  )
}
function ReportFieldList({
  items,
  emptyText,
}: {
  items: readonly string[] | 'UNKNOWN'
  emptyText: string
}) {
  if (items === 'UNKNOWN') return <span>UNKNOWN</span>
  if (items.length === 0) return <small>{emptyText}</small>
  return (
    <ul className="detail-list">
      {items.map((item, idx) => (
        <li key={idx}>
          <SafeMarkdown text={item} />
        </li>
      ))}
    </ul>
  )
}
type InvestigationProps = {
  alertsQuery: ReturnType<typeof useAlerts>
  livePoll: boolean
  onToggleLivePoll: () => void
  lastUpdatedAt?: string
  onWorkingEditsChange: (dirty: boolean) => void
  onPreservedChange: (notes: PreservedDraftText[]) => void
  viewTab: ViewTab
  setViewTab: (tab: ViewTab) => void
  mapByCase: boolean
  setMapByCase: (on: boolean) => void
  details: Detail
  m?: Matrix
  matrixState: MatrixReadState
  report?: Answer<'getReport'>
  reportState: ReportReadState
  reportPending: boolean
  reportStatus: ReactNode
  matrixStatus: ReactNode
  matrixPending: boolean
  groupPending: boolean
  groupError: boolean
  groupData?: Answer<'getCaseGroup'>
  groupStatus: ReactNode
}
function Investigation({
  alertsQuery,
  livePoll,
  onToggleLivePoll,
  lastUpdatedAt,
  onWorkingEditsChange,
  onPreservedChange,
  viewTab,
  setViewTab,
  mapByCase,
  setMapByCase,
  details: d,
  m,
  matrixState,
  report,
  reportState,
  reportPending,
  reportStatus,
  matrixStatus,
  matrixPending,
  groupPending,
  groupError,
  groupData,
  groupStatus,
}: InvestigationProps) {
  const { prefix, api, mock } = usePortal()
  const { events: linked, unreadable } = alertEvents(
    alertsQuery.isSuccess ? alertsQuery.data.rows : [],
    d.case,
  )
  const t = useText()
  const r: Report | undefined = report && report.state !== 'not_written' ? report : undefined
  const basis = r ?? m
  const [all, setAll] = useState(!m?.cells.some((c) => c.decides))
  const [deepMode, setDeepMode] = useState(false)
  const [showTable, setShowTable] = useState(false)
  const [replayExpanded, setReplayExpanded] = useState(false)
  const [claimFilter, setClaimFilter] = useState<'ALL' | ClaimAuditBucket>('ALL')
  const [quickMarks, setQuickMarks] = useState<Record<string, QuickVerifyStatus>>({})
  const [panel, show] = useState<Panel>()
  const [drafts, save] = useState<Record<string, { anchor: Anchor; draft: ReviewDraft }>>({})
  const [composing, setComposing] = useState<PreservedDraftText | null>(null)
  const [selectedReviewTarget, setSelectedReviewTarget] = useState('')
  const [opsDraft, setOpsDraft] = useState<CaseOpsDraftState>(createInitialCaseOpsDraft)
  const [CaseOpsWorkbench, setCaseOpsWorkbench] =
    useState<ComponentType<CaseOperationsWorkbenchProps> | null>(null)
  const needsCaseOps = viewTab === 'report' || viewTab === 'all'
  useEffect(() => {
    if (!needsCaseOps || CaseOpsWorkbench !== null) return
    let active = true
    if (process.env.NODE_ENV === 'development' && mock) {
      void import('./case-actions').then((mod) => {
        if (active) setCaseOpsWorkbench(() => mod.CaseOperationsWorkbench)
      })
    }
    return () => {
      active = false
    }
  }, [needsCaseOps, CaseOpsWorkbench, mock])
  useEffect(() => {
    if (panel?.kind !== 'note') setComposing(null)
  }, [panel])
  useEffect(() => {
    const savedList = Object.entries(drafts).map(([draftId, { draft }]) =>
      stripDraftToPreserved(draftId, draft),
    )
    const combined = composing ? [...savedList, composing] : savedList
    onPreservedChange(combined)
    onWorkingEditsChange(
      combined.length > 0 || Object.keys(quickMarks).length > 0 || hasCaseOpsDraftContent(opsDraft),
    )
  }, [drafts, composing, quickMarks, opsDraft, onPreservedChange, onWorkingEditsChange])
  const focus = useRef<HTMLElement | null>(null)
  const claims = r?.claims.state === 'read' ? r.claims.items : []
  const cells = m?.cells ?? []
  const reportRefs = [...new Set(Array.from((r?.text ?? '').matchAll(/\[(L[1-9]\d*)\]/g), (hit) => hit[1]!))]
  const refs =
    matrixPending || reportPending || (matrixStatus && reportStatus)
      ? []
      : [
          ...new Set([
            ...claims.flatMap(sources),
            ...reportRefs.slice(0, 50),
            ...cells.flatMap(sources),
            ...(panel?.kind === 'evidence' ? [panel.ref] : []),
          ]),
        ]
  const lines = useQueries({
    queries: refs.map((ref) => ({
      queryKey: [...prefix, d.case, basis?.run_id, basis?.stamp, 'line', ref],
      queryFn: async ({ signal }: { signal: AbortSignal }) => {
        if (!basis) throw new Failure(409)
        const line = await api.line(d.case.case_id, basis.run_id, ref, signal)
        if (!belongs(line, basis, ref)) throw new Failure(409)
        return line
      },
    })),
  })
  const readable = lines.flatMap((l) => (l.isSuccess ? [l.data] : []))
  const states = new Map<string, LineState>(
    refs.map((ref, i) => {
      const q = lines[i]!
      return [ref, { data: q.isSuccess ? q.data : undefined, error: q.error, retry: q.refetch }]
    }),
  )
  const count = coverage(cells, new Set(readable.map((l) => l.ref)))
  const pendingRefs = lines.some(
    (q, i) => q.isPending && cells.some((c) => c.decides && sources(c).includes(refs[i]!)),
  )
  function reveal(next: Panel) {
    if (!panel) {
      focus.current = document.activeElement as HTMLElement
      history.pushState({ drawer: true }, '', location.href)
    }
    show(next)
  }
  function close() {
    if (history.state?.drawer) history.back()
    else show(undefined)
  }
  useEffect(() => {
    const back = () => {
      show(undefined)
      requestAnimationFrame(() => focus.current?.focus())
    }
    const left = () => {
      show(undefined)
      save({})
      setComposing(null)
      setQuickMarks({})
      setOpsDraft(createInitialCaseOpsDraft())
    }
    window.addEventListener('popstate', back)
    window.addEventListener('pagehide', left)
    return () => {
      window.removeEventListener('popstate', back)
      window.removeEventListener('pagehide', left)
    }
  }, [])
  const controls: ReviewControls = {
    note: r && !matrixStatus && !reportStatus ? (anchor) => reveal({ kind: 'note', anchor }) : undefined,
    line: (ref, anchor) => reveal({ kind: 'evidence', ref, anchor }),
    jump: (id) => {
      setViewTab('matrix')
      setShowTable(true)
      if (!cells.find((c) => c.cell_id === id)?.decides) setAll(true)
      requestAnimationFrame(() => {
        const el = document.getElementById('cell-' + id)
        el?.scrollIntoView({ block: 'center', inline: 'center' })
        el?.focus({ preventScroll: true })
      })
    },
  }
  const person = report?.person_verdict
  const related: Anchor[] =
    panel?.kind === 'evidence'
      ? [
          ...claims.flatMap((claim, index) =>
            sources(claim).includes(panel.ref) ? [{ kind: 'claim' as const, claim, index }] : [],
          ),
          ...cells
            .filter((c) => sources(c).includes(panel.ref))
            .map((cell) => ({ kind: 'cell' as const, cell })),
        ].filter((a) => !panel.anchor || anchorKey(a) !== anchorKey(panel.anchor))
      : []
  const excerpt = r ? matrixExcerpt(r.text) : ''
  const noReport = t('Case chưa có báo cáo AI', 'No AI report for this case')
  const key = panel?.kind === 'note' ? anchorKey(panel.anchor) : ''
  if (lines.some((q) => q.error instanceof Failure && q.error.status === 409))
    return <Problem error={new Failure(409)} retry={reload} />

  const omitted = reportRefs.filter((ref) => !refs.includes(ref)).length
  const incomplete = lines.some((q) => q.isError) || !!matrixStatus || !!reportStatus
  const showGraph = viewTab === 'graph' || viewTab === 'all' || (viewTab === 'progress' && deepMode)
  const showMatrix = viewTab === 'all' || viewTab === 'matrix'
  const showReport = viewTab === 'all' || viewTab === 'report'
  const claimsState = deriveClaimsState(report, {
    pending: reportState === 'loading',
    error: reportState === 'error',
  })
  const readableSet = new Set(readable.map((l) => l.ref))

  const allInitialSettled =
    !matrixPending && !groupPending && !alertsQuery.isPending && !lines.some((q) => q.isPending)

  const originAnalysis = analyzeCaseOrigin(
    d,
    alertsQuery.isSuccess ? alertsQuery.data.rows : undefined,
    groupData,
    {
      alertsPending: alertsQuery.isPending,
      alertsError: alertsQuery.isError,
      alertsPartial: alertsQuery.data?.partial,
      alertsOmitted: alertsQuery.isSuccess ? alertsQuery.data.omitted : 0,
      groupPending,
      groupError,
    },
  )
  const agentSummary = buildAgentTasks(d, m, report, { matrixState, reportState })
  const truthAudit = classifyTruthAudit(claims, m, readableSet, { claimsState, matrixState })
  const safety = computeCaseSafety({
    matrix: m,
    matrixState,
    report,
    reportState,
    claimsState,
    readableRefs: readableSet,
    linesPending: lines.some((q) => q.isPending),
    linesErrorCount: lines.filter((q) => q.isError).length,
    omittedReportRefsCount: omitted,
  })
  const observedTargets = extractObservedCaseTargets(readable, linked)
  const gapsText = formatMetricCount(safety.stageGapCount)
  const { stats } = agentSummary
  const canReplay = safety.matrixState === 'stored' && stats.matrixAvailable && stats.total > 0
  const replayLabel = replayExpanded
    ? t('Đóng Replay', 'Close replay')
    : t('Replay tiến trình', 'Replay trace')
  const showOrigin = () => {
    const origin = document.querySelector<HTMLDetailsElement>('#origin')
    if (!origin) return
    origin.open = true
    origin.querySelector('summary')?.focus()
    origin.scrollIntoView({ block: 'nearest' })
  }
  const onQuickMark = (keyId: string, next: QuickVerifyStatus | undefined) => {
    setQuickMarks((prev) => {
      const updated = { ...prev }
      if (!next) delete updated[keyId]
      else updated[keyId] = next
      return updated
    })
  }

  const drawerNode = panel && (
    <Drawer
      close={close}
      title={
        panel.kind === 'alert'
          ? t('Alert gốc', 'Original alert')
          : panel.kind === 'evidence'
            ? t('Bằng chứng', 'Evidence') + ' · ' + panel.ref
            : t('Ghi ý kiến tạm', 'Add temporary note')
      }
    >
      {panel.kind === 'alert' ? (
        <AlertDetail row={panel.alert} />
      ) : panel.kind === 'evidence' ? (
        <Evidence
          state={states.get(panel.ref)!}
          anchor={panel.anchor}
          controls={controls}
          related={related}
        />
      ) : (
        r && (
          <Draft
            key={key}
            report={r}
            anchor={panel.anchor}
            lines={readable}
            previous={drafts[key]?.draft}
            onTypingChange={setComposing}
            keep={(draft) => {
              setComposing(null)
              save({ ...drafts, [key]: { draft, anchor: panel.anchor } })
              close()
            }}
            discard={() => {
              setComposing(null)
              const updated = { ...drafts }
              delete updated[key]
              save(updated)
              close()
            }}
          />
        )
      )}
    </Drawer>
  )

  return (
    <>
      <section className="overview" aria-label={t('Tóm tắt Case', 'Case summary')}>
        <div className="summary">
          <div title={r ? 'getReport · ' + utc(r.at) : 'getReport'}>
            <small>AI</small>
            {reportStatus ?? (
              <strong className="warn">
                {r?.state === 'interim' ? (
                  formatVerdictLabel(r.state, r.platform_verdict, t)
                ) : r?.platform_verdict === 'REVIEW' ? (
                  <span title={t('Chưa kết luận được', 'Inconclusive')}>REVIEW</span>
                ) : (
                  <Verdict value={r?.platform_verdict ?? 'none'} />
                )}
              </strong>
            )}
            {deepMode && r && allInitialSettled && (
              <code className="run-badge">
                {visible(r.run_id)} · {r.state}
              </code>
            )}
          </div>
          {(deepMode || person?.state !== 'none') && (
            <div>
              <small>Analyst</small>
              <strong>
                {person?.state === 'none'
                  ? t('Chưa có', 'None')
                  : person?.state === 'recorded'
                    ? person.judgement.verdict
                    : person?.state === 'given_in_iris'
                      ? person.label
                      : 'UNKNOWN'}
              </strong>
            </div>
          )}
          {viewTab === 'graph' && (
            <>
              <div>
                <button onClick={showOrigin} title={t('Vì sao mở Case?', 'Why this case?')}>
                  {caseOriginLabel(d, t, true)} <ChevronDown />
                </button>
              </div>
              <div>
                <button onClick={() => setViewTab('progress')}>
                  Agent
                  <strong>
                    {stats.matrixAvailable
                      ? `${stats.ran}/${stats.total}`
                      : safety.matrixState === 'loading'
                        ? '…'
                        : 'UNKNOWN'}
                  </strong>
                  {canReplay && (
                    <progress
                      aria-label={t('Tiến độ Agent', 'Agent progress')}
                      max={stats.total}
                      value={stats.ran}
                    />
                  )}
                </button>
                {!deepMode && canReplay && (
                  <button
                    className="replay"
                    aria-label={replayLabel}
                    title={replayLabel}
                    aria-pressed={replayExpanded}
                    onClick={() => setReplayExpanded((v) => !v)}
                  >
                    {replayExpanded ? <CircleStop /> : <CirclePlay />}
                  </button>
                )}
              </div>
              <div>
                <small title={t('Số phép kiểm thiếu dữ liệu', 'Checks with missing data')}>BLIND</small>
                <strong className={safety.blindCheckCount !== 0 ? 'warn' : ''}>
                  {formatMetricCount(safety.blindCheckCount)}
                </strong>
              </div>
            </>
          )}
          <div>
            <button
              onClick={() => setViewTab('matrix')}
              title={t('Ô quyết định có đủ dòng trích đọc được', 'Deciding cells with readable citations')}
            >
              {m && count.total > 0 && t('Có nguồn', 'Cited')}
              <strong>
                {m
                  ? pendingRefs
                    ? '…'
                    : count.total
                      ? count.verified + ' / ' + count.total
                      : t('Chưa có ô quyết định', 'No deciding cells')
                  : matrixPending
                    ? '…'
                    : matrixStatus
                      ? t('Không đọc được ma trận', 'Matrix unreadable')
                      : t('Chưa lưu ma trận', 'Matrix not stored')}
              </strong>
            </button>
          </div>
          <div title={t('Giai đoạn thiếu log', 'Stage gaps')}>
            <small>{t('Giai đoạn thiếu log', 'Stage gaps')}</small>
            <strong
              className={safety.stageGapCount !== 'loading' && safety.stageGapCount !== 0 ? 'warn' : ''}
            >
              {gapsText}
            </strong>
            {safety.fpProvenLocked && (
              <button
                className="fp-lock"
                onClick={() => setViewTab('report')}
                aria-label={t('Chưa thể xác nhận FP. Xem báo cáo AI', 'Proven FP locked, view AI report')}
                title={t(safety.fpProvenReasonsVi.join(' · '), safety.fpProvenReasonsEn.join(' · '))}
              >
                <LockKeyhole /> FP
              </button>
            )}
          </div>
        </div>
        {m && !pendingRefs && count.verified < count.total && (
          <div className="notice">
            <ShieldQuestion />
            {count.missing.length > 0 && <span>{citationLabels(t).uncited}</span>}
            {count.missing.map((c) => (
              <button key={c.cell_id} onClick={() => controls.jump(c.cell_id)}>
                {c.cell_id}
              </button>
            ))}
            {count.blocked.map((c) =>
              sources(c)
                .filter((ref) => states.get(ref)?.error)
                .map((ref) => (
                  <button key={c.cell_id + ref} onClick={() => controls.line(ref, { kind: 'cell', cell: c })}>
                    {c.cell_id} ·{ref} ·{' '}
                    {states.get(ref)?.error instanceof Failure
                      ? [403, 404].includes((states.get(ref)?.error as Failure).status)
                        ? t('Không có quyền xem hoặc không tồn tại', 'Denied or unavailable')
                        : t('Không đọc được', 'Read failed')
                      : t('Lỗi nguồn', 'Read error')}
                  </button>
                )),
            )}
          </div>
        )}
      </section>

      <div className="workbench-top-bar">
        <div
          className="workbench-tabs"
          role="tablist"
          aria-label={t('Chế độ xem Case', 'Workspace sections')}
        >
          {(
            [
              ['graph', t('Tổng quan', 'Overview')],
              ['progress', 'Agent'],
              ['matrix', t('Ma trận', 'Matrix')],
              ['report', t('Báo cáo AI', 'AI report')],
              ['all', t('Tất cả', 'All')],
            ] as const
          ).map(([idTab, label]) => (
            <button
              key={idTab}
              data-view={idTab}
              role="tab"
              aria-selected={viewTab === idTab}
              onClick={() => {
                setViewTab(idTab)
                if (idTab !== viewTab) {
                  setDeepMode(false)
                  setReplayExpanded(false)
                }
              }}
            >
              {label}
              {idTab === 'report' && safety.claimsToVerifyCount !== 0 && (
                <span className="review-count" title={t('Nhận định cần kiểm', 'Claims to verify')}>
                  {formatMetricCount(safety.claimsToVerifyCount)}
                </span>
              )}
              {idTab === 'report' && opsDraft.draftV2Active && (
                <span className="tab-lock-dot" title={t('ĐANG KHÓA REPLANNING', 'LOCKED_REPLANNING')}>
                  v2
                </span>
              )}
            </button>
          ))}
        </div>
        <button
          type="button"
          data-testid="toggle-deep-mode"
          className="deep-mode-btn"
          aria-expanded={deepMode}
          aria-controls="case-breakdown"
          onClick={() => setDeepMode((v) => !v)}
        >
          <span>{deepMode ? t('Thu gọn', 'Collapse') : t('Chi tiết', 'Details')}</span>
          <ChevronDown />
        </button>
      </div>

      <div id="case-breakdown" hidden={!deepMode}>
        {deepMode && (
          <CaseStoryRibbon
            detail={d}
            analysis={originAnalysis}
            agentStats={agentSummary.stats}
            truthStats={{
              groundedCount: truthAudit.grounded.length,
              hallucinatedCount: truthAudit.hallucinated.length,
              hallucinatedPreview: truthAudit.hallucinated[0]?.unsupportedValues[0] ?? '',
              uncitedCount: truthAudit.uncited.length,
              caveatedCount: truthAudit.caveated.length,
            }}
            safety={safety}
            onSelectAlert={(alert) => reveal({ kind: 'alert', alert })}
            onOpenProgress={() => setViewTab('progress')}
            onOpenMatrix={() => setViewTab('matrix')}
            onOpenReport={() => setViewTab('report')}
            onToggleReplay={() => {
              setViewTab('graph')
              setReplayExpanded((v) => !v)
            }}
            replayActive={replayExpanded}
          />
        )}
      </div>

      {viewTab === 'graph' && replayExpanded && (
        <LiveAgentPanel
          summary={agentSummary}
          controls={controls}
          livePoll={livePoll}
          onToggleLivePoll={onToggleLivePoll}
          lastUpdatedAt={lastUpdatedAt}
          compact
          autoReplay
          onCloseReplay={() => setReplayExpanded(false)}
        />
      )}

      {deepMode && (viewTab === 'graph' || viewTab === 'all') && (
        <Fold title={t('Alert và cách tính điểm', 'Alerts and scoring')}>
          <CaseOriginFunnel
            detail={d}
            analysis={originAnalysis}
            onSelectAlert={(alert) => reveal({ kind: 'alert', alert })}
          />
        </Fold>
      )}

      {(viewTab === 'all' || (viewTab === 'progress' && deepMode)) && (
        <CaseProgressPipeline
          details={d}
          m={m}
          report={report}
          safety={safety}
          verified={count.verified}
          decisionTotal={count.total}
          pendingRefs={pendingRefs}
          matrixPending={matrixPending}
          linked={linked}
        />
      )}

      {!showMatrix && !matrixPending && matrixStatus}
      <div className={'secops-workbench' + (viewTab === 'graph' ? ' focus-view' : '')} data-section={viewTab}>
        <div className="secops-main">
          {viewTab === 'progress' && (
            <LiveAgentPanel
              summary={agentSummary}
              controls={controls}
              livePoll={livePoll}
              onToggleLivePoll={onToggleLivePoll}
              lastUpdatedAt={lastUpdatedAt}
            />
          )}
          {showGraph && (
            <AttackView
              byCase={mapByCase}
              setByCase={setMapByCase}
              caseId={d.case.case_id}
              loadingLines={lines.some((q) => q.isPending) || matrixPending || reportState === 'loading'}
              alerts={linked}
              unreadable={unreadable}
              lines={readable}
              failed={incomplete}
              omitted={omitted}
              open={controls.line}
              showAlert={(alert) => reveal({ kind: 'alert', alert })}
            />
          )}
          <Origin details={d} controls={controls} />
          <CaseStages
            shown={showGraph && !alertsQuery.isPending}
            events={alertsQuery.isSuccess ? linked : undefined}
            lines={readable}
            partial={incomplete || omitted > 0}
            open={controls.line}
            showAlert={(alert) => reveal({ kind: 'alert', alert })}
          />

          {showMatrix &&
            (matrixStatus ?? (
              <section id="matrix">
                <div className="bar">
                  <h2>
                    <Grid2X2 />
                    {t('Ma trận giả thuyết (ACH)', 'Hypothesis matrix')}
                  </h2>
                  <small>
                    {m ? (
                      <>
                        {pending(m)} {t('chưa trả lời', 'unanswered')} ·{' '}
                        {m.scope_gaps === 'UNKNOWN' ? 'UNKNOWN' : m.scope_gaps.length}{' '}
                        {t('giai đoạn thiếu log', 'stage gaps')}
                      </>
                    ) : (
                      t('Chưa lưu', 'Not stored')
                    )}
                  </small>
                </div>
                {m ? (
                  <MatrixPanel
                    matrix={m}
                    all={all}
                    setAll={setAll}
                    controls={controls}
                    table={showTable}
                    setTable={setShowTable}
                    states={states}
                  />
                ) : (
                  <div className="pad-body">
                    <p>{t('Ma trận trong báo cáo', 'Report matrix')}</p>
                    {excerpt ? (
                      <SafeMarkdown text={excerpt} onOpen={controls.line} />
                    ) : (
                      (reportStatus ??
                      (r ? t('Báo cáo này không có bảng ma trận', 'No matrix in this report') : noReport))
                    )}
                  </div>
                )}
              </section>
            ))}

          {showReport && (
            <section id="report">
              <div className="bar">
                <h2>
                  <FileText />
                  {t('Nhận định AI', 'AI claims')}
                </h2>
                <small>
                  {r?.claims.state === 'read'
                    ? claims.length + ' ' + t('nhận định', 'claims')
                    : reportStatus
                      ? 'UNKNOWN'
                      : r
                        ? 'UNKNOWN'
                        : noReport}
                </small>
              </div>
              <div className="report-meta">
                {r && (
                  <b>
                    {visible(r.run_id)} · {r.state} · {utc(r.at)}
                  </b>
                )}
                <small>
                  {person?.state === 'recorded'
                    ? visible(person.by) + ' · ' + utc(person.at)
                    : person?.state === 'given_in_iris'
                      ? t('Không rõ người gắn (IRIS)', 'Unknown author (IRIS)')
                      : person?.state === 'UNKNOWN'
                        ? visible(person.why)
                        : null}
                </small>
                {person?.state === 'recorded' && <SafeMarkdown text={person.why} plain />}
              </div>
              {reportStatus ??
                (!r ? (
                  <p>{noReport}</p>
                ) : (
                  <>
                    <TruthAuditScorecard
                      audit={truthAudit}
                      detailed={deepMode}
                      quickMarks={quickMarks}
                      activeFilter={claimFilter}
                      onFilter={setClaimFilter}
                      controls={controls}
                    />
                    {claimFilter !== 'ALL' && (
                      <div className="pad-body line">
                        <small>{t('Đang lọc nhận định', 'Claims filtered')}</small>
                        <button type="button" className="quiet" onClick={() => setClaimFilter('ALL')}>
                          {t('Hiện tất cả', 'Show all')}
                        </button>
                      </div>
                    )}
                    <div className="report-details-wrap">
                      <details className="report-followup-details" data-testid="report-followup-details">
                        <summary>
                          <ChevronRight />
                          {t('Chi tiết lượt chạy & bước tiếp theo', 'Run details & follow-up')}
                          {r.stop_reason && (
                            <span className="warn-chip-inline">
                              {t('Dừng sớm', 'Stopped')}: {visible(r.stop_reason)}
                            </span>
                          )}
                          {Array.isArray(r.missing) && r.missing.length > 0 && (
                            <small>
                              · {r.missing.length} {t('mục thiếu', 'missing')}
                            </small>
                          )}
                        </summary>
                        <dl className="detail-kv">
                          <div data-field="stop_reason">
                            <dt>{t('Lý do dừng sớm', 'Stop reason')}</dt>
                            <dd>
                              {r.stop_reason ? <code>{visible(r.stop_reason)}</code> : t('Không', 'None')}
                            </dd>
                          </div>
                          <div data-field="next_test">
                            <dt>{t('Phép kiểm tiếp theo', 'Next test')}</dt>
                            <dd>
                              <SafeMarkdown text={r.next_test} plain />
                            </dd>
                          </div>
                          <div data-field="missing">
                            <dt>{t('Phần còn thiếu', 'Missing')}</dt>
                            <dd>
                              <ReportFieldList
                                items={r.missing}
                                emptyText={t('Không ghi nhận mục thiếu', 'None recorded')}
                              />
                            </dd>
                          </div>
                          <div data-field="would_fill">
                            <dt>{t('Đề xuất lấp khoảng trống', 'Would fill')}</dt>
                            <dd>
                              <ReportFieldList
                                items={r.would_fill}
                                emptyText={t('Không có đề xuất', 'None recorded')}
                              />
                            </dd>
                          </div>
                          <div data-field="since">
                            <dt>{t('Thay đổi từ lượt trước', 'Since previous run')}</dt>
                            <dd>
                              <ReportFieldList
                                items={r.since}
                                emptyText={t('Chưa có thay đổi', 'No changes recorded')}
                              />
                            </dd>
                          </div>
                        </dl>
                      </details>

                      {controls.note &&
                        (() => {
                          const originLabels: Record<OriginField, string> = {
                            system: t('Hệ thống nguồn', 'Source system'),
                            rule: 'Rule',
                            why_alert: t('Vì sao có Alert', 'Why alert'),
                            why_case: t('Vì sao mở Case', 'Why case'),
                          }
                          const groups: Array<{
                            label: string
                            options: Array<{ id: string; label: string; anchor: Anchor }>
                          }> = [
                            {
                              label: t('Nguồn gốc', 'Origin'),
                              options: (['system', 'rule', 'why_alert', 'why_case'] as const).map((field) => {
                                const anchor: Anchor = { kind: 'origin', field, answer: d.origin[field] }
                                return { id: anchorKey(anchor), label: originLabels[field], anchor }
                              }),
                            },
                            {
                              label: 'Verdict',
                              options: [
                                {
                                  id: 'verdict',
                                  label: `Verdict · ${r.platform_verdict} (${r.state})`,
                                  anchor: { kind: 'verdict', report: r },
                                },
                              ],
                            },
                            {
                              label: t('Giả thuyết', 'Hypotheses'),
                              options: [
                                {
                                  id: 'new_hypothesis',
                                  label: '+ ' + t('Thêm giả thuyết mới', 'Add new hypothesis'),
                                  anchor: { kind: 'new_hypothesis' },
                                },
                                ...(m
                                  ? m.hypotheses.map((hyp) => ({
                                      id: hyp.hypothesis_id,
                                      label: `${hyp.hypothesis_id} · ${hyp.side} (${hyp.standing})`,
                                      anchor: { kind: 'hypothesis', hyp } as Anchor,
                                    }))
                                  : []),
                              ],
                            },
                          ]
                          if (groupData) {
                            groups.push({
                              label: t('Nhóm và liên kết', 'Groups and links'),
                              options: [
                                {
                                  id: 'group:all',
                                  label: t('Tổng thể việc gộp nhóm', 'Case grouping overall'),
                                  anchor: { kind: 'group', index: null, total: groupData.entries.length },
                                },
                                ...groupData.entries.map((entry, idx) => ({
                                  id: 'group:' + idx,
                                  label: `${entry.relation} · ${
                                    entry.subject.kind === 'case'
                                      ? '#' + entry.subject.case_id
                                      : entry.subject.rule_id
                                  }`,
                                  anchor: {
                                    kind: 'group',
                                    index: idx,
                                    entry,
                                    total: groupData.entries.length,
                                  } as Anchor,
                                })),
                              ],
                            })
                          }
                          if (m) {
                            groups.push({
                              label: t('Giai đoạn thiếu log', 'Scope gaps'),
                              options: [
                                {
                                  id: 'scope_gap:all',
                                  label: t('Tổng thể độ phủ thiếu log', 'Scope gaps overall'),
                                  anchor: { kind: 'scope_gap', index: null },
                                },
                                ...(Array.isArray(m.scope_gaps)
                                  ? m.scope_gaps.map((gap, idx) => ({
                                      id: 'scope_gap:' + idx,
                                      label: `${gap.entity} · ${gap.stage}`,
                                      anchor: { kind: 'scope_gap', index: idx, gap } as Anchor,
                                    }))
                                  : []),
                              ],
                            })
                          }
                          if (r.claims.state === 'read' && claims.length > 0) {
                            groups.push({
                              label: t('Nhận định AI', 'AI claims'),
                              options: claims.map((claim, idx) => ({
                                id: '#' + (idx + 1),
                                label: `#${idx + 1} · ${claim.text.slice(0, 48)}`,
                                anchor: { kind: 'claim', index: idx, claim } as Anchor,
                              })),
                            })
                          }
                          if (m && cells.length > 0) {
                            groups.push({
                              label: t('Ô ma trận', 'Matrix cells'),
                              options: cells.map((cell) => ({
                                id: cell.cell_id,
                                label: `${cell.cell_id} · ${cell.hypothesis_id} (${cell.reading})`,
                                anchor: { kind: 'cell', cell } as Anchor,
                              })),
                            })
                          }
                          if (readable.length > 0) {
                            groups.push({
                              label: t('Dòng trích', 'Cited lines'),
                              options: readable.map((line) => ({
                                id: 'line:' + line.ref,
                                label: `${line.ref} · ${utc(line.event_at)}`,
                                anchor: { kind: 'line', line } as Anchor,
                              })),
                            })
                          }
                          const byId = new Map(groups.flatMap((g) => g.options.map((o) => [o.id, o.anchor])))
                          return (
                            <div className="local-review-bar" data-testid="local-review-picker">
                              <label className="local-review-select">
                                <span>{t('Phản biện cục bộ', 'Local review')}</span>
                                <select
                                  aria-label={t('Chọn mục phản biện cục bộ', 'Select local review target')}
                                  value={selectedReviewTarget}
                                  onChange={(e) => setSelectedReviewTarget(e.target.value)}
                                >
                                  <option value="">
                                    {t('Chọn mục trên Case / Report…', 'Select target on Case / Report…')}
                                  </option>
                                  {groups.map((grp) => (
                                    <optgroup key={grp.label} label={grp.label}>
                                      {grp.options.map((opt) => (
                                        <option key={opt.id} value={opt.id}>
                                          {opt.label}
                                        </option>
                                      ))}
                                    </optgroup>
                                  ))}
                                </select>
                              </label>
                              <button
                                type="button"
                                className="quiet"
                                disabled={!selectedReviewTarget || !byId.has(selectedReviewTarget)}
                                onClick={() => {
                                  const targetAnchor = byId.get(selectedReviewTarget)
                                  if (targetAnchor) controls.note?.(targetAnchor)
                                }}
                              >
                                <MessageSquarePlus />
                                {t('Mở phiếu tạm', 'Open local note')}
                              </button>
                            </div>
                          )
                        })()}
                    </div>
                    {r.verdict_rule && r.verdict_rule !== 'UNKNOWN' && (
                      <Fold title={t('Quy tắc chấm', 'Scoring rule') + ' · ' + r.verdict_rule.verdict}>
                        <p>
                          {visible(r.verdict_rule.clause)} · {visible(r.verdict_rule.reason)}
                        </p>
                        {r.verdict_rule.gate && (
                          <p className="warn">
                            {t('Lý do giữ kết luận', 'Verdict held')} · {visible(r.verdict_rule.gate)}
                          </p>
                        )}
                      </Fold>
                    )}
                    <p className="report-scope-note">
                      {t(
                        'Chỉ kiểm tra nguyên nhân. Tóm tắt và tác động chưa xác minh. Dấu kiểm lưu trong tab.',
                        'Root cause checked only. Summary and impact remain unverified. Your marks stay in this tab.',
                      )}
                    </p>
                    {r.claims.state === 'UNKNOWN' && <p>UNKNOWN · {visible(r.claims.why)}</p>}
                    <ClaimList
                      claims={claims}
                      truthAudit={truthAudit}
                      quickMarks={quickMarks}
                      onQuickMark={onQuickMark}
                      controls={controls}
                      filter={claimFilter}
                    />
                    <Fold title={t('Toàn văn báo cáo', 'Full report')}>
                      <div className="report">
                        <SafeMarkdown text={r.text} onOpen={controls.line} />
                      </div>
                    </Fold>
                  </>
                ))}
            </section>
          )}

          {(viewTab === 'report' || viewTab === 'all') && CaseOpsWorkbench && (
            <CaseOpsWorkbench
              detailed={deepMode}
              caseId={d.case.case_id}
              tenantId={d.case.tenant_id}
              irisEpoch={d.case.iris_epoch}
              runId={r?.run_id ?? 'none'}
              reportStamp={report?.stamp ?? 'UNKNOWN'}
              reportState={reportState}
              platformVerdict={r?.platform_verdict ?? 'none'}
              safety={safety}
              observedTargets={observedTargets}
              draft={opsDraft}
              onDraftChange={setOpsDraft}
              onResetDraft={() => setOpsDraft(createInitialCaseOpsDraft())}
            />
          )}
        </div>

        <aside
          className="secops-rail"
          aria-label={t('Kiểm tra ưu tiên và ngữ cảnh', 'Priority checks and context')}
        >
          <Attention
            audit={truthAudit}
            controls={controls}
            claimsWhy={r?.claims.state === 'UNKNOWN' ? r.claims.why : undefined}
          />

          {Object.keys(quickMarks).length > 0 && (
            <section id="quick-verify-summary" className="quick-summary-card">
              <div className="bar">
                <h2>
                  <CheckCircle2 />
                  {t('Đánh dấu nhanh', 'Quick marks')}
                </h2>
                <span className="counter">{Object.keys(quickMarks).length}</span>
              </div>
              <div className="pad-body stack">
                {Object.entries(quickMarks).map(([k, v]) => (
                  <div key={k} className="line">
                    <code>{k}</code>
                    <span className={'qv-tag ' + v}>
                      {v === 'confirmed'
                        ? t('Đúng với log', 'Verified on log')
                        : v === 'hallucinated'
                          ? citationLabels(t).unsupported
                          : t('Thiếu thông tin', 'Missing')}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}

          {Object.keys(drafts).length > 0 && (
            <section id="notes">
              <div className="bar">
                <h2>
                  <MessageSquareText />
                  {t('Ý kiến tạm', 'Temporary notes')}
                </h2>
                <span className="counter">{Object.keys(drafts).length}</span>
              </div>
              {Object.entries(drafts).map(([draftId, { anchor, draft }]) => {
                const irisPreview = buildIrisRequest(anchor, {
                  issue: draft.target.issue,
                  side: draft.target.kind === 'new_hypothesis' ? draft.target.side : undefined,
                  statement: draft.target.kind === 'new_hypothesis' ? draft.target.statement : undefined,
                  expected_if_true:
                    draft.target.kind === 'hypothesis' || draft.target.kind === 'new_hypothesis'
                      ? draft.target.expected_if_true
                      : undefined,
                  refuted_if:
                    draft.target.kind === 'hypothesis' || draft.target.kind === 'new_hypothesis'
                      ? draft.target.refuted_if
                      : undefined,
                  question: draft.question,
                  would_change_if: draft.would_change_if,
                  supporting_refs: draft.supporting_refs,
                  contradicting_refs: draft.contradicting_refs,
                })
                return (
                  <div key={draftId} className="saved-note-row">
                    <button className="quiet" onClick={() => controls.note?.(anchor)}>
                      {draftId} · {visible(draft.question)}
                    </button>
                    <div className="line saved-note-actions">
                      {irisPreview.redoTags.map((tag) => (
                        <code key={tag} className="redo-tag-pill">
                          {tag}
                        </code>
                      ))}
                      <CopyIrisButton preview={irisPreview} compact />
                    </div>
                  </div>
                )
              })}
            </section>
          )}

          {groupStatus ?? (groupData ? <Group group={groupData} controls={controls} /> : null)}
        </aside>
      </div>

      {drawerNode}
    </>
  )
}
