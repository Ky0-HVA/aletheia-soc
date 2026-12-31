'use client'
import { useEffect, useState } from 'react'
import { usePortal } from './shell'
import {
  Activity,
  Bot,
  CheckCircle2,
  ChevronRight,
  Clock3,
  EyeOff,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SkipForward,
} from 'lucide-react'
import { sources, type Answer, type Cell, type Matrix, type Report } from '../lib/contracts'
import {
  formatMetricCount,
  formatVerdictLabel,
  type MatrixReadState,
  type MetricCount,
  type ReportReadState,
} from '../lib/case-metrics'
import { AgentFlow } from './agent-flow'
import { checkLabels, Fold, SafeMarkdown, useText, utc, visible } from './common'
import type { ReviewControls } from './review'

type Detail = Answer<'getCase'>

export type AgentName = 'TORA' | 'Kira' | 'VERA'

export type AgentTaskStep = {
  id: string
  agent: AgentName
  title: string
  target: string
  question: string
  reading: Cell['reading']
  status: 'matched' | 'empty' | 'blind' | 'queued'
  decides: boolean
  bearings: Array<{ hypothesisId: string; bearing: Cell['bearing'] }>
  refs: string[]
  cells: Cell[]
  coverageTextVi?: string
  coverageTextEn?: string
  blindNeeds?: string
  whyText?: string
}

export type AgentTimelineSummary = {
  tasks: AgentTaskStep[]
  stats: {
    matrixAvailable: boolean
    matrixState: MatrixReadState
    total: number
    ran: number
    matched: number
    empty: number
    blind: number
    queued: number
    stageGapCount: MetricCount
    holdingDismissalCount: MetricCount
    blindCheckCount: MetricCount
    queuedCheckCount: MetricCount
    leadingHypId?: string
    leadingSupports: number
    leadingRefutes: number
    leadingNeutral: number
    byAgent: Record<AgentName, { total: number; ran: number; blind: number }>
  }
  conclusionWhyVi: string
  conclusionWhyEn: string
}

export function buildAgentTasks(
  detail: Detail,
  matrix?: Matrix,
  report?: Answer<'getReport'>,
  opts: {
    matrixState?: MatrixReadState
    reportState?: ReportReadState
  } = {},
): AgentTimelineSummary {
  const matrixState: MatrixReadState = opts.matrixState ?? (matrix ? 'stored' : 'not_stored')
  const matrixAvailable = matrixState === 'stored' && Boolean(matrix)
  const reportState: ReportReadState = opts.reportState ?? (!report ? 'not_written' : report.state)
  const cells = matrixAvailable && matrix ? matrix.cells : []
  const byColumn = new Map<string, Cell[]>()
  for (const c of cells) {
    const bucket = byColumn.get(c.column_key) ?? []
    bucket.push(c)
    byColumn.set(c.column_key, bucket)
  }

  const rank: Record<Cell['reading'], number> = {
    rows: 4,
    searched_empty: 3,
    blind: 2,
    not_run: 1,
  }

  const steps: AgentTaskStep[] = []
  for (const [colKey, group] of byColumn.entries()) {
    const primary = [...group].sort((a, b) => rank[b.reading] - rank[a.reading])[0]!
    const ab = primary.answered_by
    const agent: AgentName = ab.kind === 'tora_task' ? 'TORA' : ab.kind === 'vera_test' ? 'VERA' : 'Kira'
    const title =
      ab.kind === 'tora_task'
        ? `TORA Task #${ab.task_id}`
        : ab.kind === 'vera_test'
          ? `VERA Refutation${ab.task_id ? ' #' + ab.task_id : ''}`
          : ab.check
    const target = ab.kind === 'check' ? ab.entity : detail.case.tenant_id + ' · #' + detail.case.case_id
    const refs = [...new Set(group.flatMap(sources))]
    const reading = primary.reading
    const status: AgentTaskStep['status'] =
      reading === 'rows'
        ? 'matched'
        : reading === 'searched_empty'
          ? 'empty'
          : reading === 'blind'
            ? 'blind'
            : 'queued'

    const covCell = group.find(
      (c): c is Extract<Cell, { reading: 'searched_empty' }> => c.reading === 'searched_empty',
    )
    const coverageTextVi = covCell
      ? covCell.coverage !== 'UNKNOWN'
        ? "records_of_kind" in covCell.coverage ? `${covCell.coverage.source} · ${covCell.coverage.records_of_kind} · ${covCell.coverage.window}` : `${covCell.coverage.source} (${covCell.coverage.rows_read} dòng · ${utc(covCell.coverage.start)} – ${utc(covCell.coverage.end)})`
        : 'Phạm vi tìm UNKNOWN'
      : undefined
    const coverageTextEn = covCell
      ? covCell.coverage !== 'UNKNOWN'
        ? "records_of_kind" in covCell.coverage ? `${covCell.coverage.source} · ${covCell.coverage.records_of_kind} · ${covCell.coverage.window}` : `${covCell.coverage.source} (${covCell.coverage.rows_read} rows · ${utc(covCell.coverage.start)} – ${utc(covCell.coverage.end)})`
        : 'Search scope UNKNOWN'
      : undefined

    const blindCell = group.find(
      (c): c is Extract<Cell, { reading: 'blind' | 'not_run' }> =>
        c.reading === 'blind' || c.reading === 'not_run',
    )
    const blindNeeds = blindCell?.needs
      ? Array.isArray(blindCell.needs)
        ? blindCell.needs.join(', ')
        : blindCell.needs
      : undefined
    const whyText = blindCell?.why

    const seenBearings = new Set<string>()
    const bearings = group.flatMap((c) => {
      const k = `${c.hypothesis_id}:${c.bearing}`
      if (seenBearings.has(k)) return []
      seenBearings.add(k)
      return [{ hypothesisId: c.hypothesis_id, bearing: c.bearing }]
    })

    steps.push({
      id: colKey,
      agent,
      title,
      target,
      question: primary.question,
      reading,
      status,
      decides: group.some((c) => c.decides),
      bearings,
      refs,
      cells: group,
      coverageTextVi,
      coverageTextEn,
      blindNeeds,
      whyText,
    })
  }

  const phaseOrder: Record<AgentName, number> = { TORA: 0, Kira: 1, VERA: 2 }
  const statusOrder: Record<AgentTaskStep['status'], number> = {
    matched: 0,
    empty: 1,
    blind: 2,
    queued: 3,
  }
  steps.sort(
    (a, b) => phaseOrder[a.agent] - phaseOrder[b.agent] || statusOrder[a.status] - statusOrder[b.status],
  )

  const byAgent: Record<AgentName, { total: number; ran: number; blind: number }> = {
    TORA: { total: 0, ran: 0, blind: 0 },
    Kira: { total: 0, ran: 0, blind: 0 },
    VERA: { total: 0, ran: 0, blind: 0 },
  }
  for (const s of steps) {
    byAgent[s.agent].total++
    if (s.status === 'matched' || s.status === 'empty') byAgent[s.agent].ran++
    if (s.status === 'blind') byAgent[s.agent].blind++
  }

  const matched = steps.filter((s) => s.status === 'matched').length
  const empty = steps.filter((s) => s.status === 'empty').length
  const blind = steps.filter((s) => s.status === 'blind').length
  const queued = steps.filter((s) => s.status === 'queued').length
  const r: Report | undefined = report && report.state !== 'not_written' ? report : undefined

  const leadingHyp = matrix?.hypotheses.find((h) => h.standing === 'led' || h.standing === 'won')
  const leadingHypId = leadingHyp?.hypothesis_id
  let leadingSupports = 0
  let leadingRefutes = 0
  let leadingNeutral = 0
  if (leadingHypId) {
    for (const step of steps) {
      if (step.status !== 'matched') continue
      const rowCells = step.cells.filter((c) => c.hypothesis_id === leadingHypId && c.reading === 'rows')
      if (rowCells.some((c) => c.bearing === 'supports')) leadingSupports++
      else if (rowCells.some((c) => c.bearing === 'refutes')) leadingRefutes++
      else if (rowCells.length > 0) leadingNeutral++
    }
  }

  const stageGapCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixAvailable && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.length
        : 'UNKNOWN'
  const holdingDismissalCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixAvailable && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.filter((g) => g.holds_dismissal === true).length
        : 'UNKNOWN'
  const blindCheckCount: MetricCount =
    matrixState === 'loading' ? 'loading' : matrixAvailable ? blind : 'UNKNOWN'
  const queuedCheckCount: MetricCount =
    matrixState === 'loading' ? 'loading' : matrixAvailable ? queued : 'UNKNOWN'

  const verdictLabelVi = formatVerdictLabel(reportState, r?.platform_verdict, (vi) => vi)
  const verdictLabelEn = formatVerdictLabel(reportState, r?.platform_verdict, (_vi, en) => en)
  const hypDetailVi = leadingHypId
    ? `${leadingHypId} đang dẫn (${leadingSupports} ủng hộ · ${leadingRefutes} bác bỏ · ${leadingNeutral} trung lập trên ${matched} bước có log)`
    : 'chưa có giả thuyết nổi trội'
  const hypDetailEn = leadingHypId
    ? `${leadingHypId} leads (${leadingSupports} supports · ${leadingRefutes} refutes · ${leadingNeutral} neutral across ${matched} log matches)`
    : 'no leading hypothesis'

  const conclusionWhyVi =
    reportState === 'error'
      ? 'Không đọc được báo cáo tổng hợp từ Kira / VERA (UNKNOWN).'
      : reportState === 'loading'
        ? 'Đang tải báo cáo tổng hợp từ Kira / VERA…'
        : !r
          ? 'Chưa có báo cáo tổng hợp từ Kira / VERA cho Case này.'
          : !matrixAvailable
            ? `${verdictLabelVi}: Ma trận giả thuyết ${matrixState === 'loading' ? 'đang tải' : 'chưa lưu hoặc chưa đọc được (UNKNOWN)'} — số phép kiểm BLIND, số giai đoạn thiếu log và số giai đoạn chặn kết luận FP là UNKNOWN.`
            : `${verdictLabelVi}: ${hypDetailVi}; còn ${blind} phép kiểm BLIND, ${queued} phép kiểm chưa chạy, ${formatMetricCount(stageGapCount)} giai đoạn thiếu log (${formatMetricCount(holdingDismissalCount)} chặn kết luận FP).`
  const conclusionWhyEn =
    reportState === 'error'
      ? 'Unable to read synthesized Kira / VERA report (UNKNOWN).'
      : reportState === 'loading'
        ? 'Loading synthesized Kira / VERA report…'
        : !r
          ? 'No synthesized report from Kira / VERA recorded yet.'
          : !matrixAvailable
            ? `${verdictLabelEn}: Hypothesis matrix ${matrixState === 'loading' ? 'loading' : 'not stored or unreadable (UNKNOWN)'} — BLIND checks, stage gaps, and dismissal blockers are UNKNOWN.`
            : `${verdictLabelEn}: ${hypDetailEn}; ${blind} BLIND checks, ${queued} queued checks, ${formatMetricCount(stageGapCount)} stage gaps (${formatMetricCount(holdingDismissalCount)} block dismissal).`

  return {
    tasks: steps,
    stats: {
      matrixAvailable,
      matrixState,
      total: steps.length,
      ran: matched + empty,
      matched,
      empty,
      blind,
      queued,
      stageGapCount,
      holdingDismissalCount,
      blindCheckCount,
      queuedCheckCount,
      leadingHypId,
      leadingSupports,
      leadingRefutes,
      leadingNeutral,
      byAgent,
    },
    conclusionWhyVi,
    conclusionWhyEn,
  }
}

export function LiveAgentPanel({
  summary,
  controls,
  livePoll,
  onToggleLivePoll,
  lastUpdatedAt,
  compact = false,
  autoReplay = false,
  onCloseReplay,
}: {
  summary: AgentTimelineSummary
  controls: ReviewControls
  livePoll: boolean
  onToggleLivePoll: () => void
  lastUpdatedAt?: string
  compact?: boolean
  autoReplay?: boolean
  onCloseReplay?: () => void
}) {
  const t = useText()
  const { mock } = usePortal()
  const [filter, setFilter] = useState<'ALL' | AgentName | 'GAPS'>('ALL')
  const [showReasoning, setShowReasoning] = useState(false)
  const [replayIndex, setReplayIndex] = useState<number | null>(autoReplay ? 0 : null)
  const [paused, setPaused] = useState(false)

  const [showList, setShowList] = useState(false)
  const [selectedId, select] = useState<string>()
  const totalSteps = summary.tasks.length

  useEffect(() => {
    if (autoReplay) {
      setPaused(false)
      setReplayIndex(0)
    }
  }, [autoReplay])

  useEffect(() => {
    if (replayIndex === null || paused || totalSteps === 0) return
    if (replayIndex >= totalSteps) return
    const timer = window.setTimeout(() => {
      setReplayIndex((curr) => (curr === null ? null : Math.min(curr + 1, totalSteps)))
    }, 900)
    return () => window.clearTimeout(timer)
  }, [replayIndex, paused, totalSteps])

  const effectiveStatus = (
    step: AgentTaskStep,
    idx: number,
  ): AgentTaskStep['status'] | 'running' | 'pending_replay' => {
    if (replayIndex === null) return step.status
    if (idx < replayIndex) return step.status
    if (idx === replayIndex) return 'running'
    return 'pending_replay'
  }

  const replaying = replayIndex !== null
  const completedTasks = replaying ? summary.tasks.slice(0, replayIndex) : summary.tasks
  const agentCounts = (ag: AgentName) => {
    if (!replaying) return summary.stats.byAgent[ag]
    const total = summary.stats.byAgent[ag].total
    const doneSteps = completedTasks.filter((s) => s.agent === ag)
    const ran = doneSteps.filter((s) => s.status === 'matched' || s.status === 'empty').length
    const blind = doneSteps.filter((s) => s.status === 'blind').length
    return { total, ran, blind }
  }

  const completedInReplay = replaying ? Math.min(replayIndex, totalSteps) : summary.stats.ran
  const activeTask =
    replaying && replayIndex < totalSteps
      ? summary.tasks[replayIndex]
      : (summary.tasks.find((s) => s.status === 'queued') ?? summary.tasks[0])

  // Grouped by role, with no implied event timestamps. Replay retains its own step visibility.
  const selected =
    summary.tasks.find((task) => task.id === selectedId) ??
    summary.tasks.find((task) => task.decides) ??
    summary.tasks[0]
  const hasFlow = !compact && !replaying && summary.stats.matrixAvailable && !!selected
  const showFlow = hasFlow && !showList
  const filtered = summary.tasks
    .map((task, idx) => ({ task, idx }))
    .filter(({ task }) => {
      if (showFlow) return task === selected
      if (filter === 'ALL') return true
      if (filter === 'GAPS') return task.status === 'blind' || task.status === 'queued'
      return task.agent === filter
    })

  return (
    <section
      className="agent-live-card"
      aria-label={t('Tiến trình và nhật ký tác vụ TORA Kira VERA', 'TORA Kira VERA execution trace')}
    >
      <div className="bar">
        <div className="line">
          <h2>
            <Bot />
            {showFlow
              ? t('Quy trình điều tra', 'Investigation workflow')
              : t('Danh sách tác vụ', 'Agent tasks')}
          </h2>
          {replaying && (
            <span className="pill-meta warn-chip-inline">
              {t(
                'MÔ PHỎNG PHÁT LẠI (SẮP XẾP THEO AGENT & KẾT QUẢ)',
                'SIMULATED REPLAY (GROUPED BY AGENT & OUTCOME)',
              )}
            </span>
          )}
          {livePoll && (
            <span className="pill-meta">
              {t('Live 5s · Dữ liệu Mock', 'Live 5s · Mock Feed')}
              {lastUpdatedAt ? ' · ' + utc(lastUpdatedAt).slice(11, 19) + ' UTC' : ''}
            </span>
          )}
        </div>
        <div className="line agent-controls">
          {hasFlow && (
            <button type="button" onClick={() => setShowList(!showList)}>
              {showList ? t('Sơ đồ', 'Workflow') : t('Danh sách tác vụ', 'Task list')}
            </button>
          )}
          <button
            type="button"
            aria-pressed={replaying}
            disabled={!summary.stats.matrixAvailable || totalSteps === 0}
            onClick={() => {
              if (!replaying) {
                setPaused(false)
                setReplayIndex(0)
              } else {
                setReplayIndex(null)
                setPaused(false)
                onCloseReplay?.()
              }
            }}
          >
            {!replaying ? <Play /> : <RotateCcw />}
            {!replaying ? t('Replay (mô phỏng)', 'Replay (simulated)') : t('Đóng Replay', 'Exit replay')}
          </button>
          {replaying && (
            <>
              <button type="button" onClick={() => setPaused(!paused)}>
                {paused ? <Play /> : <Pause />}
                {paused ? t('Tiếp tục', 'Resume') : t('Tạm dừng', 'Pause')}
              </button>
              <button
                type="button"
                disabled={replayIndex >= totalSteps}
                onClick={() => {
                  setPaused(true)
                  setReplayIndex((c) => (c === null ? 0 : Math.min(c + 1, totalSteps)))
                }}
              >
                <SkipForward />
                {t('Bước tiếp', 'Next step')}
              </button>
            </>
          )}
          {mock && (
            <button
              type="button"
              aria-pressed={livePoll}
              onClick={onToggleLivePoll}
              title={t(
                'Hỏi lại backend mỗi 5 giây khi Case đang điều tra (dữ liệu mock trả về cùng phiên bản)',
                'Poll backend every 5s while the case is active (mock returns same revision)',
              )}
            >
              <RefreshCw />
              {livePoll ? t('Live API: BẬT (5s)', 'Live API: ON (5s)') : t('Làm mới 5s', 'Refresh every 5s')}
            </button>
          )}
        </div>
      </div>

      {showFlow && selected ? (
        <AgentFlow summary={summary} selected={selected.id} select={select} />
      ) : (
        <>
          <div className="agent-status-banner">
            <div className="agent-active-now">
              {replaying && replayIndex < totalSteps ? (
                <>
                  <Loader2 className="spin-icon active-blue" />
                  <div>
                    <small>{t('REPLAY (MÔ PHỎNG)', 'REPLAYING STEP (SIMULATED)')}</small>
                    <strong>
                      {activeTask?.agent} · {visible(activeTask?.title ?? '')}{' '}
                      <span>({visible(activeTask?.target ?? '')})</span>
                    </strong>
                  </div>
                </>
              ) : replaying && replayIndex >= totalSteps ? (
                <>
                  <CheckCircle2 className="active-mint" />
                  <div>
                    <small>{t('ĐÃ PHÁT LẠI XONG TOÀN BỘ BƯỚC', 'REPLAY COMPLETE')}</small>
                    <strong>{t(summary.conclusionWhyVi, summary.conclusionWhyEn)}</strong>
                  </div>
                </>
              ) : (
                <>
                  <Activity className="active-blue" />
                  <div>
                    <small>{t('TỔNG HỢP LÝ DO & KẾT QUẢ AGENT', 'SYNTHESIZED AGENT RATIONALE')}</small>
                    <strong>{t(summary.conclusionWhyVi, summary.conclusionWhyEn)}</strong>
                  </div>
                </>
              )}
            </div>

            <div className="agent-triad-pills">
              {(['TORA', 'Kira', 'VERA'] as const).map((ag) => {
                const st = agentCounts(ag)
                return (
                  <div key={ag} className={'triad-pill ' + ag.toLowerCase()}>
                    <b>{ag}</b>
                    <span>
                      {!summary.stats.matrixAvailable
                        ? summary.stats.matrixState === 'loading'
                          ? '…'
                          : 'UNKNOWN'
                        : `${st.ran}/${st.total} ${t('đã chạy', 'ran')}${st.blind > 0 ? ` · ${st.blind} BLIND` : ''}`}
                    </span>
                  </div>
                )
              })}
              <div className="triad-pill total">
                <b>{replaying ? t('Bước Replay', 'Replay step') : t('Tổng đã chạy', 'Ran total')}</b>
                <span>
                  {!summary.stats.matrixAvailable
                    ? summary.stats.matrixState === 'loading'
                      ? '…'
                      : 'UNKNOWN'
                    : `${completedInReplay}/${totalSteps}`}
                </span>
              </div>
            </div>
          </div>

          <div className="agent-filter-bar">
            <div className="line">
              {(
                [
                  [
                    'ALL',
                    `${t('Tất cả bước', 'All steps')} (${summary.stats.matrixAvailable ? summary.stats.total : formatMetricCount(summary.stats.blindCheckCount)})`,
                  ],
                  [
                    'TORA',
                    `TORA (${summary.stats.matrixAvailable ? summary.stats.byAgent.TORA.total : formatMetricCount(summary.stats.blindCheckCount)})`,
                  ],
                  [
                    'Kira',
                    `Kira (${summary.stats.matrixAvailable ? summary.stats.byAgent.Kira.total : formatMetricCount(summary.stats.blindCheckCount)})`,
                  ],
                  [
                    'VERA',
                    `VERA (${summary.stats.matrixAvailable ? summary.stats.byAgent.VERA.total : formatMetricCount(summary.stats.blindCheckCount)})`,
                  ],
                  [
                    'GAPS',
                    `${t('BLIND / Chưa chạy', 'BLIND / Not run')} (${
                      summary.stats.matrixAvailable
                        ? summary.stats.blind + summary.stats.queued
                        : formatMetricCount(summary.stats.blindCheckCount)
                    })`,
                  ],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className="filter-pill-btn"
                  aria-pressed={filter === id}
                  onClick={() => setFilter(id)}
                >
                  {label}
                </button>
              ))}
            </div>
            <button
              type="button"
              className="quiet"
              aria-pressed={showReasoning}
              onClick={() => setShowReasoning(!showReasoning)}
            >
              <ChevronRight className={showReasoning ? 'rot-90' : ''} />
              {showReasoning
                ? t('Thu gọn lý giải chuyên sâu', 'Hide deep reasoning')
                : t('Xem vì sao Agent kết luận vậy', 'Inspect why agents concluded this')}
            </button>
          </div>
        </>
      )}

      {!summary.tasks.length ? (
        <p className="pad-body">
          {!summary.stats.matrixAvailable
            ? t(
                'Chưa có ma trận để đối chiếu. Số phép kiểm BLIND và giai đoạn thiếu log vẫn là UNKNOWN.',
                'Agent task matrix not stored or unreadable (UNKNOWN) — BLIND checks, stage gaps, and dismissal blockers are unmeasured.',
              )
            : t('Ma trận chưa có phép kiểm nào.', 'Matrix contains no check steps.')}
        </p>
      ) : (
        <ul
          id={showFlow ? 'selected-check' : undefined}
          aria-live={showFlow ? 'polite' : undefined}
          className={'agent-task-list' + (compact ? ' compact' : '')}
        >
          {filtered.map(({ task, idx }) => {
            const st = effectiveStatus(task, idx)
            const hiddenInReplay = st === 'pending_replay'
            const covText = t(task.coverageTextVi ?? '', task.coverageTextEn ?? '')
            return (
              <li key={task.id} className={'agent-task-item ' + st}>
                <div className="task-head">
                  <span className={'agent-tag ' + task.agent.toLowerCase()}>{task.agent}</span>
                  <div className="task-title-block">
                    <div className="line">
                      <strong>{visible(task.title)}</strong>
                      <code>{visible(task.target)}</code>
                      {task.decides && <span className="kpi-chip">{t('Quyết định', 'Deciding')}</span>}
                    </div>
                    <div className="task-question">
                      <SafeMarkdown text={task.question} plain />
                    </div>
                  </div>
                  <div className="task-outcome">
                    {st === 'running' && (
                      <span className="outcome-pill running">
                        <Loader2 className="spin-icon" />
                        {t('Đang Replay…', 'Replaying…')}
                      </span>
                    )}
                    {st === 'pending_replay' && (
                      <span className="outcome-pill queued">
                        <Clock3 />
                        {t('Chưa tới bước này', 'Pending step')}
                      </span>
                    )}
                    {st === 'matched' && (
                      <span className="outcome-pill matched">
                        <ShieldCheck />
                        {checkLabels(t).rows}
                      </span>
                    )}
                    {st === 'empty' && (
                      <span className="outcome-pill empty">
                        <Search />
                        {checkLabels(t).searched_empty}
                      </span>
                    )}
                    {st === 'blind' && (
                      <span className="outcome-pill blind">
                        <EyeOff />
                        BLIND ({t('Thiếu nguồn log', 'Missing telemetry')})
                      </span>
                    )}
                    {st === 'queued' && (
                      <span className="outcome-pill queued">
                        <Clock3 />
                        {checkLabels(t).not_run}
                      </span>
                    )}
                  </div>
                </div>

                {!hiddenInReplay && (showFlow || showReasoning || task.refs.length > 0 || st === 'blind') && (
                  <div className="task-reasoning">
                    <div className="task-bearings">
                      {task.bearings.map((b, bi) => (
                        <span
                          key={`${b.hypothesisId}-${b.bearing}-${bi}`}
                          className={'bearing-chip ' + b.bearing}
                        >
                          {b.hypothesisId}:{' '}
                          {b.bearing === 'supports'
                            ? t('Ủng hộ', 'Supports')
                            : b.bearing === 'refutes'
                              ? t('Bác bỏ', 'Refutes')
                              : t('Trung lập', 'Neutral')}
                        </span>
                      ))}
                      {covText && <small>{visible(covText)}</small>}
                      {task.blindNeeds && (
                        <small className="warn">
                          {t('Cần nguồn:', 'Needs telemetry:')} {visible(task.blindNeeds)}
                        </small>
                      )}
                    </div>
                    {(showFlow || showReasoning) && task.whyText && (
                      <p className="task-why-note">{visible(task.whyText)}</p>
                    )}
                    <div className="line">
                      {task.refs.map((ref) => (
                        <button
                          type="button"
                          key={ref}
                          className="ref"
                          onClick={() => {
                            const source = task.cells.find((cell) => sources(cell).includes(ref))
                            controls.line(ref, source ? { kind: 'cell', cell: source } : undefined)
                          }}
                        >
                          {ref}
                        </button>
                      ))}
                      {(showFlow ? task.cells : task.cells.slice(0, 1)).map((cell) => (
                        <button
                          key={cell.cell_id}
                          type="button"
                          className="quiet"
                          onClick={() => controls.jump(cell.cell_id)}
                        >
                          {t('Xem ô', 'Cell')} #{cell.cell_id}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {showFlow && (
        <Fold title={t('Căn cứ kết luận', 'Assessment basis')}>
          <p className="pad-body">{t(summary.conclusionWhyVi, summary.conclusionWhyEn)}</p>
        </Fold>
      )}
    </section>
  )
}
