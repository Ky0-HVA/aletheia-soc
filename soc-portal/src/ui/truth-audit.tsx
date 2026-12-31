'use client'
import { Fragment } from 'react'
import { AlertOctagon, CheckCircle2, EyeOff, FileWarning, Info, ShieldAlert, ShieldCheck } from 'lucide-react'
import { sources, type Claim, type Matrix } from '../lib/contracts'
import {
  formatMetricCount,
  groupClaims,
  type ClaimAuditBucket,
  summarizeMatrixColumns,
  type ClaimsReadState,
  type MatrixReadState,
  type MetricCount,
} from '../lib/case-metrics'
import { SafeMarkdown, citationLabels, useText, visible } from './common'
import { type Anchor, Caveats, Challenge, Refs, type ReviewControls } from './review'

export type QuickVerifyStatus = 'confirmed' | 'hallucinated' | 'missing_info'

export type { ClaimAuditBucket } from '../lib/case-metrics'

export type TruthAuditSummary = ReturnType<typeof groupClaims> & {
  claimsState: ClaimsReadState
  matrixState: MatrixReadState
  totalClaims: number
  totalClaimsCount: MetricCount
  claimsToVerifyCount: MetricCount
  blindGapCount: MetricCount
  holdingCloseCount: MetricCount
  holdingCloseUnknown: boolean
  blindCheckCount: MetricCount
  queuedCheckCount: MetricCount
  missingDecisionCellIds: string[]
}

export function classifyTruthAudit(
  claims: Claim[],
  matrix: Matrix | undefined,
  readableRefs: Set<string>,
  opts: {
    claimsState?: ClaimsReadState
    matrixState?: MatrixReadState
  } = {},
): TruthAuditSummary {
  const claimsState: ClaimsReadState = opts.claimsState ?? 'read'
  const matrixState: MatrixReadState = opts.matrixState ?? (matrix ? 'stored' : 'not_stored')
  const groups = groupClaims(claimsState === 'read' ? claims : [], readableRefs)

  const cols = matrixState === 'stored' ? summarizeMatrixColumns(matrix) : null
  const blindGapCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixState === 'stored' && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.length
        : 'UNKNOWN'
  const holdingCloseCount: MetricCount =
    matrixState === 'loading'
      ? 'loading'
      : matrixState === 'stored' && matrix && Array.isArray(matrix.scope_gaps)
        ? matrix.scope_gaps.filter((g) => g.holds_dismissal === true).length
        : 'UNKNOWN'
  const holdingCloseUnknown =
    holdingCloseCount === 'UNKNOWN' ||
    holdingCloseCount === 'loading' ||
    Boolean(
      matrixState === 'stored' &&
      matrix &&
      Array.isArray(matrix.scope_gaps) &&
      matrix.scope_gaps.some((g) => g.holds_dismissal === 'UNKNOWN'),
    )
  const blindCheckCount: MetricCount = matrixState === 'loading' ? 'loading' : cols ? cols.blind : 'UNKNOWN'
  const queuedCheckCount: MetricCount = matrixState === 'loading' ? 'loading' : cols ? cols.notRun : 'UNKNOWN'
  const missingDecisionCellIds =
    matrixState === 'stored' && matrix
      ? matrix.cells.filter((c) => c.decides && sources(c).length === 0).map((c) => c.cell_id)
      : []

  const totalClaimsCount: MetricCount =
    claimsState === 'loading' ? 'loading' : claimsState === 'read' ? claims.length : 'UNKNOWN'
  const claimsToVerifyCount: MetricCount =
    claimsState === 'loading'
      ? 'loading'
      : claimsState === 'read'
        ? groups.hallucinated.length + groups.uncited.length + groups.caveated.length
        : 'UNKNOWN'

  return {
    claimsState,
    matrixState,
    totalClaims: claimsState === 'read' ? claims.length : 0,
    totalClaimsCount,
    claimsToVerifyCount,
    ...groups,
    blindGapCount,
    holdingCloseCount,
    holdingCloseUnknown,
    blindCheckCount,
    queuedCheckCount,
    missingDecisionCellIds,
  }
}

function HighlightedClaimText({ text, tokens }: { text: string; tokens: string[] }) {
  const cleanTokens = tokens.filter(Boolean)
  if (!cleanTokens.length) return <SafeMarkdown plain text={text} />
  const escaped = cleanTokens.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  const pattern = new RegExp(`(${escaped.join('|')})`, 'g')
  const parts = visible(text).split(pattern)
  return (
    <span className="plain" dir="ltr">
      {parts.map((part, idx) =>
        cleanTokens.some((tok) => visible(tok) === part) ? (
          <mark key={idx} className="offline-token">
            {part}
          </mark>
        ) : (
          <Fragment key={idx}>{part}</Fragment>
        ),
      )}
    </span>
  )
}

export function TruthAuditScorecard({
  audit,
  detailed,
  quickMarks,
  activeFilter,
  onFilter,
  controls,
}: {
  audit: TruthAuditSummary
  detailed: boolean
  quickMarks: Record<string, QuickVerifyStatus>
  activeFilter?: 'ALL' | ClaimAuditBucket
  onFilter?: (next: 'ALL' | ClaimAuditBucket) => void
  controls?: ReviewControls
}) {
  const t = useText()
  const manualChecked = Object.values(quickMarks).length
  const manualHallucinated = Object.values(quickMarks).filter((v) => v === 'hallucinated').length
  const claimsReadable = audit.claimsState === 'read'
  const claimsStatusText = audit.claimsState === 'loading' ? '…' : 'UNKNOWN'

  const toggleBucket = (bucket: ClaimAuditBucket) => {
    if (!onFilter || !claimsReadable) return
    onFilter(activeFilter === bucket ? 'ALL' : bucket)
  }

  return (
    <section
      className={detailed ? 'truth-scorecard' : 'truth-scorecard condensed'}
      data-testid="truth-audit-scorecard"
      aria-label={t('Đối chiếu nhận định AI', 'Check AI claims against evidence')}
    >
      {(detailed || !claimsReadable || manualChecked > 0) && (
        <div className="bar">
          <h2>
            <ShieldCheck />
            {t('Đối chiếu bằng chứng', 'Evidence review')}
          </h2>
          <small>
            {claimsReadable
              ? t(`Tổng ${audit.totalClaims} nhận định`, `Total ${audit.totalClaims} claims`)
              : audit.claimsState === 'not_written'
                ? t('Chưa có báo cáo', 'No report')
                : `${claimsStatusText} · ${t('Chưa đọc được danh sách nhận định', 'Claims list unreadable')}`}
            {manualChecked > 0
              ? ` · ${manualChecked} ${t('đánh dấu tạm', 'tab marks')}${manualHallucinated ? ` · ${manualHallucinated} ${t('nghi sai', 'flagged')}` : ''}`
              : ''}
          </small>
        </div>
      )}

      <div className={'truth-buckets' + (claimsReadable && audit.caveated.length > 0 ? ' five-cols' : '')}>
        <button
          type="button"
          className={'truth-bucket grounded' + (activeFilter === 'grounded' ? ' selected' : '')}
          aria-pressed={onFilter && claimsReadable ? activeFilter === 'grounded' : undefined}
          disabled={!claimsReadable}
          onClick={() => toggleBucket('grounded')}
        >
          <div className="tb-top">
            <CheckCircle2 />
            <span>{citationLabels(t).matched}</span>
            <strong>{claimsReadable ? audit.grounded.length : claimsStatusText}</strong>
          </div>
          <small>
            {claimsReadable
              ? t(
                  'Các giá trị đã kiểm xuất hiện trên dòng trích [L] (không tự chứng minh cả câu).',
                  'Checked values appear on cited [L] lines (does not prove the whole sentence).',
                )
              : t(
                  'Chưa đo vì danh sách nhận định là UNKNOWN.',
                  'Unmeasured because the claims list is UNKNOWN.',
                )}
          </small>
        </button>

        <button
          type="button"
          className={'truth-bucket hallucinated' + (activeFilter === 'hallucinated_value' ? ' selected' : '')}
          aria-pressed={onFilter && claimsReadable ? activeFilter === 'hallucinated_value' : undefined}
          disabled={!claimsReadable}
          onClick={() => toggleBucket('hallucinated_value')}
        >
          <div className="tb-top">
            <AlertOctagon />
            <span>{citationLabels(t).unsupported}</span>
            <strong>{claimsReadable ? audit.hallucinated.length : claimsStatusText}</strong>
          </div>
          <small>
            {!claimsReadable
              ? t('Chưa đo — chưa đọc được danh sách nhận định.', 'Unmeasured — claims list unreadable.')
              : audit.hallucinated.length > 0
                ? audit.hallucinated
                    .map((h) => `#${h.index + 1}: ${h.unsupportedValues.join(', ')}`)
                    .join(' · ')
                : t('Không có giá trị ngoài bản ghi đã đọc.', 'No values absent from read records.')}
          </small>
        </button>

        <button
          type="button"
          className={'truth-bucket uncited' + (activeFilter === 'uncited' ? ' selected' : '')}
          aria-pressed={onFilter && claimsReadable ? activeFilter === 'uncited' : undefined}
          disabled={!claimsReadable}
          onClick={() => toggleBucket('uncited')}
        >
          <div className="tb-top">
            <FileWarning />
            <span>{citationLabels(t).uncited}</span>
            <strong>{claimsReadable ? audit.uncited.length : claimsStatusText}</strong>
          </div>
          <small>
            {!claimsReadable
              ? t('Chưa đo — chưa đọc được danh sách nhận định.', 'Unmeasured — claims list unreadable.')
              : audit.uncited.length > 0
                ? t('AI nêu nhận định nhưng chưa có dòng trích [L].', 'Claim has no cited [L] line.')
                : t('Mọi câu đều có dòng trích.', 'Every claim carries a cited line.')}
          </small>
        </button>

        {claimsReadable && audit.caveated.length > 0 && (
          <button
            type="button"
            className={'truth-bucket caveated' + (activeFilter === 'caveated' ? ' selected' : '')}
            aria-pressed={onFilter ? activeFilter === 'caveated' : undefined}
            onClick={() => toggleBucket('caveated')}
          >
            <div className="tb-top">
              <Info />
              <span>{citationLabels(t).caveat}</span>
              <strong>{audit.caveated.length}</strong>
            </div>
            <small>
              {t(
                'Chưa đọc được dòng trích hoặc có giá trị chưa in trên dòng trích.',
                'Cited line unreadable or values omitted from printed line.',
              )}
            </small>
          </button>
        )}

        {(detailed || audit.blindGapCount === 'UNKNOWN' || audit.holdingCloseUnknown) && (
          <div className="truth-bucket blind">
            <div className="tb-top">
              <EyeOff />
              <span>{t('Giai đoạn thiếu log', 'Stage gaps')}</span>
              <strong>{formatMetricCount(audit.blindGapCount)}</strong>
            </div>
            <small>
              {t('Chặn kết luận FP:', 'Blocks FP:')}{' '}
              <b>
                {formatMetricCount(audit.holdingCloseCount)}
                {audit.holdingCloseUnknown && typeof audit.holdingCloseCount === 'number'
                  ? ' (+ UNKNOWN)'
                  : ''}
              </b>{' '}
              · {t('Phép kiểm BLIND:', 'BLIND checks:')} <b>{formatMetricCount(audit.blindCheckCount)}</b>
            </small>
            {audit.missingDecisionCellIds.length > 0 && controls && (
              <div className="line" style={{ marginTop: 4 }}>
                <small>{t('Ô thiếu [L]:', 'Uncited cells:')}</small>
                {audit.missingDecisionCellIds.map((id) => (
                  <button key={id} type="button" className="mini-jump-btn" onClick={() => controls.jump(id)}>
                    {id}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  )
}

export function QuickVerifyBar({
  anchorKeyId,
  current,
  onMark,
  anchor,
  controls,
}: {
  anchorKeyId: string
  current?: QuickVerifyStatus
  onMark: (key: string, next: QuickVerifyStatus | undefined) => void
  anchor: Anchor
  controls: ReviewControls
}) {
  const t = useText()
  const toggle = (val: QuickVerifyStatus) => onMark(anchorKeyId, current === val ? undefined : val)
  return (
    <div
      className="quick-verify-bar"
      role="group"
      aria-label={t('Đánh dấu nhanh trong tab', 'Tab verification check')}
    >
      <button
        type="button"
        className={'qv-btn is-ok' + (current === 'confirmed' ? ' active' : '')}
        aria-pressed={current === 'confirmed'}
        onClick={() => toggle('confirmed')}
      >
        <CheckCircle2 />
        {t('Đúng với log', 'Verified on log')}
      </button>
      <button
        type="button"
        className={'qv-btn is-bad' + (current === 'hallucinated' ? ' active' : '')}
        aria-pressed={current === 'hallucinated'}
        onClick={() => toggle('hallucinated')}
      >
        <ShieldAlert />
        {citationLabels(t).unsupported}
      </button>
      <button
        type="button"
        className={'qv-btn is-gap' + (current === 'missing_info' ? ' active' : '')}
        aria-pressed={current === 'missing_info'}
        onClick={() => toggle('missing_info')}
      >
        <EyeOff />
        {t('Thiếu thông tin', 'Missing info')}
      </button>
      {(current === 'hallucinated' || current === 'missing_info') && controls.note && (
        <button type="button" className="qv-escalate" onClick={() => controls.note?.(anchor)}>
          {t('Ghi ý kiến tạm', 'Add temporary note')}
        </button>
      )}
    </div>
  )
}

export function ClaimList({
  claims,
  truthAudit,
  quickMarks,
  onQuickMark,
  controls,
  filter = 'ALL',
}: {
  claims: Claim[]
  truthAudit: TruthAuditSummary
  quickMarks: Record<string, QuickVerifyStatus>
  onQuickMark: (key: string, next: QuickVerifyStatus | undefined) => void
  controls: ReviewControls
  filter?: 'ALL' | ClaimAuditBucket
}) {
  const t = useText()
  const rows = claims
    .map((claim, index) => ({ claim, index, bucket: truthAudit.bucketOf(index) }))
    .filter((item) => filter === 'ALL' || item.bucket === filter)

  return (
    <div className="stack">
      {rows.map(({ claim, index, bucket }) => {
        const anchor = { kind: 'claim', claim, index } as const
        const key = 'claim:' + index
        const labels = citationLabels(t)
        const caveatEntry =
          bucket === 'caveated' ? truthAudit.caveated.find((item) => item.index === index) : undefined
        const caveatBadge =
          caveatEntry?.caveatKind === 'not_printed' ? (
            <span className="neutral-pill">{labels.not_printed}</span>
          ) : caveatEntry?.caveatKind === 'not_printed_unknown' ? (
            <span className="warn-pill">{labels.not_printed_unknown}</span>
          ) : (
            <span className="warn-pill">{labels[caveatEntry?.caveatKind ?? 'unreadable_ref']}</span>
          )
        const offlineTokens =
          claim.kind === 'cited' && Array.isArray(claim.not_on_line) ? claim.not_on_line : []
        return (
          <article className={'stack claim-card bucket-' + bucket} key={index} id={'claim-' + index}>
            <div className="line">
              <span className="claim-idx">#{index + 1}</span>
              {bucket === 'uncited' ? (
                <span className="warn-pill">{labels.uncited}</span>
              ) : bucket === 'hallucinated_value' ? (
                <span className="crit-pill">{labels.unsupported}</span>
              ) : bucket === 'caveated' ? (
                caveatBadge
              ) : (
                <span className="ok-pill">{labels.matched}</span>
              )}
            </div>
            <div>
              <HighlightedClaimText text={claim.text} tokens={offlineTokens} />
            </div>
            {bucket !== 'uncited' && <Caveats claim={claim} />}
            <div className="line">
              <Refs item={claim} anchor={anchor} controls={controls} />
              <Challenge anchor={anchor} controls={controls} />
            </div>
            <QuickVerifyBar
              anchorKeyId={key}
              current={quickMarks[key]}
              onMark={onQuickMark}
              anchor={anchor}
              controls={controls}
            />
          </article>
        )
      })}
    </div>
  )
}
