'use client'
import { useEffect, useState } from 'react'
import {
  Copy,
  MessageSquarePlus,
  Check,
  Trash2,
  FileSearch,
  ShieldQuestion,
  TableProperties,
  AlertTriangle,
} from 'lucide-react'
import type { ReviewDraft, Target } from '@/generated/review'
import {
  sources,
  type Answer,
  type Cell,
  type Claim,
  type Hyp,
  type Matrix,
  type Report,
  type Line,
} from '@/lib/contracts'
import { inspectFields } from '@/lib/observations'
import { Problem, Wait, SafeMarkdown, citationLabels, useText, utc, visible, RefButton } from './common'

export type OriginField = 'system' | 'rule' | 'why_alert' | 'why_case'
export type GroupEntry = Answer<'getCaseGroup'>['entries'][number]
export type ScopeGap = Extract<Matrix['scope_gaps'], readonly unknown[]>[number]

export type Anchor =
  | { kind: 'claim'; index: number; claim: Claim }
  | { kind: 'cell'; cell: Cell }
  | { kind: 'hypothesis'; hyp: Hyp }
  | { kind: 'new_hypothesis' }
  | { kind: 'origin'; field: OriginField; answer: Answer<'getCase'>['origin'][OriginField] }
  | { kind: 'group'; index: number | null; entry?: GroupEntry; total: number }
  | { kind: 'verdict'; report: Report }
  | { kind: 'scope_gap'; index: number | null; gap?: ScopeGap }
  | { kind: 'line'; line: Line }

export type PreservedDraftText = {
  id: string
  targetLabel: string
  issue?: string
  side?: 'attack' | 'benign'
  statement?: string
  expected_if_true?: string
  refuted_if?: string
  question: string
  would_change_if: string
  inProgress: boolean
}

export type IrisRequestPreview = {
  redoTags: string[]
  taskCommand: string
  clipboardText: string
}

const CHECK_ID_RE = /^[a-z][a-z0-9_]*\.[a-z0-9_]+$/i
const TASK_NUM_RE = /^\d+$/

export const anchorKey = (a: Anchor) => {
  switch (a.kind) {
    case 'claim':
      return '#' + (a.index + 1)
    case 'cell':
      return a.cell.cell_id
    case 'hypothesis':
      return a.hyp.hypothesis_id
    case 'new_hypothesis':
      return 'new_hypothesis'
    case 'origin':
      return 'origin:' + a.field
    case 'group':
      return a.index === null ? 'group:all' : 'group:' + a.index
    case 'verdict':
      return 'verdict'
    case 'scope_gap':
      return a.index === null ? 'scope_gap:all' : 'scope_gap:' + a.index
    case 'line':
      return 'line:' + a.line.ref
  }
}

export const anchorText = (a: Anchor): string => {
  switch (a.kind) {
    case 'claim':
      return a.claim.text
    case 'cell':
      return a.cell.question
    case 'hypothesis':
      return a.hyp.statement
    case 'new_hypothesis':
      return 'new_hypothesis'
    case 'origin':
      return a.answer.state === 'known' ? a.answer.text : a.answer.why
    case 'group':
      if (!a.entry) return 'entries=' + a.total
      return `${a.entry.relation} · ${
        a.entry.subject.kind === 'case'
          ? '#' + a.entry.subject.case_id
          : a.entry.subject.rule_id + ' · ' + a.entry.subject.alert_key
      } · ${a.entry.reason_code} · ${a.entry.basis}`
    case 'verdict':
      return `${a.report.platform_verdict} (${a.report.state})${
        a.report.verdict_rule !== 'UNKNOWN'
          ? ` · ${a.report.verdict_rule.clause} · ${a.report.verdict_rule.reason}`
          : ''
      }`
    case 'scope_gap':
      if (!a.gap) return 'scope_gaps'
      return `${a.gap.entity} · ${a.gap.stage} · ${a.gap.checks.map((c) => c.check + ':' + c.status).join(', ')}`
    case 'line':
      return a.line.text
  }
}

function cleanOneLine(text?: string): string {
  return visible((text ?? '').replace(/\s+/g, ' ').trim())
}

export function extractRedoChecks(anchor: Anchor): string[] {
  const found: string[] = []
  const add = (check: string) => {
    const clean = check.trim().toLowerCase()
    if (CHECK_ID_RE.test(clean) && !found.includes('redo:' + clean)) {
      found.push('redo:' + clean)
    }
  }
  if (anchor.kind === 'cell' && anchor.cell.answered_by.kind === 'check') {
    add(anchor.cell.answered_by.check)
  } else if (anchor.kind === 'scope_gap' && anchor.gap) {
    for (const c of anchor.gap.checks) add(c.check)
  } else if (anchor.kind === 'line') {
    for (const src of anchor.line.collected_from) {
      if (src.kind === 'check' || src.kind === 'task') add(src.check)
    }
  }
  return found
}

export function buildIrisRequest(
  anchor: Anchor,
  input?: {
    issue?: string
    side?: 'attack' | 'benign'
    statement?: string
    expected_if_true?: string
    refuted_if?: string
    question?: string
    would_change_if?: string
    supporting_refs?: string[]
    contradicting_refs?: string[]
  },
): IrisRequestPreview {
  const redoTags = extractRedoChecks(anchor)
  let taskCommand = ''
  if (anchor.kind === 'cell') {
    if (anchor.cell.answered_by.kind === 'tora_task' && TASK_NUM_RE.test(anchor.cell.answered_by.task_id)) {
      taskCommand = '@tora redo ' + anchor.cell.answered_by.task_id
    } else if (
      anchor.cell.answered_by.kind === 'vera_test' &&
      anchor.cell.answered_by.task_id &&
      TASK_NUM_RE.test(anchor.cell.answered_by.task_id)
    ) {
      taskCommand = '@vera redo ' + anchor.cell.answered_by.task_id
    }
  }
  if (!taskCommand) {
    const parts = [anchorKey(anchor)]
    if (input?.issue) parts.push(input.issue)
    if (anchor.kind === 'new_hypothesis' && cleanOneLine(input?.statement)) {
      parts.push(`[${input?.side ?? 'attack'}] ${cleanOneLine(input?.statement)}`)
    }
    if (cleanOneLine(input?.question)) parts.push(cleanOneLine(input?.question))
    else parts.push('review matrix and evidence')
    taskCommand = '@kira replan ' + parts.join(' | ')
  }
  const lines: string[] = []
  if (redoTags.length > 0) lines.push('IRIS tag: ' + redoTags.join(', '))
  lines.push('IRIS task: ' + taskCommand)
  lines.push('Target: ' + anchorKey(anchor) + (input?.issue ? ` (${input.issue})` : ''))
  if (anchor.kind === 'new_hypothesis' && cleanOneLine(input?.statement)) {
    lines.push(`New hypothesis (${input?.side ?? 'attack'}): ${cleanOneLine(input?.statement)}`)
  }
  if (cleanOneLine(input?.expected_if_true)) {
    lines.push('Predicts: ' + cleanOneLine(input?.expected_if_true))
  }
  if (cleanOneLine(input?.refuted_if)) {
    lines.push('Refuted if: ' + cleanOneLine(input?.refuted_if))
  }
  if (cleanOneLine(input?.question)) {
    lines.push('Question: ' + cleanOneLine(input?.question))
  }
  if (cleanOneLine(input?.would_change_if)) {
    lines.push('Would change if: ' + cleanOneLine(input?.would_change_if))
  }
  if (input?.supporting_refs?.length) {
    lines.push('Supporting refs: ' + input.supporting_refs.join(', '))
  }
  if (input?.contradicting_refs?.length) {
    lines.push('Contradicting refs: ' + input.contradicting_refs.join(', '))
  }
  return { redoTags, taskCommand, clipboardText: lines.join('\n') }
}

export function stripDraftToPreserved(id: string, draft: ReviewDraft): PreservedDraftText {
  const t = draft.target
  return {
    id,
    targetLabel: id,
    issue: t.issue,
    side: t.kind === 'new_hypothesis' ? t.side : undefined,
    statement: t.kind === 'new_hypothesis' ? t.statement : undefined,
    expected_if_true:
      t.kind === 'hypothesis' || t.kind === 'new_hypothesis' ? t.expected_if_true : undefined,
    refuted_if: t.kind === 'hypothesis' || t.kind === 'new_hypothesis' ? t.refuted_if : undefined,
    question: draft.question,
    would_change_if: draft.would_change_if,
    inProgress: false,
  }
}

export function hasTypedText(note: Partial<PreservedDraftText>): boolean {
  return Boolean(
    note.question?.trim() ||
      note.would_change_if?.trim() ||
      note.statement?.trim() ||
      note.expected_if_true?.trim() ||
      note.refuted_if?.trim(),
  )
}

export type LineState = { data?: Line; error?: unknown; retry: () => void }
export type ReviewControls = {
  line: (ref: string, anchor?: Anchor) => void
  note?: (a: Anchor) => void
  jump: (id: string) => void
}

export function Challenge({
  anchor,
  controls,
  label,
}: {
  anchor: Anchor
  controls: ReviewControls
  label?: string
}) {
  const t = useText()
  return controls.note ? (
    <button type="button" className="quiet" onClick={() => controls.note?.(anchor)}>
      <MessageSquarePlus />
      {label ?? t('Ghi ý kiến tạm', 'Add temporary note')}
    </button>
  ) : null
}

export function Caveats({ claim }: { claim: Claim }) {
  const t = useText()
  const labels = citationLabels(t)
  if (claim.kind === 'uncited' || !claim.refs.length)
    return <span className="warn">{labels.uncited}</span>
  return (
    <>
      <small>
        {t('Giá trị có trên dòng trích', 'Values on cited line')} ·{' '}
        <code>
          {Array.isArray(claim.on_line) && claim.on_line.length
            ? visible(claim.on_line.join(', '))
            : 'UNKNOWN'}
        </code>
      </small>
      {Array.isArray(claim.not_on_line) && claim.not_on_line.length > 0 && (
        <div className="warn" data-caveat="not_on_line">
          {labels.unsupported} ({t('không có trong bản ghi đã đọc', 'absent from read records')}):{' '}
          <code>{visible(claim.not_on_line.join(', '))}</code>
        </div>
      )}
      {claim.not_printed === 'UNKNOWN' ? (
        <small data-caveat="not_printed_unknown">{labels.not_printed_unknown} · UNKNOWN</small>
      ) : (
        claim.not_printed.length > 0 && (
          <div className="caveat-note" data-caveat="not_printed">
            {labels.not_printed} ({t('có trong bản ghi, đã lược khi in dòng', 'in record, omitted from printed line')}):{' '}
            <code>{visible(claim.not_printed.join(', '))}</code>
          </div>
        )
      )}
    </>
  )
}

export function CopyIrisButton({
  preview,
  compact = false,
}: {
  preview: IrisRequestPreview
  compact?: boolean
}) {
  const t = useText()
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle')
  return (
    <div className="iris-copy-wrap">
      <button
        type="button"
        className="quiet"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(preview.clipboardText)
            setStatus('copied')
          } catch {
            setStatus('failed')
          }
        }}
      >
        {status === 'copied' ? <Check /> : <Copy />}
        {compact ? t('Chép IRIS', 'Copy IRIS') : t('Chép yêu cầu cho IRIS', 'Copy IRIS request')}
      </button>
      {status === 'copied' && (
        <small role="status" className="iris-copy-status">
          {t(
            'Đã chép vào clipboard (chưa gửi vào DFIR-IRIS — tự dán vào IRIS).',
            'Copied to clipboard (not sent to DFIR-IRIS — paste manually in IRIS).',
          )}
        </small>
      )}
      {status === 'failed' && (
        <small role="alert" className="warn">
          {t('Không chép được — hãy chọn và chép thủ công.', 'Copy failed — select and copy manually.')}
        </small>
      )}
    </div>
  )
}

export function PreservedReviewBanner({
  notes,
  onDiscard,
}: {
  notes: PreservedDraftText[]
  onDiscard: () => void
}) {
  const t = useText()
  const [copied, setCopied] = useState<'idle' | 'copied' | 'failed'>('idle')
  if (!notes.length) return null
  const plainExport = notes
    .map((n) =>
      [
        `[${n.inProgress ? 'Draft in progress' : 'Saved draft'}] ${n.targetLabel}${n.issue ? ` (${n.issue})` : ''}`,
        n.statement ? `Hypothesis (${n.side ?? 'attack'}): ${n.statement}` : '',
        n.expected_if_true ? `Predicts: ${n.expected_if_true}` : '',
        n.refuted_if ? `Refuted if: ${n.refuted_if}` : '',
        n.question ? `Question: ${n.question}` : '',
        n.would_change_if ? `Would change if: ${n.would_change_if}` : '',
      ]
        .filter(Boolean)
        .join('\n'),
    )
    .join('\n\n')

  return (
    <section
      className="preserved-review-card"
      data-testid="preserved-review-banner"
      aria-label={t('Chữ tạm cần rà lại sau khi đổi phiên bản', 'Preserved draft text needing review')}
    >
      <div className="bar">
        <div className="line">
          <AlertTriangle />
          <b>{t('Cần rà lại', 'Needs review')}</b>
          <span className="warn-pill">
            {notes.length} {t('mục chữ tạm', 'text items')}
          </span>
        </div>
        <div className="line">
          <button
            type="button"
            className="quiet"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(plainExport)
                setCopied('copied')
              } catch {
                setCopied('failed')
              }
            }}
          >
            {copied === 'copied' ? <Check /> : <Copy />}
            {t('Chép phần chữ tạm', 'Copy preserved text')}
          </button>
          <button type="button" className="quiet" onClick={onDiscard}>
            <Trash2 />
            {t('Xóa chữ tạm', 'Discard text')}
          </button>
        </div>
      </div>
      <div className="pad-body stack">
        <small className="warn">
          {t(
            'Phiên bản báo cáo đã đổi — chỉ giữ lại phần chữ bạn đang gõ hoặc đã soạn để đối chiếu thủ công. Đã gỡ mọi dẫn chứng log và chưa gửi đi.',
            'Report revision changed — only your typed text is kept for manual review. All log citations were detached and nothing was sent.',
          )}
        </small>
        {copied === 'copied' && (
          <small role="status" className="iris-copy-status">
            {t(
              'Đã chép phần chữ tạm vào clipboard (chưa gửi đi).',
              'Copied preserved text to clipboard (nothing sent).',
            )}
          </small>
        )}
        {copied === 'failed' && (
          <small role="alert" className="warn">
            {t('Không chép được vào clipboard.', 'Copy failed.')}
          </small>
        )}
        {notes.map((n) => (
          <div key={n.id + (n.inProgress ? ':typing' : ':saved')} className="preserved-item">
            <div className="line">
              <span className="warn-pill">
                {n.inProgress ? t('Đang gõ dở', 'In progress') : t('Đã soạn tạm', 'Saved draft')}
              </span>
              <code>{visible(n.targetLabel)}</code>
              {n.issue && <small>{visible(n.issue)}</small>}
            </div>
            {n.statement && (
              <div>
                <small>{t('Giả thuyết mới', 'New hypothesis')}: </small>
                <SafeMarkdown text={n.statement} plain />
              </div>
            )}
            {n.expected_if_true && (
              <div>
                <small>{t('Dự đoán nếu đúng', 'Predicts')}: </small>
                <SafeMarkdown text={n.expected_if_true} plain />
              </div>
            )}
            {n.refuted_if && (
              <div>
                <small>{t('Bác bỏ nếu', 'Refuted if')}: </small>
                <SafeMarkdown text={n.refuted_if} plain />
              </div>
            )}
            {n.question && (
              <div>
                <small>{t('Câu hỏi', 'Question')}: </small>
                <SafeMarkdown text={n.question} plain />
              </div>
            )}
            {n.would_change_if && (
              <div>
                <small>{t('Điều làm đổi đánh giá', 'Would change if')}: </small>
                <SafeMarkdown text={n.would_change_if} plain />
              </div>
            )}
          </div>
        ))}
      </div>
    </section>
  )
}

export function Evidence({
  state,
  anchor,
  controls,
  related,
}: {
  state: LineState
  anchor?: Anchor
  controls: ReviewControls
  related: Anchor[]
}) {
  const t = useText()
  const [copied, setCopied] = useState(false)
  const [copyFailed, failed] = useState(false)
  const line = state.data
  if (state.error) return <Problem error={state.error} retry={state.retry} />
  if (!line) return <Wait />
  const parsed = inspectFields(line.text)
  const lineAnchor: Anchor = { kind: 'line', line }
  return (
    <>
      {anchor && (
        <article className="stack">
          <b>
            {t('Đang đối chiếu', 'Comparing')} · {anchorKey(anchor)}
          </b>
          <SafeMarkdown text={anchorText(anchor)} plain />
          {anchor.kind === 'claim' && <Caveats claim={anchor.claim} />}
          <Challenge anchor={anchor} controls={controls} />
        </article>
      )}
      <div className="bar">
        <small>
          {line.case.tenant_id} · #{line.case.case_id} · {visible(line.run_id)}
        </small>
        <div className="line">
          <Challenge
            anchor={lineAnchor}
            controls={controls}
            label={t('Phản biện dòng này', 'Challenge this line')}
          />
          <button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(line.text)
                setCopied(true)
              } catch {
                failed(true)
              }
            }}
          >
            {copied ? <Check /> : <Copy />}
            {t('Chép toàn văn', 'Copy full text')}
          </button>
        </div>
      </div>
      {copyFailed && <span role="alert">{t('Không chép được', 'Copy failed')}</span>}
      <div className="line">
        <b>{utc(line.event_at)}</b>
        <span className="pill-meta">{t('Log gốc nguyên bản', 'Intact raw line')}</span>
      </div>
      {parsed.length > 0 && (
        <div className="kv-box">
          <div className="kv-head">
            <TableProperties />
            <span>{t('Trường trích xuất (không gồm payload)', 'Parsed telemetry fields')}</span>
          </div>
          <dl className="kv-grid">
            {parsed.map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>
                  <code>{visible(v)}</code>
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}
      <pre tabIndex={0} className="log">
        <SafeMarkdown plain text={line.text} />
      </pre>
      <h3>
        <FileSearch />
        {t('Nguồn thu thập', 'Sources')} · {line.collected_from.length || 'UNKNOWN'}
      </h3>
      {!line.collected_from.length && <p>{t('Không rõ lấy từ đâu', 'Unknown origin')}</p>}
      {line.collected_from.map((s, i) => (
        <article className="stack" key={i}>
          {s.kind === 'check' ? (
            <>
              <b>{t('Kết quả của phép kiểm', 'Check result')}</b>
              <code>{visible(s.check)}</code>
              <span>
                {visible(s.entity)} · {visible(s.window)}
              </span>
            </>
          ) : s.kind === 'detection' ? (
            <b>Rule · {visible(s.rule_id)}</b>
          ) : (
            <>
              <b>Task · {visible(s.check)}</b>
              <SafeMarkdown text={s.question} plain />
            </>
          )}
          {'task_id' in s && s.task_id && <small>Task #{visible(s.task_id)}</small>}
          <small>
            Event ID · {s.event_ids === 'UNKNOWN' ? s.event_ids : visible(s.event_ids.join(', '))}
          </small>
        </article>
      ))}
      {related.length > 0 && (
        <>
          <h3>{t('Cùng dẫn dòng này', 'Also cite this line')}</h3>
          {related.map((a) => (
            <div key={anchorKey(a)} className="stack">
              <b>{anchorKey(a)}</b>
              <SafeMarkdown text={anchorText(a)} plain />
              {a.kind === 'claim' && <Caveats claim={a.claim} />}
              <Challenge anchor={a} controls={controls} />
            </div>
          ))}
        </>
      )}
    </>
  )
}

export function issues(anchor: Anchor): Target['issue'][] {
  switch (anchor.kind) {
    case 'hypothesis':
      return ['revise', 'alternative_explanation']
    case 'new_hypothesis':
      return ['missing_hypothesis', 'alternative_explanation']
    case 'cell':
      return ['bearing', 'missing_source', 'not_independent', 'scope']
    case 'claim':
      if (anchor.claim.kind === 'uncited' || !anchor.claim.refs.length)
        return ['uncited', 'scope', 'alternative_explanation']
      return anchor.claim.not_on_line.length
        ? ['value_not_supported', 'scope', 'alternative_explanation']
        : ['scope', 'alternative_explanation']
    case 'origin':
      return anchor.answer.state !== 'known' ? ['missing_origin', 'wrong_origin', 'scope'] : ['wrong_origin', 'scope']
    case 'group':
      return anchor.index === null
        ? ['missing_member', 'wrong_grouping', 'scope']
        : ['wrong_grouping', 'should_separate', 'missing_member', 'scope']
    case 'verdict':
      return ['wrong_verdict', 'missing_evidence', 'premature_fp', 'scope']
    case 'scope_gap':
      return anchor.index === null
        ? ['missing_source', 'holds_dismissal', 'scope']
        : ['missing_source', 'holds_dismissal', 'wrong_gap', 'scope']
    case 'line':
      return ['misread_line', 'wrong_attribution', 'missing_context', 'scope']
  }
}

export function Draft({
  anchor,
  report,
  lines,
  previous,
  keep,
  discard,
  onTypingChange,
}: {
  anchor: Anchor
  report: Report
  lines: Line[]
  previous?: ReviewDraft
  keep: (draft: ReviewDraft) => void
  discard: () => void
  onTypingChange?: (note: PreservedDraftText | null) => void
}) {
  const t = useText()
  const [incomplete, invalid] = useState(false)
  const oldHyp =
    previous?.target.kind === 'hypothesis' || previous?.target.kind === 'new_hypothesis'
      ? previous.target
      : undefined
  const oldNew = previous?.target.kind === 'new_hypothesis' ? previous.target : undefined
  const [issue, choose] = useState(previous?.target.issue ?? '')
  const [side, setSide] = useState<'attack' | 'benign'>(oldNew?.side ?? 'benign')
  const [statement, setStatement] = useState(oldNew?.statement ?? '')
  const [expected, setExpected] = useState(oldHyp?.expected_if_true ?? '')
  const [refuted, setRefuted] = useState(oldHyp?.refuted_if ?? '')
  const [question, setQuestion] = useState(previous?.question ?? '')
  const [change, setChange] = useState(previous?.would_change_if ?? '')
  const [roles, assign] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      lines.map((l) => [
        l.ref,
        previous?.supporting_refs.includes(l.ref)
          ? 'for'
          : previous?.contradicting_refs.includes(l.ref)
            ? 'against'
            : '',
      ]),
    ),
  )
  const [preview, inspect] = useState('')
  const selected = lines.find((l) => l.ref === preview)

  const needsHypFields = anchor.kind === 'hypothesis' || anchor.kind === 'new_hypothesis'
  const idKey = anchorKey(anchor)

  useEffect(() => {
    if (!onTypingChange) return
    const next: PreservedDraftText = {
      id: idKey,
      targetLabel: idKey,
      issue: issue || undefined,
      side: anchor.kind === 'new_hypothesis' ? side : undefined,
      statement: anchor.kind === 'new_hypothesis' ? statement : undefined,
      expected_if_true: needsHypFields ? expected : undefined,
      refuted_if: needsHypFields ? refuted : undefined,
      question,
      would_change_if: change,
      inProgress: true,
    }
    onTypingChange(hasTypedText(next) ? next : null)
  }, [onTypingChange, idKey, anchor.kind, issue, side, statement, expected, refuted, question, change, needsHypFields])

  const names: Record<Target['issue'], string> = {
    scope: t('Sai phạm vi', 'Wrong scope'),
    uncited: citationLabels(t).uncited,
    value_not_supported: t('Giá trị ngoài bản ghi đã đọc', 'Value absent from read records'),
    alternative_explanation: t(
      'Cách giải thích khác hoặc hoạt động hỗn hợp',
      'Alternative or mixed activity',
    ),
    revise: t('Cần sửa giả thuyết', 'Revise hypothesis'),
    missing_hypothesis: t('Thiếu giả thuyết cần kiểm chứng', 'Missing hypothesis'),
    bearing: t('Đánh giá sai tác dụng của bằng chứng', 'Wrong bearing'),
    missing_source: t('Thiếu nguồn', 'Missing source'),
    not_independent: t('Bằng chứng không độc lập', 'Not independent'),
    wrong_origin: t('Sai nguồn gốc mở Alert/Case', 'Wrong alert/case origin'),
    missing_origin: t('Thiếu thông tin nguồn gốc', 'Missing origin details'),
    wrong_grouping: t('Gộp hoặc liên kết chưa đúng', 'Incorrect grouping or link'),
    should_separate: t('Nên giữ tách riêng', 'Should stay separate'),
    missing_member: t('Thiếu Alert hoặc Case liên quan', 'Missing related alert or case'),
    wrong_verdict: t('Verdict chưa khớp bằng chứng', 'Verdict does not match evidence'),
    missing_evidence: t('Thiếu bằng chứng để chốt Verdict', 'Insufficient evidence for verdict'),
    premature_fp: t('Kết luận FP quá sớm', 'Premature FP dismissal'),
    holds_dismissal: t('Đánh giá sai trạng thái chặn FP', 'Wrong FP dismissal hold'),
    wrong_gap: t('Ghi nhận khoảng trống độ phủ chưa đúng', 'Incorrect scope gap'),
    misread_line: t('Diễn giải sai dòng log trích', 'Misread cited line'),
    wrong_attribution: t('Gán sai thực thể hoặc vai trò', 'Wrong entity attribution'),
    missing_context: t('Thiếu ngữ cảnh trước/sau dòng log', 'Missing surrounding context'),
  }

  const refs = (role: string) => lines.filter((l) => roles[l.ref] === role).map((l) => l.ref)
  const irisPreview = buildIrisRequest(anchor, {
    issue: issue || undefined,
    side: anchor.kind === 'new_hypothesis' ? side : undefined,
    statement: anchor.kind === 'new_hypothesis' ? statement : undefined,
    expected_if_true: needsHypFields ? expected : undefined,
    refuted_if: needsHypFields ? refuted : undefined,
    question,
    would_change_if: change,
    supporting_refs: refs('for'),
    contradicting_refs: refs('against'),
  })

  return (
    <form
      className="stack"
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault()
        if (!issues(anchor).some((i) => i === issue)) {
          invalid(true)
          return
        }
        const trimmedQ = question.trim()
        const trimmedChange = change.trim()
        const trimmedStmt = statement.trim()
        const trimmedExpected = expected.trim()
        const trimmedRefuted = refuted.trim()
        if (
          !trimmedQ ||
          !trimmedChange ||
          (needsHypFields && (!trimmedExpected || !trimmedRefuted)) ||
          (anchor.kind === 'new_hypothesis' && !trimmedStmt)
        ) {
          invalid(true)
          return
        }
        let target: Target
        switch (anchor.kind) {
          case 'claim':
            target = { kind: 'claim', index: anchor.index, issue: issue as Extract<Target, { kind: 'claim' }>['issue'] }
            break
          case 'cell':
            target = {
              kind: 'cell',
              cell_id: anchor.cell.cell_id,
              hypothesis_id: anchor.cell.hypothesis_id,
              issue: issue as Extract<Target, { kind: 'cell' }>['issue'],
            }
            break
          case 'hypothesis':
            target = {
              kind: 'hypothesis',
              hypothesis_id: anchor.hyp.hypothesis_id,
              issue: issue as Extract<Target, { kind: 'hypothesis' }>['issue'],
              expected_if_true: trimmedExpected,
              refuted_if: trimmedRefuted,
            }
            break
          case 'new_hypothesis':
            target = {
              kind: 'new_hypothesis',
              side,
              statement: trimmedStmt,
              issue: issue as Extract<Target, { kind: 'new_hypothesis' }>['issue'],
              expected_if_true: trimmedExpected,
              refuted_if: trimmedRefuted,
            }
            break
          case 'origin':
            target = { kind: 'origin', field: anchor.field, issue: issue as Extract<Target, { kind: 'origin' }>['issue'] }
            break
          case 'group':
            target = { kind: 'group', index: anchor.index, issue: issue as Extract<Target, { kind: 'group' }>['issue'] }
            break
          case 'verdict':
            target = { kind: 'verdict', issue: issue as Extract<Target, { kind: 'verdict' }>['issue'] }
            break
          case 'scope_gap':
            target = { kind: 'scope_gap', index: anchor.index, issue: issue as Extract<Target, { kind: 'scope_gap' }>['issue'] }
            break
          case 'line':
            target = { kind: 'line', ref: anchor.line.ref, issue: issue as Extract<Target, { kind: 'line' }>['issue'] }
            break
        }
        keep({
          target,
          case: report.case,
          run_id: report.run_id,
          stamp: report.stamp,
          question: trimmedQ,
          would_change_if: trimmedChange,
          supporting_refs: refs('for'),
          contradicting_refs: refs('against'),
        })
      }}
    >
      <div className="notice">
        <ShieldQuestion />
        {t(
          'Chỉ giữ trong tab này, không tự gửi. Rời Case, đổi phiên bản/epoch, đổi người dùng hoặc mất quyền sẽ xóa nháp (riêng đổi stamp giữ lại phần chữ để rà lại).',
          'Local to this tab, never sent. Leaving the case, changing epoch/user, or losing access clears notes (a stamp change keeps only typed text to review).',
        )}
      </div>
      <article>
        <b>
          {anchor.kind === 'new_hypothesis'
            ? t('Giả thuyết mới', 'New hypothesis')
            : anchorKey(anchor)}{' '}
          · {report.run_id}
        </b>
        {anchor.kind !== 'new_hypothesis' && (
          <div className="scrolltext">
            <SafeMarkdown text={anchorText(anchor)} plain />
          </div>
        )}
        {anchor.kind === 'claim' && <Caveats claim={anchor.claim} />}
      </article>
      <label>
        {t('Điểm cần phản biện', 'Issue')}
        <select required value={issue} onChange={(e) => choose(e.target.value)}>
          <option value="">{t('Chọn vấn đề', 'Choose an issue')}</option>
          {issues(anchor).map((i) => (
            <option value={i} key={i}>
              {names[i]}
            </option>
          ))}
        </select>
      </label>
      {anchor.kind === 'new_hypothesis' && (
        <>
          <label>
            {t('Phía giả thuyết', 'Hypothesis side')}
            <select
              name="side"
              required
              value={side}
              onChange={(e) => setSide(e.target.value as 'attack' | 'benign')}
            >
              <option value="attack">{t('Tấn công', 'Attack')}</option>
              <option value="benign">{t('Lành tính', 'Benign')}</option>
            </select>
          </label>
          <label>
            {t('Phát biểu giả thuyết mới', 'New hypothesis statement')}
            <textarea
              name="statement"
              required
              value={statement}
              onChange={(e) => setStatement(e.target.value)}
            />
          </label>
        </>
      )}
      <label>
        {t('Câu hỏi của analyst', 'Analyst question')}
        <textarea
          name="question"
          required
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
        />
      </label>
      {needsHypFields && (
        <>
          <label>
            {t('Dấu hiệu dự kiến nếu đúng', 'Expected if true')}
            <textarea
              name="expected"
              required
              value={expected}
              onChange={(e) => setExpected(e.target.value)}
            />
          </label>
          <label>
            {t('Dấu hiệu bác bỏ giả thuyết', 'Refuted if')}
            <textarea
              name="refuted"
              required
              value={refuted}
              onChange={(e) => setRefuted(e.target.value)}
            />
          </label>
        </>
      )}
      <label>
        {t('Điều gì sẽ thay đổi đánh giá?', 'What would change the assessment?')}
        <textarea
          name="change"
          required
          value={change}
          onChange={(e) => setChange(e.target.value)}
        />
      </label>
      <b>{t('Dòng trích liên quan', 'Related citations')}</b>
      {lines.length === 0 && <small>{t('Chưa có dòng đọc được', 'No readable lines')}</small>}
      {lines.map((l) => (
        <div className="bar" key={l.ref}>
          <button type="button" className="ref" onClick={() => inspect(l.ref)}>
            {l.ref}
          </button>
          <select
            aria-label={l.ref}
            value={roles[l.ref] ?? ''}
            onChange={(e) => assign({ ...roles, [l.ref]: e.target.value })}
          >
            <option value="">{t('Không chọn', 'Unselected')}</option>
            <option value="for">{t('Ủng hộ', 'Supporting')}</option>
            <option value="against">{t('Bác bỏ', 'Refutes')}</option>
          </select>
        </div>
      ))}
      {selected && (
        <pre className="log" tabIndex={0}>
          {visible(selected.text)}
        </pre>
      )}
      <div className="iris-request-box" data-testid="iris-request-preview">
        <b>{t('Yêu cầu thủ công cho DFIR-IRIS (chỉ chép, không tự gửi)', 'Manual DFIR-IRIS request (copy only, not sent)')}</b>
        {irisPreview.redoTags.length > 0 && (
          <div className="line">
            <small>{t('Tag IRIS', 'IRIS tag')}:</small>
            {irisPreview.redoTags.map((tag) => (
              <code key={tag} className="redo-tag-pill">
                {tag}
              </code>
            ))}
          </div>
        )}
        <div className="line">
          <small>{t('Lệnh task', 'Task command')}:</small>
          <code>{irisPreview.taskCommand}</code>
        </div>
        <CopyIrisButton preview={irisPreview} />
      </div>
      {incomplete && (
        <div role="alert" className="warn">
          {t('Hãy nhập nội dung vào các ô bắt buộc.', 'Please fill all required fields.')}
        </div>
      )}
      <div className="line">
        <button className="primary" type="submit">
          {t('Giữ trong tab', 'Keep in tab')}
        </button>
        {previous && (
          <button type="button" onClick={discard}>
            <Trash2 />
            {t('Xóa ý kiến', 'Delete note')}
          </button>
        )}
      </div>
    </form>
  )
}

export function Refs({
  item,
  anchor,
  controls,
}: {
  item: Cell | Claim
  anchor: Anchor
  controls: ReviewControls
}) {
  return (
    <>
      {sources(item).map((r) => (
        <RefButton key={r} name={r} onOpen={(ref) => controls.line(ref, anchor)} />
      ))}
    </>
  )
}
