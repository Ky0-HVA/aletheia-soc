import { useState } from 'react'
import { ChevronRight, MessageSquarePlus, ScanSearch } from 'lucide-react'
import type { Claim } from '@/lib/contracts'
import type { TruthAuditSummary } from './truth-audit'
import { SafeMarkdown, citationLabels, useText } from './common'
import { Caveats, Refs, type Anchor, type ReviewControls } from './review'

function Issue({ claim, index, controls }: { claim: Claim; index: number; controls: ReviewControls }) {
  const t = useText()
  const [expanded, toggle] = useState(false)
  const anchor: Anchor = { kind: 'claim', claim, index }
  const unsupported =
    claim.kind === 'cited' && Array.isArray(claim.not_on_line) && claim.not_on_line.length
      ? claim.not_on_line
      : undefined
  const labels = citationLabels(t)
  const label =
    claim.kind === 'uncited' || !claim.refs.length
      ? labels.uncited
      : unsupported
        ? labels.unsupported
        : claim.not_printed === 'UNKNOWN'
          ? labels.not_printed_unknown
          : claim.not_printed.length
            ? labels.not_printed
            : labels.unreadable_ref
  const subject = unsupported?.length
    ? unsupported.join(', ')
    : claim.kind === 'uncited' || !claim.refs.length
      ? claim.text
      : Array.isArray(claim.not_printed) && claim.not_printed.length
        ? claim.not_printed.join(', ')
        : undefined
  return (
    <article className="issue">
      <div className="issue-row">
        <button
          className="issue-toggle"
          aria-expanded={expanded}
          aria-controls={'issue-' + index}
          onClick={() => toggle(!expanded)}
        >
          <ChevronRight />
          <span className="issue-label">{label}</span>
          <span className="issue-subject">
            {subject && subject.length <= 65 ? (
              <SafeMarkdown text={subject} plain />
            ) : (
              t('Nhận định', 'Claim') + ' #' + (index + 1)
            )}
          </span>
        </button>
        <div className="line">
          <Refs item={claim} anchor={anchor} controls={controls} />
          {controls.note && (
            <button className="challenge" onClick={() => controls.note?.(anchor)}>
              <MessageSquarePlus />
              {t('Phản biện', 'Challenge')}
            </button>
          )}
        </div>
      </div>
      <div className="issue-detail" id={'issue-' + index} hidden={!expanded}>
        <b>
          {t('Nhận định AI', 'AI claim')} #{index + 1}
        </b>
        <SafeMarkdown plain text={claim.text} />
        {claim.kind === 'cited' && <Caveats claim={claim} />}
      </div>
    </article>
  )
}

export function Attention({
  audit,
  controls,
  claimsWhy,
}: {
  audit: TruthAuditSummary
  controls: ReviewControls
  claimsWhy?: string
}) {
  const t = useText()
  const [more, setMore] = useState(false)
  const { claimsState } = audit

  if (claimsState === 'unknown' || claimsState === 'error') {
    return (
      <section id="attention">
        <div className="bar">
          <h2>
            <ScanSearch />
            {t('Cần kiểm tra', 'Priority checks')}
            <span className="counter">UNKNOWN</span>
          </h2>
        </div>
        <article className="issue">
          <div className="line">
            <span className="issue-label">UNKNOWN</span>
            <small>
              {claimsWhy ? (
                <SafeMarkdown text={claimsWhy} plain />
              ) : (
                t(
                  'Chưa đọc được danh sách nhận định AI — cần rà soát trực tiếp báo cáo và bằng chứng.',
                  'AI claims list unreadable — verify the report and evidence lines directly.',
                )
              )}
            </small>
          </div>
        </article>
      </section>
    )
  }

  const items = [...audit.hallucinated, ...audit.uncited, ...audit.caveated]

  if (!items.length) return null
  return (
    <section id="attention">
      <div className="bar">
        <h2>
          <ScanSearch />
          {t('Cần kiểm tra', 'Priority checks')}
          <span className="counter">{items.length}</span>
        </h2>
      </div>
      {(more ? items : items.slice(0, 3)).map((item) => (
        <Issue key={item.index} {...item} controls={controls} />
      ))}
      {items.length > 3 && (
        <button className="more" onClick={() => setMore(!more)}>
          {more ? t('Thu gọn', 'Collapse') : t('Xem thêm', 'Show more') + ' (' + (items.length - 3) + ')'}
        </button>
      )}
    </section>
  )
}
