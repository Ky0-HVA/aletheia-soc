'use client'
import { useLocale } from 'next-intl'
import Markdown from 'react-markdown'
import gfm from 'remark-gfm'
import sanitize from 'rehype-sanitize'
import { Children, Fragment, type ReactNode } from 'react'
import { AlertCircle, ArrowUpRight, X, ChevronRight, FileText } from 'lucide-react'
import * as Dialog from '@radix-ui/react-dialog'
import { Failure } from '@/lib/read'

export function useText() {
  const en = useLocale() === 'en'
  return (vi: string, english: string) => (en ? english : vi)
}
export function useCount() {
  const locale = useLocale() === 'en' ? 'en-US' : 'vi-VN'
  return (value: number) => value.toLocaleString(locale)
}
// Shared by the matrix, the recorded checks and their replay. Missing telemetry is not a negative result.
export const checkLabels = (t: ReturnType<typeof useText>) => ({
  rows: t('Có log', 'Log found'),
  searched_empty: t('Không có kết quả khớp', 'No matches'),
  blind: 'BLIND',
  not_run: t('Chưa chạy', 'Not run'),
})

export const citationLabels = (t: ReturnType<typeof useText>) => ({
  uncited: t('Chưa có dòng trích', 'No cited line'),
  unsupported: t('Ngoài bản ghi đã đọc', 'Not in read records'),
  not_printed: t('Chưa in trên dòng trích', 'Not printed on line'),
  not_printed_unknown: t('Chưa rõ phần chưa in', 'Unprinted values UNKNOWN'),
  empty_on_line: t('Dòng trích chưa xác nhận giá trị nào', 'No values confirmed on line'),
  unreadable_ref: t('Chưa đọc được dòng trích', 'Cited line unreadable'),
  matched: t('Khớp dòng trích', 'Matches citation'),
  caveat: t('Cần kiểm tra nguồn', 'Check citation'),
})

export const utc = (at: string) => (at === 'UNKNOWN' ? at : at.replace('T', ' ').replace(/Z$/, ' UTC'))
export const visible = (text: string) =>
  text.replace(
    /[\u0000\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g,
    (ch) => '[U+' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0') + ']',
  )
export function Verdict({ value }: { value: string }) {
  const t = useText()
  return (
    <>
      {value === 'REVIEW'
        ? t('Chưa kết luận được', 'Inconclusive')
        : value === 'none'
          ? t('Chưa có kết luận', 'No verdict')
          : value}
    </>
  )
}
export function stateLabel(value: string, t: ReturnType<typeof useText>) {
  const labels: Record<string, string> = {
    open: t('Đang mở', 'Open'),
    closed: t('Đã đóng', 'Closed'),
    superseded: t('Đã gộp', 'Superseded'),
    reopened: t('Đã mở lại', 'Reopened'),
    deleted: t('Đã xóa', 'Deleted'),
    folded: t('Đã gộp', 'Folded'),
    duplicate: t('Bản trùng', 'Duplicate'),
    creating: t('Đang tạo', 'Creating'),
    filed: t('Đã ghi vào IRIS', 'Filed in IRIS'),
    received: t('Đã nhận', 'Received'),
    triaged_fp: t('Triage FP', 'Triaged as FP'),
    not_triaged: t('Chưa Triage', 'Not triaged'),
    failed: t('Triage lỗi', 'Triage failed'),
    unmapped: t('Chưa ánh xạ', 'Unmapped'),
    unreadable: t('Không đọc được', 'Unreadable'),
    dropped_no_tenant: t('Đã bỏ qua · Thiếu Tenant', 'Skipped · Missing tenant'),
    dropped_non_alert: t('Đã bỏ qua · Không phải Alert', 'Skipped · Not an alert'),
    dropped_self_monitor: t('Đã bỏ qua · Giám sát nội bộ', 'Skipped · Self-monitoring'),
    dropped_stale: t('Đã bỏ qua · Quá hạn', 'Skipped · Stale'),
  }
  return labels[value] ?? value
}
export function State({ value }: { value: string }) {
  const t = useText()
  return (
    <span className="chip" title={value}>
      <span className="dot" />
      {stateLabel(value, t)}
    </span>
  )
}
export function Wait() {
  const t = useText()
  return (
    <div className="loading" role="status">
      {t('Đang tải', 'Loading')}
    </div>
  )
}
export function Problem({ error, retry }: { error: unknown; retry?: () => void }) {
  const t = useText()
  const { status, info } = error instanceof Failure ? error : new Failure(0)
  const labels: Record<number, string> = {
    401: t('Bạn chưa đăng nhập', 'You are not signed in'),
    403: t('Không có quyền xem', 'Access denied'),
    404: t('Case không tồn tại hoặc bạn không có quyền xem', 'Case unavailable or access denied'),
    422: t('Tham số không hợp lệ', 'Invalid parameter'),
    429: t('Quá nhiều yêu cầu', 'Too many requests'),
    502: t('Không gọi được máy chủ dữ liệu của Portal', 'Portal backend unavailable'),
    409: t('Phạm vi đã thay đổi. Hãy tải lại Case.', 'Scope changed. Reload this case.'),
  }
  const details =
    info?.code === 'source_unreadable'
      ? info.source +
        ' · ' +
        (info.why === 'no_answer'
          ? t('Không trả lời', 'No response')
          : t('Trả lời sai dạng', 'Invalid response'))
      : info?.code === 'too_many_requests'
        ? info.retry_after_s + ' s'
        : info?.code === 'invalid'
          ? info.problems.map((p) => p.field + ' · ' + p.reason).join(', ')
          : ''
  return (
    <div role="alert" className="problem">
      <AlertCircle />
      {status || ''} {labels[status] ?? t('Không đọc được dữ liệu', 'Unable to read data')} {details}
      {retry && <button onClick={() => retry()}>{t('Thử lại', 'Retry')}</button>}
    </div>
  )
}
export function Drawer({
  title,
  close,
  children,
}: {
  title: string
  close: () => void
  children: ReactNode
}) {
  const t = useText()
  return (
    <Dialog.Root
      open
      onOpenChange={(v) => {
        if (!v) close()
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="shade" />
        <Dialog.Content aria-describedby={undefined} className="drawer">
          <div className="bar">
            <Dialog.Title>{title}</Dialog.Title>
            <Dialog.Close aria-label={t('Đóng', 'Close')}>
              <X />
            </Dialog.Close>
          </div>
          <div className="stack">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
export function RefButton({ name, onOpen }: { name: string; onOpen: (name: string) => void }) {
  return (
    <button className="ref" onClick={() => onOpen(name)}>
      <FileText />
      {name}
      <ArrowUpRight />
    </button>
  )
}
export function SafeMarkdown({
  text,
  onOpen,
  plain = false,
}: {
  text: string
  onOpen?: (ref: string) => void
  plain?: boolean
}) {
  const value = visible(text)
  if (plain)
    return (
      <span className="plain" dir="ltr">
        {value}
      </span>
    )
  function words(children: ReactNode) {
    return Children.map(children, (node) =>
      typeof node !== 'string' || !onOpen
        ? node
        : node
            .split(/(\[L[1-9]\d*\])/g)
            .map((s, i) =>
              i % 2 ? (
                <RefButton key={i} name={s.slice(1, -1)} onOpen={onOpen} />
              ) : (
                <Fragment key={i}>{s}</Fragment>
              ),
            ),
    )
  }
  return (
    <div className="md" dir="ltr">
      <Markdown
        skipHtml
        remarkPlugins={[gfm]}
        rehypePlugins={[sanitize]}
        components={{
          img: ({ alt }) => <span>{alt}</span>,
          a: ({ children }) => <>{children}</>,
          p: ({ children }) => <p>{words(children)}</p>,
          li: ({ children }) => <li>{words(children)}</li>,
          strong: ({ children }) => <strong>{words(children)}</strong>,
          em: ({ children }) => <em>{words(children)}</em>,
          td: ({ children }) => <td>{words(children)}</td>,
          th: ({ children }) => <th>{words(children)}</th>,
          h1: ({ children }) => <h3>{words(children)}</h3>,
          h2: ({ children }) => <h3>{words(children)}</h3>,
        }}
      >
        {value}
      </Markdown>
    </div>
  )
}
export function Fold({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <details>
      <summary>
        <ChevronRight />
        {title}
      </summary>
      {children}
    </details>
  )
}
