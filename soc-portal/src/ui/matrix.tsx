'use client'
import { useState, useRef, type ReactNode } from 'react'
import {
  ShieldAlert,
  ShieldQuestion,
  ArrowUpRight,
  PlusCircle,
  MinusCircle,
  EyeOff,
  Clock3,
  ChevronLeft,
  ChevronRight,
  Search,
  Scale,
  AlertTriangle,
  Workflow,
  Table2,
  LockKeyhole,
} from 'lucide-react'
import { sources, type Cell, type Matrix, type Hyp } from '@/lib/contracts'
import { checkLabels, Fold, SafeMarkdown, citationLabels, useText, utc, visible } from './common'
import { Challenge, Refs, type ReviewControls, type LineState } from './review'

function CellCard({ cell: c, controls }: { cell: Cell; controls: ReviewControls }) {
  const t = useText()
  const anchor = { kind: 'cell', cell: c } as const
  const unread = c.reading === 'blind' || c.reading === 'not_run'
  return (
    <div
      id={'cell-' + c.cell_id}
      tabIndex={-1}
      className={'cell ' + c.bearing + (c.decides ? ' deciding' : '') + (unread ? ' striped' : '')}
    >
      <div className="line">
        <code>{c.cell_id}</code>
        {c.decides && (
          <b className="decision">
            <Scale />
            {t('Quyết định', 'Deciding')}
          </b>
        )}
        {c.bearing === 'supports' ? (
          <b className="positive">
            <PlusCircle />
            {t('Ủng hộ', 'Supports')}
          </b>
        ) : c.bearing === 'refutes' ? (
          <b className="negative">
            <MinusCircle />
            {t('Bác bỏ', 'Refutes')}
          </b>
        ) : (
          c.reading === 'rows' && t('Trung lập', 'Neutral')
        )}
      </div>
      {c.reading === 'rows' && (
        <>
          <div className="line">
            {sources(c).length ? (
              <Refs item={c} anchor={anchor} controls={controls} />
            ) : (
              <span className="warn">
                <EyeOff />
                {citationLabels(t).uncited}
              </span>
            )}
          </div>
          {c.history_only && <small>{t('Chỉ dựa vào lịch sử', 'History only')}</small>}
          {c.beyond_alert !== true && (
            <small>
              {c.beyond_alert === false
                ? t('Chính sự kiện của Alert', 'Alert event only')
                : t('Chưa rõ có phải sự kiện của Alert', 'Independence unknown')}
            </small>
          )}
          {!c.decides && <small>{t('Không tính điểm', 'Unscored')}</small>}
        </>
      )}
      {unread && (
        <>
          <strong>
            {c.reading === 'blind' ? (
              <>
                <EyeOff />
                BLIND · {t('Không đọc được nguồn', 'Source unreadable')}
              </>
            ) : (
              <>
                <Clock3 />
                {checkLabels(t).not_run}
              </>
            )}
          </strong>
          <SafeMarkdown text={c.why} plain />
          <small>
            {t('Cần', 'Needs')} ·{' '}
            {visible(Array.isArray(c.needs) ? c.needs.join(t(' hoặc ', ' or ')) : c.needs)}
          </small>
        </>
      )}
      {c.reading === 'searched_empty' && (
        <>
          <b>
            <Search />
            {checkLabels(t).searched_empty}
          </b>
          {c.coverage === 'UNKNOWN' ? (
            <small>{t('Chưa rõ phạm vi tìm', 'Search scope unknown')}</small>
          ) : 'records_of_kind' in c.coverage ? (
            <div>{visible(c.coverage.source)} · {t('Có trong nguồn', 'Source records')} {c.coverage.records_of_kind}
              <small>{t('Đúng đối tượng', 'Entity records')} {c.coverage.entity_records} · {visible(c.coverage.window)}</small>
            </div>
          ) : (
            <div>
              {visible(c.coverage.source)} · {t('Đã đọc', 'Scanned')} {c.coverage.rows_read}{' '}
              {t('dòng', 'rows')}
              <small>
                {utc(c.coverage.start)} – {utc(c.coverage.end)}
              </small>
            </div>
          )}
        </>
      )}
      <small>
        {visible(c.stage)} · {t('Trọng số', 'Weight')} {visible(c.weight_tier)}
      </small>
      {c.holds_dismissal && <small className="warn">{t('Chặn kết luận FP', 'Blocks FP')}</small>}
      <details>
        <summary>
          {c.examined_rows !== 'UNKNOWN' && (
            <>{t('Đã xét', 'Examined')} {c.examined_rows} · </>
          )}
          {c.rows ?? 'UNKNOWN'} {t('dòng khớp · Cách chấm', 'matching rows · Scoring')}
        </summary>
        <small>{visible(c.count_reason ?? 'UNKNOWN')}</small>
      </details>
      <Challenge anchor={anchor} controls={controls} />
    </div>
  )
}
function Hypothesis({ h, controls }: { h: Hyp; controls: ReviewControls }) {
  const t = useText()
  const standing: Record<string, string> = {
    won: t('Dẫn đầu theo quy tắc chấm', 'Rule winner'),
    led: t('Đang dẫn đầu', 'Leading'),
    survived: t('Chưa bị bác bỏ', 'Survived'),
    eliminated: t('Bị loại theo quy tắc chấm', 'Eliminated by rule'),
    'set-aside': t('Tạm gác', 'Set aside'),
    blank: t('Chưa có dữ kiện', 'Blank'),
  }
  return (
    <div className="hyp">
      <b className={h.side === 'attack' ? 'negative' : 'positive'}>
        {h.side === 'attack' ? <ShieldAlert /> : <ShieldQuestion />}
        {h.hypothesis_id} · {h.side === 'attack' ? t('Tấn công', 'Attack') : t('Lành tính', 'Benign')}
      </b>
      <small className="hyp-standing">{standing[h.standing] ?? h.standing}</small>
      {h.statement.length > 120 ? (
        <Fold title={t('Xem giả thuyết', 'Read hypothesis')}>
          <SafeMarkdown text={h.statement} plain />
        </Fold>
      ) : (
        <SafeMarkdown text={h.statement} plain />
      )}
      <details className="hyp-criteria" data-testid={'hyp-criteria-' + h.hypothesis_id}>
        <summary>
          <ChevronRight />
          {t('Dự đoán & điều bác bỏ', 'Predicts & refuted if')}
        </summary>
        <dl className="detail-kv">
          <div data-field="predicts">
            <dt>{t('Dự đoán nếu đúng', 'Predicts')}</dt>
            <dd>
              <SafeMarkdown text={h.predicts} plain />
            </dd>
          </div>
          <div data-field="refuted_if">
            <dt>{t('Bác bỏ nếu', 'Refuted if')}</dt>
            <dd>
              <SafeMarkdown text={h.refuted_if} plain />
            </dd>
          </div>
        </dl>
      </details>
      <Challenge anchor={{ kind: 'hypothesis', hyp: h }} controls={controls} />
    </div>
  )
}
function DecisionMap({
  hypotheses,
  cells,
  controls,
  states,
  question,
}: {
  hypotheses: Hyp[]
  cells: Cell[]
  controls: ReviewControls
  states: Map<string, LineState>
  question: (cell: Cell) => ReactNode
}) {
  const t = useText()
  const [selected, select] = useState<string>()
  return (
    <div
      className="decision-map"
      aria-label={t('Sơ đồ giả thuyết và bằng chứng', 'Hypotheses and evidence')}
      role="group"
    >
      {hypotheses.map((h) => {
        const checks = cells.filter((c) => c.hypothesis_id === h.hypothesis_id)
        return (
          <div key={h.hypothesis_id} className="hyp-tree">
            <div className="hyp-branch">
              <Hypothesis h={h} controls={controls} />
              <div className={'check-branches' + (!checks.length ? ' empty' : '')}>
                {!checks.length && <small>{t('Không có ô theo bộ lọc', 'No cells in this filter')}</small>}
                {checks.map((cell) => {
                  const refs = sources(cell)
                  const unread = refs.some((ref) => !states.get(ref)?.data)
                  const blocked = refs.some((ref) => states.get(ref)?.error)
                  return (
                    <div className="check-branch" key={cell.cell_id}>
                      <div className="check-row">
                        <button
                          className={'check-node ' + cell.bearing}
                          aria-expanded={selected === cell.cell_id}
                          onClick={() => select(selected === cell.cell_id ? undefined : cell.cell_id)}
                        >
                          <b>{cell.cell_id}</b>
                          <small>
                            {cell.answered_by.kind === 'tora_task'
                              ? 'TORA'
                              : cell.answered_by.kind === 'vera_test'
                                ? 'VERA'
                                : 'Kira'}
                          </small>
                          {cell.decides && <Scale aria-label={t('Ô quyết định', 'Deciding cell')} />}
                          {cell.bearing === 'supports' ? (
                            <span className="positive">
                              <PlusCircle />
                              {t('Ủng hộ', 'Supports')}
                            </span>
                          ) : cell.bearing === 'refutes' ? (
                            <span className="negative">
                              <MinusCircle />
                              {t('Bác bỏ', 'Refutes')}
                            </span>
                          ) : cell.reading === 'rows' ? (
                            <span>{t('Trung lập', 'Neutral')}</span>
                          ) : null}
                          <ChevronRight />
                        </button>
                        <div className={'check-source' + (!refs.length || unread ? ' unverified' : '')}>
                          {refs.length > 0 ? (
                            <>
                              <Refs item={cell} anchor={{ kind: 'cell', cell }} controls={controls} />
                              {blocked ? (
                                <span className="warn">
                                  <LockKeyhole />
                                  {t('Không đọc được', 'Unreadable')}
                                </span>
                              ) : unread ? (
                                <small>…</small>
                              ) : null}
                            </>
                          ) : cell.reading === 'blind' ? (
                            <span className="warn">
                              <EyeOff />
                              BLIND
                            </span>
                          ) : cell.reading === 'not_run' ? (
                            <span>
                              <Clock3 />
                              {checkLabels(t).not_run}
                            </span>
                          ) : cell.reading === 'searched_empty' ? (
                            <span>
                              <Search />
                              {checkLabels(t).searched_empty}
                            </span>
                          ) : (
                            <span className="warn">
                              <EyeOff />
                              {citationLabels(t).uncited}
                            </span>
                          )}
                        </div>
                      </div>
                      {selected === cell.cell_id && (
                        <div className="check-detail">
                          {question(cell)}
                          <CellCard cell={cell} controls={controls} />
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          </div>
        )
      })}
    </div>
  )
}

export function MatrixPanel({
  matrix: m,
  controls,
  all,
  setAll,
  table,
  setTable,
  states,
}: {
  table: boolean
  setTable: (show: boolean) => void
  states: Map<string, LineState>
  matrix: Matrix
  controls: ReviewControls
  all: boolean
  setAll: (v: boolean) => void
}) {
  const t = useText()
  const [vertical, flip] = useState(false)
  const grid = useRef<HTMLDivElement>(null)
  function scrollByColumn(direction: number) {
    const width = grid.current?.querySelector('.head .question')?.parentElement?.getBoundingClientRect().width
    if (width) grid.current?.scrollBy({ left: direction * width })
  }
  const counts = {
    rows: m.cells.filter((c) => c.reading === 'rows').length,
    empty: m.cells.filter((c) => c.reading === 'searched_empty').length,
    blind: m.cells.filter((c) => c.reading === 'blind').length,
    notRun: m.cells.filter((c) => c.reading === 'not_run').length,
  }
  const totalCells = Math.max(1, m.cells.length)
  const cells = m.cells.filter((c) => all || c.decides)
  const columns = Array.from(new Map(cells.map((c) => [c.column_key, c])).values())
  const by = (h: Hyp, c: Cell) =>
    cells.filter((x) => x.hypothesis_id === h.hypothesis_id && x.column_key === c.column_key)
  const questions = (c: Cell) => {
    const a = c.answered_by
    return (
      <div className="question">
        <small>
          {a.kind === 'check'
            ? visible(a.check) + ' · ' + visible(a.entity)
            : a.kind === 'tora_task'
              ? 'TORA #' + a.task_id
              : 'VERA'}
        </small>
        {c.question.length > 100 ? (
          <Fold title={t('Câu hỏi', 'Question')}>
            <SafeMarkdown text={c.question} plain />
          </Fold>
        ) : (
          <SafeMarkdown text={c.question} plain />
        )}
      </div>
    )
  }
  const group = (h: Hyp, c: Cell) => (
    <div className="stack">
      {by(h, c).map((x) => (
        <CellCard key={x.cell_id} cell={x} controls={controls} />
      ))}
    </div>
  )
  return (
    <div className="matrix-body">
      <div className="matrix-progress-strip">
        <div className="mp-counts">
          <small>
            {m.cells.length} {t('ô', 'cells')}
          </small>
          <span className="mp-pill rows">
            <b>{counts.rows}</b> {checkLabels(t).rows}
          </span>
          <span className="mp-pill empty">
            <b>{counts.empty}</b> {checkLabels(t).searched_empty}
          </span>
          <span className="mp-pill blind">
            <b>{counts.blind}</b> BLIND
          </span>
          <span className="mp-pill notrun">
            <b>{counts.notRun}</b> {checkLabels(t).not_run}
          </span>
        </div>
        <div className="mp-bar" aria-hidden="true">
          <span style={{ width: (counts.rows * 100) / totalCells + '%' }} className="seg-rows" />
          <span style={{ width: (counts.empty * 100) / totalCells + '%' }} className="seg-empty" />
          <span style={{ width: (counts.blind * 100) / totalCells + '%' }} className="seg-blind" />
          <span style={{ width: (counts.notRun * 100) / totalCells + '%' }} className="seg-notrun" />
        </div>
      </div>
      <div className="bar">
        <div className="line mode-switch">
          <button aria-pressed={!table} onClick={() => setTable(false)}>
            <Workflow />
            {t('Sơ đồ', 'Map')}
          </button>
          <button aria-pressed={table} onClick={() => setTable(true)}>
            <Table2 />
            {t('Bảng', 'Table')}
          </button>
        </div>
        <div className="line">
          {controls.note && (
            <button
              type="button"
              className="quiet"
              onClick={() => controls.note?.({ kind: 'new_hypothesis' })}
            >
              <PlusCircle />
              {t('Giả thuyết mới', 'New hypothesis')}
            </button>
          )}
          <label className="line">
            <input type="checkbox" checked={!all} onChange={() => setAll(!all)} />
            {t('Chỉ ô quyết định', 'Deciding cells only')}
          </label>
          {table && !vertical && columns.length > 1 && (
            <div className="desktop line">
              <button aria-label={t('Phép kiểm trước', 'Previous check')} onClick={() => scrollByColumn(-1)}>
                <ChevronLeft />
              </button>
              <button aria-label={t('Phép kiểm tiếp', 'Next check')} onClick={() => scrollByColumn(1)}>
                <ChevronRight />
              </button>
            </div>
          )}
          {table && (
            <button className="desktop" onClick={() => flip(!vertical)}>
              {vertical ? t('Xem ma trận', 'Matrix view') : t('Xếp dọc', 'Stacked view')}
            </button>
          )}
        </div>
      </div>
      <div id="gaps" className="gaps" title={'getMatrix · ' + utc(m.at)}>
        {m.scope_gaps === 'UNKNOWN' ? (
          <div>{t('Giai đoạn thiếu log', 'Blind spots unknown')} · UNKNOWN</div>
        ) : m.scope_gaps.length ? (
          <Fold
            title={
              <>
                <AlertTriangle />
                {m.scope_gaps.length} {t('giai đoạn thiếu log', 'scope gaps')} ·{' '}
                {m.scope_gaps.filter((g) => g.holds_dismissal === true).length}{' '}
                {t('chặn kết luận FP', 'block FP')}
                {m.scope_gaps.some((g) => g.holds_dismissal === 'UNKNOWN') && ' (+ UNKNOWN)'}
              </>
            }
          >
            {m.scope_gaps.map((g, i) => (
              <article key={i}>
                <b>
                  {visible(g.entity)} · {g.stage}
                </b>{' '}
                —{' '}
                {g.holds_dismissal === true
                  ? t('Chặn kết luận FP', 'Blocks FP')
                  : g.holds_dismissal === false
                    ? t('Vẫn thiếu log', 'Still blind')
                    : 'UNKNOWN'}
                <small>{g.checks.map((c) => visible(c.check) + ' · ' + visible(c.status)).join(' / ')}</small>
                {g.note !== 'UNKNOWN' && <SafeMarkdown text={g.note} plain />}
                <Challenge anchor={{ kind: 'scope_gap', index: i, gap: g }} controls={controls} />
              </article>
            ))}
          </Fold>
        ) : (
          t('Ma trận chưa ghi nhận giai đoạn nào thiếu log.', 'No scope gaps recorded in the matrix.')
        )}
      </div>
      {!table ? (
        <DecisionMap
          hypotheses={m.hypotheses}
          cells={cells}
          controls={controls}
          states={states}
          question={questions}
        />
      ) : (
        <div ref={grid} className={'matrix ' + (vertical ? 'vertical' : '')} tabIndex={0}>
          <div className="gridrow head">
            <b>
              {t('Giả thuyết', 'Hypothesis')} / {t('Phép kiểm', 'Check')} <ArrowUpRight />
            </b>
            {columns.map((c) => (
              <div key={c.column_key}>{questions(c)}</div>
            ))}
          </div>
          {m.hypotheses.map((h) => (
            <div className="gridrow" key={h.hypothesis_id}>
              <Hypothesis h={h} controls={controls} />
              {columns.map((c) => (
                <div className={!by(h, c).length ? 'blank' : ''} key={c.column_key}>
                  {questions(c)}
                  {group(h, c)}
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
      <div className="footer">
        <button onClick={() => setAll(!all)}>
          {all
            ? t('Chỉ ô quyết định', 'Deciding cells only')
            : t('Xem tất cả các ô', 'Show all cells') + ' (' + m.cells.length + ')'}
          <ChevronRight />
        </button>
      </div>
    </div>
  )
}
