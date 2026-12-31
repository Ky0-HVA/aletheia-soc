import type { components, operations } from '../generated/api'
export type Model = components['schemas']
export type Read = keyof operations
export type Answer<K extends Read> = operations[K]['responses'][200]['content']['application/json']
export type Matrix = Extract<Answer<'getMatrix'>, { state: 'stored' }>
export type Cell = Matrix['cells'][number]
export type Hyp = Matrix['hypotheses'][number]
export type Report = Exclude<Answer<'getReport'>, { state: 'not_written' }>
export type Claim = Extract<Report['claims'], { state: 'read' }>['items'][number]
export type Scope = Model['CaseRef']
export type Line = Answer<'getCitedLine'>
export function sameCase(a: Scope, b: Scope) {
  return a.case_id === b.case_id && a.tenant_id === b.tenant_id && a.iris_epoch === b.iris_epoch
}
export function sameRun(a: Matrix | Report, b: Matrix | Report) {
  return sameCase(a.case, b.case) && a.run_id === b.run_id && a.stamp === b.stamp
}
export function belongs(line: Line, scope: Matrix | Report, ref: string) {
  return sameCase(line.case, scope.case) && line.run_id === scope.run_id && line.ref === ref
}
export function sources(item: Cell | Claim) {
  return 'refs' in item ? item.refs : []
}
export function coverage(cells: Cell[], available: Set<string>) {
  const decisions = cells.filter((c) => c.decides)
  const missing = decisions.filter((c) => !sources(c).length)
  const blocked = decisions.filter((c) => sources(c).length && !sources(c).every((ref) => available.has(ref)))
  return {
    total: decisions.length,
    verified: decisions.length - missing.length - blocked.length,
    missing,
    blocked,
  }
}
export function pending(matrix: Matrix) {
  const active = new Set(
    matrix.hypotheses.filter((h) => h.standing !== 'eliminated').map((h) => h.hypothesis_id),
  )
  return new Set(
    matrix.cells
      .filter((c) => active.has(c.hypothesis_id) && ['blind', 'not_run'].includes(c.reading))
      .map((c) => c.column_key),
  ).size
}
export function matrixExcerpt(text: string) {
  const heading = /^#{1,6}\s+Verdict rule — hypotheses × evidence\s*$/m.exec(text)
  if (!heading) return ''
  return (
    text
      .slice(heading.index + heading[0].length)
      .split(/^#{1,6}\s/m)[0]
      ?.trim() ?? ''
  )
}

export function isOpenCaseState(state: string) {
  return state === 'open' || state === 'reopened'
}
