'use client'
import type {
  CaseObservedTargets,
  CaseOpsDraftState,
  CaseSafetySummary,
} from '../lib/case-metrics'

export type CaseOperationsWorkbenchProps = {
  detailed: boolean
  caseId: number
  tenantId: string
  irisEpoch: string
  runId: string
  reportStamp: string
  reportState: CaseSafetySummary['reportState']
  platformVerdict: string
  safety: CaseSafetySummary
  observedTargets: CaseObservedTargets
  draft: CaseOpsDraftState
  onDraftChange: (updater: (prev: CaseOpsDraftState) => CaseOpsDraftState) => void
  onResetDraft: () => void
}

export function CaseOperationsWorkbench(_props: CaseOperationsWorkbenchProps) {
  return null
}
