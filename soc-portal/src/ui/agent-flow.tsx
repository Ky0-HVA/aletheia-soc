'use client'
import { ArrowRight, Check, Clock3, EyeOff, Minus } from 'lucide-react'
import type { AgentTaskStep, AgentTimelineSummary } from './agent-live'
import { checkLabels, useText, visible } from './common'

export function AgentFlow({
  summary,
  selected,
  select,
}: {
  summary: AgentTimelineSummary
  selected: string
  select: (id: string) => void
}) {
  const t = useText()
  const stages = ['TORA', 'Kira', 'VERA'] as const
  const label = checkLabels(t)
  const states = {
    matched: { label: label.rows, Icon: Check },
    empty: { label: label.searched_empty, Icon: Minus },
    blind: { label: label.blind, Icon: EyeOff },
    queued: { label: label.not_run, Icon: Clock3 },
  }
  const keys = Object.keys(states) as AgentTaskStep['status'][]
  return (
    <div className="agent-flow" aria-label={t('Phép kiểm theo vai trò', 'Checks by role')} role="group">
      <div className="flow-stages">
        {stages.map((agent, index) => {
          const stats = summary.stats.byAgent[agent]
          const tasks = summary.tasks.filter((task) => task.agent === agent)
          return (
            <div key={agent} className="flow-stage" role="group" aria-label={agent}>
              {index > 0 && <ArrowRight className="flow-arrow" aria-hidden="true" />}
              <div className="flow-heading">
                <svg viewBox="0 0 40 40" aria-hidden="true">
                  <circle cx="20" cy="20" r="16" />
                  {stats.total > 0 && (
                    <circle
                      cx="20"
                      cy="20"
                      r="16"
                      pathLength="100"
                      strokeDasharray={`${(stats.ran / stats.total) * 100} 100`}
                      transform="rotate(-90 20 20)"
                    />
                  )}
                </svg>
                <div>
                  <strong>{agent}</strong>
                  <small>
                    {stats.total
                      ? `${stats.ran}/${stats.total} ${t('đã chạy', 'ran')}`
                      : t('Không có bước', 'No steps')}
                  </small>
                </div>
              </div>
              <div className="flow-steps">
                {tasks.map((task) => {
                  const { label, Icon } = states[task.status]
                  const description = `${visible(task.title)} · ${visible(task.target)} · ${label}`
                  return (
                    <button
                      key={task.id}
                      type="button"
                      className={task.status}
                      aria-pressed={task.id === selected}
                      aria-controls="selected-check"
                      aria-label={description}
                      title={description}
                      onClick={() => select(task.id)}
                    >
                      <Icon />
                    </button>
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>
      <div className="flow-key">
        {keys.map((key) => {
          const { label, Icon } = states[key]
          return (
            <span key={key} className={key}>
              <Icon />
              {label} <b>{summary.stats[key]}</b>
            </span>
          )
        })}
      </div>
    </div>
  )
}
