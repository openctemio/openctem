'use client'

/**
 * Where a campaign is in its life, as one row of steps (research 568, one
 * stage bar for every kind). `StageBar` draws any list of steps; the Test
 * campaign stepper uses it with its own step names, `CampaignStageBar` with
 * the kind's stage names. On hold and cancelled sit on the step they
 * interrupt, with an icon and their name for screen readers.
 */

import { Check, Pause, X } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import type { CampaignKind, CampaignStage } from '../api/campaigns-api'
import { useStageLabel } from '../lib/labels'

export interface StageStep {
  key: string
  label: string
}

export function StageBar({
  steps,
  current,
  interrupt,
  label,
  className,
}: {
  steps: readonly StageStep[]
  /** Key of the step the campaign is on. */
  current: string
  /** The campaign is paused or cancelled on the current step. */
  interrupt?: { kind: 'on_hold' | 'canceled'; label: string }
  /** Accessible name of the list. */
  label: string
  className?: string
}) {
  const at = steps.findIndex((s) => s.key === current)
  const canceled = interrupt?.kind === 'canceled'
  return (
    <ol
      data-slot="stage-bar"
      className={cn('flex flex-wrap items-center gap-1 text-xs', className)}
      aria-label={label}
    >
      {steps.map((step, i) => {
        const done = i < at && !canceled
        const here = i === at
        const Icon = here && interrupt ? (canceled ? X : Pause) : done ? Check : null
        return (
          <li key={step.key} className="flex items-center gap-1">
            <span
              aria-current={here ? 'step' : undefined}
              title={here && interrupt ? interrupt.label : undefined}
              className={cn(
                'inline-flex items-center gap-1 rounded-full border px-2 py-0.5',
                done && 'border-primary/40 text-primary',
                here && !canceled && 'border-primary bg-primary/10 font-medium text-primary',
                here && canceled && 'border-destructive/50 text-destructive',
                !done && !here && 'text-muted-foreground'
              )}
            >
              {Icon && <Icon className="h-3 w-3" aria-hidden="true" />}
              {step.label}
              {here && interrupt && interrupt.label !== step.label && (
                <span className="sr-only">, {interrupt.label}</span>
              )}
            </span>
            {i < steps.length - 1 && <span className="h-px w-3 bg-border" aria-hidden="true" />}
          </li>
        )
      })}
    </ol>
  )
}

/** The steps of each kind, in order. */
export const KIND_STEPS: Record<CampaignKind, readonly CampaignStage[]> = {
  test: ['plan', 'work', 'report', 'follow_up', 'closed'],
  fix: ['plan', 'work', 'verify', 'closed'],
}

/**
 * A campaign's stage bar from its kind and stage. A list row does not say
 * which step a pause or a cancel interrupted: on hold sits on the work step,
 * cancelled on the last step, in place of Closed.
 */
export function CampaignStageBar({
  kind,
  stage,
  className,
}: {
  kind: CampaignKind
  stage: CampaignStage
  className?: string
}) {
  const { t } = useTranslation()
  const stageLabel = useStageLabel()
  const keys = KIND_STEPS[kind]
  const steps = keys.map((key) =>
    stage === 'canceled' && key === 'closed'
      ? { key, label: stageLabel(kind, 'canceled') }
      : { key, label: stageLabel(kind, key) }
  )
  const current =
    stage === 'on_hold'
      ? 'work'
      : stage === 'canceled'
        ? 'closed'
        : keys.includes(stage)
          ? stage
          : 'plan'
  const interrupt =
    stage === 'on_hold' || stage === 'canceled'
      ? { kind: stage, label: stageLabel(kind, stage) }
      : undefined
  return (
    <StageBar
      steps={steps}
      current={current}
      interrupt={interrupt}
      label={t('campaigns.stage.label', 'Campaign stage')}
      className={className}
    />
  )
}
