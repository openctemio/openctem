'use client'

/**
 * The decision path under one "Is it in scope?" answer: the steps a scan goes
 * through, in order, and which one stopped it (laid out by `checkPath`).
 */

import { CheckCircle2, Circle, XCircle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'
import { cn } from '@/lib/utils'
import { checkPath, type CheckPathInput, type CheckStepState } from '../lib/scope-check-path'

const STATE_ICON: Record<CheckStepState, typeof Circle> = {
  pass: CheckCircle2,
  stop: XCircle,
  skip: Circle,
}

export function ScopeCheckPath({
  result,
  undecidedLabel,
  className,
}: {
  result: CheckPathInput
  undecidedLabel: string
  className?: string
}) {
  const { t } = useTranslation()
  const { steps } = checkPath(result, t, undecidedLabel)
  const stateLabel: Record<CheckStepState, string> = {
    pass: t('scope.path.state.pass', 'Passed'),
    stop: t('scope.path.state.stop', 'Stopped here'),
    skip: t('scope.path.state.skip', 'Not reached'),
  }
  return (
    <ol className={cn('mt-1 space-y-0.5', className)} data-testid="scope-check-path">
      {steps.map((s, i) => {
        const Icon = STATE_ICON[s.state]
        return (
          <li
            key={s.key}
            data-step={s.key}
            data-state={s.state}
            className={cn(
              'grid grid-cols-[1rem_1rem_minmax(7rem,auto)_1fr] items-start gap-x-2 text-xs',
              s.state === 'skip' && 'text-muted-foreground'
            )}
          >
            <span className="text-muted-foreground tabular-nums">{i + 1}</span>
            <Icon
              className={cn(
                'mt-px h-3.5 w-3.5',
                s.state === 'pass' && 'text-success',
                s.state === 'stop' && 'text-destructive',
                s.state === 'skip' && 'text-muted-foreground'
              )}
              aria-label={stateLabel[s.state]}
            />
            <span className={cn(s.state === 'stop' && 'font-medium')}>{s.label}</span>
            <span className="min-w-0 break-words text-muted-foreground">
              <BreakText>{s.text}</BreakText>
            </span>
          </li>
        )
      })}
    </ol>
  )
}
