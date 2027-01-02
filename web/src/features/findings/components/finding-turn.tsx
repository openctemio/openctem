'use client'

/**
 * Whose turn a finding is (server/docs/specs/reviewer-and-fixer.md): one line
 * under the status on the finding, and the person with what they do in the
 * list. The server computes it; a value this version does not know shows
 * nothing.
 */

import { RefreshCw, Stamp, UserPlus, UserRound } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { UserAvatar } from '@/features/shared/components/user-avatar'
import { cn } from '@/lib/utils'
import { isFindingTurn, type FindingTurn } from '../lib/finding-turn'

function useTurnText() {
  const { t } = useTranslation()
  return (turn: FindingTurn): string =>
    ({
      check: t('findings.turn.check', 'Waiting for review'),
      fix: t('findings.turn.fix', 'Waiting for a fix'),
      approver: t('findings.turn.approver', 'Waiting for approval'),
      platform: t('findings.turn.platform', 'Being retested'),
    })[turn]
}

export function FindingTurnLine({
  turn,
  reviewer,
  className,
}: {
  turn?: string
  /** Named when it is their turn. */
  reviewer?: { name?: string }
  className?: string
}) {
  const { t } = useTranslation()
  const text = useTurnText()
  if (!isFindingTurn(turn)) return null
  const name = turn === 'check' ? reviewer?.name?.trim() : undefined
  return (
    <span data-slot="finding-turn" className={cn('block text-xs text-muted-foreground', className)}>
      {name ? t('findings.turn.personCheck', '{name}, check', { name }) : text(turn)}
    </span>
  )
}

export interface FindingTurnPersonProps {
  turn?: string
  /** The person who fixes it; none when nobody does. The name may still be loading. */
  fixer?: { name?: string } | null
  /** The person who checks it. */
  reviewer?: { name?: string } | null
  className?: string
}

/** One line for a list row and a phone card: "Sam Rivera, fix". */
export function FindingTurnPerson({ turn, fixer, reviewer, className }: FindingTurnPersonProps) {
  const { t } = useTranslation()
  const text = useTurnText()
  if (!isFindingTurn(turn)) return null

  const holder = turn === 'check' ? reviewer : turn === 'fix' ? fixer : undefined
  const name = holder?.name?.trim() || undefined
  const nobody = turn === 'fix' && !fixer
  const label = name
    ? turn === 'check'
      ? t('findings.turn.personCheck', '{name}, check', { name })
      : t('findings.turn.personFix', '{name}, fix', { name })
    : nobody
      ? t('findings.turn.noFixer', 'No assignee yet')
      : text(turn)
  const Icon = nobody
    ? UserPlus
    : turn === 'approver'
      ? Stamp
      : turn === 'platform'
        ? RefreshCw
        : UserRound

  return (
    <span
      data-slot="finding-turn-person"
      className={cn('flex min-w-0 items-center gap-1.5', className)}
    >
      {name ? (
        <UserAvatar name={name} className="shrink-0" />
      ) : (
        <Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
      )}
      <span className={cn('truncate', !name && 'text-muted-foreground')} title={label}>
        {label}
      </span>
    </span>
  )
}
