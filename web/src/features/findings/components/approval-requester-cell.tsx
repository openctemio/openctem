'use client'

/**
 * Who asked for an approval or a group exception, in one cell: "You", a
 * current member's name, the platform actor (AI triage, VEX, ticket) or
 * "Former member". Shared by the finding requests and group exceptions lists.
 */

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import type { ApiApproval } from '../types'
import { approvalRequester } from '../lib/approvals'

/** English fallbacks for the platform actors that request changes. */
export const APPROVAL_ACTOR_LABELS: Record<string, string> = {
  ai_triage: 'AI triage',
  vex: 'VEX statement',
  ticket: 'Linked ticket',
}

export function RequesterCell({
  approval,
  currentUserId,
  inline = false,
}: {
  approval: Pick<ApiApproval, 'requested_by' | 'requested_by_name' | 'requested_by_actor'>
  currentUserId: string | undefined
  /** In a facts line: the line's own size. */
  inline?: boolean
}) {
  const { t } = useTranslation()
  const who = approvalRequester(approval, currentUserId)
  // In a card's facts line a bare name ("You", "Alice") says nothing about
  // its role there: the fact is the whole phrase.
  if (inline) {
    if (who.kind === 'you') {
      return <span>{t('findings.approvals.requestedByYou', 'Requested by you')}</span>
    }
    const name =
      who.kind === 'actor'
        ? t(`findings.approvals.actor.${who.actor}`, APPROVAL_ACTOR_LABELS[who.actor] ?? who.actor)
        : who.kind === 'member'
          ? who.name
          : t('findings.approvals.requesterFormer', 'Former member')
    return <span>{t('findings.approvals.requestedBy', 'Requested by {name}', { name })}</span>
  }
  switch (who.kind) {
    case 'actor':
      return (
        <span className={cn(!inline && 'text-sm', 'text-muted-foreground')}>
          {t(
            `findings.approvals.actor.${who.actor}`,
            APPROVAL_ACTOR_LABELS[who.actor] ?? who.actor
          )}
        </span>
      )
    case 'you':
      return (
        <span className={cn(!inline && 'text-sm', 'font-medium')}>
          {t('findings.approvals.requesterYou', 'You')}
        </span>
      )
    case 'member':
      return <span className={cn(!inline && 'text-sm')}>{who.name}</span>
    default:
      return (
        <span className={cn(!inline && 'text-sm', 'text-muted-foreground')}>
          {t('findings.approvals.requesterFormer', 'Former member')}
        </span>
      )
  }
}
