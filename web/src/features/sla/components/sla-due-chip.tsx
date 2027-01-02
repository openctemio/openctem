'use client'

import { ShieldAlert } from 'lucide-react'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { slaCountdown, slaCountdownText } from '../lib/sla'
import { useNow } from '@/hooks/use-now'
import { useOrgTimeZone } from '../lib/org-time-zone'
import { SlaStatusBadge } from './sla-status-badge'
import { slaStateClass } from '@/lib/sla-colors'
import { SLA_STATUS_LABELS, type SLAStatus } from '@/features/repositories/types/repository.types'

/**
 * The SLA cell of a findings row (the findings list, My Work), one line tall:
 * the time left or past due (hours under two days) in the SLA state's colour,
 * with a pale red fill when late, warning text when due soon and secondary
 * text before that; the state's word when there is no deadline. The state is part of the
 * accessible name and the pointer tooltip. When the policy's known exploited
 * (KEV) cap set the deadline, a focusable marker says so. One component, so
 * every list shows an SLA the same way.
 *
 * The chip never ends in an ellipsis: a count above 999 reads "999+", so its
 * longest text is known ("999+ days overdue", "Trễ 999+ ngày") and a list sizes
 * its column to hold it (the `due` column kind in data-table/column-meta.ts).
 */
export function SlaDueChip({
  status,
  deadline,
  kevCapped,
  className,
}: {
  status?: string | null
  deadline?: string | null
  /** The SLA policy's known exploited (KEV) cap shortened the deadline. */
  kevCapped?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const timeZone = useOrgTimeZone()
  const now = useNow(60_000)
  if (!status || status === 'not_applicable') {
    return (
      <span className="text-sm text-muted-foreground">{t('findings.slaDue.none', 'No SLA')}</span>
    )
  }
  const key = (SLA_STATUS_LABELS[status as SLAStatus] ? status : 'not_applicable') as SLAStatus
  const stateWord = t(`findings.sla.${key}`, SLA_STATUS_LABELS[key])
  const c = slaCountdown(deadline, now, timeZone)
  const countdown = c ? slaCountdownText(c, t) : null
  // Late by the clock even before the server's state catches up.
  const tone = c?.overdue && status === 'on_track' ? 'overdue' : status
  const late = tone === 'overdue' || tone === 'exceeded'
  const name = countdown ? `${stateWord}: ${countdown}` : stateWord
  const kevReason = t('findings.properties.slaKevCapped', 'Shortened because it is in CISA KEV')
  return (
    <span
      data-slot="sla-due-chip"
      className={cn('inline-flex items-center gap-1 whitespace-nowrap', className)}
    >
      {countdown === null ? (
        <SlaStatusBadge status={status} className="shrink-0" />
      ) : (
        <span
          data-slot="sla-countdown"
          title={name}
          className={cn(
            'inline-flex h-5 shrink-0 items-center rounded-sm text-xs tabular-nums',
            slaStateClass(tone),
            late && 'px-1.5 font-medium'
          )}
        >
          <span className="sr-only">{`${stateWord}: `}</span>
          {countdown}
        </span>
      )}
      {kevCapped && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span
              data-slot="sla-kev-capped"
              tabIndex={0}
              role="img"
              aria-label={kevReason}
              className="inline-flex shrink-0 items-center rounded-sm text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
            >
              <ShieldAlert className="size-3.5" aria-hidden="true" />
            </span>
          </TooltipTrigger>
          <TooltipContent side="top" className="max-w-xs text-xs">
            {kevReason}
          </TooltipContent>
        </Tooltip>
      )}
    </span>
  )
}
