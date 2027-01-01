'use client'

import { EyeOff } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { formatCalendarDate } from '@/lib/format-metric'
import { notSeenSince } from '../../lib/not-seen'

export interface NotSeenChipProps {
  finding: Parameters<typeof notSeenSince>[0]
  /**
   * False inside another control (the title button, the phone card): no
   * focus stop or tooltip, the hint is the title and the accessible text.
   */
  interactive?: boolean
}

/**
 * "Not seen since <date>" on an open finding that later checks no longer
 * report, in the list and the page header. Nothing renders otherwise.
 */
export function NotSeenChip({ finding, interactive = true }: NotSeenChipProps) {
  const { t, locale } = useTranslation()
  const since = notSeenSince(finding)
  if (!since) return null
  const text = t('findings.notSeen.chip', 'Not seen since {date}', {
    date: formatCalendarDate(since, locale),
  })
  const hint = t(
    'findings.notSeen.hint',
    'This does not mean it is fixed: check the software or ask for a retest.'
  )
  const badge = (
    <Badge
      variant="outline"
      data-slot="not-seen"
      className="shrink-0 gap-1 px-1.5 text-xs font-medium"
      {...(interactive ? { tabIndex: 0 } : { title: hint })}
    >
      <EyeOff className="h-2.5 w-2.5" aria-hidden />
      {text}
      {!interactive && <span className="sr-only">{hint}</span>}
    </Badge>
  )
  if (!interactive) return badge
  return (
    <Tooltip>
      <TooltipTrigger asChild>{badge}</TooltipTrigger>
      <TooltipContent side="top" className="max-w-xs text-xs">
        {hint}
      </TooltipContent>
    </Tooltip>
  )
}
