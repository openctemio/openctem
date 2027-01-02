'use client'

import { AlertTriangle } from 'lucide-react'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { useTranslation } from '@/context/i18n-provider'
import { formatCalendarDate } from '@/lib/format-metric'
import { slaCountdown, slaCountdownText } from '@/features/sla/lib/sla'
import { useNow } from '@/hooks/use-now'
import { useOrgTimeZone } from '@/features/sla/lib/org-time-zone'
import type { FindingDetail } from '../../types'

/**
 * A finding past its SLA deadline: how late in the title, then the date and
 * the days its class is given, so the band says why without a look at the
 * properties. The days are named only when they alone give that date: a
 * deadline shortened by the known exploited cap, or kept from an earlier
 * higher priority, is explained by "Why this date" in the properties. A date
 * later than the window was set again after a change (priority, policy).
 */
export function FindingSlaLateBand({
  finding,
}: {
  finding: Pick<FindingDetail, 'slaDeadline' | 'slaBasis' | 'priorityClass'>
}) {
  const { t, locale } = useTranslation()
  const timeZone = useOrgTimeZone()
  const now = useNow(60_000)
  const sla = slaCountdown(finding.slaDeadline, now, timeZone)
  const basis = finding.slaBasis
  const byClass =
    !!finding.priorityClass &&
    basis?.basis === 'priority' &&
    basis.days > 0 &&
    !basis.kev_capped &&
    !basis.earlier &&
    !basis.later
  return (
    <DetailCallout
      tone="destructive"
      icon={AlertTriangle}
      title={
        sla?.overdue
          ? t('findings.detail.sla.breachedBy', 'SLA breached: {time}', {
              time: slaCountdownText(sla, t),
            })
          : t('findings.detail.sla.breached', 'SLA breached')
      }
    >
      {!finding.slaDeadline
        ? t('findings.detail.sla.pastDeadline', 'This finding is past its remediation deadline.')
        : basis?.later
          ? t(
              'findings.detail.sla.dueRecounted',
              'Due {date}. This date was set again after a change.',
              {
                date: formatCalendarDate(finding.slaDeadline, locale, timeZone),
              }
            )
          : byClass
            ? t(
                'findings.detail.sla.dueByClass',
                'Due {date}. {class} findings have {days, plural, one {# day} other {# days}}, so this one is past its deadline.',
                {
                  date: formatCalendarDate(finding.slaDeadline, locale, timeZone),
                  class: finding.priorityClass ?? '',
                  days: basis?.days ?? 0,
                }
              )
            : finding.priorityClass
              ? t(
                  'findings.detail.sla.dueClass',
                  'Due {date}. This {class} finding is past its deadline.',
                  {
                    date: formatCalendarDate(finding.slaDeadline, locale, timeZone),
                    class: finding.priorityClass,
                  }
                )
              : t('findings.detail.sla.due', 'Due {date}. This finding is past its deadline.', {
                  date: formatCalendarDate(finding.slaDeadline, locale, timeZone),
                })}
    </DetailCallout>
  )
}
