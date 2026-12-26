'use client'

import { AlertTriangle } from 'lucide-react'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { useTranslation } from '@/context/i18n-provider'
import { formatCalendarDate } from '@/lib/format-metric'
import { daysUntil } from '@/features/sla/lib/sla'
import type { FindingDetail } from '../../types'

/**
 * A finding past its SLA deadline: how late in the title, then the date and
 * the days its class is given, so the band says why without a look at the
 * properties. The days are named only when they alone give that date: a
 * deadline shortened by the known exploited cap, or kept from an earlier
 * higher priority, is explained by "Why this date" in the properties.
 */
export function FindingSlaLateBand({
  finding,
}: {
  finding: Pick<FindingDetail, 'slaDeadline' | 'slaBasis' | 'priorityClass'>
}) {
  const { t, locale } = useTranslation()
  const days = daysUntil(finding.slaDeadline)
  const late = days !== null && days < 0 ? Math.abs(days) : null
  const basis = finding.slaBasis
  const byClass =
    !!finding.priorityClass &&
    basis?.basis === 'priority' &&
    basis.days > 0 &&
    !basis.kev_capped &&
    !basis.earlier
  return (
    <DetailCallout
      tone="destructive"
      icon={AlertTriangle}
      title={
        late === null
          ? t('findings.detail.sla.breached', 'SLA breached')
          : late === 1
            ? t('findings.detail.sla.overdueOne', 'SLA overdue by 1 day')
            : t('findings.detail.sla.overdueMany', 'SLA overdue by {n} days', { n: late })
      }
    >
      {!finding.slaDeadline
        ? t('findings.detail.sla.pastDeadline', 'This finding is past its remediation deadline.')
        : byClass
          ? t(
              'findings.detail.sla.dueByClass',
              'Due {date}. {class} findings have {days, plural, one {# day} other {# days}}, so this one is past its deadline.',
              {
                date: formatCalendarDate(finding.slaDeadline, locale),
                class: finding.priorityClass ?? '',
                days: basis?.days ?? 0,
              }
            )
          : finding.priorityClass
            ? t(
                'findings.detail.sla.dueClass',
                'Due {date}. This {class} finding is past its deadline.',
                {
                  date: formatCalendarDate(finding.slaDeadline, locale),
                  class: finding.priorityClass,
                }
              )
            : t('findings.detail.sla.due', 'Due {date}. This finding is past its deadline.', {
                date: formatCalendarDate(finding.slaDeadline, locale),
              })}
    </DetailCallout>
  )
}
