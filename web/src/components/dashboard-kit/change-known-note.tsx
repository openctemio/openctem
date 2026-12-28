'use client'

import { useTranslation } from '@/context/i18n-provider'
import { formatCalendarDate } from '@/lib/format-metric'

/** Under a change of the open count that begins before reopened and held findings were recorded. */
export function ChangeKnownNote({ since }: { since?: string | null }) {
  const { t, locale } = useTranslation()
  if (!since) return null
  return (
    <p className="mt-1 text-xs text-muted-foreground" data-slot="change-known-since">
      {t(
        'dashboardKit.changeKnownSince',
        'Complete from {date}. Findings reopened or held before that are not in this change.',
        { date: formatCalendarDate(since, locale) }
      )}
    </p>
  )
}
