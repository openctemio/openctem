'use client'

import { formatDistanceToNow } from 'date-fns'
import { useTranslation } from '@/context/i18n-provider'
import { dateFnsLocaleFor } from '@/lib/format-date'
import { formatAbsoluteTime } from '@/lib/format-metric'
import { toKnownDate } from '@/lib/known-date'
import { EmptyCell } from './empty-cell'

interface RelativeTimeProps {
  /**
   * ISO string, Date, or nullish. Nullish, invalid, zero (0001-01-01) and
   * epoch (1970) times render the kit's empty cell.
   */
  date: string | Date | null | undefined
  /** Append "ago"/"in" (default true). */
  addSuffix?: boolean
  /**
   * The date is when something already happened (computed, updated): a time
   * ahead of this clock (a server clock that ran ahead) reads "just now",
   * never "in 3 hours".
   */
  past?: boolean
  /** Hover text of the empty cell ("Never", "Not yet"); default "Not recorded". */
  emptyTitle?: string
  /** `false`: no hover text, where a tooltip around the time already says it. */
  hint?: boolean
  className?: string
}

/**
 * The last minute reads "just now": "less than a minute ago" was the longest
 * relative time and was cut in a date column (/exposures, 1024 px). Read
 * against the clock like `formatDistanceToNow`.
 */
function withinLastMinute(d: Date, addSuffix: boolean, past: boolean): boolean {
  const age = Date.now() - d.getTime()
  return addSuffix && (past ? age < 60_000 : age >= 0 && age < 60_000)
}

type Translate = ReturnType<typeof useTranslation>['t']

/** The words `RelativeTime` writes, for a sentence that holds the time. */
export function relativeTimeText(
  d: Date,
  locale: ReturnType<typeof useTranslation>['locale'],
  t: Translate,
  { addSuffix = true, past = false }: { addSuffix?: boolean; past?: boolean } = {}
): string {
  return withinLastMinute(d, addSuffix, past)
    ? t('common.justNow', 'just now')
    : formatDistanceToNow(d, { addSuffix, locale: dateFnsLocaleFor(locale) })
}

/**
 * Muted relative timestamp ("3 days ago", "3 ngày trước") with the absolute
 * date and time on hover, both in the console language. The language comes
 * from the i18n context, so no caller can forget it.
 */
export function RelativeTime({
  date,
  addSuffix = true,
  past = false,
  emptyTitle,
  hint = true,
  className,
}: RelativeTimeProps) {
  const { locale, t } = useTranslation()
  const d = toKnownDate(date)
  if (!d) {
    // No date: the kit's empty cell (muted dash, hover text), never a bare dash
    // and never "57 years ago" for a zero or epoch time.
    return (
      <EmptyCell
        className={className}
        title={emptyTitle ?? t('common.notRecorded', 'Not recorded')}
      />
    )
  }
  const text = relativeTimeText(d, locale, t, { addSuffix, past })
  return (
    // Size and colour come from the surrounding line (one size per line of
    // metadata, research/244); the absolute time is the tooltip.
    <time
      className={className}
      dateTime={d.toISOString()}
      title={hint ? formatAbsoluteTime(d, locale) : undefined}
    >
      {text}
    </time>
  )
}
