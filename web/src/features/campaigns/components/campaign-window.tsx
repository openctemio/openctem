'use client'

/**
 * When a campaign runs: "6 Jan to 24 Jan" for a window, "Due 31 Jan" for a
 * Fix campaign with only its due date, "Ends 24 Jan" for a Test campaign with
 * only its end, "Starts 6 Jan" with only a start. An open campaign past its
 * end date reads in the danger colour, with the word "late" for screen
 * readers and sighted users alike.
 */

import { formatDate } from '@/lib/app-locale'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { cn } from '@/lib/utils'
import type { CampaignListItem } from '../api/campaigns-api'

/** The year is dropped only for a date in this year of a window inside one year. */
function short(iso: string, withYear = false): string {
  const d = new Date(iso)
  const thisYear = d.getFullYear() === new Date().getFullYear()
  return formatDate(d, {
    day: 'numeric',
    month: 'short',
    ...(thisYear && !withYear ? {} : { year: 'numeric' }),
  })
}

const OPEN_STAGES = new Set(['plan', 'work', 'report', 'verify', 'on_hold'])

/** True when an open campaign's end or due date has passed. */
export function isPastEnd(c: Pick<CampaignListItem, 'end_date' | 'stage'>, now = Date.now()) {
  if (!c.end_date || !OPEN_STAGES.has(c.stage)) return false
  const end = Date.parse(c.end_date)
  // The end date is a whole day: late from the day after.
  return Number.isFinite(end) && end + 86_400_000 <= now
}

export function CampaignWindow({
  campaign,
  className,
}: {
  campaign: Pick<CampaignListItem, 'kind' | 'start_date' | 'end_date' | 'stage'>
  className?: string
}) {
  const { t } = useTranslation()
  const { start_date: start, end_date: end } = campaign
  if (!start && !end) return <EmptyCell title={t('campaigns.window.none', 'No dates set')} />
  const late = isPastEnd(campaign)
  let text: string
  // An end before its start reads as a mistake: say so, with both years shown.
  const reversed = !!start && !!end && Date.parse(end) < Date.parse(start)
  if (start && end) {
    // A window across two years shows both, else "Dec 20 to Jan 10" reads backwards.
    const years = new Date(start).getFullYear() !== new Date(end).getFullYear()
    text = t('campaigns.window.range', '{start} to {end}', {
      start: short(start, years),
      end: short(end, years),
    })
  } else if (end)
    text =
      campaign.kind === 'fix'
        ? t('campaigns.window.due', 'Due {date}', { date: short(end) })
        : t('campaigns.window.ends', 'Ends {date}', { date: short(end) })
  else text = t('campaigns.window.starts', 'Starts {date}', { date: short(start!) })
  return (
    <span
      data-slot="campaign-window"
      data-late={late || undefined}
      data-reversed={reversed || undefined}
      title={
        reversed
          ? t('campaigns.window.reversedTitle', 'The end date is before the start date')
          : undefined
      }
      className={cn('whitespace-nowrap', late && 'font-medium text-destructive', className)}
    >
      {text}
      {reversed && <> {t('campaigns.window.reversed', '(check dates)')}</>}
      {late && <> {t('campaigns.window.late', '(late)')}</>}
    </span>
  )
}
