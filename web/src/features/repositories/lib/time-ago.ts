import { formatDate } from '@/lib/app-locale'

export type TFn = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

export function formatTimeAgo(dateString: string | undefined | null, t: TFn): string {
  if (!dateString) return t('assets.repository.time.never', 'Never')
  const date = new Date(dateString)
  if (isNaN(date.getTime())) return t('assets.repository.time.never', 'Never')
  const now = new Date()
  const diffMs = now.getTime() - date.getTime()
  const diffMins = Math.floor(diffMs / 60000)
  const diffHours = Math.floor(diffMins / 60)
  const diffDays = Math.floor(diffHours / 24)

  if (diffMins < 1) return t('assets.repository.time.justNow', 'just now')
  if (diffMins < 60)
    return t('assets.repository.time.minutesAgo', '{count}m ago', { count: diffMins })
  if (diffHours < 24)
    return t('assets.repository.time.hoursAgo', '{count}h ago', { count: diffHours })
  if (diffDays < 7) return t('assets.repository.time.daysAgo', '{count}d ago', { count: diffDays })
  return formatDate(date)
}

/** When the commit was reported (its own time is not sent), or ''. */
export function commitReported(at: string | undefined, t: TFn): string {
  return at
    ? t('assets.repository.branches.reported', 'reported {time}', { time: formatTimeAgo(at, t) })
    : ''
}
