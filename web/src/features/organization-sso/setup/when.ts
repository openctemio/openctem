import type { useTranslation } from '@/context/i18n-provider'
import { formatDateTime, formatTime } from '@/lib/app-locale'

type Translate = ReturnType<typeof useTranslation>['t']

/** "today at 09:24", or the date and time of another day, as the viewer writes them. */
export function whenText(t: Translate, iso: string, now = new Date()): string {
  const at = new Date(iso)
  return at.toDateString() === now.toDateString()
    ? t('settings.ssoSetup.todayAt', 'today at {time}', { time: formatTime(at) })
    : formatDateTime(at)
}
