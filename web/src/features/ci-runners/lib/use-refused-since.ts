import { useTranslation } from '@/context/i18n-provider'
import { formatLocalized } from '@/lib/format-date'
import type { CIUnverifiedRefusal } from '../types'
import { refusedSince } from './unverified-refusals'

/** "120 jobs refused since 3 Dec 2026" ('' for none). */
export function useRefusedSince(): (list: CIUnverifiedRefusal[]) => string {
  const { t, locale } = useTranslation()
  return (list) => {
    const { count, since } = refusedSince(list)
    if (count === 0) return ''
    return t(
      'scans.ci.signedRefused.since',
      '{count, plural, one {# job} other {# jobs}} refused since {date}',
      { count, date: formatLocalized(since, locale) }
    )
  }
}
