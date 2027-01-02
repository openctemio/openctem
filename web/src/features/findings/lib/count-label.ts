import { formatNumber } from '@/lib/app-locale'

type Translate = (key: string, fallback: string, params?: Record<string, string | number>) => string

interface CountedList {
  total: number
  /** The server stopped counting: more match than `total` says. */
  capped: boolean
}

/**
 * The list's count, naming the informational findings among its rows when it
 * shows any (server/docs/specs/figures-agree.md).
 */
export function findingsCountLabel(
  t: Translate,
  list: CountedList,
  informational?: CountedList
): string {
  const label = list.capped
    ? t('findings.view.totalCapped', '{count}+ findings', { count: formatNumber(list.total) })
    : t('findings.view.total', '{count, plural, one {# finding} other {# findings}}', {
        count: list.total,
      })
  if (!informational || informational.total <= 0) return label
  const count = formatNumber(informational.total)
  return t('findings.view.totalWithInformational', '{total}, including {count} informational', {
    total: label,
    count: informational.capped ? `${count}+` : count,
  })
}
