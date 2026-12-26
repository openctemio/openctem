'use client'

import { Minus, TrendingDown, TrendingUp } from 'lucide-react'

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useTranslation } from '@/context/i18n-provider'

/** Why a branch cannot be compared with the default branch; a new reason reads as not known. */
export function useNotComparableReason() {
  const { t } = useTranslation()
  return (reason?: string): string => {
    switch (reason) {
      case 'partial':
        return t('assets.repository.branches.why.partial', 'Its last scan covered only a part')
      case 'upload_refused':
        return t(
          'assets.repository.branches.why.uploadRefused',
          'Some results of its last scan were not stored'
        )
      case 'never_scanned':
        return t('assets.repository.branches.why.neverScanned', 'Never scanned')
      case 'not_judged':
        return t('assets.repository.branches.why.notJudged', 'Its last scan has no result yet')
      case 'different_tools':
        return t('assets.repository.branches.why.differentTools', 'Scanned with other tools')
      case 'default_not_scanned':
        return t(
          'assets.repository.branches.why.defaultNotScanned',
          'No scan of the default branch'
        )
      case 'default_incomplete':
        return t(
          'assets.repository.branches.why.defaultIncomplete',
          'Some results of the default branch were not stored'
        )
      case 'default_not_judged':
        return t(
          'assets.repository.branches.why.defaultNotJudged',
          'The default branch has no result yet'
        )
      default:
        return t('assets.repository.branches.why.notKnown', 'Reason not known')
    }
  }
}

/**
 * A branch's findings compared with the default branch. The server says
 * whether both were scanned alike; without its word there is no figure,
 * because a smaller scan always looks better.
 */
export function BranchVsDefault({
  total,
  defaultTotal,
  comparable,
  reason,
}: {
  total: number
  /** undefined: the default branch has no figure. */
  defaultTotal?: number
  comparable?: boolean
  reason?: string
}) {
  const { t } = useTranslation()
  const why = useNotComparableReason()
  if (comparable === false)
    return (
      <div className="text-xs text-muted-foreground">
        <div>{t('assets.repository.branches.notComparable', 'Not comparable')}</div>
        <div>{why(reason)}</div>
      </div>
    )
  if (!comparable || defaultTotal === undefined) return <EmptyCell />
  const diff = total - defaultTotal
  if (diff > 0)
    return (
      <span className="flex items-center gap-1 text-sm text-destructive">
        <TrendingUp className="h-3 w-3" />+{diff}
      </span>
    )
  if (diff < 0)
    return (
      <span className="flex items-center gap-1 text-sm text-success">
        <TrendingDown className="h-3 w-3" />
        {diff}
      </span>
    )
  return (
    <span className="flex items-center gap-1 text-sm text-muted-foreground">
      <Minus className="h-3 w-3" />
      {t('assets.repository.branches.same', 'same')}
    </span>
  )
}
