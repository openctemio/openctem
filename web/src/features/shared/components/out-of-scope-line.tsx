'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'

/**
 * What a page's figures leave out because the asset is out of scope, with the
 * list that shows it. Nothing when nothing is left out.
 */
export function OutOfScopeLine({ open, critical }: { open?: number; critical?: number }) {
  const { t } = useTranslation()
  if (!open) return null
  return (
    <p className="text-sm text-muted-foreground" data-testid="out-of-scope-line">
      <Link
        href="/findings?informational=true&out_of_scope=only&state=open"
        className="font-medium text-foreground underline underline-offset-4"
      >
        {critical
          ? t(
              'common.outOfScope.openCountCritical',
              'Out of scope: {open} open findings ({critical} critical)',
              { open: formatNumber(open), critical: formatNumber(critical) }
            )
          : t('common.outOfScope.openCount', 'Out of scope: {open} open findings', {
              open: formatNumber(open),
            })}
      </Link>{' '}
      {t('common.outOfScope.notCounted', 'Not counted here.')}
    </p>
  )
}
