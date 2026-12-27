'use client'

import { useTranslation } from '@/context/i18n-provider'
import { hasHiddenCondition } from '@/features/assets/lib/asset-selection'

/**
 * Says how many target names were left out because the reader has no access to
 * those assets, and that error texts or a condition of the scan's rule are left
 * out with them. Nothing when the reader sees everything.
 */
export function NamesHidden({
  count = 0,
  text = false,
  rule,
}: {
  count?: number
  text?: boolean
  rule?: unknown
}) {
  const { t } = useTranslation()
  const condition = hasHiddenCondition(rule)
  if (count <= 0 && !text && !condition) return null
  return (
    <div className="text-xs text-muted-foreground" role="note" data-testid="names-hidden">
      {count > 0 && <p>{t('scans.names.hidden', undefined, { count })}</p>}
      {text && <p>{t('scans.names.textHidden')}</p>}
      {condition && <p>{t('scans.names.ruleHidden')}</p>}
    </div>
  )
}
