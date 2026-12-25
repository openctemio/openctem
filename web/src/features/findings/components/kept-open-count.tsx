'use client'

import { useTranslation } from '@/context/i18n-provider'

/**
 * In the confirmation of an act that closes many findings (an asset out of
 * scope, a source or a pipeline retired): how many of them a person decided
 * to keep open. Nothing when there are none.
 */
export function KeptOpenCount({ count }: { count: number }) {
  const { t } = useTranslation()
  if (count <= 0) return null
  return (
    <p className="font-medium" data-testid="kept-open-count">
      {t(
        'findings.keptOpen.count',
        '{count, plural, one {# of them was} other {# of them were}} kept open by a person.',
        { count }
      )}
    </p>
  )
}
