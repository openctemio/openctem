'use client'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'

/**
 * How many of the listed findings are held for a check. A held finding stays in
 * the list and in the count; this says how many of them wait for a check.
 * Nothing when there are none.
 */
export function HeldForCheckCount({ count, onShow }: { count: number; onShow?: () => void }) {
  const { t } = useTranslation()
  if (count <= 0) return null
  return (
    <p
      className="text-muted-foreground flex flex-wrap items-center gap-x-2 text-sm"
      data-testid="held-for-check-count"
    >
      <span>
        {t(
          'findings.heldCount.count',
          '{count, plural, one {# finding is} other {# findings are}} held for a check.',
          { count }
        )}
      </span>
      {onShow && (
        <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={onShow}>
          {t('findings.heldCount.show', 'Show them')}
        </Button>
      )}
    </p>
  )
}
