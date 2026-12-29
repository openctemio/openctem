'use client'

import { useTranslation } from '@/context/i18n-provider'
import type { AllPages } from '@/lib/api/fetch-all-pages'
import { formatCount } from '@/lib/format-metric'

/** Under a register that is read in full up to a cap: says so when rows are left out. */
export function RegisterCapNote({ pages }: { pages: AllPages<unknown> | undefined }) {
  const { t } = useTranslation()
  if (!pages || pages.total <= pages.data.length) return null
  return (
    <p className="mt-2 text-sm text-muted-foreground">
      {t('common.registerCap', 'The list stops at {shown} of {total}.', {
        shown: formatCount(pages.data.length),
        total: formatCount(pages.total),
      })}
    </p>
  )
}
