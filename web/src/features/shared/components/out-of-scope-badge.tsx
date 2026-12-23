'use client'

import { CircleSlash } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { SignalChip } from '@/components/ui/signal-chip'

/** Marks a row whose asset is out of scope: kept, not counted. */
export function OutOfScopeBadge({ className }: { className?: string }) {
  const { t } = useTranslation()
  return (
    <SignalChip
      slot="out-of-scope"
      icon={CircleSlash}
      className={className}
      title={t('common.outOfScope.tooltip', 'Its asset is out of scope. Kept, but not counted.')}
    >
      {t('common.outOfScope.label', 'Out of scope')}
    </SignalChip>
  )
}
