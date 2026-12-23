'use client'

import { CircleSlash, ScanLine } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { SignalChip } from '@/components/ui/signal-chip'

/**
 * Says how a row's asset stands to the scope: hidden (kept, not counted), or
 * only not to be scanned (counted like any other). Nothing when in scope.
 */
export function OutOfScopeBadge({
  hidden,
  kind,
  className,
}: {
  hidden?: boolean
  kind?: string
  className?: string
}) {
  const { t } = useTranslation()
  if (hidden) {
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
  if (kind !== 'do_not_scan') return null
  return (
    <SignalChip
      slot="do-not-scan"
      icon={ScanLine}
      className={className}
      title={t(
        'common.outOfScope.doNotScanTooltip',
        'Its asset must not be scanned. The finding stays open and counted.'
      )}
    >
      {t('common.outOfScope.doNotScan', 'Do not scan')}
    </SignalChip>
  )
}
