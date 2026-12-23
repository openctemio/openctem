'use client'

import { CircleSlash, ScanLine } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { SignalChip } from '@/components/ui/signal-chip'
import { outOfScopeReasonLabel } from '@/features/shared/lib/out-of-scope'

/**
 * Says how a row's asset stands to the scope: hidden and why (kept, not
 * counted), or only not to be scanned (counted like any other). Nothing when
 * in scope.
 */
export function OutOfScopeBadge({
  hidden,
  kind,
  compact = false,
  className,
}: {
  hidden?: boolean
  /** The asset's `out_of_scope_kind`. */
  kind?: string
  /** Show the reason alone, for a narrow place; the full text is its name. */
  compact?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  if (hidden) {
    const label = t('common.outOfScope.label', 'Out of scope')
    const why = outOfScopeReasonLabel(t, kind)
    return (
      <SignalChip
        slot="out-of-scope"
        icon={CircleSlash}
        className={className}
        title={t('common.outOfScope.tooltip', 'Its asset is out of scope. Kept, but not counted.')}
        qualifiers={why && !compact ? [why] : undefined}
        aria-label={why && compact ? `${label}, ${why.toLowerCase()}` : undefined}
      >
        {compact && why ? why : label}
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
        'This asset is not scanned, so its data can be old.'
      )}
    >
      {t('common.outOfScope.doNotScan', 'Do not scan')}
    </SignalChip>
  )
}
