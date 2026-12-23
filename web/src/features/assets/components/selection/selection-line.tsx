'use client'

import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { useSelectionPreview } from '../../hooks/use-selection-preview'
import type { AssetSelectionDocument } from '../../lib/asset-selection'
import { matchedText } from './selection-matches'
import { useSelectionLabels } from './use-selection-labels'

/** How many assets a rule matches now, as text (nothing while unknown). */
export function SelectionCount({ selection }: { selection: AssetSelectionDocument }) {
  const { t } = useTranslation()
  const { preview, pending, error } = useSelectionPreview(selection)
  if (error || !preview) return null
  return (
    <span className={cn('block', pending && 'opacity-60')} data-testid="selection-count">
      {matchedText(t, preview)}
    </span>
  )
}

/**
 * A rule in one entry: its text and how many assets match now. `living` adds
 * that every run checks again.
 */
export function SelectionLine({
  selection,
  living,
  className,
  ...rest
}: {
  selection: AssetSelectionDocument
  living?: boolean
  className?: string
  'data-testid'?: string
}) {
  const { t } = useTranslation()
  const { summary } = useSelectionLabels()
  return (
    <span className={cn('block min-w-0 text-dense', className)} {...rest}>
      <span className="block break-words">{toDisplayText(summary(selection), 400)}</span>
      <span className="block text-xs text-muted-foreground">
        <SelectionCount selection={selection} />
        {living && <span className="block">{t('assets.selection.living')}</span>}
      </span>
    </span>
  )
}
