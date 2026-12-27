'use client'

import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { useSelectionPreview, type SelectionPreview } from '../../hooks/use-selection-preview'
import {
  hasHiddenCondition,
  selectionReadsTags,
  type AssetSelectionDocument,
} from '../../lib/asset-selection'

/** "124 assets match", or why there is no number. */
export function matchedText(
  t: (key: string, fallback?: string, vars?: Record<string, string | number>) => string,
  p: SelectionPreview
): string {
  if (p.matched_capped) {
    return t('assets.selection.matchesOver', undefined, { count: p.matched })
  }
  if (p.matched === 0) return t('assets.selection.matchesNone')
  return t('assets.selection.matches', undefined, { count: p.matched })
}

/** What a rule matches now: the number, what is left out, and the first names. */
export function SelectionMatches({ selection }: { selection: AssetSelectionDocument | null }) {
  const { t } = useTranslation()
  const { preview, pending, error } = useSelectionPreview(selection)
  const [open, setOpen] = useState(false)
  const id = useId()
  if (!selection || hasHiddenCondition(selection)) return null
  return (
    <div className="space-y-1.5 rounded-lg border p-3 text-sm" data-testid="selection-matches">
      <p
        className={cn('flex items-center gap-2 font-medium', pending && 'opacity-60')}
        role="status"
      >
        {pending && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
        {error
          ? t('assets.selection.previewFailed')
          : preview
            ? matchedText(t, preview)
            : t('assets.selection.counting')}
      </p>
      {preview && !error && (
        <>
          <FieldError
            id={`${id}-over-limit`}
            error={
              preview.over_limit
                ? t('assets.selection.overLimit', undefined, { count: preview.limit })
                : null
            }
          />
          {preview.out_of_scope > 0 && (
            <p className="text-xs text-muted-foreground">
              {t('assets.selection.outOfScope', undefined, {
                count: formatNumber(preview.out_of_scope),
              })}
            </p>
          )}
          {preview.sample.length > 0 && (
            <Button
              type="button"
              variant="link"
              size="inline"
              aria-expanded={open}
              onClick={() => setOpen((o) => !o)}
            >
              {t(open ? 'assets.selection.hideList' : 'assets.selection.seeList')}
            </Button>
          )}
          {open && (
            <ul className="space-y-0.5 text-xs">
              {preview.sample.map((a) => (
                <li key={a.id} className="truncate font-mono">
                  {toDisplayText(a.name, 120)}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <p className="text-xs text-muted-foreground">{t('assets.selection.living')}</p>
      {selectionReadsTags(selection) && (
        <p className="text-xs text-muted-foreground">{t('assets.selection.imports')}</p>
      )}
    </div>
  )
}
