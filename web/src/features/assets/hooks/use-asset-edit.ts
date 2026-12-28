/**
 * Saving an edit form of one asset, for every form that has one
 * (server/docs/specs/asset-two-editors.md): only what the person changed is
 * sent, and a field someone else changed meanwhile is said at that field.
 */
import { useCallback, useEffect, useRef } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import {
  assetConflict,
  editOf,
  type AssetValues,
  type ComparedField,
} from '@/features/assets/lib/asset-conflict'
import { valueLabel } from '@/features/assets/lib/value-label'
import type { Asset, UpdateAssetInput } from '../types'
import { updateAsset } from './use-assets'

/** `asset` is the one the open form shows, null while no form is open. */
export function useAssetEdit(asset: Asset | null) {
  const { t } = useTranslation()
  // Values other people saved while the form was open, once the person saw them.
  const seen = useRef<AssetValues>({})
  useEffect(() => {
    seen.current = {}
  }, [asset])

  const save = useCallback(
    (shown: Asset, input: UpdateAssetInput) =>
      updateAsset(shown.id, editOf(shown, input, seen.current)),
    []
  )

  /**
   * What to say at each field someone else changed, or null for another error.
   * The next save replaces the values said here.
   */
  const changedMeanwhile = useCallback(
    (error: unknown): Partial<Record<ComparedField, string>> | null => {
      const current = assetConflict(error)
      if (!current || Object.keys(current).length === 0) return null
      seen.current = { ...seen.current, ...current }
      return Object.fromEntries(
        Object.entries(current).map(([field, value]) => [
          field,
          t(
            'assets.formsHost.changedMeanwhile',
            'Someone else changed this to "{value}". Save again to replace it.',
            { value: valueLabel(t, field as ComparedField, value) }
          ),
        ])
      )
    },
    [t]
  )

  return { save, changedMeanwhile }
}
