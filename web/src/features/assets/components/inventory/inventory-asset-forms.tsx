'use client'

/**
 * Create, edit and delete for the inventory (research/77): the forms are
 * generated from the asset type's registry attributes (lib/type-form), so
 * every type is created and edited the same way, from the one list.
 *
 * Writes go through the shared API client (tenant from the session, CSRF)
 * and the API gates them: POST/PUT need assets:write, DELETE assets:delete;
 * a delete the API refuses because the asset has findings offers Archive
 * (lib/safe-delete).
 */
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  assetConflict,
  editOf,
  type AssetValues,
  type ComparedField,
} from '@/features/assets/lib/asset-conflict'
import { valueLabel } from '@/features/assets/lib/value-label'
import { useRouter } from 'next/navigation'
import { toast } from 'sonner'
import { post } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTranslation } from '@/context/i18n-provider'
import {
  inSentence,
  typeLabel,
  typeViewOf,
  type TypeView,
} from '@/features/asset-types/lib/type-view'
import type { AssetTypeRegistry } from '@/features/asset-types/lib/asset-registry'
import { AssetFormDialogShared, type AssetFormResult } from '../asset-form-dialog-shared'
import { AssetDeleteDialogShared } from '../asset-delete-dialog-shared'
import { createAsset, updateAsset } from '../../hooks/use-assets'
import { archiveAndReport, deleteAssetSafely } from '../../lib/safe-delete'
import { toastIfDuplicateAsset } from '../../lib/duplicate-asset'
import { createInputFromForm, formFieldsForType, updateInputFromForm } from '../../lib/type-form'
import { nameProblemFromError, nameProblemText } from '../../lib/typed-name'
import type { Asset } from '../../types'
import { assetDetailHref, isLinkableAssetId } from '@/features/findings/lib/asset-link'

/** The view an asset is edited with; without the registry only the common fields. */
function viewForAsset(registry: AssetTypeRegistry | undefined, asset: Asset): TypeView {
  return (
    typeViewOf(registry, [asset.type], asset.subType) ?? {
      type: asset.type,
      subType: asset.subType,
      label: asset.type,
      plural: asset.type,
      attributes: [],
      columns: [],
      facets: [],
      scannable: false,
    }
  )
}

export function useInventoryAssetForms(
  registry: AssetTypeRegistry | undefined,
  onChanged: () => void
): {
  openCreate: (view: TypeView) => void
  openEdit: (asset: Asset) => void
  openDelete: (asset: Asset) => void
  dialogs: ReactNode
} {
  const router = useRouter()
  const { locale, t } = useTranslation()
  const [createView, setCreateView] = useState<TypeView | null>(null)
  const [editing, setEditing] = useState<{ asset: Asset; view: TypeView } | null>(null)
  const [deleting, setDeleting] = useState<Asset | null>(null)
  const [submitting, setSubmitting] = useState(false)
  // Values other people saved while the form was open, once the person saw them.
  const seen = useRef<AssetValues>({})
  useEffect(() => {
    seen.current = {}
  }, [editing])

  const createFields = useMemo(
    () => (createView ? formFieldsForType(createView, locale, t) : []),
    [createView, locale, t]
  )
  const editFields = useMemo(
    () => (editing ? formFieldsForType(editing.view, locale, t) : []),
    [editing, locale, t]
  )

  const submitCreate = useCallback(
    async (data: Record<string, unknown>): Promise<AssetFormResult> => {
      if (!createView) return false
      setSubmitting(true)
      try {
        const created = await createAsset(createInputFromForm(createView, data))
        const groupId = typeof data.groupId === 'string' ? data.groupId.trim() : ''
        // Group membership is its own relation, added once the asset exists.
        if (groupId) {
          await post(`/api/v1/asset-groups/${encodeURIComponent(groupId)}/assets`, {
            asset_ids: [created.id],
          })
        }
        // The new asset is one click away: the list may not show it (sorted
        // by risk, filtered), so the toast opens it (UX-353).
        toast.success(
          t('assets.formsHost.added', '{type} added', { type: typeLabel(t, createView, locale) }),
          isLinkableAssetId(created.id)
            ? {
                action: {
                  label: t('assets.formsHost.open', 'Open'),
                  onClick: () => router.push(assetDetailHref(created.id)),
                },
              }
            : undefined
        )
        onChanged()
        return true
      } catch (err) {
        // A name the API refuses for the type is said on the field, like the
        // form's own check; nothing was saved.
        const problem = nameProblemFromError(err)
        if (problem) return { fieldErrors: { name: nameProblemText(t, problem) } }
        if (!toastIfDuplicateAsset(err, router.push)) {
          toast.error(
            getErrorMessage(
              err,
              t('assets.formsHost.addFailed', 'Could not add the {type}', {
                type: inSentence(typeLabel(t, createView, locale)),
              })
            )
          )
        }
        return false
      } finally {
        setSubmitting(false)
      }
    },
    [createView, locale, onChanged, router, t]
  )

  const submitEdit = useCallback(
    async (data: Record<string, unknown>): Promise<AssetFormResult> => {
      if (!editing) return false
      setSubmitting(true)
      try {
        const saved = await updateAsset(
          editing.asset.id,
          editOf(
            editing.asset,
            updateInputFromForm(
              editing.view,
              data,
              editing.asset.metadata,
              editing.asset.tags ?? []
            ),
            seen.current
          )
        )
        if (saved.pendingRiskRequest) {
          // The lowered exposure or criticality waits for a second person; the
          // rest of the edit is saved.
          toast.info(
            t(
              'assets.formsHost.sentForApproval',
              '{name} saved. The lowered risk values are waiting for approval.',
              { name: editing.asset.name }
            )
          )
        } else {
          toast.success(
            t('assets.formsHost.updated', '{name} updated', { name: editing.asset.name })
          )
        }
        onChanged()
        return true
      } catch (err) {
        const problem = nameProblemFromError(err)
        if (problem) return { fieldErrors: { name: nameProblemText(t, problem) } }
        // Someone else changed a field meanwhile: say what it holds now, keep
        // what was typed, and let the next save replace the value just shown.
        const current = assetConflict(err)
        if (current && Object.keys(current).length > 0) {
          seen.current = { ...seen.current, ...current }
          return {
            fieldErrors: Object.fromEntries(
              Object.entries(current).map(([field, value]) => [
                field,
                t(
                  'assets.formsHost.changedMeanwhile',
                  'Someone else changed this to "{value}". Save again to replace it.',
                  { value: valueLabel(t, field as ComparedField, value) }
                ),
              ])
            ),
          }
        }
        toast.error(
          getErrorMessage(err, t('assets.formsHost.updateFailed', 'Could not update the asset'))
        )
        return false
      } finally {
        setSubmitting(false)
      }
    },
    [editing, onChanged, t]
  )

  const confirmDelete = useCallback(async () => {
    if (!deleting) return
    setSubmitting(true)
    try {
      const result = await deleteAssetSafely(deleting.id, deleting.name, onChanged, t)
      if (result !== 'failed') setDeleting(null)
    } finally {
      setSubmitting(false)
    }
  }, [deleting, onChanged, t])

  const confirmArchive = useCallback(async () => {
    if (!deleting) return
    setSubmitting(true)
    try {
      const res = await archiveAndReport([deleting.id], onChanged, t)
      if (res.failed.length === 0) setDeleting(null)
    } finally {
      setSubmitting(false)
    }
  }, [deleting, onChanged, t])

  const dialogs = (
    <>
      <AssetFormDialogShared
        open={!!createView}
        onOpenChange={(o) => !o && setCreateView(null)}
        title={t('assets.formsHost.addTitle', 'Add {type}', {
          type: createView
            ? inSentence(typeLabel(t, createView, locale))
            : t('assets.formsHost.asset', 'asset'),
        })}
        description={t(
          'assets.formsHost.addDesc',
          'Fields left empty stay unknown; scans fill them in.'
        )}
        fields={createFields}
        assetType={createView?.type}
        assetSubType={createView?.subType}
        onSubmit={submitCreate}
        isSubmitting={submitting}
        includeGroupSelect
      />
      <AssetFormDialogShared
        open={!!editing}
        onOpenChange={(o) => !o && setEditing(null)}
        title={t('assets.formsHost.editTitle', 'Edit {name}', { name: editing?.asset.name ?? '' })}
        fields={editFields}
        asset={editing?.asset}
        assetType={editing?.asset.type}
        assetSubType={editing?.asset.subType}
        onSubmit={submitEdit}
        isSubmitting={submitting}
      />
      <AssetDeleteDialogShared
        open={!!deleting}
        onOpenChange={(o) => !o && setDeleting(null)}
        assetName={deleting?.name}
        typeName={t('assets.formsHost.asset', 'asset')}
        findingCount={deleting?.findingCount}
        onArchive={confirmArchive}
        onConfirm={confirmDelete}
        isSubmitting={submitting}
      />
    </>
  )

  return {
    openCreate: setCreateView,
    openEdit: (asset) => setEditing({ asset, view: viewForAsset(registry, asset) }),
    openDelete: setDeleting,
    dialogs,
  }
}
