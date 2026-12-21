'use client'

import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ReasonNeededHint, useReasonNeeded } from '@/components/ui/reason-needed'
import { useTranslation } from '@/context/i18n-provider'
import {
  AssetRiskImpactNotice,
  type RiskNoticeAsset,
  type RiskNoticeState,
} from '@/features/assets/components/asset-risk-impact-notice'
import { getErrorMessage } from '@/lib/api/error-handler'
import { patch } from '@/lib/api/client'
import { useUndesignateCrownJewel } from '../api/use-crown-jewels'

/** The asset a crown-jewel dialog acts on. */
export interface CrownJewelTarget extends RiskNoticeAsset {
  name: string
}

/**
 * Mark an asset as a crown jewel: asks why it matters (kept as the business
 * impact notes). Same endpoint as the Crown jewels page; the business
 * impact score is left as stored.
 */
export function MarkCrownJewelDialog({
  asset,
  onOpenChange,
  onDone,
}: {
  asset: CrownJewelTarget | null
  onOpenChange: (open: boolean) => void
  onDone?: () => void
}) {
  const { t } = useTranslation()
  return (
    <ConfirmDialog
      open={!!asset}
      onOpenChange={onOpenChange}
      title={t('crownJewels.mark.title', 'Mark "{name}" as a crown jewel?', {
        name: asset?.name ?? '',
      })}
      desc={t(
        'crownJewels.mark.desc',
        'Its findings get a higher priority and show first. Active scans on it may need approval under your scan rules.'
      )}
      confirmText={t('crownJewels.mark.confirm', 'Mark')}
      reason={{
        required: true,
        maxLength: 2000,
        label: t('crownJewels.mark.reason', 'Why it matters'),
      }}
      handleConfirm={async (reason) => {
        if (!asset) return
        try {
          await patch(`/api/v1/assets/${asset.id}/crown-jewel`, {
            is_crown_jewel: true,
            business_impact_notes: reason ?? '',
          })
          toast.success(t('crownJewels.toast.designated', 'Asset designated as a crown jewel.'))
          onOpenChange(false)
          onDone?.()
        } catch (err) {
          toast.error(
            getErrorMessage(
              err,
              t('crownJewels.toast.designateFailed', 'Could not designate the crown jewel.')
            )
          )
        }
      }}
    />
  )
}

/**
 * Remove the crown-jewel flag: shows what the removal lowers, asks for a
 * reason when an open P0/P1 finding would drop, and says so when the
 * removal waits for a second person's approval (202). Used by the Crown
 * jewels page, the asset page and the inventory row menu.
 */
export function UnmarkCrownJewelDialog({
  asset,
  onOpenChange,
  onDone,
}: {
  asset: CrownJewelTarget | null
  onOpenChange: (open: boolean) => void
  onDone?: () => void
}) {
  const { t } = useTranslation()
  const { trigger: undesignate, isMutating } = useUndesignateCrownJewel()
  const [reason, setReason] = useState('')
  const [risk, setRisk] = useState<RiskNoticeState>({ needsReason: false, blocked: false })
  const reasonNeeded = useReasonNeeded(reason)
  const hint = risk.needsReason ? reasonNeeded : undefined
  const assetId = asset?.id
  useEffect(() => {
    setReason('')
    setRisk({ needsReason: false, blocked: false })
  }, [assetId])

  return (
    <ConfirmDialog
      open={!!asset}
      onOpenChange={onOpenChange}
      title={t('confirm.crownJewel.removeTitle', 'Remove "{name}" from your crown jewels?', {
        name: asset?.name ?? '',
      })}
      desc={t(
        'confirm.crownJewel.removeDesc',
        'Its crown-jewel tracking and protection requirements are removed. The asset itself stays, and you can designate it again later.'
      )}
      confirmText={isMutating ? t('confirm.removing', 'Removing…') : t('confirm.remove', 'Remove')}
      destructive
      isLoading={isMutating}
      disabled={risk.blocked || (risk.needsReason && !reason.trim())}
      handleConfirm={async () => {
        if (!asset) return
        try {
          const res = await undesignate({ assetId: asset.id, reason: reason.trim() || undefined })
          if (res?.pending_risk_request) {
            toast.info(
              t(
                'crownJewels.toast.removalPending',
                'Removal is pending approval. The asset stays a crown jewel until a second person approves it.'
              )
            )
          } else {
            toast.success(t('crownJewels.toast.removed', 'Crown jewel removed.'))
          }
          onOpenChange(false)
          onDone?.()
        } catch (err) {
          toast.error(
            getErrorMessage(
              err,
              t('crownJewels.toast.removeFailed', 'Could not remove the crown jewel.')
            )
          )
        }
      }}
    >
      {asset && (
        <AssetRiskImpactNotice
          asset={{ ...asset, isCrownJewel: true }}
          crownJewel={false}
          reason={reason}
          onReasonChange={setReason}
          onStateChange={setRisk}
        />
      )}
      <ReasonNeededHint id="unmark-crown-jewel-reason-needed" reason={hint} />
    </ConfirmDialog>
  )
}

/**
 * The one crown-jewel toggle: opens Mark on an asset that is not a crown
 * jewel and Remove on one that is. `target` null closes both.
 */
export function CrownJewelToggleDialogs({
  target,
  onClose,
  onDone,
}: {
  target: (CrownJewelTarget & { isCrownJewel?: boolean }) | null
  onClose: () => void
  onDone?: () => void
}) {
  const close = (open: boolean) => {
    if (!open) onClose()
  }
  return (
    <>
      <MarkCrownJewelDialog
        asset={target && !target.isCrownJewel ? target : null}
        onOpenChange={close}
        onDone={onDone}
      />
      <UnmarkCrownJewelDialog
        asset={target?.isCrownJewel ? target : null}
        onOpenChange={close}
        onDone={onDone}
      />
    </>
  )
}
