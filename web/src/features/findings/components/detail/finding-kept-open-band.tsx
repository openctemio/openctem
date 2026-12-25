'use client'

/**
 * "Kept open": a person looked at a proposed closing and decided that the
 * finding stays open. No scan or rule closes it until a scan finds it again,
 * a person closes it, or somebody takes the choice back here
 * (findings:verify, the right that made the choice; the API decides).
 */

import { useState } from 'react'
import { UserCheck } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatRelative } from '@/lib/format-date'
import { Permission } from '@/lib/permissions'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { DISMISS_REASON_LABEL } from '@/features/closure-review/types'
import { endKeptOpen, useKeptOpen } from '../../api/use-findings-api'

export function FindingKeptOpenBand({
  findingId,
  onEnded,
}: {
  findingId: string
  /** Called after the choice was taken back (the page refreshes the finding). */
  onEnded?: () => void
}) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissions()
  const { data, mutate } = useKeptOpen(findingId)
  const [open, setOpen] = useState(false)
  const kept = data?.kept_open
  if (!kept) return null

  const end = async () => {
    try {
      await endKeptOpen(findingId)
      toast.success(t('findings.keptOpen.ended', 'No longer kept open'))
      setOpen(false)
      await mutate()
      onEnded?.()
    } catch (err) {
      toast.error(getErrorMessage(err, t('findings.keptOpen.endFailed', 'Could not take it back')))
    }
  }

  return (
    <>
      <DetailCallout
        tone="info"
        icon={UserCheck}
        label={t('findings.keptOpen.aria', 'Kept open by a person')}
        title={t('findings.keptOpen.title', 'Kept open by {name}', {
          name: kept.by_name || t('findings.activity.actor.someone', 'Someone'),
        })}
        actions={
          hasPermission(Permission.FindingsVerify) ? (
            <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
              {t('findings.keptOpen.end', 'Stop keeping open')}
            </Button>
          ) : undefined
        }
      >
        <p>
          {t(`findings.closureReview.reasons.${kept.reason}`, DISMISS_REASON_LABEL[kept.reason])}{' '}
          <span className="text-muted-foreground">({formatRelative(kept.at)})</span>
        </p>
        {kept.note && <p className="break-words whitespace-pre-wrap">{kept.note}</p>}
        <p className="text-muted-foreground">
          {t(
            'findings.keptOpen.until',
            'Kept until a scan finds it again, a requested retest passes or someone closes it.'
          )}
        </p>
      </DetailCallout>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={t('findings.keptOpen.endTitle', 'Stop keeping this finding open?')}
        desc={t('findings.keptOpen.endDesc', 'The next scan that does not find it can close it.')}
        confirmText={t('findings.keptOpen.end', 'Stop keeping open')}
        handleConfirm={end}
      />
    </>
  )
}
