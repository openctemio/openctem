'use client'

import { useState } from 'react'
import { Eye } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, usePermissions } from '@/lib/permissions'
import { keepAssetsHidden, setAssetsStatus } from '../api/triage-api'

/**
 * An asset a person archived or retired, and that is in use again: it counts
 * again, and this asks what to do. Nothing changes until somebody
 * answers.
 */
export function SeenAgainCallout({
  assetId,
  assetName = '',
  reason,
  onDone,
}: {
  assetId: string
  /** Searched on the exclusions page, so the entry that retires it is on top. */
  assetName?: string
  reason: 'archived' | 'retired'
  onDone: () => void
}) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const [busy, setBusy] = useState(false)
  const archived = reason === 'archived'

  const run = async (work: () => Promise<{ updated: number }>, done: string) => {
    setBusy(true)
    try {
      const { updated } = await work()
      if (updated === 0) {
        toast.error(t('assets.seenAgain.notChanged', 'Nothing changed. Reload the page.'))
      } else {
        toast.success(done)
      }
      onDone()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('assets.seenAgain.failed', 'Could not save your answer.'))
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <DetailCallout
      tone="info"
      icon={Eye}
      title={
        archived
          ? t('assets.seenAgain.archivedTitle', 'Archived, but seen again')
          : t('assets.seenAgain.retiredTitle', 'Retired, but seen again')
      }
    >
      <p>{t('assets.seenAgain.note', 'Its findings count again until you decide.')}</p>
      {can(Permission.AssetsWrite) && (
        <div className="mt-2 flex flex-wrap gap-2">
          {archived ? (
            <Button
              size="sm"
              disabled={busy}
              onClick={() =>
                run(
                  () => setAssetsStatus([assetId], 'active'),
                  t('assets.seenAgain.broughtBack', 'Asset is active again')
                )
              }
            >
              {t('assets.seenAgain.bringBack', 'Bring back')}
            </Button>
          ) : (
            <Button size="sm" asChild>
              <Link href={`/scope?view=out${assetName && `&q=${encodeURIComponent(assetName)}`}`}>
                {t('assets.seenAgain.openExclusions', 'Open exclusions')}
              </Link>
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() =>
              run(
                () => keepAssetsHidden([assetId]),
                t('assets.seenAgain.kept', 'It stays hidden and is not asked about again')
              )
            }
          >
            {archived
              ? t('assets.seenAgain.keepArchived', 'Keep archived')
              : t('assets.seenAgain.keepRetired', 'Keep retired')}
          </Button>
        </div>
      )}
    </DetailCallout>
  )
}
