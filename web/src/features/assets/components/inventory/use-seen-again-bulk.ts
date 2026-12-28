import { useState } from 'react'
import { Archive, Eye } from 'lucide-react'
import { toast } from 'sonner'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { useTranslation } from '@/context/i18n-provider'
import { seenAgainReason } from '@/features/shared/lib/out-of-scope'
import { getErrorMessage } from '@/lib/api/error-handler'
import { keepAssetsHidden, MAX_BULK_STATUS, setAssetsStatus } from '../../api/triage-api'
import type { Asset } from '../../types/asset.types'

/**
 * The question of SeenAgainCallout, answered for a selection. Each action takes
 * only the assets it fits: keep hidden those that were seen again, bring back
 * those of them that are archived (a retired one needs its exclusion ended).
 * Neither shows when it fits none.
 */
export function useSeenAgainBulk(selected: Asset[], onDone?: () => void): ActionMenuEntry[] {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const idsOf = (reasons: string[]) =>
    selected
      .filter((a) => reasons.includes(seenAgainReason(a.outOfScopeKind) ?? ''))
      .map((a) => a.id)
  const seen = idsOf(['archived', 'retired'])
  const archived = idsOf(['archived'])

  const run = async (work: () => Promise<{ updated: number }>, done: (count: number) => string) => {
    setBusy(true)
    try {
      const { updated } = await work()
      if (updated === 0) {
        toast.error(t('assets.seenAgain.notChanged', 'Nothing changed. Reload the page.'))
      } else {
        toast.success(done(updated))
      }
      onDone?.()
    } catch (err) {
      toast.error(getErrorMessage(err, t('assets.seenAgain.failed', 'Could not save your answer.')))
    } finally {
      setBusy(false)
    }
  }
  const disabledReason = (ids: string[]) =>
    ids.length > MAX_BULK_STATUS
      ? t('assets.triage.archive.tooMany', 'Select at most {max} at once.', {
          max: MAX_BULK_STATUS,
        })
      : busy
        ? t('assets.bulk.busy', 'Another change is running')
        : undefined

  const actions: ActionMenuEntry[] = []
  if (archived.length > 0) {
    actions.push({
      id: 'seen-again-bring-back',
      section: 'triage',
      label: t('assets.seenAgain.bringBackCount', 'Bring back ({count})', {
        count: archived.length,
      }),
      icon: Eye,
      disabledReason: disabledReason(archived),
      onSelect: () =>
        void run(
          () => setAssetsStatus(archived, 'active'),
          (count) => t('assets.seenAgain.broughtBackCount', '{count} active again', { count })
        ),
    })
  }
  if (seen.length > 0) {
    actions.push({
      id: 'seen-again-keep-hidden',
      section: 'triage',
      label: t('assets.seenAgain.keepHiddenCount', 'Keep hidden ({count})', {
        count: seen.length,
      }),
      icon: Archive,
      disabledReason: disabledReason(seen),
      onSelect: () =>
        void run(
          () => keepAssetsHidden(seen),
          (count) => t('assets.seenAgain.keptCount', '{count} stay hidden', { count })
        ),
    })
  }
  return actions
}
