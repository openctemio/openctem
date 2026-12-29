'use client'

/**
 * A save that would replace a version the person never saw
 * (server docs/specs/dashboard-two-editors.md): the server stores nothing, and
 * the person chooses. Their changes stay on the page until they do.
 */

import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import type { CreateDashboardInput, Dashboard } from '../api/dashboards.types'
import { createDashboard, fetchMyDashboards } from '../api/use-dashboards-api'
import { uniqueDashboardName } from '../lib/unique-name'

/** changed: saved again since it was opened. gone: deleted, or no longer theirs to see. */
export type SaveConflict = 'changed' | 'gone'

export function saveConflictOf(error: unknown): SaveConflict | null {
  const e = error as { code?: unknown; statusCode?: unknown } | null
  if (e?.code === 'DASHBOARD_CHANGED') return 'changed'
  return e?.statusCode === 404 ? 'gone' : null
}

export function SaveConflictDialog({
  conflict,
  onClose,
  mine,
  onReload,
  onCopied,
}: {
  conflict: SaveConflict | null
  onClose: () => void
  /** What the person tried to save. */
  mine: () => CreateDashboardInput
  /** Drops the person's version and shows the stored one. */
  onReload: () => void
  /** The person's version is stored as a dashboard of their own. */
  onCopied: (copy: Dashboard) => void
}) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const saveCopy = async () => {
    setBusy(true)
    try {
      const input = mine()
      const taken = (await fetchMyDashboards()).data.map((d) => d.name)
      // Room for the suffix and a number within the 100 characters of a name.
      const base = t('dashboards.conflict.copyName', '{name} (my version)', {
        name: input.name.slice(0, 80),
      })
      const copy = await createDashboard({
        ...input,
        name: uniqueDashboardName(input.name, taken, base),
      })
      toast.success(t('dashboards.conflict.copied', 'Saved as "{name}"', { name: copy.name }))
      onCopied(copy)
    } catch (e) {
      toast.error(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  const gone = conflict === 'gone'
  return (
    <AlertDialog open={conflict !== null} onOpenChange={(open) => !open && !busy && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {gone
              ? t('dashboards.conflict.goneTitle', 'This dashboard is no longer available')
              : t('dashboards.conflict.title', 'This dashboard has a newer version')}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {gone ? (
              t('dashboards.conflict.goneDesc', 'It was deleted or you can no longer open it.')
            ) : (
              <>
                {t('dashboards.conflict.desc', 'Someone saved it while you were editing.')}{' '}
                {t(
                  'dashboards.conflict.descLoss',
                  'If you load the newer version, your changes are lost.'
                )}
              </>
            )}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>
            {t('dashboards.editor.keepEditing', 'Keep editing')}
          </AlertDialogCancel>
          {!gone && (
            <Button type="button" variant="outline" disabled={busy} onClick={onReload}>
              {t('dashboards.conflict.reload', 'Load the newer version')}
            </Button>
          )}
          <Button type="button" disabled={busy} onClick={() => void saveCopy()}>
            {t('dashboards.conflict.keep', 'Save mine as a copy')}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
