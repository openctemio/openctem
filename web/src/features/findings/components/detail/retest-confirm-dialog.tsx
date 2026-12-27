'use client'

/** The question every console retest asks before it sends scan traffic. */

import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import type { RetestMode } from '../../api/use-finding-retests'

interface RetestConfirmDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: () => void | Promise<void>
  /** `active_check`: the optional active check, not the finding's own retest. */
  mode?: RetestMode
}

export function RetestConfirmDialog({
  open,
  onOpenChange,
  onConfirm,
  mode,
}: RetestConfirmDialogProps) {
  const { t } = useTranslation()
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={
        mode === 'active_check'
          ? t('findings.retestPanel.confirmActiveTitle', 'Run the active check now?')
          : t('findings.retestPanel.confirmTitle', 'Retest this finding now?')
      }
      desc={t(
        'findings.retestPanel.confirmDesc',
        "This sends scan traffic to the finding's target now. The result is added to the retest history, and a verified fix can move the finding."
      )}
      confirmText={t('findings.retestPanel.confirmButton', 'Send retest')}
      handleConfirm={onConfirm}
    />
  )
}
