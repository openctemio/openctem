'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsSwitchRow } from '@/features/shared'
import { saveSecondApproval, useSecondApproval } from '../api/use-platform-settings'
import {
  ReasonConfirmDialog,
  SettingChangedLine,
  handleSaveConflict,
} from './console-setting-parts'

/**
 * Security > Approvals: whether opening a private network range and giving a
 * platform role also need another platform owner. Off until a platform owner
 * turns it on, which needs another owner who can approve; turning it off asks
 * that owner too (the console's approval prompt opens when the API answers
 * so). Shows nothing while the setting is unknown.
 */
export function SecondApprovalSwitch({ enabled = true }: { enabled?: boolean }) {
  const { t } = useTranslation()
  const { data, mutate } = useSecondApproval(enabled)
  const [pending, setPending] = useState<boolean | null>(null)
  if (!data) return null

  const blocked = !data.enabled && !data.can_enable
  const hint = blocked
    ? t('admin.secondApproval.needOwner', 'Add another platform owner first')
    : data.enabled
      ? t(
          'admin.secondApproval.hintOn',
          'Another platform owner approves both. Turning this off needs their approval too.'
        )
      : t(
          'admin.secondApproval.hintOff',
          'One owner can do both. The other administrators are always told.'
        )

  const save = async (reason: string) => {
    if (pending === null) return
    try {
      await saveSecondApproval({ enabled: pending, reason, version: data.version })
      toast.success(t('admin.secondApproval.saved', 'Saved'))
      await mutate()
    } catch (e) {
      if (
        handleSaveConflict(
          e,
          () => void mutate(),
          t(
            'admin.settings.conflict',
            'Another administrator changed this setting. The latest values are shown.'
          )
        )
      )
        return
      throw e
    }
  }

  return (
    <>
      <SettingsSwitchRow
        label={t('admin.secondApproval.label', 'Networks and roles too')}
        hint={
          <>
            {hint}
            <SettingChangedLine change={data} />
          </>
        }
        checked={data.enabled}
        disabled={blocked}
        onCheckedChange={setPending}
      />
      <ReasonConfirmDialog
        open={pending !== null}
        onOpenChange={(open) => !open && setPending(null)}
        title={
          pending
            ? t('admin.secondApproval.confirmOnTitle', 'Turn on the second approval?')
            : t('admin.secondApproval.confirmOffTitle', 'Turn off the second approval?')
        }
        desc={
          pending
            ? t(
                'admin.secondApproval.confirmOnDesc',
                'Opening a private network range and giving a platform role will need another platform owner.'
              )
            : t(
                'admin.secondApproval.confirmOffDesc',
                'Another platform owner must approve this first.'
              )
        }
        confirmText={
          pending
            ? t('admin.secondApproval.confirmOn', 'Turn on')
            : t('admin.secondApproval.confirmOff', 'Turn off')
        }
        destructive={pending === false}
        onConfirm={save}
      />
    </>
  )
}
