'use client'

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingsRow } from '@/features/shared'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { setSensorIdentityPolicy, useSensorIdentityPolicy } from '@/lib/api/sensor-pairing-hooks'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, useHasPermission } from '@/lib/permissions'

const ID = 'tenant-sensor-short-install'

/**
 * "Offer the one-line install command". On (default): Add sensor shows one
 * line that pipes a script to a shell on the host. Off: it shows every step.
 * Turning it off narrows (sensors:grant:narrow); turning it on again widens
 * (sensors:grant:widen, with a recent sign-in). The API checks the same.
 */
export function SensorShortInstallPolicySwitch() {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.SensorsRead)
  const canNarrow = useHasPermission(Permission.SensorsGrantNarrow)
  const canWiden = useHasPermission(Permission.SensorsGrantWiden)
  const { data, mutate, isLoading } = useSensorIdentityPolicy(canRead)
  const [saving, setSaving] = useState(false)
  const [askOn, setAskOn] = useState(false)

  if (!canRead) return null
  const allowed = data?.short_install_allowed ?? true
  const canChange = allowed ? canNarrow : canWiden

  const onChange = async (allow: boolean) => {
    setSaving(true)
    try {
      const next = await setSensorIdentityPolicy({ short_install_allowed: allow })
      await mutate(next, { revalidate: false })
      toast.success(allow ? t('sensors.shortPolicy.onToast') : t('sensors.shortPolicy.offToast'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.shortPolicy.error')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <div data-testid="sensor-short-install-policy">
        <SettingsRow
          label={<label htmlFor={ID}>{t('sensors.shortPolicy.label')}</label>}
          hintId={`${ID}-desc`}
          hint={t('sensors.shortPolicy.description')}
        >
          <Switch
            id={ID}
            aria-describedby={`${ID}-desc`}
            checked={allowed}
            onCheckedChange={(c) => (c ? setAskOn(true) : void onChange(false))}
            disabled={!data || isLoading || saving || !canChange}
          />
        </SettingsRow>
      </div>
      <ConfirmDialog
        open={askOn}
        onOpenChange={setAskOn}
        title={t('confirm.sensorShortInstall.title')}
        desc={t('confirm.sensorShortInstall.desc')}
        confirmText={t('confirm.sensorShortInstall.btn')}
        handleConfirm={async () => {
          setAskOn(false)
          await onChange(true)
        }}
      />
    </>
  )
}
