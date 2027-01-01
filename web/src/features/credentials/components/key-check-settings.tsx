'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingsSection, SettingsSwitchRow } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useCanMutate } from '@/lib/permissions'
import {
  useTenantSettings,
  useUpdateSecuritySettings,
} from '@/features/organization/api/use-tenant-settings'
import { LastChanged } from '@/features/organization/components/last-changed'

const FIELDS = ['check_leaked_keys'] as const

/**
 * Settings › Leaked credentials › Keys found in source code: whether scans may
 * check that a found key still works. Off by default; only the organization's
 * owner may change it (the server asks for the second factor again), and the
 * server administrator may forbid it but never turn it on.
 */
export function KeyCheckSettings() {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id
  const canEdit = useCanMutate('PATCH /api/v1/tenants/{tenant}/settings/security')
  const { settings, mutate } = useTenantSettings(tenantId)
  const { updateSecuritySettings, isUpdating } = useUpdateSecuritySettings(tenantId)
  const [confirming, setConfirming] = useState(false)

  // Nothing is drawn until the value is known: a switch that reads "off"
  // before it loaded would be a claim.
  const security = settings?.security
  if (!security) return null
  const forbidden = security.leaked_key_check_forbidden === true
  const on = !forbidden && security.check_leaked_keys === true

  const save = async (next: boolean) => {
    setConfirming(false)
    try {
      const result = await updateSecuritySettings({ check_leaked_keys: next })
      if (result) await mutate(result, { revalidate: false })
      toast.success(
        next
          ? t('credentials.keyCheck.savedOn', 'Keys will be checked at scan time')
          : t('credentials.keyCheck.savedOff', 'Keys are no longer checked')
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('credentials.keyCheck.saveFailed', 'Could not save the setting'))
      )
    }
  }

  const help = t(
    'credentials.keyCheck.help',
    'At scan time, asks the issuer; the key never reaches {product}.'
  )
  const why = forbidden
    ? t('credentials.keyCheck.forbidden', 'Turned off by the server administrator.')
    : !canEdit
      ? t('credentials.keyCheck.ownerOnly', 'Only the organization owner can change this.')
      : ''

  return (
    <SettingsSection
      framed
      id="key-check"
      title={t('credentials.keyCheck.section', 'Keys found in source code')}
      meta={<LastChanged resourceType="tenant" resourceId={tenantId} fields={FIELDS} />}
    >
      <SettingsSwitchRow
        id="check-leaked-keys"
        label={t('credentials.keyCheck.label', 'Check if keys work')}
        hint={
          <>
            {help}
            {why && <span className="block">{why}</span>}
          </>
        }
        checked={on}
        onCheckedChange={(next) => (next ? setConfirming(true) : void save(false))}
        disabled={forbidden || !canEdit || isUpdating}
      />
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t('credentials.keyCheck.confirm.title', 'Turn on key checking?')}
        desc={
          <div className="space-y-2">
            <p>
              {t(
                'credentials.keyCheck.confirm.desc',
                'From the next scan, keys found in source code go to their issuers to be checked.'
              )}
            </p>
            <p>
              {t(
                'credentials.keyCheck.confirm.alarm',
                'The issuer may record it or raise an alarm. Turning this on is logged and owners are told.'
              )}
            </p>
          </div>
        }
        confirmText={t('credentials.keyCheck.confirm.turnOn', 'Turn on')}
        isLoading={isUpdating}
        handleConfirm={() => void save(true)}
      />
    </SettingsSection>
  )
}
