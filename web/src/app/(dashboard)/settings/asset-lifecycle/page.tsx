'use client'

import { useCallback, useState } from 'react'
import { toast } from 'sonner'
import { useSWRConfig } from 'swr'
import { PlayCircle } from 'lucide-react'
import { NoAccessState, SettingsPage, SettingsSaveBar } from '@/features/shared'
import { Button } from '@/components/ui/button'
import {
  LifecycleSettingsForm,
  useAssetLifecycleSettings,
  DEFAULT_LIFECYCLE_SETTINGS,
  OwnerConfirmationSection,
  ownerConfirmationError,
  ownerConfirmationFormFrom,
  ownerConfirmationPayload,
  updateOwnerConfirmationSettings,
  useOwnerConfirmationSettings,
  OWNER_CONFIRMATION_MAX_DAYS,
  OWNER_CONFIRMATION_MIN_DAYS,
  type LifecycleFormStatus,
  type OwnerConfirmationForm,
} from '@/features/asset-lifecycle'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useTenant } from '@/context/tenant-provider'
import { usePermissions, Permission } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'

const FORM_ID = 'asset-lifecycle-form'

export default function AssetLifecycleSettingsPage() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canRead = can(Permission.TeamUpdate)
  const { currentTenant } = useTenant()
  const { data, error, isLoading, mutate } = useAssetLifecycleSettings()
  const [status, setStatus] = useState<LifecycleFormStatus>({ dirty: false, submitting: false })
  const [dryRunOpen, setDryRunOpen] = useState(false)
  // Discard remounts the form on the saved settings.
  const [resets, setResets] = useState(0)
  const onStatusChange = useCallback((s: LifecycleFormStatus) => setStatus(s), [])

  // The owner confirmation section is saved by the same bar as the form.
  const { mutate: globalMutate } = useSWRConfig()
  const { data: ownerData, mutate: mutateOwner } = useOwnerConfirmationSettings()
  const ownerBaseline = ownerConfirmationFormFrom(ownerData ?? {})
  const [ownerForm, setOwnerForm] = useState<OwnerConfirmationForm | null>(null)
  const [ownerSaving, setOwnerSaving] = useState(false)
  const ownerValue = ownerForm ?? ownerBaseline
  const ownerDirty =
    ownerForm !== null && JSON.stringify(ownerForm) !== JSON.stringify(ownerBaseline)

  const saveAll = async () => {
    if (!currentTenant) return
    if (ownerDirty) {
      if (ownerConfirmationError(ownerValue)) {
        toast.error(
          t(
            'settings.assetLifecycle.ownerConfirmation.invalid',
            'Days must be a whole number between {min} and {max}.',
            { min: OWNER_CONFIRMATION_MIN_DAYS, max: OWNER_CONFIRMATION_MAX_DAYS }
          )
        )
        return
      }
      try {
        setOwnerSaving(true)
        const saved = await updateOwnerConfirmationSettings(
          currentTenant.id,
          ownerConfirmationPayload(ownerValue)
        )
        await mutateOwner(saved, false)
        void globalMutate(`/api/v1/tenants/${currentTenant.id}/settings/owner-confirmation`)
        setOwnerForm(null)
        toast.success(
          t('settings.assetLifecycle.ownerConfirmation.saved', 'Owner confirmation settings saved')
        )
      } catch (err) {
        toast.error(getErrorMessage(err))
        return
      } finally {
        setOwnerSaving(false)
      }
    }
    if (status.dirty) {
      ;(document.getElementById(FORM_ID) as HTMLFormElement | null)?.requestSubmit()
    }
  }

  const formReady = canRead && !error && !isLoading

  return (
    <SettingsPage
      title={t('settings.assetLifecycle.title', 'Asset lifecycle')}
      description={t(
        'settings.assetLifecycle.description',
        'Mark assets as stale when no scan or integration has seen them for a while.'
      )}
      actions={
        formReady && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => setDryRunOpen(true)}
            disabled={status.submitting || !currentTenant}
          >
            <PlayCircle className="h-4 w-4" />
            {t('settings.assetLifecycle.runDryRun', 'Run dry run')}
          </Button>
        )
      }
      state={!canRead ? 'ready' : error ? 'error' : isLoading ? 'loading' : 'ready'}
      error={error}
      onRetry={() => void mutate()}
    >
      {!canRead ? (
        <NoAccessState title={t('settings.assetLifecycle.errorName', 'asset lifecycle settings')} />
      ) : (
        <LifecycleSettingsForm
          key={resets}
          initial={data ?? DEFAULT_LIFECYCLE_SETTINGS}
          formId={FORM_ID}
          onStatusChange={onStatusChange}
          dryRunOpen={dryRunOpen}
          onDryRunOpenChange={setDryRunOpen}
        />
      )}
      {formReady && <OwnerConfirmationSection value={ownerValue} onChange={setOwnerForm} />}
      {formReady && (
        <SettingsSaveBar
          dirty={status.dirty || ownerDirty}
          saving={status.submitting || ownerSaving}
          onSave={() => void saveAll()}
          saveDisabled={!currentTenant}
          onDiscard={() => {
            setResets((n) => n + 1)
            setOwnerForm(null)
          }}
        />
      )}
    </SettingsPage>
  )
}
