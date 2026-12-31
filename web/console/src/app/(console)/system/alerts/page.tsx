'use client'

import { useTranslation } from '@/context/i18n-provider'
import { SettingsPage } from '@/features/shared'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import {
  useAlertDestinations,
  useAlertWebhook,
} from '@console/features/admin-console/api/use-platform-settings'
import { AlertDestinationsList } from '@console/features/admin-console/components/alert-destinations-list'
import { AlertWebhookForm } from '@console/features/admin-console/components/alert-webhook-form'
import { adminHas } from '@console/features/admin-console/types'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'

/** Settings > Alerts: where alerts go, whether they arrive, and the webhook. */
export default function AlertsSettingsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const webhook = useAlertWebhook()
  const destinations = useAlertDestinations()
  const error = webhook.error ?? destinations.error
  const canEdit = adminHas(me, 'platform.settings.general.write')
  const reload = () => {
    void webhook.mutate()
    void destinations.mutate()
  }
  return (
    <SettingsPage
      title={t('admin.alerts.destinations', 'Alert destinations')}
      state={error ? 'error' : webhook.data && destinations.data ? 'ready' : 'loading'}
      error={error}
      onRetry={reload}
      readOnly={!canEdit && <RoleRequiredNotice permission="platform.settings.general.write" />}
    >
      {destinations.data && (
        <AlertDestinationsList
          destinations={destinations.data.destinations}
          canEdit={canEdit}
          onChanged={() => void destinations.mutate()}
        />
      )}
      {webhook.data && (
        <AlertWebhookForm settings={webhook.data} canEdit={canEdit} onSaved={reload} />
      )}
    </SettingsPage>
  )
}
