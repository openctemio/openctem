'use client'

import { useTranslation } from '@/context/i18n-provider'
import { NoAccessState, SettingsPage } from '@/features/shared'
import {
  CredentialStorageSettingsForm,
  KeyCheckSettings,
  useCredentialSettings,
} from '@/features/credentials'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { usePermissions, Permission } from '@/lib/permissions'

/**
 * Settings > Leaked credentials (owners and administrators): whether scans may
 * check that a key found in source code still works, and, with the
 * credentials module on, whether imported leaked secret values are kept. The
 * first does not depend on the module: keys in code are found by code scans.
 */
export default function LeakedCredentialSettingsPage() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canManage = can(Permission.TeamUpdate)
  const storage = useModuleEnabled('credentials') && canManage
  const { data, error, isLoading, mutate } = useCredentialSettings({ isPaused: () => !storage })

  return (
    <SettingsPage
      title={t('credentials.settings.title', 'Leaked credentials')}
      description={t(
        'credentials.settings.description',
        'How found keys are checked and secret values kept.'
      )}
      state={!storage ? 'ready' : error ? 'error' : isLoading || !data ? 'loading' : 'ready'}
      error={error}
      onRetry={() => void mutate()}
    >
      {!canManage ? (
        <NoAccessState
          title={t('credentials.settings.loadError', 'the leaked credential settings')}
          permission={Permission.TeamUpdate}
        />
      ) : (
        <>
          <KeyCheckSettings />
          {storage && data && (
            <CredentialStorageSettingsForm settings={data} onSaved={(s) => void mutate(s, false)} />
          )}
        </>
      )}
    </SettingsPage>
  )
}
