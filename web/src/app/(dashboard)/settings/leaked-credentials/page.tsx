'use client'

import { useTranslation } from '@/context/i18n-provider'
import { KEY_CHECK_SHOWN } from '@/config/key-check'
import { NoAccessState, SettingsPage } from '@/features/shared'
import {
  CredentialStorageSettingsForm,
  KeyCheckSettings,
  useCredentialSettings,
} from '@/features/credentials'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { usePermissions, Permission } from '@/lib/permissions'

/**
 * Settings > Leaked credentials (owners and administrators): whether imported
 * leaked secret values are kept (credentials module) and, once KEY_CHECK_SHOWN,
 * whether scans may check that a key found in source code still works. The
 * second does not depend on the module: keys in code are found by code scans.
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
      description={
        KEY_CHECK_SHOWN
          ? t(
              'credentials.settings.descriptionWithKeyCheck',
              'How found keys are checked and secret values kept.'
            )
          : t(
              'credentials.settings.description',
              'What is kept when a leaked credential is imported.'
            )
      }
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
          {KEY_CHECK_SHOWN && <KeyCheckSettings />}
          {storage && data && (
            <CredentialStorageSettingsForm settings={data} onSaved={(s) => void mutate(s, false)} />
          )}
        </>
      )}
    </SettingsPage>
  )
}
