'use client'

import { useTranslation } from '@/context/i18n-provider'
import { SettingsPage } from '@/features/shared'
import { useOrganizationSetup } from '@console/features/admin-console/api/use-organization-setup'
import { useAdmin } from '@console/features/admin-console/components/admin-console-shell'
import { OrganizationSetupSettings } from '@console/features/admin-console/components/organization-setup-settings'
import { adminHas } from '@console/features/admin-console/types'

/**
 * System -> Sign-in: what organizations can use to sign in. Any administrator
 * sees it; super admins change it.
 */
export default function SignInSettingsPage() {
  const { t } = useTranslation()
  const me = useAdmin()
  const { data, error, isLoading, mutate } = useOrganizationSetup()
  const canEdit = adminHas(me, 'platform.settings.signup.write')
  return (
    <SettingsPage
      title={t('admin.orgSignIn.title', 'Sign-in')}
      state={error ? 'error' : isLoading || !data ? 'loading' : 'ready'}
      error={error}
      onRetry={() => void mutate()}
      readOnly={
        !canEdit &&
        t('admin.settings.superAdminOnly', 'Only a super admin can change this setting.')
      }
    >
      {data && (
        <OrganizationSetupSettings
          settings={data}
          canEdit={canEdit}
          onChanged={() => void mutate()}
        />
      )}
    </SettingsPage>
  )
}
