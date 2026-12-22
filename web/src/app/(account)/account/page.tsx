'use client'

import { Check } from 'lucide-react'
import { Mail, Phone, UserRound } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Skeleton } from '@/components/ui/skeleton'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import { SettingsEditRow, SettingsGroup } from '@/features/shared'
import { DeleteAccountCard, useProfile, useUpdateProfile } from '@/features/account'
import { useTranslation } from '@/context/i18n-provider'
import { identityProviderLabel } from '@/lib/identity-provider-label'

/**
 * Account > Profile (docs/specs/account-area.md, R6, R9): the name, the
 * address and the phone as rows read first, each edited in its own row, and
 * Delete account last in a card of its own.
 */
export default function ProfilePage() {
  const { t } = useTranslation()
  const { profile, isLoading, isError, error, mutate } = useProfile()
  const { updateProfile } = useUpdateProfile()

  if (isLoading) return <Skeleton className="h-40 w-full" />
  if (isError) {
    return (
      <Alert variant="destructive">
        <AlertDescription>
          {t('account.profile.loadFailed', 'Could not load the profile: {message}', {
            message: error?.message || t('account.unknownError', 'Unknown error'),
          })}
        </AlertDescription>
      </Alert>
    )
  }

  const managedBy =
    profile?.auth_provider && profile.auth_provider !== 'local'
      ? identityProviderLabel(profile.auth_provider, t)
      : null
  const save = (field: 'name' | 'phone') => async (value: string) => {
    const result = await updateProfile({ [field]: value })
    if (result) mutate(result)
  }

  return (
    <>
      <SettingsGroup label={t('account.area.nav.profile', 'Profile')}>
        <SettingsEditRow
          icon={<UserRound />}
          label={t('account.profile.fullName', 'Full name')}
          value={profile?.name && profile.name !== profile.email ? profile.name : ''}
          emptyText={t('account.profile.notSet', 'Not set')}
          maxLength={255}
          readOnlyNote={
            managedBy
              ? t('account.profile.managedBy', 'Managed by {provider}', { provider: managedBy })
              : undefined
          }
          onSave={save('name')}
        />
        <SettingsEditRow
          icon={<Mail />}
          readOnly
          label={t('account.profile.email', 'E-mail')}
          value={profile?.email}
          emptyText={t('account.profile.notSet', 'Not set')}
          badge={
            profile?.email_verified ? (
              <StatusLozenge
                tone="resolved"
                icon={Check}
                label={t('account.profile.verified', 'Verified')}
              />
            ) : (
              <StatusLozenge
                tone="accepted"
                label={t('account.profile.unverified', 'Unverified')}
              />
            )
          }
          onSave={async () => undefined}
        />
        <SettingsEditRow
          icon={<Phone />}
          readOnly={!!managedBy}
          type="tel"
          maxLength={50}
          label={t('account.profile.phone', 'Phone number')}
          value={profile?.phone}
          emptyText={t('account.profile.notSet', 'Not set')}
          onSave={save('phone')}
        />
      </SettingsGroup>

      <DeleteAccountCard email={profile?.email} />
    </>
  )
}
