'use client'

import {
  OrganizationSignInCard,
  PasswordCard,
  SessionsCard,
  SignInMethodsCard,
  TwoFactorCard,
  useProfile,
  useSessions,
} from '@/features/account'
import { PageStack } from '@/features/shared'

/**
 * My account → Security: password, two-factor authentication, the linked
 * Google/GitHub/Microsoft sign-in methods, the organization single sign-on
 * links and the devices signed in to the account.
 */
export default function SecurityPage() {
  const { profile } = useProfile()
  const {
    sessions,
    activeApiKeys,
    isLoading,
    error: sessionsError,
    mutate: mutateSessions,
  } = useSessions()

  return (
    <PageStack>
      <TwoFactorCard email={profile?.email} onOtherSessionsSignedOut={() => mutateSessions()} />
      <SignInMethodsCard
        leading={
          <PasswordCard
            email={profile?.email}
            isLocalAccount={profile ? profile.auth_provider === 'local' : true}
            onChanged={() => mutateSessions()}
            activeApiKeys={activeApiKeys}
          />
        }
      />
      <OrganizationSignInCard />
      <SessionsCard
        sessions={sessions}
        error={sessionsError}
        isLoading={isLoading}
        onChanged={() => mutateSessions()}
        activeApiKeys={activeApiKeys}
      />
    </PageStack>
  )
}
