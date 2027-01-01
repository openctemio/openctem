'use client'

/**
 * "Test sign-in" for an OpenID Connect provider's form: opens the provider in
 * a small window and says who signed in, or the one setting to fix.
 */

import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { getErrorMessage } from '@/lib/api/error-handler'
import { oidcTestFailureText } from '@/features/sso/lib/test-failure-text'
import { SignInTestPassed } from '@console/features/saml/components/sign-in-test-passed'
import { getProviderLabel, type IdentityProvider } from '@/features/sso/types/sso.types'
import { oidcTestGap, useOidcSignInTest, type OidcTestDraft } from '../lib/oidc-test'

export function OidcSignInTest({
  tenantId,
  draft,
  saved,
}: {
  tenantId: string
  draft: OidcTestDraft
  saved: IdentityProvider | undefined
}) {
  const { t } = useTranslation()
  const test = useOidcSignInTest(tenantId)
  const provider = getProviderLabel(draft.provider)
  const gap = oidcTestGap(draft, saved)
  const busy = test.phase === 'starting' || test.phase === 'pending'
  const { result } = test

  const run = async () => {
    try {
      const outcome = await test.start(draft)
      if (outcome === 'popup_blocked') {
        toast.error(
          t(
            'admin.samlTest.popupBlocked',
            'The test opens in a pop-up. Allow pop-ups for this page and test again.'
          )
        )
      } else if (outcome === 'app_url') {
        toast.error(
          t(
            'admin.samlTest.appUrl',
            "The console does not have the app's address. Set NEXT_PUBLIC_APP_URL on the console to the same value as APP_URL on the API."
          )
        )
      }
    } catch (e) {
      toast.error(
        getErrorMessage(e, t('admin.samlTest.startFailed', 'Could not start the test sign-in'))
      )
    }
  }

  return (
    <div className="space-y-2" data-testid="oidc-sign-in-test">
      {busy ? (
        <div className="flex flex-wrap items-center gap-3" role="status">
          <Loader2 className="h-4 w-4 animate-spin" />
          <span className="text-body">
            {t('admin.samlTest.waiting', 'Waiting for {provider}…', { provider })}
          </span>
          <Button variant="outline" size="sm" onClick={test.cancel}>
            {t('admin.samlTest.cancel', 'Cancel')}
          </Button>
        </div>
      ) : (
        <Button variant="outline" size="sm" onClick={() => void run()} disabled={gap !== null}>
          {t('admin.ssoSetup.test.run', 'Test sign-in')}
        </Button>
      )}
      {!busy && (
        <p className="text-body text-muted-foreground">
          {gap === 'secret'
            ? t(
                'admin.oidcTest.needsSecret',
                'The address changed. Enter the client secret again to test.'
              )
            : gap === 'values'
              ? t('admin.oidcTest.needsValues', 'Fill in the values above first.')
              : t(
                  'admin.oidcTest.hint',
                  'Opens {provider} to try the sign-in; nothing is saved, nobody is signed in here.',
                  { provider }
                )}
        </p>
      )}
      {!busy &&
        result &&
        (test.resultKey !== test.keyOf(draft) ? (
          <p className="text-body text-muted-foreground">
            {t('admin.samlTest.stale', 'The values changed since this test. Test sign-in again.')}
          </p>
        ) : result.status === 'passed' ? (
          <SignInTestPassed result={result} data-testid="oidc-test-passed" />
        ) : (
          <FieldError
            id={`oidc-test-${result.test_id}-error`}
            error={oidcTestFailureText(result, provider, t)}
            data-testid="oidc-test-failed"
          />
        ))}
    </div>
  )
}
