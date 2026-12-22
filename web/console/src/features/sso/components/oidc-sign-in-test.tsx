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
import { getProviderLabel, type IdentityProvider } from '@/features/sso/types/sso.types'
import {
  oidcTestGap,
  useOidcSignInTest,
  type OidcTestDraft,
  type OidcTestResult,
} from '../lib/oidc-test'

type Translate = ReturnType<typeof useTranslation>['t']

/** One sentence per failure, naming the fix. */
export function oidcTestFailureText(result: OidcTestResult, provider: string, t: Translate) {
  const p = { provider }
  switch (result.reason) {
    case 'client_refused':
      return t(
        'admin.oidcTest.fail.client',
        'The client ID or the secret is wrong. Copy both again from {provider}.',
        p
      )
    case 'email_unverified':
      return provider === getProviderLabel('entra_id')
        ? t(
            'admin.oidcTest.fail.emailUnverifiedEntra',
            'The e-mail address is not proven. Add the optional claim xms_edov to the ID token.'
          )
        : t(
            'admin.oidcTest.fail.emailUnverified',
            '{provider} has not verified the e-mail address of this account.',
            p
          )
    case 'no_email':
      return t(
        'admin.oidcTest.fail.noEmail',
        '{provider} sent no e-mail address. Give the account one and allow the email scope.',
        p
      )
    case 'domain_not_allowed':
      return t(
        'admin.oidcTest.fail.domain',
        "The account's e-mail domain is not allowed. Add it to the allowed domains, or verify it for the organization."
      )
    case 'provider_refused':
      return result.detail === 'access_denied'
        ? t(
            'admin.oidcTest.fail.denied',
            '{provider} refused the sign-in. Check that the account is assigned to the app.',
            p
          )
        : t(
            'admin.oidcTest.fail.provider',
            '{provider} refused the request. Check the client ID, the redirect URI and the allowed scopes.',
            p
          )
    case 'exchange_failed':
      return t(
        'admin.oidcTest.fail.exchange',
        '{provider} did not accept the sign-in code, or could not be reached from the server.',
        p
      )
    case 'invalid_token':
      switch (result.detail) {
        case 'issuer':
          return t(
            'admin.oidcTest.fail.issuer',
            'The account belongs to another directory or site than the one entered here.'
          )
        case 'expired':
          return t(
            'admin.oidcTest.fail.expired',
            'The answer arrived too late or the server clocks differ.'
          )
        case 'missing':
          return t(
            'admin.oidcTest.fail.missing',
            '{provider} sent no ID token. Allow the openid scope.',
            p
          )
        default:
          return t(
            'admin.oidcTest.fail.token',
            'The answer of {provider} could not be verified. Check the values and test again.',
            p
          )
      }
    case 'profile_failed':
      return t(
        'admin.oidcTest.fail.profile',
        '{provider} did not send the profile. Allow the email and profile scopes.',
        p
      )
    case 'other_browser':
      return t(
        'admin.oidcTest.fail.browser',
        'The sign-in was finished in another browser. Test again and stay in the window.'
      )
    case 'timeout':
      return t('admin.samlTest.fail.timeout', 'No answer came in 10 minutes. Test again.')
    default:
      return t('admin.samlTest.fail.other', 'The test failed. Check the server log for the reason.')
  }
}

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
                  'Opens {provider}, where you sign in with a real account. We know of no lockout there that a test counts against. Nothing is saved and nobody is signed in to {product}.',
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
          <div role="status" className="space-y-1" data-testid="oidc-test-passed">
            <p className="text-body font-medium">
              {t('admin.samlTest.passed', 'Signed in as {email}', { email: result.email ?? '' })}
            </p>
            {result.domain && (
              <p className="text-body text-muted-foreground">
                {result.domain_verified
                  ? t('admin.samlTest.domainVerified', 'The domain {domain} is verified.', {
                      domain: result.domain,
                    })
                  : t(
                      'admin.samlTest.domainNotVerified',
                      'The domain {domain} is not verified yet.',
                      {
                        domain: result.domain,
                      }
                    )}
              </p>
            )}
          </div>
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
