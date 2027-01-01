import type { useTranslation } from '@/context/i18n-provider'
import { getProviderLabel } from '../types/sso.types'

type Translate = ReturnType<typeof useTranslation>['t']

/** What a test sign-in answers. */
export interface SignInTestResult {
  test_id: string
  status: 'pending' | 'passed' | 'failed'
  reason?:
    | 'provider_refused'
    | 'client_refused'
    | 'exchange_failed'
    | 'invalid_token'
    | 'email_unverified'
    | 'no_email'
    | 'profile_failed'
    | 'domain_not_allowed'
    | 'other_browser'
    | 'internal'
    | 'timeout'
  detail?: string
  email?: string
  name?: string
  domain?: string
  domain_verified?: boolean
  checked_at?: string
}

/** One sentence per failure, naming the fix. */
export function oidcTestFailureText(result: SignInTestResult, provider: string, t: Translate) {
  const p = { provider }
  switch (result.reason) {
    case 'client_refused':
      // A secret made a moment ago is refused until the provider knows it.
      if (result.detail === 'secret') {
        return t(
          'admin.oidcTest.fail.secret',
          '{provider} did not accept the secret. A new secret can take a minute to work: wait, then test again. If it still fails, check that you copied the Value, not the Secret ID.',
          p
        )
      }
      if (result.detail === 'app') {
        return t(
          'admin.oidcTest.fail.app',
          '{provider} cannot find this app in the directory. Check both IDs.',
          p
        )
      }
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
