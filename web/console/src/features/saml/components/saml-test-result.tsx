'use client'

/**
 * What a test sign-in reports: who signed in and for which domain, or one
 * plain sentence naming the setting to fix. A test never creates a session,
 * a user or a membership.
 */

import { FieldError } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import type { SamlTestResult } from '@console/features/saml/lib/saml-metadata'

type Translate = ReturnType<typeof useTranslation>['t']

/** One sentence per failure, naming the fix. `provider` is the provider's name in a sentence. */
export function samlTestFailureText(
  result: SamlTestResult,
  provider: string,
  t: Translate
): string {
  const p = { provider }
  let text: string
  switch (result.reason) {
    case 'no_stable_id':
      text = t(
        'admin.samlTest.fail.noStableId',
        '{provider} sent no permanent user ID. Set the name identifier format to Persistent and test again.',
        p
      )
      break
    case 'no_email':
      text = t(
        'admin.samlTest.fail.noEmail',
        '{provider} sent no e-mail address. Add the e-mail claim.',
        p
      )
      break
    case 'entra_mismatch':
      text = t(
        'admin.samlTest.fail.entraMismatch',
        "The response's directory does not match. Import the metadata of this directory again."
      )
      break
    case 'timeout':
      text = t('admin.samlTest.fail.timeout', 'No answer came in 10 minutes. Test again.')
      break
    case 'invalid_response':
      switch (result.detail) {
        case 'signature':
          text = t(
            'admin.samlTest.fail.signature',
            'The response was not signed with the certificate from the metadata. Import the metadata again.'
          )
          break
        case 'issuer':
          text = t(
            'admin.samlTest.fail.issuer',
            'The response came from a different issuer than the metadata. Import the metadata again.'
          )
          break
        case 'audience':
        case 'destination':
          text = t(
            'admin.samlTest.fail.audience',
            '{provider} has a different Identifier or Reply URL. Copy both again from step 1.',
            p
          )
          break
        case 'expired':
          text = t(
            'admin.samlTest.fail.expired',
            'The response arrived too late or the server clocks differ.'
          )
          break
        case 'request':
        case 'replayed':
          text = t(
            'admin.samlTest.fail.replayed',
            'The test link was used twice or expired. Test again.'
          )
          break
        default:
          text = t(
            'admin.samlTest.fail.other',
            'The test failed. Check the server log for the reason.'
          )
      }
      break
    default:
      text = t('admin.samlTest.fail.other', 'The test failed. Check the server log for the reason.')
  }
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export function SamlTestResultView({
  result,
  provider,
}: {
  result: SamlTestResult
  provider: string
}) {
  const { t } = useTranslation()
  if (result.status === 'passed') {
    return (
      <div role="status" className="space-y-1" data-testid="saml-test-passed">
        <p className="text-body font-medium">
          {t('admin.samlTest.passed', 'Signed in as {email}', { email: result.email ?? '' })}
        </p>
        {result.domain && (
          <p className="text-body text-muted-foreground">
            {result.domain_verified
              ? t('admin.samlTest.domainVerified', 'The domain {domain} is verified.', {
                  domain: result.domain,
                })
              : t('admin.samlTest.domainNotVerified', 'The domain {domain} is not verified yet.', {
                  domain: result.domain,
                })}
          </p>
        )}
      </div>
    )
  }
  return (
    <FieldError
      id={`saml-test-${result.test_id}-error`}
      error={samlTestFailureText(result, provider, t)}
      data-testid="saml-test-failed"
    />
  )
}
