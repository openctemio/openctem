'use client'

import { CheckCircle2 } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'

/** A test sign-in that worked, SAML or OpenID Connect: who signed in, and the domain. */
export function SignInTestPassed({
  result,
  'data-testid': testId,
}: {
  result: { email?: string; domain?: string; domain_verified?: boolean }
  'data-testid'?: string
}) {
  const { t } = useTranslation()
  const { domain } = result
  return (
    <div role="status" className="flex items-start gap-2" data-testid={testId}>
      <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-hidden />
      <div className="min-w-0 space-y-1">
        <p className="text-body font-medium text-success">
          {t('admin.samlTest.passed', 'Signed in as {email}', { email: result.email ?? '' })}
        </p>
        {domain && (
          <p className="text-body text-muted-foreground">
            {result.domain_verified
              ? t('admin.samlTest.domainVerified', 'The domain {domain} is verified.', { domain })
              : t('admin.samlTest.domainNotVerified', 'The domain {domain} is not verified yet.', {
                  domain,
                })}
          </p>
        )}
      </div>
    </div>
  )
}
