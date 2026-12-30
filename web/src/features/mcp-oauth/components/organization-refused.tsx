'use client'

import { AlertTriangle } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { membershipStep } from '@/features/account/lib/membership-step'
import { twoFactorSetupHref } from '@/lib/auth/refresh-failure'
import { signOutOrSay } from '@/lib/sign-out'

interface OrganizationRefusedProps {
  organization?: { id: string; name: string; slug: string }
  /** The API's refusal code. */
  code?: string
  /** This page, to come back to (a path of this site). */
  returnTo: string
}

/**
 * Why the chosen organization would not open, with the one step that changes
 * that. No step skips the organization's rule: it is met by signing in, or by
 * setting up two-factor. An unknown code shows one sentence and no action.
 */
export function OrganizationRefused({ organization, code, returnTo }: OrganizationRefusedProps) {
  const { t } = useTranslation()
  const org = organization?.name ?? t('mcp.consent.yourOrganization', 'your organization')
  const signIn = (slug?: string) => {
    const q = new URLSearchParams({ ...(slug ? { org: slug } : {}), returnTo })
    void signOutOrSay(`/login?${q.toString()}`)
  }
  const comeBack = t(
    'mcp.consent.refused.comeBackSignIn',
    'After signing in you come back to this page.'
  )

  let title: string | null = null
  let body = comeBack
  let action: { label: string; run: () => void } | null = null
  const signInLabel = t('mcp.consent.refused.signIn', 'Sign in')

  if (code === 'OWN_SIGN_IN_REQUIRED') {
    title = t('mcp.consent.refused.ownSignIn', '{org} needs your own sign-in', { org })
    action = { label: signInLabel, run: () => signIn() }
  } else if (code === 'MFA_IDP_EVIDENCE_REQUIRED') {
    title = t('mcp.consent.refused.sso', '{org} needs you to sign in through it', { org })
    action = { label: signInLabel, run: () => signIn(organization?.slug) }
  } else {
    switch (membershipStep(code)) {
      case 'single_sign_on':
        title = t('mcp.consent.refused.sso', '{org} needs you to sign in through it', { org })
        action = { label: signInLabel, run: () => signIn(organization?.slug) }
        break
      case 'two_factor_setup':
        title = t('mcp.consent.refused.mfa', '{org} needs two-factor sign-in', { org })
        body = t(
          'mcp.consent.refused.comeBackMfa',
          'After turning it on you come back to this page.'
        )
        action = {
          label: t('mcp.consent.refused.setUpMfa', 'Turn on two-factor sign-in'),
          run: () => window.location.assign(twoFactorSetupHref(returnTo, organization?.id)),
        }
        break
      case 'two_factor_sign_in':
        title = t('mcp.consent.refused.mfa', '{org} needs two-factor sign-in', { org })
        action = { label: signInLabel, run: () => signIn() }
        break
      case 'sign_in_again':
        title = t('mcp.consent.refused.signInAgain', '{org} needs you to sign in again', { org })
        action = { label: signInLabel, run: () => signIn() }
        break
    }
  }

  return (
    <Alert role="alert">
      <AlertTriangle className="h-4 w-4 text-warning" />
      {title && <AlertTitle>{title}</AlertTitle>}
      <AlertDescription className="space-y-3">
        <p>
          {title
            ? body
            : t(
                'mcp.consent.refused.other',
                '{org} cannot be opened right now. Choose another one or ask your administrator.',
                { org }
              )}
        </p>
        {action && (
          <Button size="sm" variant="outline" onClick={action.run}>
            {action.label}
          </Button>
        )}
      </AlertDescription>
    </Alert>
  )
}
