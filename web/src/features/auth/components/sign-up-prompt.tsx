'use client'

import { TextLink } from '@/components/ui/text-link'

import { useTranslation } from '@/context/i18n-provider'
import { useCanSelfRegister } from '../hooks/use-can-self-register'
import { registerHref } from '../lib/self-register'

interface SignUpPromptProps {
  /** Where the visitor goes after signing in (an invitation link allows sign-up). */
  returnTo?: string | null
  /** Email to pre-fill on the register form. */
  email?: string | null
}

/**
 * "Don't have an account? Sign up" when the visitor may create an account
 * (open registration, or an invitation); "Need access? Request access" when
 * sign-up is closed and the installation takes access requests. Otherwise
 * nothing.
 */
export function SignUpPrompt({ returnTo, email }: SignUpPromptProps) {
  const { canRegister, canRequestAccess } = useCanSelfRegister(returnTo)
  const { t } = useTranslation()
  if (canRequestAccess) {
    return (
      <>
        {t('auth.requestAccess.prompt', 'Need access?')}{' '}
        <TextLink href="/request-access" variant="inline" className="max-sm:py-2.5">
          {t('auth.requestAccess.cta', 'Request access')}
        </TextLink>
      </>
    )
  }
  if (!canRegister) return null
  return (
    <>
      {t('auth.signUp.prompt', "Don't have an account?")}{' '}
      {/* A 36 px touch target on a phone (UX-001), the line unchanged. */}
      <TextLink href={registerHref({ returnTo, email })} variant="inline" className="max-sm:py-2.5">
        {t('auth.signUp.link', 'Sign up')}
      </TextLink>
    </>
  )
}
