'use client'

import { Fragment, type ReactNode } from 'react'

import { TEXT_LINK_CLASS } from '@/components/ui/text-link'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'

/**
 * Where the operator's terms and privacy policy live (admin console, System >
 * Legal): documents hosted elsewhere or the built-in templates at /terms and
 * /privacy. The server pages pass them in (src/lib/legal.ts); the notice shows
 * only what is configured, so nothing links to a 404.
 */

interface LegalNoticeProps {
  /** What the visitor is doing: clicking sign in, or creating an account. */
  kind: 'signIn' | 'register'
  termsUrl?: string
  privacyUrl?: string
  className?: string
}

// On a phone the links get vertical padding: a 36 px touch target (MVP
// standard, UX-001) without changing the line they sit in.
const linkClass = `${TEXT_LINK_CLASS.inline} max-sm:py-2.5`

const FALLBACKS = {
  signIn: {
    both: 'By clicking sign in, you agree to our {terms} and {privacy}.',
    terms: 'By clicking sign in, you agree to our {terms}.',
    privacy: 'By clicking sign in, you agree to our {privacy}.',
  },
  register: {
    both: 'By creating an account, you agree to our {terms} and {privacy}.',
    terms: 'By creating an account, you agree to our {terms}.',
    privacy: 'By creating an account, you agree to our {privacy}.',
  },
} as const

/** "By <action>, you agree to our Terms of Service and Privacy Policy." */
export function LegalNotice({ kind, termsUrl = '', privacyUrl = '', className }: LegalNoticeProps) {
  const { t } = useTranslation()
  if (!termsUrl && !privacyUrl) return null

  const which = termsUrl && privacyUrl ? 'both' : termsUrl ? 'terms' : 'privacy'
  const links: Record<string, ReactNode> = {
    '{terms}': termsUrl ? (
      <a href={termsUrl} target="_blank" rel="noopener noreferrer" className={linkClass}>
        {t('auth.legal.terms', 'Terms of service')}
      </a>
    ) : null,
    '{privacy}': privacyUrl ? (
      <a href={privacyUrl} target="_blank" rel="noopener noreferrer" className={linkClass}>
        {t('auth.legal.privacy', 'Privacy policy')}
      </a>
    ) : null,
  }
  const text = t(`auth.legal.${kind}.${which}`, FALLBACKS[kind][which])

  return (
    // data-slot: the entry frame hides its own footer links while this line
    // shows them, so the same two links never appear twice on one screen.
    <p data-slot="legal-notice" className={cn('text-cap text-muted-foreground', className)}>
      {text.split(/(\{terms\}|\{privacy\})/).map((part, i) => (
        <Fragment key={i}>{part in links ? links[part] : part}</Fragment>
      ))}
    </p>
  )
}
