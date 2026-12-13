'use client'

import { Mail } from 'lucide-react'

import { SafeExternalLink } from '@/components/safe-external-link'
import { useBrand } from '@/context/brand-provider'
import { useTranslation } from '@/context/i18n-provider'
import { DEFAULT_BRAND, type Brand } from '@/lib/brand'

/**
 * How to reach the person who runs this installation: the support page or
 * e-mail the platform administrator set in the console (Branding). Null when
 * neither was set (the built-in address is the product's, not theirs).
 */
export function installationContact(
  brand: Pick<Brand, 'supportUrl' | 'supportEmail'>
): { href: string; mail: boolean } | null {
  if (brand.supportUrl) return { href: brand.supportUrl, mail: false }
  if (brand.supportEmail && brand.supportEmail !== DEFAULT_BRAND.supportEmail) {
    return { href: `mailto:${brand.supportEmail}`, mail: true }
  }
  return null
}

/** "Contact the administrator" link, when the installation names a contact. */
export function InstallationContactLink({ className }: { className?: string }) {
  const { t } = useTranslation()
  const contact = installationContact(useBrand())
  if (!contact) return null
  return (
    <SafeExternalLink
      href={contact.href}
      urlOptions={{ allowMailto: contact.mail, allowRelative: false }}
      className={className ?? 'inline-flex items-center gap-1.5 font-medium underline'}
    >
      <Mail className="size-4" aria-hidden />
      {t('org.onboarding.contactAdmin', 'Contact the administrator')}
    </SafeExternalLink>
  )
}
