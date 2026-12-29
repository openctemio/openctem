import type { ComponentType, SVGProps } from 'react'

import { IconGoogle, IconMicrosoft } from '@/assets/brand-icons'
import type { SSOLoginProviderType } from '@/features/sso/types/sso.types'

/**
 * How the sign-in page names an organization's identity provider: the company
 * people know, never the name an administrator typed (it can hold the
 * organization's name, and this page is open to everyone).
 */
const NAMES: Record<Exclude<SSOLoginProviderType, 'saml'>, string> = {
  entra_id: 'Microsoft',
  google_workspace: 'Google',
  okta: 'Okta',
}

const ICONS: Partial<Record<SSOLoginProviderType, ComponentType<SVGProps<SVGSVGElement>>>> = {
  entra_id: IconMicrosoft,
  google_workspace: IconGoogle,
}

type Translate = (key: string, fallback: string) => string

export function organizationProviderName(provider: SSOLoginProviderType, t: Translate): string {
  return provider === 'saml'
    ? t('auth.login.yourOrganization', 'your organization')
    : (NAMES[provider] ?? t('auth.login.yourOrganization', 'your organization'))
}

/** The provider's icon; none for a provider without one here. */
export function organizationProviderIcon(provider: SSOLoginProviderType) {
  return ICONS[provider]
}
