'use client'

import { KeyRound, Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { SSOLoginProviderType, SSOProviderInfo } from '@/features/sso/types/sso.types'
import { organizationProviderIcon, organizationProviderName } from '../lib/organization-provider'

/** The sign-in buttons of one organization, one per identity provider. */
export function OrganizationProviderButtons({
  providers,
  primary = false,
  disabled,
  loadingProvider,
  onSelect,
}: {
  providers: SSOProviderInfo[]
  /** The page is this organization's: its first button is the page's main action. */
  primary?: boolean
  disabled: boolean
  loadingProvider: SSOLoginProviderType | null
  onSelect: (provider: SSOProviderInfo) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="grid gap-2">
      {providers.map((provider, i) => {
        const Icon = organizationProviderIcon(provider.provider) ?? KeyRound
        return (
          <Button
            key={provider.id}
            variant={primary && i === 0 ? 'signal' : 'outline'}
            type="button"
            disabled={disabled}
            onClick={() => onSelect(provider)}
          >
            {loadingProvider === provider.provider ? (
              <Loader2 aria-hidden className="size-4 animate-spin" />
            ) : (
              <Icon aria-hidden className="size-4" />
            )}
            <span>
              {t('auth.login.continueWith', 'Continue with {provider}', {
                provider: organizationProviderName(provider.provider, t),
              })}
            </span>
          </Button>
        )
      })}
    </div>
  )
}
