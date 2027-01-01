'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { KeyRound, Lock } from 'lucide-react'

import Link from '@/components/link'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import {
  organizationProviderIcon,
  organizationProviderName,
} from '@/features/auth/lib/organization-provider'
import {
  EmptyState,
  ErrorState,
  SettingsBlock,
  SettingsRow,
  SettingsSection,
} from '@/features/shared'
import type { SSOLoginProviderType } from '@/features/sso/types/sso.types'
import { formatDateTime } from '@/lib/app-locale'
import { useCanMutate, usePermissions } from '@/lib/permissions'

import { useOrganizationSSO } from '../api/use-organization-sso'
import { OwnSignInSetup } from '../setup/draft-setup'
import type {
  OrganizationSSO,
  OrganizationSSOConnection,
  OrganizationSSODisconnected,
} from '../types'
import { DisconnectSSODialog } from './disconnect-sso-dialog'
import { LastConnectionDialog } from './last-connection-dialog'

type Translate = ReturnType<typeof useTranslation>['t']

function providerName(provider: string, t: Translate): string {
  return provider === 'saml'
    ? 'SAML'
    : organizationProviderName(provider as SSOLoginProviderType, t)
}

/** Without this connection a required single sign-on would have none left. */
function isLastRequired(data: OrganizationSSO, c: OrganizationSSOConnection): boolean {
  return data.sso_required && c.on && data.connections.filter((x) => x.on).length === 1
}

/**
 * Single sign-on on Settings, Sign-in: what the organization has, and, for an
 * owner, disconnecting it. Owners and administrators see it.
 */
export function OrganizationSSOSection() {
  const { t } = useTranslation()
  const { isOwner, isAtLeast } = usePermissions()
  const allowed = useCanMutate('POST /api/v1/organization/settings/sso/connections/{id}/disconnect')
  const { data, error, isLoading, mutate } = useOrganizationSSO({ enabled: isAtLeast('admin') })
  const [chosen, setChosen] = useState<OrganizationSSOConnection | null>(null)
  const [lastRefused, setLastRefused] = useState(false)

  if (!isAtLeast('admin')) return null

  const setByPlatform = data?.setup.reason === 'set_by_platform'
  const lock = data?.setup.locked ?? null
  const canDisconnect = isOwner() && allowed && !setByPlatform

  const done = (result: OrganizationSSODisconnected) => {
    setChosen(null)
    if (result.own_session_ended) {
      window.location.replace('/login')
      return
    }
    toast.success(t('orgSso.disconnected', 'Disconnected'))
    void mutate()
  }

  const press = (c: OrganizationSSOConnection) => {
    if (data && isLastRequired(data, c)) setLastRefused(true)
    else setChosen(c)
  }

  return (
    <SettingsSection
      framed
      id="single-sign-on"
      title={t('org.sso.title', 'Single sign-on')}
      description={t('orgSso.description', 'People use the account they already have at work.')}
    >
      {isLoading && (
        <SettingsBlock>
          <Skeleton className="h-10 w-full" />
        </SettingsBlock>
      )}
      {!!error && (
        <SettingsBlock>
          <ErrorState
            title={t('org.sso.title', 'Single sign-on')}
            error={error}
            onRetry={() => void mutate()}
          />
        </SettingsBlock>
      )}
      {setByPlatform && (
        <SettingsBlock>
          <Alert>
            <Lock aria-hidden />
            <AlertDescription>
              {t(
                'orgSso.setByPlatform',
                'Set by your platform administrator. You can see it here but not change it.'
              )}
            </AlertDescription>
          </Alert>
        </SettingsBlock>
      )}
      {lock && (
        <SettingsBlock>
          <Alert variant="destructive">
            <Lock aria-hidden />
            <AlertTitle>
              {t('orgSso.locked.title', 'Locked by your platform administrator')}
            </AlertTitle>
            <AlertDescription>
              <p>
                {formatDateTime(lock.at)}.{' '}
                {t('orgSso.locked.reason', 'Reason: {reason}', { reason: lock.reason })}
              </p>
              <p>
                {t(
                  'orgSso.locked.effect',
                  'You can remove connections, but not add or turn on any.'
                )}
              </p>
              <p>
                {t(
                  'orgSso.locked.ownerWay',
                  'Owners can still sign in with email, password and code.'
                )}{' '}
                <Link href="/account/security" className="font-medium underline underline-offset-2">
                  {t('orgSso.locked.check', 'Check mine')}
                </Link>
              </p>
            </AlertDescription>
          </Alert>
        </SettingsBlock>
      )}
      {data && data.connections.length === 0 && (
        <SettingsBlock>
          <EmptyState
            card={false}
            title={t('orgSso.none', 'No connection yet.')}
            // Where an owner can set one up, the rows below say how.
            description={
              data.setup.allowed
                ? undefined
                : t('orgSso.noneHow', 'To add one, contact your platform administrator.')
            }
          />
        </SettingsBlock>
      )}
      {data?.connections.map((c) => {
        const provider = providerName(c.provider, t)
        const Icon = organizationProviderIcon(c.provider as SSOLoginProviderType)
        const on = c.on && !lock
        const usage = on
          ? t('orgSso.canSignIn', '{used} of {total} people can sign in this way.', {
              used: c.can_sign_in,
              total: c.members,
            })
          : t('orgSso.usedIt', '{used} of {total} people used it.', {
              used: c.can_sign_in,
              total: c.members,
            })
        const domains = c.domains.join(', ')
        return (
          <SettingsRow
            key={c.id}
            icon={Icon ? <Icon /> : <KeyRound />}
            label={
              <span className="flex flex-wrap items-center gap-2">
                {provider}
                <Badge variant={on ? 'secondary' : 'outline'}>
                  {on ? t('orgSso.connected', 'Connected') : t('orgSso.off', 'Off')}
                </Badge>
              </span>
            }
            hint={domains ? `${domains}. ${usage}` : usage}
          >
            {canDisconnect ? (
              <Button
                variant="outline"
                size="sm"
                onClick={() => press(c)}
                aria-label={
                  on
                    ? t('orgSso.disconnectNamed', 'Disconnect {name}', {
                        name: domains || provider,
                      })
                    : t('orgSso.removeNamed', 'Remove {name}', { name: domains || provider })
                }
              >
                {on ? t('orgSso.disconnect.confirm', 'Disconnect') : t('orgSso.remove', 'Remove')}
              </Button>
            ) : undefined}
          </SettingsRow>
        )
      })}
      {data && <OwnSignInSetup data={data} isOwner={isOwner()} onChanged={() => void mutate()} />}
      {chosen && (
        <DisconnectSSODialog
          connectionId={chosen.id}
          provider={providerName(chosen.provider, t)}
          onClose={() => setChosen(null)}
          onDone={done}
          onLastConnection={() => {
            setChosen(null)
            setLastRefused(true)
          }}
        />
      )}
      {lastRefused && <LastConnectionDialog onClose={() => setLastRefused(false)} />}
    </SettingsSection>
  )
}
