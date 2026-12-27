'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useState } from 'react'
import { toast } from 'sonner'
import { Switch } from '@/components/ui/switch'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { DETAIL_CHECK_ICON } from '@/features/shared/components/detail-checklist'
import { cn } from '@/lib/utils'
import { setSSOEnforcement, useSSOEnforcement } from '../api/use-admin-organizations'
import { AdminApiError } from '@console/lib/admin-api/client'
import type { AdminOrganization } from '../types'
import { RoleRequiredNotice } from './role-required-notice'

interface SSOEnforcementControlProps {
  org: AdminOrganization
  canManage: boolean
  /** Whether a domain is verified for SSO (unknown: the check is not listed). */
  hasVerifiedDomain?: boolean
  onChanged: () => void
}

/**
 * Require members of the organization to sign in with SSO: the last, optional
 * step of the guided SSO setup. Its preconditions are shown as checks. The
 * API refuses to enable it without a usable SSO path, a verified domain, an
 * owner or admin who has signed in through the identity provider, and an
 * owner with two-factor authentication (owner break-glass is a password and
 * that second factor), so this can never lock everyone out. Turning it on
 * revokes the user API keys and connector grants that exist at that moment
 * unless the box is unticked.
 */
export function SSOEnforcementControl({
  org,
  canManage,
  hasVerifiedDomain,
  onChanged,
}: SSOEnforcementControlProps) {
  const { t } = useTranslation()

  const [busy, setBusy] = useState(false)
  const [confirmOff, setConfirmOff] = useState(false)
  const [revoke, setRevoke] = useState(true)
  const hasSSO = org.saml_enabled || org.active_identity_providers > 0
  const { data: state, mutate: refreshState } = useSSOEnforcement(org.id)
  const readiness = state?.readiness
  // Unknown until the API answers: the switch stays off, and the API checks again.
  const ready = !!readiness && readiness.admin_sso_signin && readiness.owner_second_factor
  const credentialCount = readiness ? readiness.api_keys + readiness.connector_grants : 0

  const toggle = async (enforced: boolean, revokeNow?: boolean) => {
    setBusy(true)
    try {
      const result = enforced
        ? await setSSOEnforcement(org.id, true, revokeNow ?? revoke)
        : await setSSOEnforcement(org.id, false)
      void refreshState()
      toast.success(
        enforced
          ? t('admin.ssoEnforcementCard.ssoSignInIsNow', 'SSO sign-in is now required')
          : t(
              'admin.ssoEnforcementCard.passwordSignInIsAllowed',
              'Password sign-in is allowed again'
            )
      )
      if (result?.ended?.failed) {
        toast.warning(
          t(
            'admin.ssoEnforcementCard.revokeFailed',
            'The existing API keys and AI connections were not revoked.'
          ),
          {
            duration: Infinity,
            action: {
              label: t('admin.ssoEnforcementCard.revokeAgain', 'Try again'),
              onClick: () => void toggle(true, true),
            },
          }
        )
      }
      onChanged()
    } catch (e) {
      toast.error(
        e instanceof AdminApiError
          ? e.message
          : t(
              'admin.ssoEnforcementCard.couldNotChangeSsoEnforcement',
              'Could not change SSO enforcement'
            )
      )
    } finally {
      setBusy(false)
      setConfirmOff(false)
    }
  }

  const checks: { key: string; ok: boolean; text: string }[] = [
    {
      key: 'sso',
      ok: hasSSO,
      text: hasSSO
        ? t('admin.ssoEnforcementCard.ssoReady', 'Single sign-on is set up and turned on.')
        : t(
            'admin.ssoEnforcementCard.configureSamlOrAnOidc',
            'Configure SAML or an OIDC provider first.'
          ),
    },
  ]
  if (hasVerifiedDomain !== undefined) {
    checks.push({
      key: 'domain',
      ok: hasVerifiedDomain,
      text: hasVerifiedDomain
        ? t('admin.ssoEnforcementCard.domainDone', 'A domain is verified for SSO.')
        : t('admin.ssoEnforcementCard.domainMissing', 'Verify at least one domain for SSO.'),
    })
  }
  if (readiness) {
    checks.push(
      {
        key: 'admin',
        ok: readiness.admin_sso_signin,
        text: readiness.admin_sso_signin
          ? t(
              'admin.ssoEnforcementCard.adminSignInDone',
              'An owner or admin has signed in through the identity provider.'
            )
          : t(
              'admin.ssoEnforcementCard.adminSignInMissing',
              'Waiting for an owner or admin to sign in through the identity provider once.'
            ),
      },
      {
        key: 'owner2fa',
        ok: readiness.owner_second_factor,
        text: readiness.owner_second_factor
          ? t(
              'admin.ssoEnforcementCard.ownerFactorDone',
              'An owner has two-factor authentication, so emergency sign-in for owners works.'
            )
          : t(
              'admin.ssoEnforcementCard.ownerFactorMissing',
              'Waiting for an owner to turn on two-factor authentication.'
            ),
      }
    )
  }

  return (
    <div className="space-y-3">
      <p className="text-body text-muted-foreground">
        {t(
          'admin.ssoEnforcementCard.membersMustSignInThrough',
          "Members must sign in through the organization's identity provider. An owner can still get in with a password and their second factor, and that is recorded."
        )}
      </p>
      {!org.sso_enforced && (
        <ul
          className="space-y-1.5 text-body"
          aria-label={t('admin.ssoEnforcementCard.checks', 'Before it can be required')}
        >
          {checks.map((c) => {
            const { icon: Icon, className } = DETAIL_CHECK_ICON[c.ok ? 'ok' : 'info']
            return (
              <li key={c.key} className="flex items-start gap-2" data-ok={c.ok}>
                <Icon className={cn('mt-0.5 size-4 shrink-0', className)} aria-hidden />
                <span className={cn(!c.ok && 'text-muted-foreground')}>{c.text}</span>
              </li>
            )
          })}
        </ul>
      )}
      <div className="flex items-center justify-between gap-4 rounded-md border p-3">
        <p className="text-body font-medium">
          {org.sso_enforced
            ? t('admin.ssoEnforcementCard.required', 'Required')
            : t('admin.ssoEnforcementCard.notRequired', 'Not required')}
        </p>
        {canManage && (
          <Switch
            checked={org.sso_enforced}
            disabled={busy || (!org.sso_enforced && (!hasSSO || !ready))}
            onCheckedChange={(v) => {
              // Turning enforcement off weakens sign-in, so it asks first; turning it on is one click.
              if (v) void toggle(true)
              else setConfirmOff(true)
            }}
            aria-label={t('admin.ssoEnforcementCard.requireSingleSignOn', 'Require single sign-on')}
          />
        )}
      </div>
      {canManage && !org.sso_enforced && readiness && credentialCount > 0 && (
        <div className="flex items-start gap-2 text-body">
          <Checkbox
            id={`revoke-${org.id}`}
            checked={revoke}
            onCheckedChange={(v) => setRevoke(v === true)}
            disabled={busy}
          />
          <Label htmlFor={`revoke-${org.id}`} className="font-normal leading-snug">
            {t(
              'admin.ssoEnforcementCard.revokeCredentials',
              'Revoke the {keys} API keys and {grants} AI connections that exist now. Keys and connections made later from an SSO sign-in keep working.',
              { keys: readiness.api_keys, grants: readiness.connector_grants }
            )}
          </Label>
        </div>
      )}
      {!canManage && <RoleRequiredNotice permission="platform.tenants.sso.write" variant="step" />}
      <ConfirmDialog
        open={confirmOff}
        onOpenChange={(open) => !busy && setConfirmOff(open)}
        destructive
        title={t('admin.ssoEnforcementCard.offTitle', 'Allow password sign-in for {name}?', {
          name: org.name,
        })}
        desc={t(
          'admin.ssoEnforcementCard.offDesc',
          'Members can sign in with a password again and no longer have to use the identity provider. The SSO configuration is kept, and you can require SSO again at any time.'
        )}
        confirmText={t('admin.ssoEnforcementCard.offButton', 'Allow password sign-in')}
        isLoading={busy}
        handleConfirm={() => toggle(false)}
      />
    </div>
  )
}
