'use client'

/**
 * The Single sign-on tab of an organization in the admin console: which
 * identity provider the organization uses, then that provider's setup as
 * numbered steps with their real state (design:
 * server/docs/how-to/configure-entraid.md).
 *
 * Every administrator who can open the tab sees the same steps and states.
 * One without the SSO permission sees saved values as text, and each action
 * names the role that can do it (or offers the elevation) instead of being
 * hidden. The API is the only authority: every write keeps its permission,
 * step-up and audit (and an owner's approval when the organization has one).
 */

import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { OptionCards, type OptionCard } from '@/components/ui/option-cards'
import { Skeleton } from '@/components/ui/skeleton'
import { TextLink } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import { ErrorState } from '@/features/shared'
import { GuidedStep, GuidedSteps } from '@/features/shared/components/guided-step'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useSSOEnforcement } from '@console/features/admin-console/api/use-admin-organizations'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'
import { SSOEnforcementControl } from '@console/features/admin-console/components/sso-enforcement-control'
import type { AdminOrganization } from '@console/features/admin-console/types'
import {
  usePendingSSOChanges,
  useSamlConfig,
  useSpMetadata,
} from '@console/features/saml/api/use-saml-config'
import { createSamlAddress } from '@console/features/saml/lib/saml-metadata'
import { SamlConfigForm, SSO_WRITE } from '@console/features/saml/components/saml-config-form'
import { useOrgIdentityProviders } from '@console/features/sso/api/use-org-identity-providers'
import { CopyableValue } from '@console/features/sso/components/copyable-value'
import { IdentityProvidersPanel } from '@console/features/sso/components/identity-providers-panel'
import { PendingSSOChangesNotice } from '@console/features/sso-approvals/components/pending-sso-changes-notice'
import {
  AddDomainDialog,
  DnsInstructions,
  VerifiedDomainsList,
  useVerifiedDomains,
} from '@console/features/verified-domains'
import {
  SSO_METHODS,
  domainStepState,
  isSamlMethod,
  methodInUse,
  oidcStepState,
  parseMethod,
  pendingKinds,
  samlVendorOf,
  testSignInUrl,
  type SSOMethod,
} from '../lib/sso-setup'
import { useStepStateLabel } from './step-state-label'
import { SignInLockNotice } from '@console/features/sso-lock/components/sign-in-lock-notice'

interface SSOGuidedSetupProps {
  org: AdminOrganization
  /** The session holds platform.tenants.sso.write. */
  canManage: boolean
  onChanged: () => void
}

export function SSOGuidedSetup({ org, canManage, onChanged }: SSOGuidedSetupProps) {
  const { t } = useTranslation()
  const pickerId = useId()
  const { data: saml } = useSamlConfig(org.id)
  const { data: providers, appUrl } = useOrgIdentityProviders(org.id)
  const [rawMethod, setMethod] = useUrlFilter('idp', '')
  const { data: sp, mutate: mutateSp } = useSpMetadata(org.id)
  const [addressPending, setAddressPending] = useState(false)
  const inUse = methodInUse(saml, providers)
  const method = parseMethod(rawMethod) || inUse

  const samlInUse = saml && saml.idp_entity_id.trim() ? samlVendorOf(saml.idp_entity_id) : ''
  const oidcInUse = (providers ?? []).length > 0
  // Unknown until both are read: locking by itself is offered only when none is on.
  const connectionOn =
    saml === undefined || providers === undefined
      ? undefined
      : !!saml?.enabled || providers.some((p) => p.is_active)
  const inUseTag = <Badge variant="secondary">{t('admin.ssoSetup.inUse', 'In use')}</Badge>
  // Picking a SAML provider reserves the sign-in address when there is none:
  // one audited write, on the click only (never when the page is viewed).
  const pick = async (next: SSOMethod) => {
    setMethod(next)
    if (!canManage || !isSamlMethod(next) || addressPending) return
    if (sp === null || sp?.has_address) return
    setAddressPending(true)
    try {
      // Picked before the page knew whether there is an address: ask first.
      const known = sp ?? (await mutateSp())
      if (!known || known.has_address) return
      await mutateSp(await createSamlAddress(org.id), { revalidate: false })
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t('admin.samlConfigForm.createAddressFailed', 'Could not create the SAML address')
        )
      )
    } finally {
      setAddressPending(false)
    }
  }
  const options: OptionCard<SSOMethod>[] = SSO_METHODS.map((m) => ({
    key: m,
    label: methodLabel(m, t),
    hint: methodHint(m, t),
    tag:
      samlInUse === m || (m === 'oidc' && oidcInUse) ? (
        inUseTag
      ) : m === 'entra' ? (
        <Badge variant="outline">{t('admin.ssoSetup.recommended', 'Recommended')}</Badge>
      ) : undefined,
  }))

  return (
    <>
      {!canManage && (
        <p className="text-body text-muted-foreground">
          {t(
            'admin.ssoSetup.readOnly',
            "You can view this organization's single sign-on setup. Each step says who can change it."
          )}
        </p>
      )}
      <SignInLockNotice
        tenantId={org.id}
        organization={org.name}
        canManage={canManage}
        connectionOn={connectionOn}
        onChanged={onChanged}
      />
      <PendingSSOChangesNotice tenantId={org.id} appUrl={appUrl || sp?.base_url} />
      <Card>
        <CardHeader>
          <CardTitle id={pickerId}>
            {t('admin.ssoSetup.pickerTitle', 'Which identity provider does the organization use?')}
          </CardTitle>
          <CardDescription>
            {t(
              'admin.ssoSetup.pickerHint',
              "Choose one to see its setup steps. SAML is the simplest: the platform keeps only the provider's public signing certificates, no secret."
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <OptionCards
            value={method}
            onChange={pick}
            options={options}
            labelledBy={pickerId}
            className="sm:grid-cols-2 xl:grid-cols-3"
            data-testid="sso-method-picker"
          />
        </CardContent>
      </Card>
      {method && (
        <Card data-testid="sso-setup-steps">
          <CardHeader>
            <CardTitle>
              {t('admin.ssoSetup.stepsTitle', 'Set up {provider}', {
                provider: methodLabel(method, t),
              })}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {isSamlMethod(method) && (
              <p className="mb-4 text-body text-muted-foreground">
                {t(
                  'admin.ssoSetup.samlPasswords',
                  'People who already have a password here cannot use SAML yet. New people can. For people with a password, choose OIDC.'
                )}
              </p>
            )}
            <GuidedSteps>
              {isSamlMethod(method) ? (
                <SamlConfigForm
                  tenantId={org.id}
                  organization={org.name}
                  tenantSlug={org.slug}
                  vendor={method}
                  canManage={canManage}
                  ownerCount={org.owner_count}
                  addressPending={addressPending}
                  onChanged={onChanged}
                />
              ) : (
                <OidcStep
                  tenantId={org.id}
                  organization={org.name}
                  canManage={canManage}
                  ownerCount={org.owner_count}
                  onChanged={onChanged}
                />
              )}
              <SharedSteps
                org={org}
                first={isSamlMethod(method) ? 5 : 2}
                saml={isSamlMethod(method)}
                appUrl={appUrl}
                canManage={canManage}
                onChanged={onChanged}
              />
            </GuidedSteps>
          </CardContent>
        </Card>
      )}
    </>
  )
}

type Translate = ReturnType<typeof useTranslation>['t']

export function methodLabel(m: SSOMethod, t: Translate): string {
  switch (m) {
    case 'entra':
      return t('admin.ssoSetup.method.entra', 'Microsoft Entra ID')
    case 'okta':
      return t('admin.ssoSetup.method.okta', 'Okta')
    case 'google':
      return t('admin.ssoSetup.method.google', 'Google Workspace')
    case 'saml':
      return t('admin.ssoSetup.method.saml', 'Other SAML')
    case 'oidc':
      return t('admin.ssoSetup.method.oidc', 'OIDC (advanced)')
  }
}

function methodHint(m: SSOMethod, t: Translate): string {
  switch (m) {
    case 'saml':
      return t(
        'admin.ssoSetup.hint.saml',
        'Any SAML 2.0 identity provider with a metadata file or URL. No secret to store.'
      )
    case 'oidc':
      return t(
        'admin.ssoSetup.hint.oidc',
        'Entra ID, Okta or Google Workspace over OIDC. Needs a client secret, stored encrypted.'
      )
    default:
      return t('admin.ssoSetup.hint.samlVendor', 'SAML, no secret to store')
  }
}

/** OIDC: register the app at the provider, then enter its details (one panel per provider). */
function OidcStep({
  tenantId,
  organization,
  canManage,
  ownerCount,
  onChanged,
}: {
  tenantId: string
  organization: string
  canManage: boolean
  ownerCount: number
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const stateLabel = useStepStateLabel()
  const { data: providers } = useOrgIdentityProviders(tenantId)
  const { data: pending } = usePendingSSOChanges(tenantId)
  const state = oidcStepState(providers, pendingKinds(pending?.changes).oidc)
  return (
    <GuidedStep
      as="li"
      n={1}
      id={id}
      title={t('admin.ssoSetup.oidc.title', 'Register the app at the provider and connect it')}
      state={state}
      stateLabel={stateLabel(state)}
    >
      <p className="text-body text-muted-foreground">
        {t(
          'admin.ssoSetup.oidc.hint',
          'Open the provider below. It lists the redirect URI and the claims to set at the provider, with copy buttons, then the client ID, the secret and the directory to enter here.'
        )}{' '}
        {ownerCount > 0 &&
          t(
            'admin.ssoSetup.oidc.ownerApproves',
            'An owner of the organization approves the change before it takes effect.'
          )}
      </p>
      <IdentityProvidersPanel
        tenantId={tenantId}
        organization={organization}
        canManage={canManage}
        onChanged={onChanged}
      />
    </GuidedStep>
  )
}

/** The steps every method ends with: verify the domain, test, and (optionally) require SSO. */
function SharedSteps({
  org,
  first,
  saml,
  appUrl,
  canManage,
  onChanged,
}: {
  org: AdminOrganization
  first: number
  /** SAML tests inside its own steps, so the test step below is for OIDC only. */
  saml: boolean
  appUrl: string | undefined
  canManage: boolean
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const ids = { domain: useId(), test: useId(), require: useId() }
  const stateLabel = useStepStateLabel()
  const { data: domains, error, isLoading, mutate } = useVerifiedDomains(org.id)
  const { data: pending } = usePendingSSOChanges(org.id)
  const { data: enforcement } = useSSOEnforcement(org.id)
  const { data: sp } = useSpMetadata(org.id)
  const refresh = () => void mutate()

  const domainState = domainStepState(domains, pendingKinds(pending?.changes).domain)
  const unverified = (domains ?? []).filter((d) => d.status !== 'verified' && d.instructions)
  const testState = enforcement?.readiness?.admin_sso_signin ? 'done' : 'todo'
  const signInUrl = testSignInUrl(appUrl || sp?.base_url, org.slug)
  const requireState = org.sso_enforced ? 'done' : 'todo'
  const hasVerifiedDomain = (domains ?? []).some((d) => d.status === 'verified')

  return (
    <>
      <GuidedStep
        as="li"
        n={first}
        id={ids.domain}
        title={t('admin.ssoSetup.domain.title', 'Verify the email domain')}
        state={domainState}
        stateLabel={stateLabel(domainState)}
      >
        <p className="text-body text-muted-foreground">
          {t(
            'admin.ssoSetup.domain.hint',
            'New people join through single sign-on only with an email address at a domain the organization has proven it owns. Publish the TXT record at the DNS provider, then verify.'
          )}
        </p>
        {error ? (
          <ErrorState
            title={t('admin.organizationsDetailPage.verifiedDomains2', 'verified domains')}
            error={error}
            onRetry={refresh}
          />
        ) : isLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : (
          <div className="space-y-4">
            {unverified.map((d) =>
              d.instructions ? (
                <div key={d.id} className="space-y-2">
                  <p className="text-body font-medium">
                    {t('admin.ssoSetup.domain.publish', 'TXT record for {domain}', {
                      domain: d.domain,
                    })}
                  </p>
                  <DnsInstructions instructions={d.instructions} />
                </div>
              ) : null
            )}
            {(domains ?? []).length > 0 && (
              <VerifiedDomainsList
                tenantId={org.id}
                domains={domains ?? []}
                onChanged={refresh}
                canManage={canManage}
              />
            )}
            {canManage ? (
              <AddDomainDialog tenantId={org.id} onAdded={refresh} />
            ) : (
              <RoleRequiredNotice permission={SSO_WRITE} variant="step" />
            )}
          </div>
        )}
      </GuidedStep>

      {!saml && (
        <GuidedStep
          as="li"
          n={first + 1}
          id={ids.test}
          title={t('admin.ssoSetup.firstSignIn.title', 'Sign in once')}
          state={testState}
          stateLabel={stateLabel(testState)}
        >
          <p className="text-body text-muted-foreground">
            {t(
              'admin.ssoSetup.test.hint',
              'Open the sign-in page in a private window and sign in with an account of the organization. An owner or admin must do this once before single sign-on can be required.'
            )}
          </p>
          {signInUrl ? (
            <div className="space-y-2">
              <TextLink href={signInUrl} external variant="inline">
                {t('admin.ssoSetup.test.open', 'Open the sign-in page')}
              </TextLink>
              <CopyableValue
                label={t('admin.ssoSetup.test.url', 'Sign-in page')}
                value={signInUrl}
              />
            </div>
          ) : (
            <p className="text-body text-muted-foreground">
              {t(
                'admin.ssoSetupGuide.noAppUrl',
                'The public address of the app is not set. Set APP_URL on the API to see the addresses to register.'
              )}
            </p>
          )}
        </GuidedStep>
      )}

      <GuidedStep
        as="li"
        n={saml ? first + 1 : first + 2}
        id={ids.require}
        title={t('admin.ssoSetup.require.title', 'Require single sign-on')}
        state={requireState}
        stateLabel={
          requireState === 'done'
            ? stateLabel(requireState)
            : t('admin.ssoSetup.state.optional', 'Optional')
        }
      >
        <SSOEnforcementControl
          org={org}
          canManage={canManage}
          hasVerifiedDomain={isLoading || error ? undefined : hasVerifiedDomain}
          onChanged={onChanged}
        />
      </GuidedStep>
    </>
  )
}
