'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { ChevronDown, Loader2, Save, Trash2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { getErrorMessage } from '@/lib/api/error-handler'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import {
  createOrgIdentityProvider,
  deleteOrgIdentityProvider,
  updateOrgIdentityProvider,
  useOrgIdentityProviders,
} from '../api/use-org-identity-providers'
import { EntraDirectoryField } from './entra-directory-field'
import { OidcSignInTest } from './oidc-sign-in-test'
import { ProviderSetupGuide } from './provider-setup-guide'
import { SetupValues } from '@console/features/sso-setup/components/setup-values'
import { TurnOffConnectionAction } from '@console/features/sso-lock/components/turn-off-connection'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'
import { TonePill } from '@/features/shared/components/tone-pill'
import { pendingProviders } from '@console/features/sso-setup/lib/sso-setup'
import { entraNeedsDirectoryId } from '../lib/entra-directory'
import { usePendingSSOChanges } from '@console/features/saml/api/use-saml-config'
import {
  isPendingSSOChange,
  PENDING_SSO_MESSAGE,
} from '@/features/sso-approvals/api/use-sso-changes'
import {
  SSO_PROVIDERS,
  SSO_DEFAULT_ROLES,
  getProviderLabel,
  type IdentityProvider,
  type SSOProviderType,
} from '@/features/sso/types/sso.types'
import { useTranslation } from '@/context/i18n-provider'

/** The comma-separated domain field as a list. */
function parseDomains(text: string): string[] {
  return text
    .split(',')
    .map((d) => d.trim())
    .filter(Boolean)
}

interface IdentityProvidersPanelProps {
  /** Organization being configured. */
  tenantId: string
  /** The organization's name. */
  organization: string
  /** False for a read-only administrator: saved values are shown as text. */
  canManage: boolean
  /** Called after a provider is saved or removed. */
  onChanged?: () => void
}

/**
 * OIDC identity providers (Microsoft Entra ID, Okta, Google Workspace) for
 * one organization. Configured by the platform administrator in the admin
 * console (RFC-022); this section used to live in the tenant's own settings.
 */
export function IdentityProvidersPanel({
  tenantId,
  organization,
  canManage,
  onChanged,
}: IdentityProvidersPanelProps) {
  const { t } = useTranslation()
  // SSO Identity Providers state
  const { data: identityProviders, appUrl, mutate: mutateIdPs } = useOrgIdentityProviders(tenantId)
  const { data: pending, mutate: mutatePending } = usePendingSSOChanges(tenantId)
  const waiting = pendingProviders(pending?.changes)
  const [ssoExpandedProvider, setSsoExpandedProvider] = useState<SSOProviderType | null>(null)
  const [ssoForms, setSsoForms] = useState<
    Record<
      string,
      {
        display_name: string
        client_id: string
        client_secret: string
        tenant_identifier: string
        directory_domain: string
        allowed_domains: string
        auto_provision: boolean
        default_role: string
        is_active: boolean
        /** What is_active was when the form was filled: only a change of it is sent. */
        was_active: boolean
      }
    >
  >({})
  const [ssoSaving, setSsoSaving] = useState<string | null>(null)
  const [ssoDeleteTarget, setSsoDeleteTarget] = useState<IdentityProvider | null>(null)

  // SSO helper: get existing provider config by type
  const getIdpByType = (type: SSOProviderType): IdentityProvider | undefined =>
    identityProviders?.find((p) => p.provider === type)

  // SSO helper: get or initialize form state for a provider type
  const getSsoForm = (type: SSOProviderType) => {
    if (ssoForms[type]) return ssoForms[type]
    const existing = getIdpByType(type)
    if (existing) {
      return {
        display_name: existing.display_name,
        client_id: existing.client_id,
        client_secret: '',
        tenant_identifier: existing.tenant_identifier || '',
        directory_domain: existing.directory_domain || '',
        allowed_domains: existing.allowed_domains?.join(', ') || '',
        auto_provision: existing.auto_provision,
        default_role: existing.default_role,
        is_active: existing.is_active,
        was_active: existing.is_active,
      }
    }
    const info = SSO_PROVIDERS.find((p) => p.value === type)
    return {
      display_name: info?.label || '',
      client_id: '',
      client_secret: '',
      tenant_identifier: '',
      directory_domain: '',
      allowed_domains: '',
      auto_provision: true,
      default_role: 'viewer',
      is_active: true,
      was_active: true,
    }
  }

  const updateSsoForm = (type: SSOProviderType, field: string, value: string | boolean) => {
    const current = getSsoForm(type)
    setSsoForms((prev) => ({ ...prev, [type]: { ...current, [field]: value } }))
  }

  const updateDirectory = (type: SSOProviderType, directory: string, domain: string) => {
    const next = { ...getSsoForm(type), tenant_identifier: directory, directory_domain: domain }
    setSsoForms((prev) => ({ ...prev, [type]: next }))
  }

  const handleSaveSSO = async (type: SSOProviderType) => {
    const form = getSsoForm(type)
    if (!form.client_id) {
      toast.error(t('admin.identityProvidersPanel.clientIdIsRequired', 'Client ID is required'))
      return
    }

    setSsoSaving(type)
    try {
      const existing = getIdpByType(type)
      const allowedDomains = parseDomains(form.allowed_domains)

      if (existing) {
        // Update existing
        const res = await updateOrgIdentityProvider(tenantId, existing.id, {
          display_name: form.display_name,
          client_id: form.client_id,
          client_secret: form.client_secret || undefined,
          tenant_identifier: form.tenant_identifier || undefined,
          // Only a new pair is sent: a stored domain that has moved since must
          // not stop an unrelated change.
          directory_domain:
            form.directory_domain !== (existing.directory_domain ?? '')
              ? form.directory_domain
              : undefined,
          allowed_domains: allowedDomains,
          auto_provision: form.auto_provision,
          default_role: form.default_role,
          is_active: form.is_active !== form.was_active ? form.is_active : undefined,
        })
        if (isPendingSSOChange(res)) {
          toast.info(t('admin.identityProvidersPanel.pendingChange', PENDING_SSO_MESSAGE))
        } else {
          toast.success(
            t('admin.identityProvidersPanel.providerUpdated', '{provider} updated', {
              provider: getProviderLabel(type),
            })
          )
        }
      } else {
        // Create new
        if (!form.client_secret) {
          toast.error(
            t(
              'admin.identityProvidersPanel.clientSecretIsRequiredFor',
              'Client Secret is required for new providers'
            )
          )
          setSsoSaving(null)
          return
        }
        const res = await createOrgIdentityProvider(tenantId, {
          provider: type,
          display_name: form.display_name,
          client_id: form.client_id,
          client_secret: form.client_secret,
          tenant_identifier: form.tenant_identifier || undefined,
          directory_domain: form.directory_domain || undefined,
          allowed_domains: allowedDomains.length > 0 ? allowedDomains : undefined,
          auto_provision: form.auto_provision,
          default_role: form.default_role,
        })
        if (isPendingSSOChange(res)) {
          toast.info(t('admin.identityProvidersPanel.pendingChange', PENDING_SSO_MESSAGE))
        } else {
          toast.success(
            t('admin.identityProvidersPanel.providerConfigured', '{provider} configured', {
              provider: getProviderLabel(type),
            })
          )
        }
      }
      await mutateIdPs()
      void mutatePending()
      onChanged?.()
      // Clear form cache so it reloads from API
      setSsoForms((prev) => {
        const next = { ...prev }
        delete next[type]
        return next
      })
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('admin.identityProvidersPanel.failedToSaveProvider', 'Failed to save {provider}', {
            provider: getProviderLabel(type),
          })
        )
      )
    } finally {
      setSsoSaving(null)
    }
  }

  const handleDeleteSSO = async () => {
    if (!ssoDeleteTarget) return
    try {
      await deleteOrgIdentityProvider(tenantId, ssoDeleteTarget.id)
      await mutateIdPs()
      onChanged?.()
      // Clear form cache
      setSsoForms((prev) => {
        const next = { ...prev }
        delete next[ssoDeleteTarget.provider]
        return next
      })
      toast.success(
        t('admin.identityProvidersPanel.providerRemoved', '{provider} removed', {
          provider: getProviderLabel(ssoDeleteTarget.provider),
        })
      )
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('admin.identityProvidersPanel.failedToDeleteProvider', 'Failed to delete provider')
        )
      )
    } finally {
      setSsoDeleteTarget(null)
    }
  }

  return (
    <>
      <div className="space-y-3">
        {SSO_PROVIDERS.map((providerDef) => {
          const existing = getIdpByType(providerDef.value)
          const isConfigured = !!existing
          const isExpanded = ssoExpandedProvider === providerDef.value
          const form = getSsoForm(providerDef.value)
          const isSaving = ssoSaving === providerDef.value
          const secretError = fieldErrorProps(
            `idp-${providerDef.value}-secret`,
            existing?.client_secret_unreadable
              ? t(
                  'admin.identityProvidersPanel.clientSecretUnreadableNotice',
                  'Sign-in through this provider is refused: the stored client secret cannot be read. Enter the client secret again and save.'
                )
              : null
          )

          return (
            <Collapsible
              key={providerDef.value}
              open={isExpanded}
              onOpenChange={(open) => setSsoExpandedProvider(open ? providerDef.value : null)}
            >
              <div className="rounded-lg border">
                <CollapsibleTrigger asChild>
                  <button
                    type="button"
                    className="flex w-full flex-wrap items-center justify-between gap-x-3 gap-y-2 p-4 text-start hover:bg-accent/50 transition-colors"
                  >
                    <div className="flex min-w-0 flex-1 basis-20 items-center gap-3">
                      <div>
                        <p className="font-medium">{providerDef.label}</p>
                        <p className="text-muted-foreground text-xs">{providerDef.description}</p>
                      </div>
                    </div>
                    <div className="ms-auto flex items-center gap-2">
                      {waiting.has(providerDef.value) && (
                        <TonePill
                          tone="warning"
                          label={t(
                            'admin.pendingSsoChangesNotice.waitingForAnOwnerS',
                            "Waiting for an owner's approval"
                          )}
                        />
                      )}
                      {isConfigured &&
                      entraNeedsDirectoryId(providerDef.value, existing.tenant_identifier) ? (
                        <Badge variant="destructive">
                          {t('admin.identityProvidersPanel.needsDirectoryId', 'Needs directory ID')}
                        </Badge>
                      ) : existing?.client_secret_unreadable ? (
                        <Badge variant="destructive">
                          {t(
                            'admin.identityProvidersPanel.needsClientSecret',
                            'Needs client secret'
                          )}
                        </Badge>
                      ) : isConfigured ? (
                        <Badge variant={existing.is_active ? 'default' : 'secondary'}>
                          {existing.is_active
                            ? t('admin.identityProvidersPanel.active', 'Active')
                            : t('admin.identityProvidersPanel.inactive', 'Inactive')}
                        </Badge>
                      ) : waiting.has(providerDef.value) ? null : (
                        <Badge variant="outline" className="text-muted-foreground">
                          {t('admin.identityProvidersPanel.notSetUp', 'Not set up')}
                        </Badge>
                      )}
                      <ChevronDown
                        className={`h-4 w-4 text-muted-foreground transition-transform ${isExpanded ? 'rotate-180' : ''}`}
                      />
                    </div>
                  </button>
                </CollapsibleTrigger>

                <CollapsibleContent>
                  <div className="border-t px-4 pb-4 pt-3 space-y-4">
                    <ProviderSetupGuide provider={providerDef.value} appUrl={appUrl} />
                    {canManage ? (
                      <>
                        <div className="grid gap-4 sm:grid-cols-2">
                          <div className="space-y-2">
                            <Label>
                              {t('admin.identityProvidersPanel.displayName', 'Display name')}
                            </Label>
                            <Input
                              value={form.display_name}
                              onChange={(e) =>
                                updateSsoForm(providerDef.value, 'display_name', e.target.value)
                              }
                              placeholder={t(
                                'admin.identityProvidersPanel.corporateSso',
                                'Corporate SSO'
                              )}
                              disabled={!canManage}
                            />
                          </div>
                          <div className="space-y-2">
                            {providerDef.value === 'entra_id' ? (
                              <EntraDirectoryField
                                tenantId={tenantId}
                                value={{
                                  directory: form.tenant_identifier,
                                  domain: form.directory_domain,
                                }}
                                saved={
                                  existing && {
                                    directory: existing.tenant_identifier,
                                    domain: existing.directory_domain ?? '',
                                  }
                                }
                                onChange={(v) =>
                                  updateDirectory(providerDef.value, v.directory, v.domain)
                                }
                              />
                            ) : (
                              <>
                                <Label>
                                  {providerDef.value === 'okta'
                                    ? t('admin.identityProvidersPanel.oktaOrgUrl', 'Okta Org URL')
                                    : t(
                                        'admin.identityProvidersPanel.workspaceDomain',
                                        'Workspace domain'
                                      )}
                                </Label>
                                <Input
                                  value={form.tenant_identifier}
                                  onChange={(e) =>
                                    updateSsoForm(
                                      providerDef.value,
                                      'tenant_identifier',
                                      e.target.value
                                    )
                                  }
                                  placeholder={
                                    providerDef.value === 'okta'
                                      ? 'https://dev-123456.okta.com'
                                      : 'example.com'
                                  }
                                />
                              </>
                            )}
                            {isConfigured &&
                              entraNeedsDirectoryId(
                                providerDef.value,
                                existing.tenant_identifier
                              ) && (
                                <p className="text-destructive text-sm" role="alert">
                                  {t(
                                    'admin.identityProvidersPanel.directoryIdRequiredNotice',
                                    'Sign-in through this provider is refused: members see "SSO not configured". Enter the directory ID or its domain and save.'
                                  )}
                                </p>
                              )}
                          </div>
                        </div>

                        <div className="grid gap-4 sm:grid-cols-2">
                          <div className="space-y-2">
                            <Label>{t('admin.identityProvidersPanel.clientId', 'Client ID')}</Label>
                            <Input
                              value={form.client_id}
                              onChange={(e) =>
                                updateSsoForm(providerDef.value, 'client_id', e.target.value)
                              }
                              placeholder={t(
                                'admin.identityProvidersPanel.applicationClientId',
                                'Application (client) ID'
                              )}
                              disabled={!canManage}
                            />
                          </div>
                          <div className="space-y-2">
                            <Label>
                              {t('admin.identityProvidersPanel.clientSecret', 'Client secret')}
                            </Label>
                            <Input
                              type="password"
                              value={form.client_secret}
                              onChange={(e) =>
                                updateSsoForm(providerDef.value, 'client_secret', e.target.value)
                              }
                              {...secretError.control}
                              placeholder={
                                isConfigured
                                  ? t(
                                      'admin.identityProvidersPanel.leaveEmptyToKeepCurrent',
                                      'Leave empty to keep current'
                                    )
                                  : t(
                                      'admin.identityProvidersPanel.clientSecretValue',
                                      'Client secret value'
                                    )
                              }
                              disabled={!canManage}
                            />
                            <FieldError {...secretError.message} />
                          </div>
                        </div>

                        <div className="space-y-2">
                          <Label>
                            {t(
                              'admin.identityProvidersPanel.allowedEmailDomains',
                              'Allowed email domains'
                            )}
                          </Label>
                          <Input
                            value={form.allowed_domains}
                            onChange={(e) =>
                              updateSsoForm(providerDef.value, 'allowed_domains', e.target.value)
                            }
                            placeholder={t(
                              'admin.identityProvidersPanel.exampleComCorpExampleCom',
                              'example.com, corp.example.com'
                            )}
                            disabled={!canManage}
                          />
                          <p className="text-muted-foreground text-xs">
                            {t(
                              'admin.identityProvidersPanel.commaSeparatedLeaveEmptyTo',
                              'Comma-separated. Leave empty to allow all domains.'
                            )}
                          </p>
                        </div>

                        <div className="flex items-center justify-between rounded-lg border p-3">
                          <div>
                            <p className="text-sm font-medium">
                              {t(
                                'admin.identityProvidersPanel.autoProvisionUsers',
                                'Auto-provision users'
                              )}
                            </p>
                            <p className="text-muted-foreground text-xs">
                              {t(
                                'admin.identityProvidersPanel.automaticallyAddNewSsoUsers',
                                'Automatically add new SSO users to this organization'
                              )}
                            </p>
                          </div>
                          <Switch
                            aria-label={t(
                              'admin.identityProvidersPanel.autoProvisionUsers',
                              'Auto-provision users'
                            )}
                            checked={form.auto_provision}
                            onCheckedChange={(checked) =>
                              updateSsoForm(providerDef.value, 'auto_provision', checked)
                            }
                            disabled={!canManage}
                          />
                        </div>

                        <div className="grid gap-4 sm:grid-cols-2">
                          <div className="space-y-2">
                            <Label>
                              {t('admin.identityProvidersPanel.defaultRole', 'Default role')}
                            </Label>
                            <Select
                              value={form.default_role}
                              onValueChange={(value) =>
                                updateSsoForm(providerDef.value, 'default_role', value)
                              }
                              disabled={!canManage}
                            >
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {SSO_DEFAULT_ROLES.map((role) => (
                                  <SelectItem key={role.value} value={role.value}>
                                    {role.label}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          {isConfigured && (
                            <div className="space-y-2">
                              <Label>{t('admin.identityProvidersPanel.status', 'Status')}</Label>
                              <div className="flex items-center gap-2 pt-1">
                                <Switch
                                  aria-label={t('admin.identityProvidersPanel.status', 'Status')}
                                  checked={form.is_active}
                                  onCheckedChange={(checked) =>
                                    updateSsoForm(providerDef.value, 'is_active', checked)
                                  }
                                  disabled={!canManage}
                                />
                                <span className="text-sm">
                                  {form.is_active
                                    ? t('admin.identityProvidersPanel.active', 'Active')
                                    : t('admin.identityProvidersPanel.inactive', 'Inactive')}
                                </span>
                              </div>
                            </div>
                          )}
                        </div>
                      </>
                    ) : (
                      <ProviderValues provider={providerDef.value} existing={existing} />
                    )}

                    {canManage && (
                      <OidcSignInTest
                        tenantId={tenantId}
                        saved={existing}
                        draft={{
                          provider: providerDef.value,
                          client_id: form.client_id,
                          client_secret: form.client_secret,
                          tenant_identifier: form.tenant_identifier,
                          allowed_domains: parseDomains(form.allowed_domains),
                        }}
                      />
                    )}

                    {canManage && (
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                        {isConfigured ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setSsoDeleteTarget(existing)}
                          >
                            <Trash2 className="me-2 h-4 w-4" />
                            {t('admin.identityProvidersPanel.remove', 'Remove')}
                          </Button>
                        ) : (
                          <div />
                        )}
                        {isConfigured && existing.is_active && (
                          <TurnOffConnectionAction
                            tenantId={tenantId}
                            organization={organization}
                            connectionId={existing.id}
                            label={getProviderLabel(existing.provider)}
                            onDone={() => {
                              void mutateIdPs()
                              onChanged?.()
                            }}
                          />
                        )}
                        <Button
                          size="sm"
                          onClick={() => handleSaveSSO(providerDef.value)}
                          disabled={isSaving}
                        >
                          {isSaving ? (
                            <Loader2 className="me-2 h-4 w-4 animate-spin" />
                          ) : (
                            <Save className="me-2 h-4 w-4" />
                          )}
                          {isConfigured
                            ? t('admin.identityProvidersPanel.saveChanges', 'Save changes')
                            : t('admin.identityProvidersPanel.save', 'Save')}
                        </Button>
                      </div>
                    )}
                  </div>
                </CollapsibleContent>
              </div>
            </Collapsible>
          )
        })}
      </div>

      {/* SSO Delete Confirmation */}
      <ConfirmDialog
        open={!!ssoDeleteTarget}
        onOpenChange={(open) => !open && setSsoDeleteTarget(null)}
        title={t('confirm.idp.removeTitle', 'Remove the identity provider {name}?', {
          name: ssoDeleteTarget ? getProviderLabel(ssoDeleteTarget.provider) : '',
        })}
        desc={t(
          'confirm.idp.removeDesc',
          'People can no longer sign in to this organization with it, so check they have another way first.'
        )}
        consequences={[
          t('confirm.idp.sessionsContinue', 'Open sessions continue; "Turn off now" ends them'),
          t('confirm.idp.settingsDeleted', 'Its stored settings are deleted'),
        ]}
        confirmText={t('confirm.idp.removeButton', 'Remove identity provider')}
        typeToConfirm={ssoDeleteTarget ? getProviderLabel(ssoDeleteTarget.provider) : undefined}
        destructive
        handleConfirm={() => void handleDeleteSSO()}
      />
    </>
  )
}

/**
 * A provider's saved settings as text, for an administrator who cannot change
 * them: never empty fields that look editable. The client secret is
 * write-only in every API answer, so only whether one is stored is shown.
 */
function ProviderValues({
  provider,
  existing,
}: {
  provider: SSOProviderType
  existing: IdentityProvider | undefined
}) {
  const { t } = useTranslation()
  const yesNo = (v: boolean) => (v ? t('admin.ssoSetup.on', 'On') : t('admin.ssoSetup.off', 'Off'))
  return (
    <div className="space-y-3">
      <SetupValues
        values={[
          {
            label: t('admin.identityProvidersPanel.displayName', 'Display name'),
            value: existing?.display_name,
          },
          {
            label:
              provider === 'entra_id'
                ? t('admin.identityProvidersPanel.directoryTenantId', 'Directory (Tenant) ID')
                : provider === 'okta'
                  ? t('admin.identityProvidersPanel.oktaOrgUrl', 'Okta Org URL')
                  : t('admin.identityProvidersPanel.workspaceDomain', 'Workspace domain'),
            value: existing?.tenant_identifier,
            mono: true,
          },
          {
            label: t('admin.identityProvidersPanel.clientId', 'Client ID'),
            value: existing?.client_id,
            mono: true,
          },
          {
            label: t('admin.identityProvidersPanel.clientSecret', 'Client secret'),
            value: existing?.client_secret_unreadable
              ? t('admin.ssoSetup.secretUnreadable', 'Stored, but cannot be read')
              : existing
                ? t('admin.ssoSetup.secretStored', 'Stored, not shown')
                : '',
          },
          {
            label: t('admin.identityProvidersPanel.allowedEmailDomains', 'Allowed email domains'),
            value: existing
              ? (existing.allowed_domains ?? []).join(', ') ||
                t('admin.ssoSetup.anyDomain', 'Any domain')
              : '',
          },
          {
            label: t('admin.identityProvidersPanel.autoProvisionUsers', 'Auto-provision users'),
            value: existing ? yesNo(existing.auto_provision) : '',
          },
          {
            label: t('admin.identityProvidersPanel.defaultRole', 'Default role'),
            value: existing
              ? existing.default_role === 'viewer'
                ? t('admin.samlConfigForm.viewer', 'Viewer')
                : existing.default_role === 'remediator'
                  ? t('admin.samlConfigForm.remediator', 'Remediator')
                  : t('admin.samlConfigForm.member', 'Member')
              : '',
          },
          {
            label: t('admin.identityProvidersPanel.status', 'Status'),
            value: existing
              ? existing.is_active
                ? t('admin.identityProvidersPanel.active', 'Active')
                : t('admin.identityProvidersPanel.inactive', 'Inactive')
              : '',
          },
        ]}
      />
      <RoleRequiredNotice permission="platform.tenants.sso.write" variant="step" />
    </div>
  )
}
