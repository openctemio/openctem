'use client'

import { useEffect, useId, useRef, useState } from 'react'
import { toast } from 'sonner'
import { ChevronDown, Download, Loader2, RotateCcw, Trash2, Upload } from 'lucide-react'
import { ErrorState } from '@/features/shared'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { GuidedStep } from '@/features/shared/components/guided-step'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Switch } from '@/components/ui/switch'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import {
  useSamlConfig,
  useSpMetadata,
  useSaveSamlConfig,
  useDeleteSamlConfig,
  usePendingSSOChanges,
} from '@console/features/saml/api/use-saml-config'
import {
  isPendingSSOChange,
  PENDING_SSO_MESSAGE,
} from '@/features/sso-approvals/api/use-sso-changes'
import { CopyableValue } from '@console/features/sso/components/copyable-value'
import {
  downloadSpMetadata,
  createSamlAddress,
  importIdPMetadata,
  readMetadataFile,
  type IdPMetadata,
  type IdPMetadataSource,
} from '@console/features/saml/lib/saml-metadata'
import { AdminApiError } from '@console/lib/admin-api/client'
import { emptySamlConfig, type SamlConfig } from '@console/features/saml/types/saml.types'
import { RoleRequiredNotice } from '@console/features/admin-console/components/role-required-notice'
import {
  certificateCount,
  pendingKinds,
  samlStepStates,
  type SamlVendor,
} from '@console/features/sso-setup/lib/sso-setup'
import {
  metadataStepText,
  samlVendorName,
  SamlVendorGuide,
  vendorUploadsMetadata,
} from '@console/features/sso-setup/components/saml-vendor-guide'
import { SetupValues } from '@console/features/sso-setup/components/setup-values'
import { useStepStateLabel } from '@console/features/sso-setup/components/step-state-label'
import { useTranslation } from '@/context/i18n-provider'

/** The platform permission every change on this page needs. */
export const SSO_WRITE = 'platform.tenants.sso.write'

interface SamlConfigFormProps {
  /** Organization being configured. */
  tenantId: string
  /** Organization slug: the removal confirmation asks for it. */
  tenantSlug: string
  /** The identity provider: picks the instructions of steps 2 and 3. */
  vendor: SamlVendor
  /** False for a read-only administrator: values are shown as text, actions name who can act. */
  canManage: boolean
  /** Owners of the organization: with one, a save waits for an owner's approval. */
  ownerCount: number
  /** Called after a save or removal, e.g. to refresh the organization summary. */
  onChanged?: () => void
}

/**
 * SAML 2.0 setup of one organization as guided steps 1 to 4 (admin console;
 * SSO setup is not a tenant operation): create the sign-in address, register
 * it at the identity provider, import the provider's metadata, then turn
 * sign-in on and save. Each item is a GuidedStep `li`; the caller renders
 * them in a GuidedSteps list followed by the steps every method shares.
 */
export function SamlConfigForm({
  tenantId,
  tenantSlug,
  vendor,
  canManage,
  ownerCount,
  onChanged,
}: SamlConfigFormProps) {
  const { t } = useTranslation()
  const stateLabel = useStepStateLabel()
  const ids = {
    address: useId(),
    register: useId(),
    idp: useId(),
    enable: useId(),
  }
  const { data, error, isLoading, mutate } = useSamlConfig(tenantId)
  const { trigger: save, isMutating: isSaving } = useSaveSamlConfig(tenantId)
  const { trigger: remove, isMutating: isDeleting } = useDeleteSamlConfig(tenantId)
  const { data: pending, mutate: mutatePending } = usePendingSSOChanges(tenantId)

  const [form, setForm] = useState<SamlConfig>(emptySamlConfig)
  const [domainsText, setDomainsText] = useState('')
  const [removeOpen, setRemoveOpen] = useState(false)
  const [manualOpen, setManualOpen] = useState(false)
  const [metadataUrl, setMetadataUrl] = useState('')
  const [isImporting, setIsImporting] = useState(false)
  const [isDownloading, setIsDownloading] = useState(false)
  const [isCreatingAddress, setIsCreatingAddress] = useState(false)
  const [imported, setImported] = useState<IdPMetadata | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const {
    data: spMetadata,
    isLoading: spLoading,
    mutate: mutateSpMetadata,
  } = useSpMetadata(tenantId)

  const resetToSaved = () => {
    setForm(data ?? emptySamlConfig)
    setDomainsText((data?.allowed_domains ?? []).join(', '))
    setImported(null)
  }

  useEffect(() => {
    if (data) {
      setForm(data)
      setDomainsText((data.allowed_domains ?? []).join(', '))
    }
  }, [data])

  // Save is enabled only once something differs from what the server holds.
  const isDirty =
    JSON.stringify({ ...form, allowed_domains: undefined }) !==
      JSON.stringify({ ...(data ?? emptySamlConfig), allowed_domains: undefined }) ||
    domainsText !== (data?.allowed_domains ?? []).join(', ')

  // The SP addresses come from the API, keyed by the connection (never by
  // the organization's slug) and built on its public address (APP_URL).
  const spURLs = spMetadata?.has_address
    ? {
        metadata: spMetadata.entity_id,
        acs: spMetadata.acs_url,
        login: spMetadata.login_url,
        legacy: spMetadata.legacy,
      }
    : null

  const states = samlStepStates({
    hasAddress: !!spURLs,
    saved: data,
    draft: form,
    pending: pendingKinds(pending?.changes).saml,
  })
  const vendorName = samlVendorName(vendor, t)
  const metadataText = metadataStepText(vendor, t)
  const needsRole = <RoleRequiredNotice permission={SSO_WRITE} variant="step" />

  const set = <K extends keyof SamlConfig>(key: K, value: SamlConfig[K]) =>
    setForm((f) => ({ ...f, [key]: value }))

  const handleSave = async () => {
    const payload: SamlConfig = {
      ...form,
      allowed_domains: domainsText
        .split(',')
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean),
    }
    try {
      const res = await save(payload)
      if (isPendingSSOChange(res)) {
        // Stored for an owner's approval; the live config is unchanged.
        toast.info(t('admin.identityProvidersPanel.pendingChange', PENDING_SSO_MESSAGE))
        resetToSaved()
        void mutatePending()
      } else {
        toast.success(t('admin.samlConfigForm.samlConfigurationSaved', 'SAML configuration saved'))
        setImported(null)
        void mutate()
        void mutateSpMetadata()
      }
      onChanged?.()
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t(
            'admin.samlConfigForm.failedToSaveSamlConfiguration',
            'Failed to save SAML configuration'
          )
        )
      )
    }
  }

  // Fills the IdP fields from the IdP's metadata. Nothing is saved until the
  // administrator saves (an owner then approves the change).
  const runImport = async (source: IdPMetadataSource) => {
    setIsImporting(true)
    try {
      const md = await importIdPMetadata(tenantId, source)
      setForm((f) => ({
        ...f,
        idp_entity_id: md.idp_entity_id,
        idp_sso_url: md.idp_sso_url,
        idp_certificate: md.idp_certificate,
      }))
      setImported(md)
      toast.success(
        t(
          'admin.samlConfigForm.metadataImportedStep',
          'Filled in from the metadata. Check the values, then save in the next step.'
        )
      )
    } catch (e) {
      setImported(null)
      toast.error(metadataErrorMessage(e, t))
    } finally {
      setIsImporting(false)
    }
  }

  const handleImportUrl = () => {
    const u = metadataUrl.trim()
    if (u) void runImport({ metadata_url: u })
  }

  const handleImportFile = async (file: File | undefined) => {
    if (fileInput.current) fileInput.current.value = ''
    if (!file) return
    const xml = await readMetadataFile(file)
    if (xml === null) {
      toast.error(
        t(
          'admin.samlConfigForm.metadataReason.too_large',
          'The metadata is larger than 1 MB. Check that it is the federation metadata file.'
        )
      )
      return
    }
    void runImport({ metadata_xml: xml })
  }

  const handleDownload = async () => {
    setIsDownloading(true)
    try {
      await downloadSpMetadata(tenantId)
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t(
            'admin.samlConfigForm.spMetadataDownloadFailed',
            'Could not download the service provider metadata'
          )
        )
      )
    } finally {
      setIsDownloading(false)
    }
  }

  // An audited console write behind step-up, as before: picking a provider
  // only shows the steps and never creates anything by itself.
  const handleCreateAddress = async () => {
    setIsCreatingAddress(true)
    try {
      await mutateSpMetadata(await createSamlAddress(tenantId), { revalidate: false })
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t('admin.samlConfigForm.createAddressFailed', 'Could not create the SAML address')
        )
      )
    } finally {
      setIsCreatingAddress(false)
    }
  }

  const handleDelete = async () => {
    try {
      await remove()
      toast.success(
        t('admin.samlConfigForm.samlConfigurationRemoved', 'SAML configuration removed')
      )
      setRemoveOpen(false)
      setForm(emptySamlConfig)
      setDomainsText('')
      setImported(null)
      void mutate()
      // Deleting retires the address: the next configuration gets a new one.
      void mutateSpMetadata()
      onChanged?.()
    } catch (e) {
      toast.error(
        getErrorMessage(
          e,
          t(
            'admin.samlConfigForm.failedToRemoveSamlConfiguration',
            'Failed to remove SAML configuration'
          )
        )
      )
    }
  }

  if (error) {
    // A read failure must NOT fall through to the blank steps: they read as
    // "SAML is not configured", and saving from there would PUT empty values
    // over a live IdP config the admin never saw.
    return (
      <li>
        <ErrorState
          title={t('admin.samlConfigForm.samlConfiguration', 'SAML configuration')}
          error={error}
          onRetry={() => void mutate()}
        />
      </li>
    )
  }
  if (isLoading) {
    return (
      <li className="space-y-3">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-48 w-full" />
      </li>
    )
  }

  const certCount = imported ? imported.certificates.length : certificateCount(form.idp_certificate)
  const certExpiry = imported ? firstExpiry(imported) : data?.certificate_not_after
  const unsavedIdP =
    form.idp_entity_id !== (data?.idp_entity_id ?? '') ||
    form.idp_sso_url !== (data?.idp_sso_url ?? '') ||
    form.idp_certificate !== (data?.idp_certificate ?? '')

  return (
    <>
      {data?.legacy_email_match && (
        <li>
          <Alert>
            <AlertTitle>
              {t(
                'admin.samlConfigForm.legacyEmailMatchTitle',
                'Set the Name ID format to Persistent'
              )}
            </AlertTitle>
            <AlertDescription>
              {t(
                'admin.samlConfigForm.legacyEmailMatchBody',
                'This connection still finds people by email when your identity provider sends no permanent user ID. Set the Name ID format of the app to Persistent at your identity provider, then save this configuration. After any save, sign-ins without a permanent user ID are refused.'
              )}
            </AlertDescription>
          </Alert>
        </li>
      )}
      {/* 1. The sign-in address */}
      <GuidedStep
        as="li"
        n={1}
        id={ids.address}
        title={t('admin.ssoSetup.address.title', 'Create the sign-in address')}
        state={states.address}
        stateLabel={stateLabel(states.address)}
      >
        <p className="text-body text-muted-foreground">
          {t(
            'admin.ssoSetup.address.hint',
            'The address {provider} sends people back to after they sign in. It never changes, even when the organization is renamed.',
            { provider: vendorName }
          )}
        </p>
        {spLoading ? (
          <Skeleton className="h-8 w-48" />
        ) : spURLs ? (
          spURLs.legacy && (
            <p className="text-body text-muted-foreground">
              {t(
                'admin.samlConfigForm.legacyAddress',
                'This connection uses an older address. It keeps working. A new connection gets a permanent address that does not change when the organization is renamed.'
              )}
            </p>
          )
        ) : spMetadata === null ? (
          <p className="text-body text-muted-foreground">
            {t(
              'admin.ssoSetupGuide.noAppUrl',
              'The public address of the app is not set. Set APP_URL on the API to see the addresses to register.'
            )}
          </p>
        ) : canManage ? (
          <Button onClick={() => void handleCreateAddress()} disabled={isCreatingAddress}>
            {isCreatingAddress && <Loader2 className="me-2 h-4 w-4 animate-spin" />}
            {t('admin.ssoSetup.address.create', 'Create the sign-in address')}
          </Button>
        ) : (
          needsRole
        )}
      </GuidedStep>

      {/* 2. Register it at the identity provider */}
      <GuidedStep
        as="li"
        n={2}
        id={ids.register}
        title={
          vendor === 'entra'
            ? t(
                'admin.ssoSetup.register.entraTitle',
                'Download the metadata file and upload it in Entra'
              )
            : t('admin.ssoSetup.register.title', 'Register the app at {provider}', {
                provider: vendorName,
              })
        }
        state={states.register}
        stateLabel={stateLabel(states.register)}
      >
        {spURLs ? (
          <div className="space-y-4">
            {vendorUploadsMetadata(vendor) && (
              <Button
                variant="outline"
                onClick={() => void handleDownload()}
                disabled={isDownloading}
              >
                {isDownloading ? (
                  <Loader2 className="me-2 h-4 w-4 animate-spin" />
                ) : (
                  <Download className="me-2 h-4 w-4" />
                )}
                {t('admin.ssoSetup.register.download', 'Download the metadata file')}
              </Button>
            )}
            <div className="grid gap-3 lg:grid-cols-2">
              <CopyableValue
                label={t('admin.samlConfigForm.metadataEntityId', 'Metadata / Entity ID')}
                value={spURLs.metadata}
              />
              <CopyableValue
                label={t('admin.samlConfigForm.acsReplyUrl', 'ACS (reply) URL')}
                value={spURLs.acs}
              />
              <CopyableValue
                label={t('admin.samlConfigForm.loginUrlSpInitiated', 'Login URL (SP-initiated)')}
                value={spURLs.login}
              />
            </div>
            <SamlVendorGuide vendor={vendor} />
          </div>
        ) : (
          <p className="text-body text-muted-foreground">
            {t(
              'admin.ssoSetup.register.needsAddress',
              'The addresses and the metadata file appear here once the sign-in address exists.'
            )}
          </p>
        )}
      </GuidedStep>

      {/* 3. The identity provider's metadata */}
      <GuidedStep
        as="li"
        n={3}
        id={ids.idp}
        title={metadataText.title}
        state={states.idp}
        stateLabel={stateLabel(states.idp)}
      >
        <p className="text-body text-muted-foreground">{metadataText.hint}</p>
        {canManage ? (
          <div className="flex flex-col gap-2 sm:flex-row">
            {vendor !== 'google' && (
              <>
                <Label htmlFor="idp_metadata_url" className="sr-only">
                  {t('admin.samlConfigForm.metadataUrl', 'Metadata URL')}
                </Label>
                <Input
                  id="idp_metadata_url"
                  type="url"
                  inputMode="url"
                  value={metadataUrl}
                  onChange={(e) => setMetadataUrl(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault()
                      handleImportUrl()
                    }
                  }}
                  placeholder="https://"
                  disabled={isImporting}
                />
                <Button
                  variant="outline"
                  className="shrink-0"
                  onClick={handleImportUrl}
                  disabled={isImporting || !metadataUrl.trim()}
                >
                  {isImporting && <Loader2 className="me-2 h-4 w-4 animate-spin" />}
                  {t('admin.samlConfigForm.import', 'Import')}
                </Button>
              </>
            )}
            <Button
              variant="outline"
              className="shrink-0"
              onClick={() => fileInput.current?.click()}
              disabled={isImporting}
            >
              <Upload className="me-2 h-4 w-4" />
              {t('admin.samlConfigForm.uploadMetadataFile', 'Upload file')}
            </Button>
            <input
              ref={fileInput}
              type="file"
              accept=".xml,application/xml,text/xml,application/samlmetadata+xml"
              className="hidden"
              data-testid="idp-metadata-file"
              aria-label={t('admin.samlConfigForm.uploadMetadataFile', 'Upload file')}
              onChange={(e) => void handleImportFile(e.target.files?.[0])}
            />
          </div>
        ) : (
          needsRole
        )}
        <SetupValues
          values={[
            {
              label: t('admin.ssoSetup.idp.issuer', 'Entity ID (issuer)'),
              value: form.idp_entity_id,
              mono: true,
            },
            {
              label: t('admin.ssoSetup.idp.signInUrl', 'Sign-in URL'),
              value: form.idp_sso_url,
              mono: true,
            },
            {
              label: t('admin.ssoSetup.idp.certificates', 'Signing certificates'),
              value:
                certCount > 0 ? <CertificateSummary count={certCount} notAfter={certExpiry} /> : '',
            },
          ]}
        />
        {canManage && unsavedIdP && (
          <p className="text-body text-muted-foreground" role="status">
            {t('admin.ssoSetup.idp.unsaved', 'Not saved yet: save in the next step.')}
          </p>
        )}
        {canManage && (
          <Collapsible open={manualOpen} onOpenChange={setManualOpen}>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" className="-ms-3">
                <ChevronDown
                  className={cn('me-1 h-4 w-4 transition-transform', manualOpen && 'rotate-180')}
                />
                {t('admin.ssoSetup.idp.manual', 'Enter details by hand')}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent className="space-y-4 pt-2">
              <p className="text-body text-muted-foreground">
                {t(
                  'admin.ssoSetup.idp.manualHint',
                  'Only for an identity provider without a metadata file or URL.'
                )}
              </p>
              <div className="space-y-2">
                <Label htmlFor="idp_entity_id">
                  {t('admin.samlConfigForm.idpEntityIdIssuer', 'IdP entity ID (issuer)')}
                </Label>
                <Input
                  id="idp_entity_id"
                  value={form.idp_entity_id}
                  onChange={(e) => set('idp_entity_id', e.target.value)}
                  placeholder="https://idp.example.com/saml/metadata"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="idp_sso_url">
                  {t('admin.samlConfigForm.idpSsoUrl', 'IdP SSO URL')}
                </Label>
                <Input
                  id="idp_sso_url"
                  value={form.idp_sso_url}
                  onChange={(e) => set('idp_sso_url', e.target.value)}
                  placeholder="https://idp.example.com/sso/saml"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="idp_certificate">
                  {t(
                    'admin.samlConfigForm.idpSigningCertificatesPem',
                    'IdP signing certificates (PEM, one or more)'
                  )}
                </Label>
                <Textarea
                  id="idp_certificate"
                  value={form.idp_certificate}
                  onChange={(e) => {
                    set('idp_certificate', e.target.value)
                    setImported(null)
                  }}
                  placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                  className="min-h-[140px] font-mono text-xs"
                />
              </div>
            </CollapsibleContent>
          </Collapsible>
        )}
      </GuidedStep>

      {/* 4. Turn sign-in on and save */}
      <GuidedStep
        as="li"
        n={4}
        id={ids.enable}
        title={t('admin.ssoSetup.enable.title', 'Turn on sign-in and save')}
        state={states.enable}
        stateLabel={stateLabel(states.enable)}
      >
        <p className="text-body text-muted-foreground">
          {ownerCount > 0
            ? t(
                'admin.ssoSetup.enable.ownerApproves',
                'This organization has an owner: saving sends the change to them, and it takes effect when an owner approves it under Settings > Sign-in.'
              )
            : t(
                'admin.ssoSetup.enable.appliesNow',
                'This organization has no owner yet, so saving applies at once.'
              )}
        </p>
        {canManage ? (
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-4 rounded-md border p-3">
              <div>
                <p className="text-body font-medium">
                  {t('admin.samlConfigForm.enableSamlLogin', 'Enable SAML login')}
                </p>
                <p className="text-cap text-muted-foreground">
                  {t(
                    'admin.samlConfigForm.whenOffSamlIsConfigured',
                    'When off, SAML is configured but the login endpoint refuses requests.'
                  )}
                </p>
              </div>
              <Switch
                aria-label={t('admin.samlConfigForm.enableSamlLogin', 'Enable SAML login')}
                checked={form.enabled}
                onCheckedChange={(v) => set('enabled', v)}
              />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="allowed_domains">
                  {t('admin.samlConfigForm.allowedEmailDomains', 'Allowed email domains')}
                </Label>
                <Input
                  id="allowed_domains"
                  value={domainsText}
                  onChange={(e) => setDomainsText(e.target.value)}
                  placeholder={t(
                    'admin.samlConfigForm.acmeComContosoComBlank',
                    'acme.com, contoso.com (blank = any)'
                  )}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="saml_default_role">
                  {t('admin.samlConfigForm.defaultRoleForNewUsers', 'Default role for new users')}
                </Label>
                <Select value={form.default_role} onValueChange={(v) => set('default_role', v)}>
                  <SelectTrigger id="saml_default_role">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="member">
                      {t('admin.samlConfigForm.member', 'Member')}
                    </SelectItem>
                    <SelectItem value="viewer">
                      {t('admin.samlConfigForm.viewer', 'Viewer')}
                    </SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex items-center justify-between gap-4 rounded-md border p-3">
              <div>
                <p className="text-body font-medium">
                  {t('admin.samlConfigForm.autoProvisionUsers', 'Auto-provision users')}
                </p>
                <p className="text-cap text-muted-foreground">
                  {t(
                    'admin.samlConfigForm.createAnAccountOnFirst',
                    'Create an account on first login for allowed domains.'
                  )}
                </p>
              </div>
              <Switch
                aria-label={t('admin.samlConfigForm.autoProvisionUsers', 'Auto-provision users')}
                checked={form.auto_provision}
                onCheckedChange={(v) => set('auto_provision', v)}
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={handleSave} disabled={!isDirty || isSaving}>
                {isSaving && <Loader2 className="me-2 h-4 w-4 animate-spin" />}
                {t('admin.samlConfigForm.saveChanges', 'Save changes')}
              </Button>
              <Button variant="outline" onClick={resetToSaved} disabled={!isDirty}>
                <RotateCcw className="me-2 h-4 w-4" />
                {t('admin.samlConfigForm.reset', 'Reset')}
              </Button>
              {data && (
                <Button
                  variant="destructive"
                  className="ms-auto"
                  onClick={() => setRemoveOpen(true)}
                  disabled={isDeleting}
                >
                  <Trash2 className="me-2 h-4 w-4" />
                  {t('admin.samlConfigForm.removeSaml', 'Remove SAML')}
                </Button>
              )}
            </div>
          </div>
        ) : (
          <>
            <SetupValues
              values={[
                {
                  label: t('admin.samlConfigForm.enableSamlLogin', 'Enable SAML login'),
                  value: data
                    ? data.enabled
                      ? t('admin.ssoSetup.on', 'On')
                      : t('admin.ssoSetup.off', 'Off')
                    : '',
                },
                {
                  label: t('admin.samlConfigForm.allowedEmailDomains', 'Allowed email domains'),
                  value: data
                    ? (data.allowed_domains ?? []).join(', ') ||
                      t('admin.ssoSetup.anyDomain', 'Any domain')
                    : '',
                },
                {
                  label: t(
                    'admin.samlConfigForm.defaultRoleForNewUsers',
                    'Default role for new users'
                  ),
                  value: data
                    ? data.default_role === 'viewer'
                      ? t('admin.samlConfigForm.viewer', 'Viewer')
                      : t('admin.samlConfigForm.member', 'Member')
                    : '',
                },
                {
                  label: t('admin.samlConfigForm.autoProvisionUsers', 'Auto-provision users'),
                  value: data
                    ? data.auto_provision
                      ? t('admin.ssoSetup.on', 'On')
                      : t('admin.ssoSetup.off', 'Off')
                    : '',
                },
              ]}
            />
            {needsRole}
          </>
        )}
        <ConfirmDialog
          open={removeOpen}
          onOpenChange={setRemoveOpen}
          title={t('confirm.saml.removeTitle', 'Remove the SAML configuration?')}
          desc={t(
            'confirm.saml.removeDesc',
            'People can no longer sign in through the identity provider. Make sure they have another way to sign in first. The stored certificate and settings are deleted; you can configure SAML again from scratch.'
          )}
          confirmText={t('confirm.saml.removeButton', 'Remove SAML')}
          typeToConfirm={tenantSlug || undefined}
          destructive
          isLoading={isDeleting}
          handleConfirm={() => void handleDelete()}
        />
      </GuidedStep>
    </>
  )
}

/** The SP-initiated sign-in address, for the test step. */
export function useSamlLoginUrl(tenantId: string): string | null {
  const { data } = useSpMetadata(tenantId)
  return data?.has_address ? data.login_url : null
}

type Translate = ReturnType<typeof useTranslation>['t']

/** The soonest expiry among the imported certificates (YYYY-MM-DD). */
function firstExpiry(md: IdPMetadata): string {
  const dates = md.certificates
    .map((c) => new Date(c.not_after))
    .filter((d) => !Number.isNaN(d.getTime()))
    .sort((a, b) => a.getTime() - b.getTime())
  return dates.length ? dates[0].toISOString().slice(0, 10) : ''
}

/**
 * The refusal of a metadata import, by the API's reason: what is wrong with
 * the document or the address, and what to do.
 */
export function metadataErrorMessage(e: unknown, t: Translate): string {
  const reason =
    e instanceof AdminApiError && e.details && typeof e.details === 'object'
      ? (e.details as { reason?: unknown }).reason
      : undefined
  const messages: Record<string, () => string> = {
    empty: () => t('admin.samlConfigForm.metadataReason.empty', 'The metadata is empty.'),
    too_large: () =>
      t(
        'admin.samlConfigForm.metadataReason.too_large',
        'The metadata is larger than 1 MB. Check that it is the federation metadata file.'
      ),
    doctype: () =>
      t(
        'admin.samlConfigForm.metadataReason.doctype',
        'The metadata declares a document type or entities, which is not accepted.'
      ),
    malformed: () =>
      t('admin.samlConfigForm.metadataReason.malformed', 'The metadata is not valid XML.'),
    not_metadata: () =>
      t(
        'admin.samlConfigForm.metadataReason.not_metadata',
        'This is not the SAML metadata of one identity provider.'
      ),
    no_idp: () =>
      t(
        'admin.samlConfigForm.metadataReason.no_idp',
        'The metadata describes no SAML identity provider. Use the IdP metadata, not a service provider file.'
      ),
    no_entity_id: () =>
      t('admin.samlConfigForm.metadataReason.no_entity_id', 'The metadata has no entity ID.'),
    no_sso_url: () =>
      t(
        'admin.samlConfigForm.metadataReason.no_sso_url',
        'The metadata has no https sign-in URL for the redirect or POST binding.'
      ),
    no_signing_certificate: () =>
      t(
        'admin.samlConfigForm.metadataReason.no_signing_certificate',
        'The metadata has no signing certificate.'
      ),
    invalid_certificate: () =>
      t(
        'admin.samlConfigForm.metadataReason.invalid_certificate',
        'A signing certificate in the metadata cannot be read.'
      ),
    certificate_expired: () =>
      t(
        'admin.samlConfigForm.metadataReason.certificate_expired',
        'Every signing certificate in the metadata has expired. Create a new one at the IdP.'
      ),
    too_many_certificates: () =>
      t(
        'admin.samlConfigForm.metadataReason.too_many_certificates',
        'The metadata has more than 5 signing certificates.'
      ),
    invalid_url: () =>
      t(
        'admin.samlConfigForm.metadataReason.invalid_url',
        'Enter the full https address of the metadata.'
      ),
    url_blocked: () =>
      t(
        'admin.samlConfigForm.metadataReason.url_blocked',
        'This address is not allowed: it points to a private or internal network, or redirects there or to plain http.'
      ),
    unreachable: () =>
      t(
        'admin.samlConfigForm.metadataReason.unreachable',
        'The address did not answer with a document. Check it, or upload the metadata file instead.'
      ),
  }
  if (typeof reason === 'string' && messages[reason]) return messages[reason]()
  return getErrorMessage(
    e,
    t('admin.samlConfigForm.metadataImportFailed', 'Could not read the metadata')
  )
}

/** How many signing certificates, and when the first one expires (highlighted within 30 days). */
function CertificateSummary({ count, notAfter }: { count: number; notAfter?: string }) {
  const { t } = useTranslation()
  const [now] = useState(() => Date.now())
  const at = notAfter ? new Date(notAfter) : null
  if (!at || Number.isNaN(at.getTime())) {
    return <>{t('admin.ssoSetup.idp.certCount', '{count}', { count })}</>
  }
  const days = Math.ceil((at.getTime() - now) / 86_400_000)
  const date = at.toISOString().slice(0, 10)
  if (days <= 0) {
    return (
      <span className="text-destructive">
        {t('admin.samlConfigForm.certificateExpired', 'The stored certificate expired on {date}.', {
          date,
        })}
      </span>
    )
  }
  return (
    <span className={cn(days <= 30 && 'text-warning')}>
      {t('admin.ssoSetup.idp.certExpires', '{count} in total, the first expires on {date}', {
        count,
        date,
      })}
    </span>
  )
}
