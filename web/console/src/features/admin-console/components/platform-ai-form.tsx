'use client'

import { useCallback, useEffect, useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectTrigger, SelectValue } from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import {
  SettingsBlock,
  SettingsField,
  SettingsFieldGrid,
  SettingsRow,
  SettingsSaveBar,
  SettingsSection,
  SettingsSwitchRow,
} from '@/features/shared'
import { AIConnectionAdvanced } from '@/features/shared/components/ai-connection-advanced'
import {
  AIPresetFields,
  AIProviderOptions,
  useAIProviderChoice,
} from '@/features/shared/components/ai-provider-choice'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { AIFormatTaken, AITestNotes } from '@/features/shared/components/ai-connection-test'
import {
  AIModelField,
  useAIModels,
  type AIModelsAnswer,
} from '@/features/shared/components/ai-model-field'
import { useShownErrors } from '@/features/shared/lib/use-shown-errors'
import {
  changedOptions,
  connectionDraft,
  connectionOptions,
  foundFormat,
  headersPatch,
  isOwnAddress,
  requestAddress,
  validDraft,
} from '@/lib/ai-connection'
import { AdminApiError } from '@console/lib/admin-api/client'
import { saveOrgAIPolicy, savePlatformAI, testPlatformAI } from '../api/use-platform-settings'
import type { PlatformAISettings } from '../types'
import {
  LockedByEnvironment,
  ReasonConfirmDialog,
  SecretField,
  SettingChangedLine,
  handleSaveConflict,
  secretPatch,
} from './console-setting-parts'
import { PlatformAIInternal } from './platform-ai-internal'

/** Problems the console words otherwise than an organization's page: here somebody can fix them. */
const CONSOLE_PROBLEMS = [
  'blocked_address',
  'connection_refused',
  'name_not_found',
  'no_connection_in_time',
  'proxy',
  'provider_error',
  'unreachable',
]

type Translate = ReturnType<typeof useTranslation>['t']

/** What is wrong with the connection: the server names it, the sentence is ours. */
function problemText(t: Translate, e: unknown): string {
  const general = t('admin.ai.testFailed', 'The connection test failed')
  const said = e instanceof Error ? e.message : general
  const problem =
    e instanceof AdminApiError && (e.details as { problem?: unknown } | undefined)?.problem
  if (typeof problem !== 'string') return said
  const at = CONSOLE_PROBLEMS.includes(problem) ? 'admin.ai.problem' : 'settings.ai.source.test'
  return t(`${at}.${problem}`, said)
}

/** The models the server has, when it lacks the one asked for. */
function modelsOf(e: unknown): string[] {
  const models =
    e instanceof AdminApiError && (e.details as { models?: unknown } | undefined)?.models
  return Array.isArray(models) ? models.filter((m): m is string => typeof m === 'string') : []
}

/** The provider that answers at the address, when the chosen one does not. */
function formatOf(e: unknown, providers: readonly string[]): string {
  const details = e instanceof AdminApiError ? (e.details as { format?: unknown }) : undefined
  return foundFormat(details?.format, providers)
}

/** Provider names are product names; the catalog keeps them as they are. */
const PROVIDER_LABEL: Record<string, [key: string, fallback: string]> = {
  claude: ['admin.ai.providerName.claude', 'Anthropic Claude'],
  openai: ['admin.ai.providerName.openai', 'OpenAI'],
  gemini: ['admin.ai.providerName.gemini', 'Google Gemini'],
  openai_compatible: ['admin.ai.providerName.openai_compatible', 'OpenAI-compatible server'],
  anthropic_compatible: [
    'admin.ai.providerName.anthropic_compatible',
    'Anthropic-compatible server',
  ],
  openai_responses: ['admin.ai.providerName.openai_responses', 'OpenAI Responses server'],
  gemini_compatible: ['admin.ai.providerName.gemini_compatible', 'Gemini-compatible server'],
}

export interface PlatformAIFormProps {
  settings: PlatformAISettings
  canEdit: boolean
  onSaved: () => void
}

/**
 * Settings > AI provider: the provider, model and key organizations in
 * "platform" AI mode use. Off by default; organizations can always bring
 * their own key. The key is write-only.
 */
export function PlatformAIForm({ settings, canEdit, onSaved }: PlatformAIFormProps) {
  const { t } = useTranslation()
  const id = useId()
  const locked = settings.locked_by_environment
  const editable = canEdit && !locked
  const [enabled, setEnabled] = useState(settings.enabled)
  const [provider, setProvider] = useState(settings.provider || settings.providers[0] || '')
  const [model, setModel] = useState(settings.model)
  const [baseUrl, setBaseUrl] = useState(settings.base_url)
  const [allowPrivate, setAllowPrivate] = useState(settings.allow_private)
  const [advanced, setAdvanced] = useState(connectionDraft(settings))
  const [allowedModels, setAllowedModels] = useState(settings.allowed_models.join(', '))
  const [key, setKey] = useState('')
  const [clearKey, setClearKey] = useState(false)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [allowOrg, setAllowOrg] = useState(settings.allow_org_provider)
  const [policyConfirmOpen, setPolicyConfirmOpen] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testFailed, setTestFailed] = useState('')
  const [format, setFormat] = useState('')
  const [tested, setTested] = useState<Awaited<ReturnType<typeof testPlatformAI>>>()
  const choice = useAIProviderChoice(settings, provider, baseUrl, (target) => {
    setProvider(target.provider)
    setBaseUrl(target.baseUrl)
    if (target.advanced) {
      setAdvanced((was) => ({ ...was, ...target.advanced }))
      setKey('')
      // The switch was for the server before.
      setAllowPrivate(false)
    }
  })
  const showSavedChoice = choice.reset
  const errors = useShownErrors()
  const hideErrors = errors.reset

  // The provider the form starts from: the saved one, or the first offered
  // when none is saved yet. Compared against it, a fresh form is not dirty.
  const initialProvider = settings.provider || settings.providers[0] || ''

  // The saved values: on load, after a save and on Discard.
  const reset = useCallback(() => {
    setEnabled(settings.enabled)
    setProvider(settings.provider || settings.providers[0] || '')
    setModel(settings.model)
    setBaseUrl(settings.base_url)
    setAllowPrivate(settings.allow_private)
    setAllowedModels(settings.allowed_models.join(', '))
    setAdvanced(connectionDraft(settings))
    setAllowOrg(settings.allow_org_provider)
    setKey('')
    setClearKey(false)
    setTestFailed('')
    setFormat('')
    setTested(undefined)
    showSavedChoice()
    hideErrors()
  }, [settings, showSavedChoice, hideErrors])
  useEffect(reset, [reset])

  const compat = isOwnAddress(provider)
  const options = changedOptions(advanced, settings, provider)
  // A stored key goes only where it was entered for.
  const headers = headersPatch(advanced, provider)
  const savedHeaders = settings.header_names ?? []
  const elsewhere =
    settings.provider !== '' &&
    (provider !== settings.provider ||
      (compat &&
        (baseUrl.trim() !== settings.base_url ||
          allowPrivate !== settings.allow_private ||
          options.sign_in !== undefined ||
          options.ca_pem !== undefined)))
  const targetChanged =
    elsewhere || (settings.provider !== '' && compat && headers.headers !== undefined)
  // Extra headers belong to one destination too.
  const headersAgain = compat && elsewhere && savedHeaders.length > 0 && !headers.headers
  const willHaveKey = (settings.key_set && !clearKey && !targetChanged) || key.trim() !== ''
  const noKey = connectionOptions(advanced, provider).sign_in === 'none'
  const keyAgain = settings.key_set && targetChanged && !willHaveKey && !noKey
  const models = allowedModels
    .split(',')
    .map((m) => m.trim())
    .filter(Boolean)
  const dirty =
    enabled !== settings.enabled ||
    provider !== initialProvider ||
    model.trim() !== settings.model ||
    (compat && (baseUrl.trim() !== settings.base_url || allowPrivate !== settings.allow_private)) ||
    models.join(',') !== settings.allowed_models.join(',') ||
    Object.keys(options).length > 0 ||
    // A 0 reads like "not chosen", but somebody typed it and must see why it is refused.
    !validDraft(advanced) ||
    headers.headers !== undefined ||
    key !== '' ||
    clearKey
  // What platform AI needs before it can be on.
  const missing = {
    provider: enabled && !provider,
    address: enabled && compat && baseUrl.trim() === '',
    key: enabled && provider !== '' && (compat ? keyAgain : !willHaveKey),
    model: enabled && model.trim() === '',
  }
  const headersMissing = enabled && headersAgain
  const incomplete = Object.values(missing).some(Boolean) || headersMissing

  /** What reading the models needs, turned on or not. */
  const reachable =
    provider !== '' &&
    validDraft(advanced) &&
    (compat ? baseUrl.trim() !== '' && !keyAgain && !headersAgain : willHaveKey)
  // A server at an own address says itself which models it has.
  const testable = reachable && (compat || model.trim() !== '')

  /** The connection on the page, to save and to test. */
  const connection = () => ({
    provider,
    model: model.trim(),
    base_url: compat ? baseUrl.trim() : '',
    allow_private: compat && allowPrivate,
    allowed_models: models,
    ...connectionOptions(advanced, provider),
    ...headers,
    api_key: secretPatch(key, clearKey),
  })

  const readModels = async (): Promise<AIModelsAnswer> => {
    try {
      const res = await testPlatformAI({ ...connection(), model: '', models_only: true })
      return { models: res.models ?? [], denied: res.list_denied }
    } catch (e) {
      return { problem: problemText(t, e) }
    }
  }
  /** What is typed stays, also what was typed while the server answered. */
  const fillModel = (name: string) => setModel((was) => (was.trim() === '' ? name : was))
  const serverModels = useAIModels(connection(), readModels, fillModel)

  const test = async () => {
    setTesting(true)
    setTestFailed('')
    setFormat('')
    setTested(undefined)
    try {
      const res = await testPlatformAI(connection())
      setTested(res)
      serverModels.keep(res.models)
      if (res.model) fillModel(res.model)
      if (!res.choose_model) toast.success(t('admin.ai.testOk', 'The provider answered'))
    } catch (e) {
      serverModels.keep(modelsOf(e))
      const found = formatOf(e, settings.providers)
      setFormat(found)
      if (found) choice.takeFormat(found)
      else setTestFailed(problemText(t, e))
    } finally {
      setTesting(false)
    }
  }

  /** Asks for the reason, or says what is missing. */
  const startSave = () => {
    if (!incomplete) {
      setConfirmOpen(true)
      return
    }
    errors.showAll()
    const at = missing.provider
      ? 'provider'
      : missing.address
        ? choice.preset
          ? 'part'
          : 'base-url'
        : missing.key
          ? 'key'
          : missing.model
            ? 'model'
            : ''
    if (at) document.getElementById(`${id}-${at}`)?.focus()
  }

  const save = async (reason: string) => {
    try {
      await savePlatformAI({
        enabled,
        ...connection(),
        reason,
        version: settings.version,
      })
      toast.success(t('admin.ai.saved', 'AI provider saved'))
      onSaved()
    } catch (e) {
      if (
        handleSaveConflict(
          e,
          onSaved,
          t(
            'admin.settings.conflict',
            'Another administrator changed this setting. The latest values are shown.'
          )
        )
      )
        return
      throw e
    }
  }

  const savePolicy = async (reason: string) => {
    try {
      await saveOrgAIPolicy({
        allow_org_provider: allowOrg,
        reason,
        version: settings.org_policy_version,
      })
      toast.success(t('admin.ai.policySaved', 'Policy saved'))
      onSaved()
    } catch (e) {
      if (
        handleSaveConflict(
          e,
          onSaved,
          t(
            'admin.settings.conflict',
            'Another administrator changed this setting. The latest values are shown.'
          )
        )
      )
        return
      throw e
    }
  }

  return (
    <>
      <SettingsSection
        framed
        id="platform-ai"
        title={t('admin.ai.title', 'Platform AI provider')}
        description={t(
          'admin.ai.description',
          'Organizations in platform AI mode send findings for AI triage to this provider with this key. It is a cost and a processor of their data, so it is off until you turn it on. Organizations can always use their own key instead.'
        )}
        meta={<SettingChangedLine change={settings} />}
      >
        {locked && (
          <SettingsBlock>
            <LockedByEnvironment envVar="ANTHROPIC_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY" />
          </SettingsBlock>
        )}
        <SettingsSwitchRow
          id={`${id}-enabled`}
          label={t('admin.ai.enabled', 'Offer platform AI')}
          hint={t(
            'admin.ai.enabledHelp',
            'Off: organizations in platform mode cannot run AI triage.'
          )}
          checked={enabled}
          onCheckedChange={setEnabled}
          disabled={!editable}
        />
        <SettingsBlock>
          <SettingsFieldGrid>
            <div className="min-w-0" {...errors.watch('provider')}>
              <SettingsField
                id={`${id}-provider`}
                label={t('admin.ai.provider', 'Provider')}
                error={
                  missing.provider && errors.shown('provider')
                    ? t('settings.ai.source.providerMissing', 'Choose a provider.')
                    : undefined
                }
              >
                {(control) => (
                  <Select value={choice.value} onValueChange={choice.pick} disabled={!editable}>
                    <SelectTrigger {...control}>
                      <SelectValue placeholder={t('admin.ai.providerPick', 'Choose a provider')} />
                    </SelectTrigger>
                    <AIProviderOptions
                      providers={settings.providers}
                      label={(p) => (PROVIDER_LABEL[p] ? t(...PROVIDER_LABEL[p]) : p)}
                    />
                  </Select>
                )}
              </SettingsField>
            </div>
            {choice.preset && (
              <div className="min-w-0" {...errors.watch('address')}>
                <AIPresetFields
                  id={id}
                  choice={choice}
                  model={model}
                  required={enabled && errors.shown('address')}
                  disabled={!editable}
                  className="flex flex-col gap-1.5"
                />
              </div>
            )}
            {compat && !choice.preset && (
              <div className="min-w-0" {...errors.watch('address')}>
                <SettingsField
                  id={`${id}-base-url`}
                  label={t('admin.ai.baseUrl', 'Base URL')}
                  error={
                    missing.address && errors.shown('address')
                      ? t('settings.ai.source.baseUrlMissing', 'Enter the base URL.')
                      : undefined
                  }
                  hint={
                    requestAddress(provider, baseUrl, model)
                      ? t('settings.ai.source.requestsGoTo', 'Requests go to {address}', {
                          address: requestAddress(provider, baseUrl, model),
                        })
                      : t(
                          'admin.ai.baseUrlHelp',
                          "The server's API root, for example https://llm.example.com/v1. Works with Azure OpenAI, vLLM, Ollama, LiteLLM, OpenRouter and gateways."
                        )
                  }
                >
                  {(control) => (
                    <Input
                      {...control}
                      type="url"
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      disabled={!editable}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  )}
                </SettingsField>
              </div>
            )}
            <div className="min-w-0" {...errors.watch('key')}>
              <SecretField
                id={`${id}-key`}
                label={t('admin.ai.key', 'API key')}
                isSet={settings.key_set && !targetChanged}
                value={key}
                onChange={setKey}
                clear={clearKey}
                onClear={setClearKey}
                disabled={!editable || noKey}
                error={
                  missing.key && errors.shown('key')
                    ? keyAgain
                      ? t('settings.ai.source.keyAgain', 'Enter the key again.')
                      : t('settings.ai.source.keyMissing', 'Enter the API key.')
                    : undefined
                }
                help={
                  settings.key_set && targetChanged
                    ? t(
                        'admin.ai.keyNewProvider',
                        'The saved key belongs to the previous provider, address, sign-in or extra headers. Enter the key again.'
                      )
                    : compat
                      ? t(
                          'admin.ai.keyOptional',
                          'Optional for this provider: a server inside your network may not need a key.'
                        )
                      : t(
                          'admin.ai.keyHelp',
                          'Write-only: encrypted on the server and never shown again.'
                        )
                }
              />
            </div>
            <div className="min-w-0" {...errors.watch('model')}>
              <AIModelField
                id={`${id}-model`}
                label={t('admin.ai.model', 'Model')}
                value={model}
                onChange={setModel}
                models={serverModels}
                ready={reachable}
                disabled={!editable}
                error={
                  missing.model && errors.shown('model')
                    ? t('settings.ai.source.modelMissing', 'Choose a model.')
                    : undefined
                }
              />
            </div>
            <SettingsField
              id={`${id}-allowed-models`}
              label={t('admin.ai.allowedModels', 'Allowed models')}
              hint={t(
                'admin.ai.allowedModelsHelp',
                'Comma-separated. When set, the model above must be one of them. Leave empty to allow any.'
              )}
            >
              {(control) => (
                <Input
                  {...control}
                  value={allowedModels}
                  onChange={(e) => setAllowedModels(e.target.value)}
                  disabled={!editable}
                  autoComplete="off"
                  spellCheck={false}
                />
              )}
            </SettingsField>
          </SettingsFieldGrid>
          <AIConnectionAdvanced
            platform
            provider={provider}
            value={advanced}
            onChange={setAdvanced}
            disabled={!editable}
            savedHeaders={savedHeaders}
            authorities={settings.authorities}
          />
          {headersMissing && errors.shown('headers') && (
            <p className="text-dense text-destructive" role="alert">
              {t(
                'settings.aiConnection.headersAgain',
                'Enter the extra headers again, or remove them, under Advanced.'
              )}
            </p>
          )}
        </SettingsBlock>
        {compat && (
          <SettingsSwitchRow
            id={`${id}-allow-private`}
            label={t('admin.ai.allowPrivate', 'Allow private addresses')}
            hint={t(
              'admin.ai.allowPrivateHelp',
              "Lets the base URL be on a private network (10.x, 172.16-31.x, 192.168.x) and use http, for a self-hosted model. Loopback, link-local and cloud-metadata addresses stay blocked. Organizations' own providers never get this."
            )}
            checked={allowPrivate}
            onCheckedChange={setAllowPrivate}
            disabled={!editable}
          />
        )}
        {canEdit && !locked && (
          <SettingsRow
            label={t('admin.ai.test', 'Test the connection')}
            hint={
              // Once, when the form above says it already.
              keyAgain && !(missing.key && errors.shown('key'))
                ? t('settings.ai.source.keyAgain', 'Enter the key again.')
                : headersAgain && !(headersMissing && errors.shown('headers'))
                  ? t(
                      'settings.aiConnection.headersAgain',
                      'Enter the extra headers again, or remove them, under Advanced.'
                    )
                  : t(
                      'admin.ai.testHint',
                      'Asks the provider with these values, without finding data, and saves nothing.'
                    )
            }
          >
            <Button variant="outline" onClick={() => void test()} disabled={testing || !testable}>
              {testing && <Loader2 className="animate-spin" aria-hidden />}
              {t('admin.ai.testButton', 'Test')}
            </Button>
          </SettingsRow>
        )}
        {tested && (
          <SettingsBlock className="empty:hidden">
            <AITestNotes
              tested={tested}
              chooseModel={tested.choose_model}
              className="text-dense text-muted-foreground"
            />
          </SettingsBlock>
        )}
        {format && (
          <SettingsBlock>
            <AIFormatTaken name={t(...PROVIDER_LABEL[format])} className="text-dense" />
          </SettingsBlock>
        )}
        {testFailed && (
          <SettingsBlock>
            <FieldError id={`${id}-test-error`} error={testFailed} />
          </SettingsBlock>
        )}
      </SettingsSection>
      {!locked && (
        <PlatformAIInternal settings={settings} canEdit={canEdit} dirty={dirty} onSaved={onSaved} />
      )}
      <SettingsSection
        framed
        id="org-ai-providers"
        title={t('admin.ai.policyTitle', "Organizations' own AI providers")}
        description={t(
          'admin.ai.policyDescription',
          'Let organizations send their findings to their own AI provider with their own key (Settings > AI > Own provider). Their addresses must be public https; the private-address toggle above never applies to them.'
        )}
      >
        <SettingsSwitchRow
          id={`${id}-allow-org`}
          label={t('admin.ai.policyAllow', 'Allow organizations to use their own provider')}
          hint={t(
            'admin.ai.policyAllowHelp',
            'Off: every organization on its own provider stops at its next call. It never falls back to the platform key.'
          )}
          checked={allowOrg}
          onCheckedChange={setAllowOrg}
          disabled={!canEdit}
        />
        {canEdit && allowOrg !== settings.allow_org_provider && (
          <SettingsBlock className="flex-row justify-end">
            <Button variant="ghost" onClick={() => setAllowOrg(settings.allow_org_provider)}>
              {t('settings.saveBar.discard', 'Discard')}
            </Button>
            <Button onClick={() => setPolicyConfirmOpen(true)}>
              {t('admin.ai.policySave', 'Save policy')}
            </Button>
          </SettingsBlock>
        )}
      </SettingsSection>
      {/* Last on the page: on a phone it keeps room for itself where it stands. */}
      {canEdit && !locked && (
        <SettingsSaveBar
          dirty={dirty}
          saveDisabled={!validDraft(advanced)}
          onSave={startSave}
          onDiscard={reset}
        />
      )}
      <ReasonConfirmDialog
        open={policyConfirmOpen}
        onOpenChange={setPolicyConfirmOpen}
        title={t(
          'admin.ai.policyConfirmTitle',
          "Change the policy on organizations' own providers?"
        )}
        desc={t(
          'admin.ai.policyConfirmDesc',
          'Applies at once to every organization. Recorded in the admin audit log and sent to every administrator.'
        )}
        confirmText={t('admin.ai.policyConfirmButton', 'Change policy')}
        onConfirm={savePolicy}
      />
      <ReasonConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={t('admin.ai.confirmTitle', 'Change the platform AI provider?')}
        desc={t(
          'admin.ai.confirmDesc',
          'Applies at once to every organization in platform AI mode. Recorded in the admin audit log (never the key) and sent to every administrator.'
        )}
        confirmText={t('admin.ai.confirmButton', 'Change AI provider')}
        onConfirm={save}
      />
    </>
  )
}
