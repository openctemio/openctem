'use client'

import { useCallback, useEffect, useId, useState } from 'react'
import { KeyRound, Loader2, ShieldAlert } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  changedOptions,
  connectionDraft,
  foundFormat,
  headersPatch,
  isOwnAddress,
  requestAddress,
  validDraft,
} from '@/lib/ai-connection'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { formatDateSafe } from '@/lib/format-date'
import { AIConnectionAdvanced } from '@/features/shared/components/ai-connection-advanced'
import {
  AIPresetFields,
  AIProviderOptions,
  useAIProviderChoice,
} from '@/features/shared/components/ai-provider-choice'
import {
  AIFormatTaken,
  AIModelNames,
  AITestNotes,
  useAIModels,
} from '@/features/shared/components/ai-connection-test'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'

import {
  testAIProvider,
  updateAISettings,
  type AIProviderKind,
  type AISettings,
  type AISettingsPatch,
  type AISource,
  type AITestCode,
  type AITestResult,
} from '../api/use-ai-settings'

/** Provider names are product names; the catalog keeps them as they are. */
const PROVIDER_LABEL: Record<AIProviderKind, [key: string, fallback: string]> = {
  claude: ['settings.ai.source.providerName.claude', 'Anthropic Claude'],
  openai: ['settings.ai.source.providerName.openai', 'OpenAI'],
  gemini: ['settings.ai.source.providerName.gemini', 'Google Gemini'],
  openai_compatible: [
    'settings.ai.source.providerName.openai_compatible',
    'OpenAI-compatible server',
  ],
  anthropic_compatible: [
    'settings.ai.source.providerName.anthropic_compatible',
    'Anthropic-compatible server',
  ],
  openai_responses: ['settings.ai.source.providerName.openai_responses', 'OpenAI Responses server'],
  gemini_compatible: [
    'settings.ai.source.providerName.gemini_compatible',
    'Gemini-compatible server',
  ],
}

const TEST_MESSAGE: Record<AITestCode, string> = {
  ok: 'Connected: the provider answered.',
  invalid_url: 'The base URL is not valid. Use a full https address.',
  blocked_address:
    'This address cannot be used. Check it, or ask the platform administrator to allow it.',
  key_required: 'Enter the API key to test with.',
  not_configured: 'Choose a provider and a model first.',
  auth_failed:
    'The provider refused the key. Check the key and, for a server at your own address, where the key goes (under Advanced).',
  access_denied:
    'The key may not use this model, or a rule of the gateway blocked the request. Allow the model for this key, or choose another one.',
  quota_exceeded: 'The provider’s quota is used up. Add credit or raise the limit there.',
  rate_limited: 'The provider gets too many requests now. Try again in a moment.',
  timeout:
    'The provider did not answer in time. The model may still be loading: try again in a moment, or check that it is running.',
  model_loading: 'The model is still loading. Try again in a moment.',
  choose_model: 'The address works. Choose a model.',
  not_working:
    'The provider answered that it is not working now or has too much to do. Try again in a moment.',
  wrong_address:
    'Nothing answers at this address in the format chosen. Check the base URL and the provider.',
  missing_v1:
    'Nothing answers at this address in the format chosen. The base URL has no /v1, which most servers need at its end. Add it and test again.',
  not_an_ai_answer:
    'Something answered that is not an AI model, for example a sign-in page. Check the base URL.',
  invalid_answer:
    'The answer is not in the format chosen. Check that the provider matches what the server speaks.',
  certificate:
    'The certificate of this address is not trusted, has expired or is for another name. If a private authority issued it, paste that authority’s certificate into Certificate authority, under Advanced.',
  model_not_available:
    'The provider does not have this model, or the key may not use it. Enter another model.',
  request_not_supported: 'The server does not take the request. Check the provider and the model.',
  provider_error:
    'The connection test failed for a reason we do not know. Check the provider, the base URL and the model.',
}

export interface AISourceCardProps {
  settings: AISettings
  canEdit: boolean
  /** Called with the saved settings. */
  onSaved: (next: AISettings) => void
}

/**
 * Settings > AI > Source: where the AI comes from (the platform's provider,
 * the organization's own provider, or off). The own provider's key is
 * write-only: it is shown only as set, its last four characters and when it
 * was set. A save needs a recent sign-in (the shared client asks for it) and
 * is audited; the server never sends the key back.
 */
export function AISourceCard({ settings, canEdit, onSaved }: AISourceCardProps) {
  const { t } = useTranslation()
  const id = useId()
  const [source, setSource] = useState<AISource>(settings.source)
  const [provider, setProvider] = useState<AIProviderKind | ''>(settings.provider)
  const [baseUrl, setBaseUrl] = useState(settings.base_url)
  const [model, setModel] = useState(settings.model)
  const [advanced, setAdvanced] = useState(connectionDraft(settings))
  const [key, setKey] = useState('')
  const [removeKey, setRemoveKey] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [tested, setTested] = useState<AITestResult | undefined>()
  const choice = useAIProviderChoice(settings, provider, baseUrl, (target) => {
    setProvider(target.provider as AIProviderKind)
    setBaseUrl(target.baseUrl)
    if (target.advanced) {
      setAdvanced((was) => ({ ...was, ...target.advanced }))
      setKey('')
    }
  })
  const showSavedChoice = choice.reset
  const serverModels = useAIModels(provider, baseUrl)

  // The saved values: on load, after a save and on Discard.
  const reset = useCallback(() => {
    setSource(settings.source)
    setProvider(settings.provider)
    setBaseUrl(settings.base_url)
    setModel(settings.model)
    setAdvanced(connectionDraft(settings))
    setKey('')
    setRemoveKey(false)
    setTested(undefined)
    showSavedChoice()
  }, [settings, showSavedChoice])
  useEffect(reset, [reset])

  const own = source === 'own'
  const compat = isOwnAddress(provider)
  const options = changedOptions(advanced, settings, provider)
  const headers = headersPatch(advanced, provider)
  const savedHeaders = settings.header_names ?? []
  const elsewhere =
    provider !== settings.provider ||
    (compat &&
      (baseUrl.trim() !== settings.base_url ||
        options.sign_in !== undefined ||
        options.ca_pem !== undefined))
  const targetChanged = elsewhere || headers.headers !== undefined
  // Extra headers belong to one endpoint too.
  const headersAgain = compat && elsewhere && savedHeaders.length > 0 && !headers.headers
  const noKey = compat && (options.sign_in ?? settings.sign_in) === 'none'
  // Real data was allowed for one address and model; another one is masked again.
  const otherModel =
    isOwnAddress(settings.provider) &&
    settings.source === 'own' &&
    (targetChanged || model.trim() !== settings.model)
  // A stored key belongs to one endpoint: another provider, base URL or sign-in needs it again.
  const keySet = settings.key.set && !removeKey && !targetChanged
  const hasKey = keySet || key.trim() !== ''
  const keyAgain = settings.key.set && targetChanged && !hasKey && !noKey
  const dirty =
    source !== settings.source ||
    (own &&
      (provider !== settings.provider ||
        model.trim() !== settings.model ||
        Object.keys(options).length > 0 ||
        !validDraft(advanced) || // a typed 0 is refused, not ignored
        headers.headers !== undefined ||
        baseUrl.trim() !== settings.base_url ||
        key !== '' ||
        removeKey))
  const noAddress = own && compat && baseUrl.trim() === ''
  const noModel = own && compat && model.trim() === ''
  const incomplete =
    own &&
    (provider === '' ||
      (compat
        ? noAddress || noModel || keyAgain || headersAgain
        : !hasKey) ||
      !validDraft(advanced))

  const values = (): AISettingsPatch => {
    const v: AISettingsPatch = { source }
    if (!own) return v
    v.provider = provider
    v.base_url = compat ? baseUrl.trim() : ''
    v.model = model.trim()
    Object.assign(v, options, headers)
    if (key.trim() !== '') v.api_key = key.trim()
    else if (removeKey) v.api_key = ''
    return v
  }

  const save = async () => {
    setSaving(true)
    try {
      const next = await updateAISettings(values())
      onSaved(next)
      toast.success(t('settings.ai.source.saved', 'AI source saved'))
    } catch (err) {
      toast.error(
        err instanceof ApiClientError && err.code === 'AI_ADDRESS_REFUSED'
          ? t('settings.ai.source.test.blocked_address', TEST_MESSAGE.blocked_address)
          : getErrorMessage(err)
      )
    } finally {
      setSaving(false)
    }
  }

  const test = async () => {
    setTesting(true)
    setTested(undefined)
    try {
      const body: AISettingsPatch = {
        provider,
        base_url: compat ? baseUrl.trim() : '',
        model: model.trim(),
        ...options,
        ...headers,
      }
      if (key.trim() !== '') body.api_key = key.trim()
      const res = await testAIProvider(body)
      const format = foundFormat(res.format, settings.providers)
      setTested({ ...res, format })
      if (format) choice.takeFormat(format)
      serverModels.keep(res.models)
      if (res.model && model.trim() === '') setModel(res.model)
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setTesting(false)
    }
  }

  const sources: { value: AISource; title: string; desc: string; disabled?: boolean }[] = [
    {
      value: 'platform',
      title: t('settings.ai.source.platform', 'Platform AI'),
      desc: t(
        'settings.ai.source.platformDesc',
        'Use the AI provider your platform administrator set up. Counts toward your monthly allowance.'
      ),
    },
    {
      value: 'own',
      title: t('settings.ai.source.own', 'Own provider'),
      desc: settings.own_provider_allowed
        ? t(
            'settings.ai.source.ownDesc',
            'Use your own account with an AI provider or a server you run. Finding content goes to that provider. The platform stores your key encrypted, uses it only for that provider and never shows it again.'
          )
        : t(
            'settings.ai.source.ownNotAllowed',
            'Your platform administrator has turned off own providers for this installation.'
          ),
      disabled: !settings.own_provider_allowed && settings.source !== 'own',
    },
    {
      value: 'off',
      title: t('settings.ai.source.off', 'Off'),
      desc: t(
        'settings.ai.source.offDesc',
        'Do not use AI triage, even when it is turned on above.'
      ),
    },
  ]

  const keyDate = formatDateSafe(settings.key.updated_at)
  const testMessage = tested
    ? t(
        `settings.ai.source.test.${tested.code}`,
        TEST_MESSAGE[tested.code] ?? TEST_MESSAGE.provider_error
      )
    : ''
  const requestsGoTo = requestAddress(provider, baseUrl, model)

  return (
    <Card id="ai-source">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-4 w-4" aria-hidden />
          {t('settings.ai.source.title', 'AI source')}
        </CardTitle>
        <CardDescription>
          {t(
            'settings.ai.source.description',
            'Choose which AI analyses your findings. Saving needs a recent sign-in and is recorded in the audit log.'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {!settings.own_provider_allowed && settings.source === 'own' && (
          <p className="flex items-start gap-2 text-sm text-destructive" role="alert">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
            {t(
              'settings.ai.source.ownBlocked',
              'The platform no longer allows own providers: AI triage is paused for your organization. Switch to Platform AI or Off.'
            )}
          </p>
        )}
        <RadioGroup
          value={source}
          onValueChange={(v) => setSource(v as AISource)}
          disabled={!canEdit || saving}
          aria-label={t('settings.ai.source.title', 'AI source')}
        >
          {sources.map((s) => (
            <div key={s.value} className="flex items-start gap-3">
              <RadioGroupItem
                id={`${id}-${s.value}`}
                value={s.value}
                disabled={s.disabled || !canEdit || saving}
                className="mt-1"
              />
              <Label htmlFor={`${id}-${s.value}`} className="grid gap-0.5 font-normal">
                <span className="font-medium">{s.title}</span>
                <span className="text-sm text-muted-foreground">{s.desc}</span>
              </Label>
            </div>
          ))}
        </RadioGroup>

        {own && (
          <div className="grid gap-4 rounded-md border p-4 sm:grid-cols-2">
            <div className="grid content-start gap-1.5">
              <Label htmlFor={`${id}-provider`}>
                {t('settings.ai.source.provider', 'Provider')}
              </Label>
              <Select
                value={choice.value}
                onValueChange={choice.pick}
                disabled={!canEdit || saving}
              >
                <SelectTrigger id={`${id}-provider`}>
                  <SelectValue
                    placeholder={t('settings.ai.source.providerPick', 'Choose a provider')}
                  />
                </SelectTrigger>
                <AIProviderOptions
                  providers={settings.providers}
                  label={(p) => t(...PROVIDER_LABEL[p as AIProviderKind])}
                />
              </Select>
            </div>
            <div className="grid content-start gap-1.5">
              <Label htmlFor={`${id}-model`}>{t('settings.ai.source.model', 'Model')}</Label>
              <Input
                id={`${id}-model`}
                value={model}
                onChange={(e) => setModel(e.target.value)}
                disabled={!canEdit || saving}
                autoComplete="off"
                spellCheck={false}
                list={serverModels.listId}
                placeholder={
                  compat
                    ? t('settings.ai.source.modelRequired', 'Required, for example llama3')
                    : t('settings.ai.source.modelDefault', 'Leave empty for the default')
                }
                aria-invalid={noModel || undefined}
                aria-describedby={noModel ? `${id}-model-missing` : undefined}
              />
              {noModel && (
                <p id={`${id}-model-missing`} className="text-sm text-destructive">
                  {t('settings.ai.source.modelMissing', 'Choose a model.')}
                </p>
              )}
              <AIModelNames from={serverModels} />
              {otherModel && (
                <p className="text-sm text-muted-foreground" role="status">
                  {t(
                    'settings.ai.source.endsRealData',
                    'Saving another model or address turns off sending it real data.'
                  )}
                </p>
              )}
            </div>
            <AIPresetFields
              id={id}
              choice={choice}
              model={model}
              required
              disabled={!canEdit || saving}
              className="grid gap-1.5 sm:col-span-2"
            />
            {compat && !choice.preset && (
              <div className="grid gap-1.5 sm:col-span-2">
                <Label htmlFor={`${id}-base-url`}>
                  {t('settings.ai.source.baseUrl', 'Base URL')}
                </Label>
                <Input
                  id={`${id}-base-url`}
                  type="url"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  disabled={!canEdit || saving}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="https://llm.example.com/v1"
                  aria-invalid={noAddress || undefined}
                  aria-describedby={`${noAddress ? `${id}-base-url-missing ` : ''}${id}-base-url-help`}
                />
                {noAddress && (
                  <p id={`${id}-base-url-missing`} className="text-sm text-destructive">
                    {t('settings.ai.source.baseUrlMissing', 'Enter the base URL.')}
                  </p>
                )}
                <p id={`${id}-base-url-help`} className="text-sm text-muted-foreground">
                  {t(
                    'settings.ai.source.baseUrlHelp',
                    'A public https address; private network addresses are not allowed.'
                  )}
                </p>
                {requestsGoTo && (
                  <p className="text-sm [overflow-wrap:anywhere] text-muted-foreground">
                    {t('settings.ai.source.requestsGoTo', 'Requests go to {address}', {
                      address: requestsGoTo,
                    })}
                  </p>
                )}
              </div>
            )}
            <div className="grid gap-1.5 sm:col-span-2">
              <Label htmlFor={`${id}-key`}>{t('settings.ai.source.key', 'API key')}</Label>
              <Input
                id={`${id}-key`}
                type="password"
                value={key}
                onChange={(e) => setKey(e.target.value)}
                disabled={!canEdit || saving || removeKey || noKey}
                autoComplete="new-password"
                spellCheck={false}
                placeholder={
                  keySet
                    ? t('settings.ai.source.keyKeep', 'Leave empty to keep the saved key')
                    : compat
                      ? t('settings.ai.source.keyOptional', 'Optional for this provider')
                      : ''
                }
                aria-describedby={`${id}-key-help`}
              />
              <p id={`${id}-key-help`} className="text-sm text-muted-foreground">
                {settings.key.set && !targetChanged
                  ? t(
                      'settings.ai.source.keyStatus',
                      'A key is set (ends in {last4}), updated {date}. It is never shown again.',
                      { last4: settings.key.last4 || '••••', date: keyDate }
                    )
                  : settings.key.set
                    ? t(
                        'settings.ai.source.keyNewTarget',
                        'The saved key belongs to the previous provider, address, sign-in or extra headers. Enter the key again.'
                      )
                    : t(
                        'settings.ai.source.keyHelp',
                        'Write-only: encrypted on the server and never shown again.'
                      )}
              </p>
              {settings.key.set && canEdit && !targetChanged && (
                <div className="flex items-center gap-2">
                  <input
                    id={`${id}-remove-key`}
                    type="checkbox"
                    checked={removeKey}
                    onChange={(e) => setRemoveKey(e.target.checked)}
                    disabled={saving}
                    className="h-4 w-4"
                  />
                  <Label htmlFor={`${id}-remove-key`} className="font-normal">
                    {t('settings.ai.source.keyRemove', 'Remove the saved key')}
                  </Label>
                </div>
              )}
            </div>
            <AIConnectionAdvanced
              provider={provider}
              value={advanced}
              onChange={setAdvanced}
              disabled={!canEdit || saving}
              savedHeaders={savedHeaders}
              authorities={settings.authorities}
              className="sm:col-span-2"
            />
          </div>
        )}

        {/* A missing address or model is named at its field. */}
        {own && incomplete && validDraft(advanced) && (!compat || keyAgain || headersAgain) && (
          <p className="text-sm text-destructive">
            {!compat
              ? t(
                  'settings.ai.source.incomplete',
                  'Choose a provider and enter its API key to use your own.'
                )
              : keyAgain
                ? t('settings.ai.source.keyAgain', 'Enter the key again.')
                : t(
                    'settings.aiConnection.headersAgain',
                    'Enter the extra headers again, or remove them, under Advanced.'
                  )}
          </p>
        )}

        <div aria-live="polite" className="min-h-5 text-sm">
          {tested?.format && (
            <AIFormatTaken name={t(...PROVIDER_LABEL[tested.format as AIProviderKind])} />
          )}
          {tested && !tested.format && tested.code !== 'choose_model' && (
            <p className={tested.ok ? 'text-success' : 'text-destructive'}>{testMessage}</p>
          )}
          <AITestNotes
            tested={tested}
            chooseModel={tested?.code === 'choose_model'}
            className="text-muted-foreground"
          />
        </div>

        {/* Test shows once there is something to test; Save is the save bar. */}
        {canEdit && own && provider !== '' && (compat || hasKey) && (
          <div className="flex flex-wrap items-center justify-end gap-3">
            <Button
              type="button"
              variant="outline"
              onClick={() => void test()}
              disabled={testing || saving}
            >
              {testing && <Loader2 className="me-1.5 size-4 animate-spin" aria-hidden />}
              {t('settings.ai.source.test', 'Test connection')}
            </Button>
          </div>
        )}
        {canEdit && (
          <SettingsSaveBar
            dirty={dirty}
            saving={saving}
            saveDisabled={incomplete}
            onSave={() => void save()}
            onDiscard={reset}
          />
        )}
      </CardContent>
    </Card>
  )
}
