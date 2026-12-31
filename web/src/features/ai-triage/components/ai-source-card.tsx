'use client'

import { useCallback, useEffect, useId, useRef, useState } from 'react'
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
import { AIFormatTaken, AITestNotes } from '@/features/shared/components/ai-connection-test'
import {
  AIModelField,
  useAIModels,
  type AIModelsAnswer,
} from '@/features/shared/components/ai-model-field'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { SettingsField } from '@/features/shared/components/settings-fields'
import { SettingsSaveBar } from '@/features/shared/components/settings-save-bar'
import { useShownErrors } from '@/features/shared/lib/use-shown-errors'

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
import { PROVIDER_LABEL } from '../lib/provider-label'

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

/** The saved values this card shows, without the consent switch and who saved last. */
const shownValues = (s: AISettings) =>
  JSON.stringify([
    s.source,
    s.provider,
    s.base_url,
    s.model,
    s.max_parallel,
    s.sign_in,
    s.header_names,
    s.calls_per_minute,
    s.answer_seconds,
    s.ca_pem,
    s.key,
  ])

export interface AISourceCardProps {
  settings: AISettings
  canEdit: boolean
  /** Called with the saved settings; the card is saving until they are shown. */
  onSaved: (next: AISettings) => unknown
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
  const errors = useShownErrors()
  const hideErrors = errors.reset

  // The saved values: when they changed, after a save and on Discard. Turning AI
  // triage on or off changes none of them, so what is typed stays.
  const reset = useCallback(
    (to: AISettings) => {
      setSource(to.source)
      setProvider(to.provider)
      setBaseUrl(to.base_url)
      setModel(to.model)
      setAdvanced(connectionDraft(to))
      setKey('')
      setRemoveKey(false)
      setTested(undefined)
      showSavedChoice()
      hideErrors()
    },
    [showSavedChoice, hideErrors]
  )
  const saved = useRef(settings)
  useEffect(() => {
    saved.current = settings
  }, [settings])
  const shown = shownValues(settings)
  useEffect(() => reset(saved.current), [shown, reset])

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
  const missing = {
    provider: own && provider === '',
    address: own && compat && baseUrl.trim() === '',
    key: own && provider !== '' && (compat ? keyAgain : !hasKey),
    model: own && compat && model.trim() === '',
  }
  const headersMissing = own && headersAgain
  const incomplete = Object.values(missing).some(Boolean) || headersMissing

  /** The connection on the page, to test it and to read its models. */
  const connection = (): AISettingsPatch => {
    const v: AISettingsPatch = {
      provider,
      base_url: compat ? baseUrl.trim() : '',
      ...options,
      ...headers,
    }
    if (key.trim() !== '') v.api_key = key.trim()
    else if (removeKey) v.api_key = ''
    return v
  }
  const testText = (code: AITestCode) =>
    t(`settings.ai.source.test.${code}`, TEST_MESSAGE[code] ?? TEST_MESSAGE.provider_error)
  const readModels = async (): Promise<AIModelsAnswer> => {
    try {
      const res = await testAIProvider({ ...connection(), models_only: true })
      return res.code === 'choose_model'
        ? { models: res.models ?? [], denied: res.list_denied }
        : { problem: testText(res.code) }
    } catch (err) {
      return { problem: getErrorMessage(err) }
    }
  }
  /** What is typed stays, also what was typed while the server answered. */
  const fillModel = (name: string) => setModel((was) => (was.trim() === '' ? name : was))
  const models = useAIModels(connection(), readModels, fillModel)

  const values = (): AISettingsPatch =>
    own ? { source, ...connection(), model: model.trim() } : { source }

  /** Says at each field what is missing; the save bar then goes to the first. */
  const check = () => {
    if (incomplete) errors.showAll()
    return !incomplete
  }
  const save = async () => {
    if (!check()) return false
    setSaving(true)
    try {
      const next = await updateAISettings(values())
      await onSaved(next)
      reset(next)
      const done = t('settings.ai.source.saved', 'AI source saved')
      if (next.permissions_ended?.length)
        toast.success(done, {
          description: t(
            'settings.ai.source.permissions_ended',
            'What you allowed for the old connection is off. Choose again for the new one.'
          ),
        })
      else toast.success(done)
      return true
    } catch (err) {
      toast.error(
        err instanceof ApiClientError && err.code === 'AI_ADDRESS_REFUSED'
          ? t('settings.ai.source.test.blocked_address', TEST_MESSAGE.blocked_address)
          : getErrorMessage(err)
      )
      return false
    } finally {
      setSaving(false)
    }
  }

  const test = async () => {
    setTesting(true)
    setTested(undefined)
    try {
      const res = await testAIProvider({ ...connection(), model: model.trim() })
      const format = foundFormat(res.format, settings.providers)
      setTested({ ...res, format })
      if (format) choice.takeFormat(format)
      models.keep(res.models)
      if (res.model) fillModel(res.model)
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
            'Use your own AI account or a server you run; finding content goes to that provider.'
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
            <div className="min-w-0" {...errors.watch('provider')}>
              <SettingsField
                id={`${id}-provider`}
                label={t('settings.ai.source.provider', 'Provider')}
                error={
                  missing.provider && errors.shown('provider')
                    ? t('settings.ai.source.providerMissing', 'Choose a provider.')
                    : undefined
                }
              >
                {(control) => (
                  <Select
                    value={choice.value}
                    onValueChange={choice.pick}
                    disabled={!canEdit || saving}
                  >
                    <SelectTrigger {...control}>
                      <SelectValue
                        placeholder={t('settings.ai.source.providerPick', 'Choose a provider')}
                      />
                    </SelectTrigger>
                    <AIProviderOptions
                      providers={settings.providers}
                      label={(p) => t(...PROVIDER_LABEL[p as AIProviderKind])}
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
                  required={errors.shown('address')}
                  disabled={!canEdit || saving}
                  className="grid gap-1.5"
                />
              </div>
            )}
            {compat && !choice.preset && (
              <div className="min-w-0" {...errors.watch('address')}>
                <SettingsField
                  id={`${id}-base-url`}
                  label={t('settings.ai.source.baseUrl', 'Base URL')}
                  error={
                    missing.address && errors.shown('address')
                      ? t('settings.ai.source.baseUrlMissing', 'Enter the base URL.')
                      : undefined
                  }
                  hint={
                    <>
                      <span className="block">
                        {t(
                          'settings.ai.source.baseUrlHelp',
                          'A public https address; the platform administrator connects a model in your own network.'
                        )}
                      </span>
                      {requestsGoTo && (
                        <span className="block [overflow-wrap:anywhere]">
                          {t('settings.ai.source.requestsGoTo', 'Requests go to {address}', {
                            address: requestsGoTo,
                          })}
                        </span>
                      )}
                    </>
                  }
                >
                  {(control) => (
                    <Input
                      {...control}
                      type="url"
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      disabled={!canEdit || saving}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="https://llm.example.com/v1"
                    />
                  )}
                </SettingsField>
              </div>
            )}
            <div className="grid min-w-0 content-start gap-1.5" {...errors.watch('key')}>
              <SettingsField
                id={`${id}-key`}
                label={t('settings.ai.source.key', 'API key')}
                error={
                  missing.key && errors.shown('key')
                    ? keyAgain
                      ? t('settings.ai.source.keyAgain', 'Enter the key again.')
                      : t('settings.ai.source.keyMissing', 'Enter the API key.')
                    : undefined
                }
                hint={
                  settings.key.set && !targetChanged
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
                          'Stored encrypted, used only for this provider and never shown again.'
                        )
                }
              >
                {(control) => (
                  <Input
                    {...control}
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
                  />
                )}
              </SettingsField>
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
            <div className="grid min-w-0 content-start gap-1.5" {...errors.watch('model')}>
              <AIModelField
                id={`${id}-model`}
                label={t('settings.ai.source.model', 'Model')}
                value={model}
                onChange={setModel}
                models={models}
                ready={
                  validDraft(advanced) &&
                  !missing.provider &&
                  !missing.address &&
                  !missing.key &&
                  !headersMissing
                }
                disabled={!canEdit || saving}
                placeholder={
                  compat
                    ? t('settings.ai.source.modelRequired', 'Required, for example llama3')
                    : t('settings.ai.source.modelDefault', 'Leave empty for the default')
                }
                error={
                  missing.model && errors.shown('model')
                    ? t('settings.ai.source.modelMissing', 'Choose a model.')
                    : undefined
                }
              />
              {otherModel && (
                <p className="text-cap text-muted-foreground" role="status">
                  {t(
                    'settings.ai.source.endsRealData',
                    'Saving another model or address turns off sending it real data.'
                  )}
                </p>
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

        {/* Everything else that is missing is named at its field. */}
        {headersMissing && errors.shown('headers') && (
          <FieldError
            id={`${id}-headers-missing`}
            error={t(
              'settings.aiConnection.headersAgain',
              'Enter the extra headers again, or remove them, under Advanced.'
            )}
          />
        )}

        <div aria-live="polite" className="min-h-5 text-sm">
          {tested?.format && (
            <AIFormatTaken name={t(...PROVIDER_LABEL[tested.format as AIProviderKind])} />
          )}
          {tested && !tested.format && tested.code !== 'choose_model' && (
            <p className={tested.ok ? 'text-success' : 'text-destructive'}>
              {testText(tested.code)}
            </p>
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
            label={t('settings.ai.source.title', 'AI source')}
            dirty={dirty}
            saving={saving}
            saveDisabled={own && !validDraft(advanced)}
            check={check}
            onSave={save}
            onDiscard={() => reset(settings)}
          />
        )}
      </CardContent>
    </Card>
  )
}
