'use client'

import { useId, useState } from 'react'
import { ChevronDown, Plus, X } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateOnly } from '@/lib/date-only'
import {
  AI_SIGN_INS,
  MAX_AI_HEADERS,
  MAX_AI_ANSWER_SECONDS,
  MAX_AI_CALLS_PER_MINUTE,
  MIN_AI_ANSWER_SECONDS,
  isOwnAddress,
  validAnswerSeconds,
  validHeaders,
  validPerMinute,
  validSignIn,
  validTenantPerMinute,
  type AIAuthority,
  type AIConnectionDraft,
  type ExtraHeader,
} from '@/lib/ai-connection'
import { useExamplePlaceholder } from '@/features/shared/lib/example-placeholder'
import { MAX_AI_PARALLEL, validParallel } from '@/lib/ai-parallel'
import { cn } from '@/lib/utils'

import { SettingsField, SettingsFieldGrid } from './settings-fields'

const OTHER = 'other'
const USUAL = 'usual'

const SIGN_IN_LABEL: Record<string, [key: string, fallback: string]> = {
  [USUAL]: ['settings.aiConnection.signIn.usual', 'Usual for this format'],
  bearer: ['settings.aiConnection.signIn.bearer', 'Authorization: Bearer'],
  'x-api-key': ['settings.aiConnection.signIn.xApiKey', 'Header x-api-key'],
  'api-key': ['settings.aiConnection.signIn.apiKey', 'Header api-key'],
  none: ['settings.aiConnection.signIn.none', 'No key'],
  [OTHER]: ['settings.aiConnection.signIn.other', 'Another header'],
}

export interface AIConnectionAdvancedProps {
  provider: string
  value: AIConnectionDraft
  onChange: (next: AIConnectionDraft) => void
  disabled?: boolean
  /** The console's connection: a share for each organization. */
  platform?: boolean
  /** The names of the saved extra headers. */
  savedHeaders?: string[]
  /** The saved certificate authorities. */
  authorities?: AIAuthority[]
  className?: string
}

/**
 * "Advanced" of an AI connection, closed at first: where the key goes, the
 * limits, the certificate authority of a private one. The same in
 * Settings > AI and in the console. Empty fields keep the default.
 */
export function AIConnectionAdvanced({
  provider,
  value,
  onChange,
  disabled,
  platform,
  savedHeaders,
  authorities = [],
  className,
}: AIConnectionAdvancedProps) {
  const { t } = useTranslation()
  const example = useExamplePlaceholder()
  const id = useId()
  const [open, setOpen] = useState(false)
  const [other, setOther] = useState(false)
  const own = isOwnAddress(provider)
  const listed = (AI_SIGN_INS as readonly string[]).includes(value.signIn)
  const signIn = other || !listed ? OTHER : value.signIn || USUAL
  const set = (patch: Partial<AIConnectionDraft>) => onChange({ ...value, ...patch })

  const number = (
    key: 'parallel' | 'perMinute' | 'tenantPerMinute' | 'answerSeconds',
    label: string,
    hint: string,
    range: [min: number, max: number],
    valid: boolean,
    placeholder?: string
  ) => (
    <SettingsField
      id={`${id}-${key}`}
      label={label}
      hint={hint}
      error={
        valid
          ? undefined
          : t('settings.aiConnection.range', 'A whole number from {min} to {max}.', {
              min: range[0],
              max: range[1],
            })
      }
    >
      {(control) => (
        <Input
          {...control}
          type="number"
          inputMode="numeric"
          min={range[0]}
          max={range[1]}
          value={value[key]}
          onChange={(e) => set({ [key]: e.target.value })}
          disabled={disabled}
          placeholder={placeholder}
        />
      )}
    </SettingsField>
  )

  return (
    <Collapsible open={open} onOpenChange={setOpen} className={className}>
      <CollapsibleTrigger asChild>
        <Button type="button" variant="ghost" size="sm" className="-ms-2">
          <ChevronDown
            className={cn('size-4 transition-transform', open && 'rotate-180')}
            aria-hidden
          />
          {t('settings.aiConnection.advanced', 'Advanced')}
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 pt-2">
        <SettingsFieldGrid>
          {own && (
            <SettingsField
              id={`${id}-sign-in`}
              label={t('settings.aiConnection.signIn', 'Sign-in')}
              hint={t('settings.aiConnection.signInHint', 'Where the key goes in a request.')}
            >
              {(control) => (
                <Select
                  value={signIn}
                  onValueChange={(v) => {
                    setOther(v === OTHER)
                    set({ signIn: v === OTHER || v === USUAL ? '' : v })
                  }}
                  disabled={disabled}
                >
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(SIGN_IN_LABEL).map(([k, label]) => (
                      <SelectItem key={k} value={k}>
                        {t(...label)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </SettingsField>
          )}
          {own && signIn === OTHER && (
            <SettingsField
              id={`${id}-header`}
              label={t('settings.aiConnection.header', 'Header name')}
              error={
                validSignIn(value.signIn)
                  ? undefined
                  : t('settings.aiConnection.headerError', 'Letters, digits, - and _ only.')
              }
            >
              {(control) => (
                <Input
                  {...control}
                  value={value.signIn}
                  onChange={(e) => set({ signIn: e.target.value })}
                  disabled={disabled}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={example('x-gateway-key')}
                />
              )}
            </SettingsField>
          )}
          {number(
            'parallel',
            t('settings.ai.source.parallel', 'Requests at the same time'),
            platform
              ? t(
                  'settings.aiConnection.parallelAll',
                  'For all organizations together. Empty looks for the number by itself; set it for a check of many findings.'
                )
              : t(
                  'settings.ai.source.parallelHelp',
                  'Questions the model gets at the same time. Empty looks for the number by itself; set it for a check of many findings.'
                ),
            [1, MAX_AI_PARALLEL],
            validParallel(value.parallel),
            t('settings.aiConnection.automatic', 'Automatic')
          )}
          {number(
            'perMinute',
            t('settings.aiConnection.perMinute', 'Requests a minute'),
            own
              ? t(
                  'settings.aiConnection.perMinuteOwnHint',
                  'For each API server; empty is as fast as the model answers.'
                )
              : t(
                  'settings.aiConnection.perMinuteHint',
                  'For each API server; empty takes the server’s limit.'
                ),
            [1, MAX_AI_CALLS_PER_MINUTE],
            validPerMinute(value.perMinute),
            own ? t('settings.aiConnection.automatic', 'Automatic') : undefined
          )}
          {platform &&
            number(
              'tenantPerMinute',
              t('settings.aiConnection.tenantPerMinute', 'Requests a minute for each organization'),
              t('settings.aiConnection.tenantPerMinuteHint', 'So that one cannot take it all.'),
              [1, Number(value.perMinute) || MAX_AI_CALLS_PER_MINUTE],
              validTenantPerMinute(value.tenantPerMinute, value.perMinute)
            )}
          {number(
            'answerSeconds',
            t('settings.aiConnection.answerSeconds', 'Time for an answer, in seconds'),
            t(
              'settings.aiConnection.answerSecondsHint',
              'Longer for a slow model, up to 10 minutes.'
            ),
            [MIN_AI_ANSWER_SECONDS, MAX_AI_ANSWER_SECONDS],
            validAnswerSeconds(value.answerSeconds),
            String(own ? 120 : 60)
          )}
        </SettingsFieldGrid>
        {own && (
          <ExtraHeaders
            id={`${id}-headers`}
            saved={savedHeaders ?? []}
            value={value.headers}
            onChange={(headers) => set({ headers })}
            disabled={disabled}
          />
        )}
        {own && (
          <SettingsField
            id={`${id}-ca`}
            label={t('settings.aiConnection.ca', 'Certificate authority')}
            hint={t(
              'settings.aiConnection.caHint',
              'PEM of the private authority that issued the server’s certificate, never a private key.'
            )}
          >
            {(control) => (
              <Textarea
                {...control}
                value={value.caPem}
                onChange={(e) => set({ caPem: e.target.value })}
                disabled={disabled}
                rows={4}
                spellCheck={false}
                className="font-mono text-xs"
                placeholder={example('-----BEGIN CERTIFICATE-----')}
              />
            )}
          </SettingsField>
        )}
        {own && authorities.length > 0 && (
          <ul className="space-y-1 text-xs text-muted-foreground">
            {authorities.map((a, i) => (
              <li key={i} className={cn('break-words', a.expired && 'text-destructive')}>
                {a.expired
                  ? t('settings.aiConnection.caExpired', '{name}, expired on {date}', {
                      name: a.name,
                      date: formatDateOnly(a.expires_on),
                    })
                  : t('settings.aiConnection.caExpires', '{name}, valid until {date}', {
                      name: a.name,
                      date: formatDateOnly(a.expires_on),
                    })}
              </li>
            ))}
          </ul>
        )}
      </CollapsibleContent>
    </Collapsible>
  )
}

interface ExtraHeadersProps {
  id: string
  saved: string[]
  value: ExtraHeader[] | null
  onChange: (next: ExtraHeader[] | null) => void
  disabled?: boolean
}

/** Headers beside the key, for a gateway with a key of its own. Saved values are never shown. */
function ExtraHeaders({ id, saved, value, onChange, disabled }: ExtraHeadersProps) {
  const { t } = useTranslation()
  const rows = value ?? []
  const keeps = value === null && saved.length > 0
  // A row somebody just added is not a mistake yet.
  const started = !validHeaders(rows.filter((r) => r.name !== '' || r.value !== ''))
  const nameLabel = t('settings.aiConnection.header', 'Header name')
  const valueLabel = t('settings.aiConnection.headerValue', 'Value')
  const change = (at: number, patch: Partial<ExtraHeader>) =>
    onChange(rows.map((r, i) => (i === at ? { ...r, ...patch } : r)))
  const remove = (at: number) => {
    const next = rows.filter((_, i) => i !== at)
    onChange(next.length === 0 && saved.length === 0 ? null : next)
  }

  return (
    <div role="group" aria-labelledby={id} aria-describedby={`${id}-hint`} className="space-y-2">
      <p id={id} className="text-sm font-medium">
        {t('settings.aiConnection.headers', 'Extra headers')}
      </p>
      <p id={`${id}-hint`} className="text-sm text-muted-foreground">
        {t(
          'settings.aiConnection.headersHint',
          'For a gateway with a key of its own; values are never shown again.'
        )}
      </p>
      {keeps && (
        <p className="text-sm [overflow-wrap:anywhere]">
          {t('settings.aiConnection.headersSaved', 'Saved: {names}', { names: saved.join(', ') })}
        </p>
      )}
      {rows.map((row, i) => (
        <div key={i} className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <Input
            aria-label={`${nameLabel} ${i + 1}`}
            value={row.name}
            onChange={(e) => change(i, { name: e.target.value })}
            disabled={disabled}
            autoComplete="off"
            spellCheck={false}
            placeholder={nameLabel}
          />
          <div className="flex flex-1 items-center gap-2">
            <Input
              aria-label={`${valueLabel} ${i + 1}`}
              type="password"
              value={row.value}
              onChange={(e) => change(i, { value: e.target.value })}
              disabled={disabled}
              autoComplete="new-password"
              spellCheck={false}
              placeholder={valueLabel}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={() => remove(i)}
              disabled={disabled}
              aria-label={t('settings.aiConnection.headerRemove', 'Remove header {n}', {
                n: i + 1,
              })}
            >
              <X className="size-4" aria-hidden />
            </Button>
          </div>
        </div>
      ))}
      {!validHeaders(value) && (
        <p className={cn('text-sm', started ? 'text-destructive' : 'text-muted-foreground')}>
          {t(
            'settings.aiConnection.headersError',
            'Each header needs its own name (letters, digits, - and _) and a value.'
          )}
        </p>
      )}
      {value !== null && rows.length === 0 && saved.length > 0 && (
        <p className="text-sm text-destructive">
          {t('settings.aiConnection.headersRemoved', 'Removed when you save.')}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {keeps ? (
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onChange(saved.map((name) => ({ name, value: '' })))}
            disabled={disabled}
          >
            {t('settings.aiConnection.headersChange', 'Change')}
          </Button>
        ) : (
          rows.length < MAX_AI_HEADERS && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onChange([...rows, { name: '', value: '' }])}
              disabled={disabled}
            >
              <Plus className="size-4" aria-hidden />
              {t('settings.aiConnection.headerAdd', 'Add a header')}
            </Button>
          )
        )}
        {value !== null && saved.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => onChange(null)}
            disabled={disabled}
          >
            {t('settings.aiConnection.headersKeep', 'Keep the saved ones')}
          </Button>
        )}
      </div>
    </div>
  )
}
