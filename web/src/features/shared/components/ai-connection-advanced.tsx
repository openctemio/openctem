'use client'

import { useId, useState } from 'react'
import { ChevronDown } from 'lucide-react'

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
import {
  AI_SIGN_INS,
  MAX_AI_ANSWER_SECONDS,
  MAX_AI_CALLS_PER_MINUTE,
  MIN_AI_ANSWER_SECONDS,
  isOwnAddress,
  validAnswerSeconds,
  validPerMinute,
  validSignIn,
  validTenantPerMinute,
  type AIConnectionDraft,
} from '@/lib/ai-connection'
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
  /** The console's connection: a share for each organization, and its own authority. */
  platform?: boolean
  className?: string
}

/**
 * "Advanced" of an AI connection, closed at first: where the key goes, the
 * limits, and in the console the certificate authority. The same in
 * Settings > AI and in the console. Empty fields keep the default.
 */
export function AIConnectionAdvanced({
  provider,
  value,
  onChange,
  disabled,
  platform,
  className,
}: AIConnectionAdvancedProps) {
  const { t } = useTranslation()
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
                  placeholder="x-gateway-key"
                />
              )}
            </SettingsField>
          )}
          {number(
            'parallel',
            t('settings.ai.source.parallel', 'Requests at the same time'),
            platform
              ? t('settings.aiConnection.parallelAll', 'For all organizations together.')
              : t(
                  'settings.ai.source.parallelHelp',
                  'Questions the model gets at the same time, 1 to 100.'
                ),
            [1, MAX_AI_PARALLEL],
            validParallel(value.parallel),
            String(own ? 2 : 5)
          )}
          {number(
            'perMinute',
            t('settings.aiConnection.perMinute', 'Requests a minute'),
            t(
              'settings.aiConnection.perMinuteHint',
              'For each API server. Empty: the server’s limit.'
            ),
            [1, MAX_AI_CALLS_PER_MINUTE],
            validPerMinute(value.perMinute)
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
        {platform && own && (
          <SettingsField
            id={`${id}-ca`}
            label={t('settings.aiConnection.ca', 'Certificate authority')}
            hint={t(
              'settings.aiConnection.caHint',
              'PEM, only when the server uses a private one. It is trusted for this connection only.'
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
                placeholder="-----BEGIN CERTIFICATE-----"
              />
            )}
          </SettingsField>
        )}
      </CollapsibleContent>
    </Collapsible>
  )
}
