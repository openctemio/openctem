'use client'

import { useId } from 'react'

import { Badge } from '@/components/ui/badge'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { cn } from '@/lib/utils'

import type { ProxyReach } from '../types'

const REACHES: ProxyReach[] = ['public', 'all']

/**
 * "Where does this proxy lead?" Nothing is chosen until a person chooses:
 * the platform cannot tell, and a wrong answer sends scans of internal
 * addresses to a proxy outside.
 */
export function ReachField({
  value,
  onChange,
  error,
  suggestInternet = false,
  disabled,
}: {
  value: ProxyReach | null
  onChange: (v: ProxyReach) => void
  error?: string | null
  suggestInternet?: boolean
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  const field = fieldErrorProps(id, error ?? null)
  return (
    <fieldset className="space-y-2">
      <legend id={`${id}-label`} className="text-sm font-medium">
        {t('proxyPools.reach.question', 'Where does this proxy lead?')}
      </legend>
      <RadioGroup
        value={value ?? ''}
        onValueChange={(v) => onChange(v as ProxyReach)}
        aria-labelledby={`${id}-label`}
        disabled={disabled}
        className="grid gap-2"
        data-testid="reach-field"
        {...field.control}
      >
        {REACHES.map((r) => (
          <label
            key={r}
            htmlFor={`${id}-${r}`}
            className={cn(
              'flex cursor-pointer gap-3 rounded-lg border p-3 text-sm transition-colors',
              value === r ? 'border-primary bg-primary/5' : 'hover:bg-muted/40'
            )}
          >
            <RadioGroupItem id={`${id}-${r}`} value={r} className="mt-0.5" />
            <span className="min-w-0">
              <span className="flex flex-wrap items-center gap-2 font-medium">
                {t(`proxyPools.reach.${r}.title`)}
                {r === 'public' && suggestInternet && (
                  <Badge variant="secondary" className="font-normal">
                    {t('proxyPools.reach.suggested', 'Suggested')}
                  </Badge>
                )}
              </span>
              <span className="block text-muted-foreground">{t(`proxyPools.reach.${r}.text`)}</span>
            </span>
          </label>
        ))}
      </RadioGroup>
      <FieldError {...field.message} />
    </fieldset>
  )
}
