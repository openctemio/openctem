'use client'

/**
 * A radio group drawn as option cards: one card per choice, the selected one
 * outlined. For a choice whose options need a line of explanation each (what
 * a sensor scans, which identity provider an organization uses). A short
 * choice among two to four plain labels is a ChoiceGroup instead.
 */

import { useId, type ReactNode } from 'react'

import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { cn } from '@/lib/utils'

export interface OptionCard<V extends string> {
  key: V
  label: string
  hint?: string
  /** A short tag after the label ("Recommended", "In use"). */
  tag?: ReactNode
}

export function OptionCards<V extends string>({
  value,
  onChange,
  options,
  labelledBy,
  className,
  'data-testid': testId,
}: {
  /** The chosen option; '' while nothing is chosen. */
  value: V | ''
  onChange: (v: V) => void
  options: OptionCard<V>[]
  labelledBy: string
  className?: string
  'data-testid'?: string
}) {
  const id = useId()
  return (
    <RadioGroup
      value={value}
      onValueChange={(v) => onChange(v as V)}
      aria-labelledby={labelledBy}
      className={cn('grid gap-2', className)}
      data-testid={testId}
    >
      {options.map((o) => (
        <label
          key={o.key}
          htmlFor={`${id}-${o.key}`}
          className={cn(
            'flex min-h-11 cursor-pointer gap-2 rounded-lg border px-3 py-2 text-body transition-colors',
            o.hint ? 'items-start' : 'items-center',
            value === o.key ? 'border-primary bg-primary/5' : 'hover:bg-muted/40'
          )}
        >
          <RadioGroupItem id={`${id}-${o.key}`} value={o.key} className={cn(o.hint && 'mt-0.5')} />
          <span className="min-w-0 flex-1">
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-medium">{o.label}</span>
              {o.tag}
            </span>
            {o.hint && <span className="block text-cap text-muted-foreground">{o.hint}</span>}
          </span>
        </label>
      ))}
    </RadioGroup>
  )
}
