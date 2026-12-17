'use client'

/**
 * Suggested rules on top of every add-rule form
 * (server/docs/architecture/rule-suggestions.md). The API answers with a
 * short list per rule kind: rules from the organization's own data first,
 * then templates that fit most organizations, minus what an existing rule
 * already covers. Each line is one plain sentence and a Use button; Use only
 * fills the form below (the person reviews and saves it), nothing is applied
 * on its own. A rule that holds or blocks something new reads "Tighten: ...".
 *
 * Every dialog or form where a person adds a rule renders this component
 * (rule-suggestions-gate.test.ts).
 */

import { useState } from 'react'
import useSWR from 'swr'
import { Check } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { get } from '@/lib/api/client'
import { cn } from '@/lib/utils'

/** The rule kinds with suggestions (one API route each). */
export type RuleSuggestionKind =
  | 'scan-approval'
  | 'group-scope'
  | 'license-policy'
  | 'scan-window'
  | 'sla-policy'
  | 'assignment'
  | 'suppression'
  | 'priority'
  | 'scope-exclusion'
  | 'ci-gate'
  | 'ticket-routing'
  | 'content-rule'
  | 'ticket-mapping'

export interface RuleSuggestion<R = unknown> {
  id: string
  source: 'template' | 'data'
  tighten: boolean
  /** Message key under ruleSuggestions.text. */
  text: string
  params?: Record<string, string>
  /** The form values, in the rule kind's own shape. */
  rule: R
}

export interface RuleSuggestionsResponse<R = unknown> {
  kind: RuleSuggestionKind
  suggestions: RuleSuggestion<R>[]
}

export function ruleSuggestionsUrl(
  kind: RuleSuggestionKind,
  query?: Record<string, string | undefined>
): string {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {})) if (v) qs.set(k, v)
  const s = qs.toString()
  return `/api/v1/rule-suggestions/${kind}${s ? `?${s}` : ''}`
}

/** The suggestions of one rule kind; null key (enabled false) reads nothing. */
export function useRuleSuggestions<R = unknown>(
  kind: RuleSuggestionKind,
  options: { enabled?: boolean; query?: Record<string, string | undefined> } = {}
) {
  const { enabled = true, query } = options
  return useSWR<RuleSuggestionsResponse<R>>(
    enabled ? ruleSuggestionsUrl(kind, query) : null,
    (url: string) => get<RuleSuggestionsResponse<R>>(url),
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
}

type T = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** The suggestion as one plain line, without the "Tighten:" mark. */
export function suggestionText(t: T, s: RuleSuggestion): string {
  const vars: Record<string, string | number> = {}
  for (const [k, v] of Object.entries(s.params ?? {})) {
    vars[k] = /^\d+$/.test(v) ? Number(v) : v
  }
  return t(`ruleSuggestions.text.${s.text}`, t('ruleSuggestions.fallback', 'Suggested rule'), vars)
}

/** The line as shown: "Tighten: ..." for a rule that holds something new. */
export function suggestionLine(t: T, s: RuleSuggestion): string {
  const text = suggestionText(t, s)
  return s.tighten ? t('ruleSuggestions.tighten', 'Tighten: {text}', { text }) : text
}

export interface RuleSuggestionsProps<R> {
  kind: RuleSuggestionKind
  /** Fills the form with the suggestion (the person still saves it). */
  onUse: (suggestion: RuleSuggestion<R>, text: string) => void
  /** Read only while the form is open and the caller may read the kind. */
  enabled?: boolean
  query?: Record<string, string | undefined>
  className?: string
}

export function RuleSuggestions<R = unknown>({
  kind,
  onUse,
  enabled = true,
  query,
  className,
}: RuleSuggestionsProps<R>) {
  const { t } = useTranslation()
  const { data, isLoading } = useRuleSuggestions<R>(kind, { enabled, query })
  const [used, setUsed] = useState<string | null>(null)

  if (!enabled) return null
  if (isLoading && !data) {
    return (
      <div className={cn('space-y-2', className)} data-testid="rule-suggestions-loading">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="h-9 w-full" />
      </div>
    )
  }
  // A convenience: no list (nothing to suggest, or it could not be read)
  // leaves just the empty form.
  const list = data?.suggestions ?? []
  if (list.length === 0) return null

  const headingId = `rule-suggestions-${kind}`
  return (
    <section
      className={cn('space-y-2', className)}
      aria-labelledby={headingId}
      data-testid="rule-suggestions"
    >
      <div>
        <h3 id={headingId} className="text-body font-medium">
          {t('ruleSuggestions.title', 'Suggested')}
        </h3>
        <p className="text-cap text-muted-foreground">
          {t(
            'ruleSuggestions.hint',
            'Use one to fill the form below. Nothing changes until you save.'
          )}
        </p>
      </div>
      <ul className="divide-y rounded-md border">
        {list.map((s) => {
          const text = suggestionText(t, s)
          const line = suggestionLine(t, s)
          const isUsed = used === s.id
          return (
            <li
              key={s.id}
              className="flex items-center gap-3 px-3 py-2"
              data-testid="rule-suggestion"
              data-source={s.source}
            >
              <div className="min-w-0 flex-1">
                <p className="text-body break-words">{line}</p>
                {s.source === 'data' && (
                  <p className="text-cap text-muted-foreground">
                    {t('ruleSuggestions.fromData', 'From your data')}
                  </p>
                )}
              </div>
              <Button
                type="button"
                size="sm"
                variant={isUsed ? 'secondary' : 'outline'}
                className="shrink-0"
                aria-pressed={isUsed}
                aria-label={t('ruleSuggestions.useLabel', 'Use: {text}', { text: line })}
                onClick={() => {
                  setUsed(s.id)
                  onUse(s, text)
                }}
              >
                {isUsed && <Check className="size-4" aria-hidden />}
                {isUsed
                  ? t('ruleSuggestions.used', 'In the form')
                  : t('ruleSuggestions.use', 'Use')}
              </Button>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
