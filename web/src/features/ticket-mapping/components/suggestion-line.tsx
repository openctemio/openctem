'use client'

import { Check, Pencil } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { FieldSuggestion } from '../types/ticket-mapping.types'

/** The source a suggestion uses, in a few words. */
export function suggestionSource(
  s: FieldSuggestion,
  t: ReturnType<typeof useTranslation>['t']
): string {
  const src = s.row.source
  if (src.kind === 'template') return t('ticketMapping.fields.fromTemplate', 'template')
  if (src.kind === 'const') return t('ticketMapping.fields.fromConst', 'fixed value')
  return src.attr ?? ''
}

/**
 * One suggestion for a Jira field: its source, why (a short reason), how many
 * values found an option for choice fields, and Accept / Change. The same
 * line is used for fields that need the admin and for optional fields worth
 * adding.
 */
export function SuggestionLine({
  suggestion,
  readOnly,
  onAccept,
  onChange,
}: {
  suggestion: FieldSuggestion
  readOnly: boolean
  onAccept?: () => void
  onChange?: () => void
}) {
  const { t } = useTranslation()
  const reasons: Record<FieldSuggestion['reason'], string> = {
    title: t('ticketMapping.suggest.title', 'The title, cut at 255 characters'),
    template: t('ticketMapping.suggest.template', 'Built only from data this level allows'),
    name: t('ticketMapping.suggest.name', 'The field name means this'),
    values: t('ticketMapping.suggest.values', 'Option names match the values'),
    codes: t('ticketMapping.suggest.codes', 'Options start with system codes'),
    link: t('ticketMapping.suggest.link', 'A link back to the finding'),
  }
  const total = suggestion.total ?? 0
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
      <span className="min-w-0 truncate">
        <span className="text-foreground">← {suggestionSource(suggestion, t)}</span>{' '}
        {reasons[suggestion.reason]}
      </span>
      {total > 0 && (
        <Badge variant="secondary">
          {t(
            'ticketMapping.suggest.matched',
            '{matched} of {total, plural, one {# value} other {# values}} matched',
            {
              matched: suggestion.matched ?? 0,
              total,
            }
          )}
        </Badge>
      )}
      {suggestion.fallback && (
        <span>
          {t('ticketMapping.suggest.fallback', 'Others go to "{option}"', {
            option: suggestion.fallback,
          })}
        </span>
      )}
      {!readOnly && (onAccept || onChange) && (
        <span className="ms-auto flex items-center gap-1">
          {onAccept && (
            <Button variant="outline" size="sm" onClick={onAccept}>
              <Check className="me-1 h-3 w-3" aria-hidden />
              {t('ticketMapping.fields.accept', 'Accept')}
            </Button>
          )}
          {onChange && (
            <Button variant="ghost" size="sm" onClick={onChange}>
              <Pencil className="me-1 h-3 w-3" aria-hidden />
              {t('ticketMapping.suggest.change', 'Change')}
            </Button>
          )}
        </span>
      )}
    </div>
  )
}
