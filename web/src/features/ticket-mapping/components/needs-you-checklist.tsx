'use client'

import { Check, Link2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { FieldState } from '../types/ticket-mapping.types'
import { SuggestionLine } from './suggestion-line'

export type BlockedFix = 'template' | 'raise' | 'other'

/**
 * One compact list of the Jira fields that need the admin, in place of one
 * red banner per field. Each line names the field and offers its fix: the
 * suggestion (Accept / Change), Map when nothing fits, or the three fixes of
 * a field the data level leaves empty. "Accept all" takes every suggestion
 * at once. Nothing shows when no field needs the admin.
 */
export function NeedsYouChecklist({
  states,
  readOnly,
  onApply,
  onApplyAll,
  onPick,
  onFixBlocked,
}: {
  states: FieldState[]
  readOnly: boolean
  /** Applies the field's suggestion. */
  onApply: (fieldId: string) => void
  onApplyAll: (fieldIds: string[]) => void
  /** The admin picks the field's source. */
  onPick: (fieldId: string) => void
  onFixBlocked: (state: FieldState, how: BlockedFix) => void
}) {
  const { t } = useTranslation()
  const need = states.filter((s) => s.state === 'needs_you')
  if (need.length === 0) return null
  const withSuggestion = need.filter((s) => s.suggestion && s.reason !== 'minimized')
  return (
    <section
      aria-labelledby="tm-needs-you"
      className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="tm-needs-you" className="font-medium">
          {t(
            'ticketMapping.checklist.title',
            '{n, plural, one {# field needs you} other {# fields need you}}',
            {
              n: need.length,
            }
          )}
        </h2>
        {!readOnly && withSuggestion.length > 1 && (
          <Button
            variant="outline"
            size="sm"
            onClick={() => onApplyAll(withSuggestion.map((s) => s.field_id))}
          >
            <Check className="me-1 h-3 w-3" aria-hidden />
            {t(
              'ticketMapping.checklist.acceptAll',
              'Accept {n, plural, one {the suggestion} other {all # suggestions}}',
              {
                n: withSuggestion.length,
              }
            )}
          </Button>
        )}
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        {t(
          'ticketMapping.checklist.why',
          'Jira refuses the ticket until each of these has a source.'
        )}
      </p>
      <ul className="mt-2 divide-y divide-destructive/20">
        {need.map((s) => (
          <li key={s.field_id} className="grid gap-1 py-2">
            <span className="font-medium">{s.name}</span>
            {s.reason === 'minimized' ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="min-w-0">
                  {t(
                    'ticketMapping.checklist.blocked',
                    '{attr} is above the data level, so Jira would get it empty.',
                    { attr: s.attr ?? '' }
                  )}
                </span>
                {!readOnly && (
                  <span className="ms-auto flex flex-wrap gap-1">
                    {s.suggestion?.row.source.kind === 'template' && (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => onFixBlocked(s, 'template')}
                      >
                        {t('ticketMapping.fix.useTemplate', 'Use the description template')}
                      </Button>
                    )}
                    <Button variant="outline" size="sm" onClick={() => onFixBlocked(s, 'raise')}>
                      {t('ticketMapping.fix.raiseLevel', 'Send more data')}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => onFixBlocked(s, 'other')}>
                      {t('ticketMapping.fix.otherSource', 'Pick another source')}
                    </Button>
                  </span>
                )}
              </div>
            ) : s.suggestion ? (
              <SuggestionLine
                suggestion={s.suggestion}
                readOnly={readOnly}
                onAccept={() => onApply(s.field_id)}
                onChange={() => onPick(s.field_id)}
              />
            ) : (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span>
                  {t('ticketMapping.checklist.noSuggestion', 'Nothing in {product} clearly fits.')}
                </span>
                {!readOnly && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="ms-auto"
                    onClick={() => onPick(s.field_id)}
                    aria-label={t('ticketMapping.fields.mapNamed', 'Map {name}', { name: s.name })}
                  >
                    <Link2 className="me-1 h-3 w-3" aria-hidden />
                    {t('ticketMapping.fields.map', 'Map')}
                  </Button>
                )}
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}
