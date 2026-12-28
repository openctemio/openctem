'use client'

import { X } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { hasContext, type About } from '../lib/page-context'
import type { AssistantPage } from '../types'

type T = ReturnType<typeof useTranslation>['t']

/** The open record, and the same one after the person went on. */
const RECORD: Record<AssistantPage['type'], readonly [here: string, before: string]> = {
  finding: ['This finding', 'The earlier finding'],
  asset: ['This asset', 'The earlier asset'],
  campaign: ['This campaign', 'The earlier campaign'],
  vulnerability: ['This vulnerability', 'The earlier vulnerability'],
  scan: ['This scan', 'The earlier scan'],
  sensor: ['This sensor', 'The earlier sensor'],
}

function nameOf({ record, filter, name }: About, here: boolean, t: T): string {
  if (name) return name
  if (record) {
    const [now, before] = RECORD[record.type]
    return here
      ? t(`assistant.context.${record.type}`, now)
      : t(`assistant.context.earlier.${record.type}`, before)
  }
  return [
    t('assistant.context.findings', 'Findings, {count, plural, one {# filter} other {# filters}}', {
      count: filter?.used ?? 0,
    }),
    filter?.unused ? t('assistant.context.notSent', 'The search text is not included') : '',
  ]
    .filter(Boolean)
    .join('. ')
}

/**
 * What goes with a question, and a way to leave it out. When the person is on
 * another page by now, that page is offered with one button.
 */
export function ContextLine({
  about,
  here,
  onRemove,
  onUse,
}: {
  about: About | null
  here: About
  onRemove: () => void
  onUse: () => void
}) {
  const { t } = useTranslation()
  const uses = hasContext(about)
  const offers = hasContext(here) && about?.place !== here.place
  if (!uses && !offers) return null
  return (
    <div
      className="flex min-h-7 flex-wrap items-center gap-x-1 pt-2 text-xs text-muted-foreground"
      data-testid="assistant-context"
    >
      {uses && (
        <span className="flex min-w-0 items-center gap-1">
          <span className="min-w-0 truncate" title={about.name}>
            {t('assistant.context.uses', 'Uses: {what}', {
              what: nameOf(about, about.place === here.place, t),
            })}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-label={t('assistant.context.remove', 'Do not use this page')}
            title={t('assistant.context.remove', 'Do not use this page')}
            onClick={onRemove}
          >
            <X aria-hidden />
          </Button>
        </span>
      )}
      {offers && (
        <Button type="button" variant="outline" size="sm" className="ms-auto" onClick={onUse}>
          {t('assistant.context.use', 'Use this page')}
        </Button>
      )}
    </div>
  )
}
