'use client'

import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { useNow } from '@/hooks/use-now'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import type { AssistantCitation } from '../types'
import { CitationLink } from './citation-link'

const DAY = 86_400_000

/** "2 days overdue" or "4 days left", from the record's own deadline. */
export function DueText({ due }: { due: string }) {
  const { t } = useTranslation()
  const now = useNow(60_000)
  const days = Math.ceil((Date.parse(due) - now) / DAY)
  if (Number.isNaN(days)) return null
  return (
    <span className={cn('whitespace-nowrap', days <= 0 && 'text-destructive')}>
      {days > 0
        ? t('assistant.due.left', '{count, plural, one {# day left} other {# days left}}', {
            count: days,
          })
        : days === 0
          ? t('assistant.due.today', 'Due today')
          : t('assistant.due.over', '{count, plural, one {# day overdue} other {# days overdue}}', {
              count: -days,
            })}
    </span>
  )
}

/** The records an answer lists: their own facts, and the model's one line on each. */
export function RecordRows({ rows }: { rows: AssistantCitation[] }) {
  if (rows.length === 0) return null
  return (
    <ul className="divide-y rounded-md border" data-testid="assistant-rows">
      {rows.map((r) => (
        <li key={`${r.type}:${r.id}`}>
          <CitationLink
            citation={r}
            className="block space-y-0.5 rounded-md px-3 py-2 text-sm hover:bg-hov"
          >
            <span className="flex items-baseline justify-between gap-2">
              <span className="min-w-0 font-medium [overflow-wrap:anywhere]">
                {toDisplayText(r.label, 240) || r.id}
              </span>
              {r.due && (
                <span className="shrink-0 text-xs text-muted-foreground">
                  <DueText due={r.due} />
                </span>
              )}
            </span>
            <SourceFacts citation={r} />
            {r.why && (
              <span className="block text-xs text-muted-foreground">
                {toDisplayText(r.why, 240)}
              </span>
            )}
          </CitationLink>
        </li>
      ))}
    </ul>
  )
}

/** Severity and asset, as the record has them now. */
export function SourceFacts({ citation: c }: { citation: AssistantCitation }) {
  if (!c.severity && !c.asset) return null
  return (
    <span className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
      {c.severity && <SeverityBadge severity={c.severity} />}
      {c.asset && <span className="min-w-0 truncate">{toDisplayText(c.asset, 200)}</span>}
    </span>
  )
}
