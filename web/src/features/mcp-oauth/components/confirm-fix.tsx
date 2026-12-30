'use client'

import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'

import { EntryBanner } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { formatNumber } from '@/lib/app-locale'
import { SEVERITY_LEVELS } from '@/lib/severity'
import { toDisplayBlock, toDisplayText } from '@/lib/untrusted-text'

import {
  type ConfirmationChange,
  fetchShownFindings,
  type McpConfirmation,
  type ShownFinding,
} from '../api/confirmations'

const SEVERITIES: readonly string[] = [...SEVERITY_LEVELS, 'none']
const FIELDS = [
  'count',
  'by_severity',
  'examples',
  'content',
  'checks',
  'checked',
  'tickets',
  'automations',
] as const

/** Findings loaded with one press of "See all" and "Show more". */
const PAGE = 50
const TITLE_CHARS = 240

export interface DescribedFix {
  ids: string[]
  severities: { severity: string; count: number }[]
  examples: ShownFinding[]
  content: string
  checks: boolean
  /** How many of the findings are checked, at the most. */
  checked: number
  tickets: boolean
  automations: boolean
}

const isIds = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string')

const isExample = (v: unknown): v is ShownFinding => {
  const e = v as ShownFinding | null
  return typeof e?.id === 'string' && typeof e.title === 'string' && SEVERITIES.includes(e.severity)
}

/**
 * The findings an application says are fixed and what follows, or null when a
 * value is missing, unknown or does not add up: then the page cannot show the
 * change in full and does not offer Confirm.
 */
export function describeFix(item: McpConfirmation): DescribedFix | null {
  const p = item.summary_params ?? {}
  if (
    item.summary_code !== 'mcp.report_fix' ||
    Object.keys(p).some((k) => !(FIELDS as readonly string[]).includes(k)) ||
    typeof p.content !== 'string' ||
    typeof p.checks !== 'boolean' ||
    typeof p.tickets !== 'boolean' ||
    typeof p.automations !== 'boolean' ||
    typeof p.by_severity !== 'object' ||
    p.by_severity === null ||
    !Array.isArray(p.examples) ||
    !p.examples.every(isExample)
  )
    return null
  const by = p.by_severity as Record<string, unknown>
  if (!Object.entries(by).every(([s, ids]) => SEVERITIES.includes(s) && isIds(ids))) return null
  const groups = by as Record<string, string[]>
  const order = SEVERITIES.filter((s) => groups[s])
  const ids = order.flatMap((s) => groups[s])
  if (ids.length === 0 || ids.length !== p.count) return null
  const checked = p.checked
  if (
    typeof checked !== 'number' ||
    !Number.isInteger(checked) ||
    checked > ids.length ||
    checked > 0 !== p.checks
  )
    return null
  return {
    ids,
    severities: order.map((severity) => ({ severity, count: groups[severity].length })),
    examples: p.examples,
    content: p.content,
    checks: p.checks,
    checked,
    tickets: p.tickets,
    automations: p.automations,
  }
}

function useFollowText() {
  const { t } = useTranslation()
  return {
    checks: t('mcp.confirm.fix.checks', 'Checks these findings on their targets'),
    tickets: t('mcp.confirm.fix.tickets', 'Updates the linked tickets'),
    automations: t('mcp.confirm.fix.automations', 'Starts your automations'),
  }
}

export function FixSummary({ fix }: { fix: DescribedFix }) {
  const { t } = useTranslation()
  const follow = useFollowText()
  const noteId = useId()
  const [rows, setRows] = useState<ShownFinding[] | null>(null)
  const [asked, setAsked] = useState(0)
  const [state, setState] = useState<'idle' | 'busy' | 'failed'>('idle')
  const shown = rows ?? fix.examples
  const count = fix.ids.length
  const left = rows ? count - asked : count - fix.examples.length
  const follows = (['checks', 'tickets', 'automations'] as const).filter((k) => fix[k])

  const more = async () => {
    setState('busy')
    try {
      const got = await fetchShownFindings(fix.ids.slice(asked, asked + PAGE))
      setRows((r) => [...(r ?? []), ...got])
      setAsked((n) => Math.min(n + PAGE, count))
      setState('idle')
    } catch {
      setState('failed')
    }
  }

  return (
    <div className="space-y-4" data-slot="mcp-confirm-summary">
      <ul
        className="flex flex-wrap gap-x-3.5 gap-y-2"
        aria-label={t('mcp.confirm.fix.severities', 'Severities')}
      >
        {fix.severities.map((s) => (
          <li key={s.severity} className="flex items-center gap-1 text-sm tabular-nums">
            {formatNumber(s.count)} <SeverityBadge severity={s.severity} />
          </li>
        ))}
      </ul>
      <div className="space-y-2">
        <ul
          className="max-h-80 divide-y overflow-auto rounded-md border"
          tabIndex={0}
          aria-label={t('mcp.confirm.fix.findings', 'Findings')}
        >
          {shown.map((f) => (
            <li key={f.id} className="flex items-start justify-between gap-3 px-3 py-2 text-sm">
              <span className="min-w-0 break-words" translate="no">
                {toDisplayText(f.title, TITLE_CHARS)}
              </span>
              <SeverityBadge severity={f.severity} variant="inline" />
            </li>
          ))}
        </ul>
        {left > 0 && (
          <Button
            variant="outline"
            size="sm"
            disabled={state === 'busy'}
            onClick={() => void more()}
          >
            {state === 'busy' && <Loader2 className="size-4 animate-spin" aria-hidden />}
            {rows
              ? t('mcp.confirm.fix.more', 'Show more ({count} left)', { count: left })
              : t('mcp.confirm.fix.all', 'See all {count}', { count })}
          </Button>
        )}
        <FieldError
          id={`${noteId}-list`}
          error={
            state === 'failed'
              ? t('mcp.confirm.fix.listFailed', 'Could not load the findings.')
              : null
          }
        />
      </div>
      <section aria-labelledby={noteId} className="space-y-1">
        <h2 id={noteId} className="text-muted-foreground text-cap">
          {t('mcp.confirm.fix.note', 'Note')}
        </h2>
        <pre
          className="bg-surface-sunken text-dense max-h-60 overflow-auto rounded-md p-3 break-words whitespace-pre-wrap"
          translate="no"
        >
          {toDisplayBlock(fix.content, 60000)}
        </pre>
      </section>
      {follows.length > 0 && (
        <div className="space-y-1 text-sm" data-slot="mcp-confirm-follows">
          <p>{t('mcp.confirm.fix.then', 'After you confirm:')}</p>
          <ul className="list-disc space-y-1 ps-5 font-medium">
            {follows.map((k) => (
              <li key={k}>
                {k === 'checks' && fix.checked < count
                  ? t(
                      'mcp.confirm.fix.checksSome',
                      'Checks up to {count} of these findings on their targets',
                      { count: fix.checked }
                    )
                  : follow[k]}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/** What is different since the page opened; nothing was done. */
export function FixChanged({ change }: { change: ConfirmationChange }) {
  const { t } = useTranslation()
  const follow = useFollowText()
  const reason = (r: string) => {
    switch (r) {
      case 'status':
        return t('mcp.confirm.changed.status', 'Has another status')
      case 'severity':
        return t('mcp.confirm.changed.severity', 'Has another severity')
      case 'not_yours':
        return t('mcp.confirm.changed.notYours', 'Is no longer yours to report')
      case 'not_allowed':
        return t('mcp.confirm.changed.notAllowed', 'Is no longer allowed by your lifecycle rules')
      case 'decision_request':
        return t(
          'mcp.confirm.changed.decisionRequest',
          'Now needs a second person, or you may no longer decide it'
        )
      case 'audience':
        return t('mcp.confirm.changed.audience', 'Other people would read the comment now')
      default:
        return t('mcp.confirm.changed.gone', 'Is no longer there for you')
    }
  }
  const rest = change.count - change.findings.length
  return (
    <EntryBanner tone="danger" role="alert">
      <p>{t('mcp.confirm.changed.title', 'It changed, so nothing was done')}</p>
      <p>{t('mcp.confirm.changed.desc', 'Ask the application again if you still want it.')}</p>
      <ul className="mt-2 list-disc space-y-1 ps-5 break-words">
        {change.findings.map((f) => (
          <li key={f.id}>
            {f.title ? (
              <span translate="no">{toDisplayText(f.title, TITLE_CHARS)}</span>
            ) : (
              t('mcp.confirm.changed.one', 'One of the findings')
            )}
            {': '}
            {reason(f.reason)}
          </li>
        ))}
        {rest > 0 && <li>{t('mcp.confirm.changed.rest', 'And {count} more', { count: rest })}</li>}
        {change.follows.map((k) => (
          <li key={k}>
            {t('mcp.confirm.changed.follows', 'New:')} {follow[k as keyof typeof follow] ?? k}
          </li>
        ))}
      </ul>
    </EntryBanner>
  )
}
