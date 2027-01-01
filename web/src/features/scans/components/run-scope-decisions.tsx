'use client'

/**
 * Why a run was allowed to scan its targets, as recorded when the run was
 * created (docs/specs/why-a-scan-was-allowed.md): the totals first, each
 * rule and the target names on demand. The server decides what the reader
 * may see.
 */

import { useState } from 'react'
import useSWR from 'swr'
import { ChevronRight } from 'lucide-react'

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Skeleton } from '@/components/ui/skeleton'
import { ToneChip } from '@/components/ui/tone-chip'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'
import {
  DetailCallout,
  EmptyState,
  ErrorState,
  KeyValueList,
  ListSearch,
  type KeyValueItem,
} from '@/features/shared'
import { get } from '@/lib/api/client'
import { scanRunEndpoints } from '@/lib/api/endpoints'
import type { RunScopeDecisionList } from '@/lib/api/generated'
import { formatDateTime, formatNumber } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

type Group = NonNullable<RunScopeDecisionList['groups']>[number]
type Rule = NonNullable<RunScopeDecisionList['rules']>[number]

/** What was allowed comes first, then what was not. */
const DECISIONS = [
  'in_scope_entry',
  'in_scope_letter',
  'no_entry',
  'undecided',
  'excluded',
  'refused',
] as const
const ALLOWED = new Set<string>(['in_scope_entry', 'in_scope_letter', 'no_entry'])

/** Reasons that have a label with the other skipped targets. */
const SKIP_REASONS = new Set([
  'archived',
  'deny_list',
  'excluded',
  'incompatible_type',
  'internal_outside_zones',
  'invalid',
  'not_one_target',
  'not_resolving',
  'out_of_scope',
  'outside_selected_zone',
  'outside_zones',
  'ownership_unconfirmed',
  'partly_covered',
  'provider_address',
  'sensor_policy',
  'target_unresolvable',
  'tier_exceeded',
  'unresolved',
  'wildcard_only',
  'window_never_opens',
  'zone_no_sensor',
])

const SEARCH_FROM = 20

export function RunScopeDecisions({ runId }: { runId: string }) {
  const { t } = useTranslation()
  const { data, error, mutate } = useSWR<RunScopeDecisionList>(
    scanRunEndpoints.scopeDecisions(runId),
    (url: string) => get<RunScopeDecisionList>(url)
  )

  if (error && !data)
    return (
      <ErrorState
        title={t('scans.why.noun', 'the record')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  if (!data)
    return (
      <div className="space-y-2" data-testid="scope-decisions-loading">
        <Skeleton className="h-4 w-1/2" />
        <Skeleton className="h-16 w-full" />
      </div>
    )

  if (data.status === 'missing')
    return (
      <DetailCallout tone="warning" title={t('scans.why.missingTitle', 'The record is missing')}>
        {t(
          'scans.why.missing',
          'It could not be stored when the run started. The scope was still checked.'
        )}
      </DetailCallout>
    )
  if (data.status === 'partial')
    return (
      <p className="text-sm text-muted-foreground">
        {t(
          'scans.why.partial',
          'This run is older: only the scope in force was stored, not a decision per target.'
        )}
      </p>
    )
  if (data.status !== 'recorded')
    return <EmptyState card={false} title={t('scans.why.none', 'No record for this run.')} />

  const groups = data.groups ?? []
  const rules = new Map((data.rules ?? []).map((r) => [r.id, r]))
  const totals = DECISIONS.map((decision) => ({
    decision,
    count: groups.reduce((n, g) => (g.decision === decision ? n + (g.count ?? 0) : n), 0),
  })).filter((x) => x.count > 0)

  return (
    <div className="space-y-3" data-testid="run-scope-decisions">
      <ul className="space-y-1 text-sm" data-testid="scope-decision-summary">
        {totals.map(({ decision, count }) => (
          <li key={decision}>
            <span className="font-semibold tabular-nums">{formatNumber(count)}</span>{' '}
            {t(`scans.why.total.${decision}`)}
          </li>
        ))}
        {(data.unchecked ?? 0) > 0 && (
          <li className="text-muted-foreground">
            {t('scans.why.unchecked', '{count} with no recorded decision (over the record limit)', {
              count: formatNumber(data.unchecked ?? 0),
            })}
          </li>
        )}
      </ul>
      {groups.length > 0 && (
        <ul className="divide-y rounded-md border bg-card">
          {groups.map((g) => (
            <DecisionGroupRow
              key={`${g.decision}:${g.reason ?? ''}:${g.rule_id ?? ''}`}
              group={g}
              rule={g.rule_id ? rules.get(g.rule_id) : undefined}
            />
          ))}
        </ul>
      )}
      <p className="text-xs text-muted-foreground">
        {data.recorded_at &&
          `${t('scans.why.recordedAt', 'Decided when the run was created, {time}.', {
            time: formatDateTime(new Date(data.recorded_at)),
          })} `}
        {t(
          'scans.why.limits',
          'Later checks on each job, and targets found during the run, are not listed.'
        )}
      </p>
    </div>
  )
}

function DecisionGroupRow({ group, rule }: { group: Group; rule?: Rule }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')

  const decision = group.decision ?? ''
  const allowed = ALLOWED.has(decision)
  const names = group.names ?? []
  const count = group.count ?? 0
  const hidden = group.hidden ?? 0
  const q = query.trim().toLowerCase()
  const shown = q ? names.filter((n) => n.toLowerCase().includes(q)) : names
  const pattern = rule?.pattern ? toDisplayText(rule.pattern) : ''

  const title = () => {
    if (decision === 'in_scope_entry' || decision === 'in_scope_letter')
      return pattern
        ? t(`scans.why.group.${decision}`, undefined, { pattern })
        : t('scans.why.group.hiddenRule', 'A scope entry you cannot see')
    if (decision === 'no_entry') return t('scans.why.group.no_entry', 'No scope entry')
    if (decision === 'excluded' && pattern)
      return t('scans.excluded.rule', 'Exclusion {pattern}', { pattern })
    if (group.reason === 'other_rules') return t(`scans.why.total.${decision}`)
    return group.reason && SKIP_REASONS.has(group.reason)
      ? t(`scans.targetOutcome.reason.${group.reason}`)
      : t('scans.targetOutcome.reason.other', 'Other reasons')
  }

  return (
    <li data-testid="scope-decision-group">
      <Collapsible open={open} onOpenChange={setOpen}>
        <CollapsibleTrigger asChild>
          <button
            type="button"
            className="flex w-full min-w-0 items-center gap-2 px-3 py-2 text-start hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ChevronRight
              className={cn('h-4 w-4 shrink-0 transition-transform', open && 'rotate-90')}
              aria-hidden
            />
            {/* On a phone the chip sits above the title, so a long pattern keeps its width. */}
            <span className="flex min-w-0 flex-1 flex-col items-start gap-1 sm:flex-row sm:items-center sm:gap-2">
              <ToneChip
                tone={allowed ? 'neutral' : 'caution'}
                label={
                  allowed
                    ? t('scans.why.scanned', 'Allowed')
                    : t('scans.why.notAllowed', 'Not allowed')
                }
              />
              <span className="min-w-0 max-w-full break-words text-sm sm:flex-1">{title()}</span>
            </span>
            <span className="shrink-0 text-sm font-semibold tabular-nums">
              {formatNumber(count)}
            </span>
          </button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-2 px-3 pb-3 ps-9">
          {rule && <RuleFacts rule={rule} />}
          {names.length > SEARCH_FROM && (
            <ListSearch
              value={query}
              onChange={setQuery}
              placeholder={t('scans.targetOutcome.search')}
              label={t('scans.targetOutcome.searchLabel')}
              className="sm:max-w-64"
            />
          )}
          {shown.length > 0 && (
            <ul className="max-h-60 space-y-0.5 overflow-y-auto">
              {shown.map((n) => (
                <li key={n} className="font-mono text-xs [overflow-wrap:anywhere]">
                  <BreakText>{toDisplayText(n)}</BreakText>
                </li>
              ))}
            </ul>
          )}
          {q && shown.length === 0 && (
            // empty-state-ok: a search that found nothing, under its field
            <p className="text-xs text-muted-foreground">{t('scans.targetOutcome.noMatch')}</p>
          )}
          {hidden > 0 && (
            <p className="text-xs text-muted-foreground">
              {t('scans.names.hidden', undefined, { count: hidden })}
            </p>
          )}
          {group.cut && (
            <p className="text-xs text-muted-foreground">
              {t('scans.why.cut', 'The record names {shown} of {count}.', {
                shown: formatNumber(names.length + hidden),
                count: formatNumber(count),
              })}
            </p>
          )}
        </CollapsibleContent>
      </Collapsible>
    </li>
  )
}

function RuleFacts({ rule }: { rule: Rule }) {
  const { t } = useTranslation()
  if (rule.withheld)
    return (
      <p className="text-xs text-muted-foreground">
        {t('scans.why.withheld', 'You do not have access to this rule.')}
      </p>
    )
  const tier = rule.max_tier?.toLowerCase()
  const facts: KeyValueItem[] = []
  if (tier)
    facts.push({
      key: 'tier',
      label: t('scope.entry.tierLabel', 'Deepest probe allowed'),
      value: t(`scope.tier.label.${tier}`, toDisplayText(rule.max_tier ?? '')),
    })
  // A member with no name is counted, never shown by anything else.
  const approvers = (rule.approved_by ?? []).map((n) => toDisplayText(n))
  if (rule.unnamed_approvers)
    approvers.push(t('scans.why.unnamedApprovers', undefined, { count: rule.unnamed_approvers }))
  if (approvers.length)
    facts.push({
      key: 'approved_by',
      label: t('scans.why.approvedBy', 'Approved by'),
      value: approvers.join(', '),
    })
  if (rule.approved_at)
    facts.push({
      key: 'approved_at',
      label: t('scans.why.approvedAt', 'Approved on'),
      value: formatDateTime(new Date(rule.approved_at)),
    })
  if (rule.letter_sha256)
    facts.push({
      key: 'letter_sha256',
      label: t('scans.why.letterHash', 'Letter file hash (SHA-256)'),
      value: toDisplayText(rule.letter_sha256),
      token: true,
    })
  if (facts.length === 0) return null
  return <KeyValueList size="meta" items={facts} />
}
