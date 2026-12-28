'use client'

import { useEffect, useRef, useState } from 'react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { ApiFinding } from '@/features/findings/api/finding-api.types'
import { useFindingsApi } from '@/features/findings/api/use-findings-api'
import { useFindingQuickViews } from '@/features/findings/api/use-quick-views'
import { FindingContextChips } from '@/features/findings/components/finding-context-chips'
import {
  CONTEXT_FILTER_PARAMS,
  OWNED_FIELDS,
  useFindingFilterContract,
  withOwnedFields,
} from '@/features/findings/filters/contract'
import { FilterChip } from '@/features/findings/filters/filter-chip'
import { paramMeaning, readFilters } from '@/features/findings/filters/model'
import { useFilterLabels } from '@/features/findings/filters/use-filter-labels'
import { removeFilterParam } from '@/features/findings/lib/drilldown'
import { displayTitle } from '@/features/findings/lib/finding-display'
import { findingsPageRequest } from '@/features/findings/lib/page-request'
import {
  DEFAULT_PRACTICE_VIEW,
  PRACTICE_PARAM,
  PRACTICE_VIEW_TEXT,
  parsePracticeView,
  practiceLabelKey,
} from '@/features/findings/lib/practice'
import { FINDING_LENSES, lensLabelKey, parseFindingLens } from '@/features/findings/lib/state-lens'
import type { Finding } from '@/features/findings/types/finding.types'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import { maskSensitiveText } from '@/lib/mask-sensitive'
import { safeInternalHref } from '@/lib/safe-href'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import type { AssistantCitation } from '../types'
import { RecordRows } from './record-rows'

const LIST = '/findings?'
const ROWS = 5
/** The two the page always has: "all" takes them away, silence means the default. */
const SCOPES = ['state', PRACTICE_PARAM]
/** Drawn below in their own way, or the page's own default. */
const NOT_A_FIELD = new Set([
  ...CONTEXT_FILTER_PARAMS,
  PRACTICE_PARAM,
  'practice_not',
  'informational',
])

/** The filter of a console list the answer counted, if it is the findings list. */
export const foundSearch = (href: string | undefined) =>
  href?.startsWith(LIST) ? href.slice(LIST.length) : undefined

const rowOf = (f: ApiFinding, title: string): AssistantCitation => ({
  type: 'finding',
  id: f.id,
  label: title || f.rule_id || f.id,
  href: `/findings/${f.id}`,
  severity: f.severity,
  asset: f.asset?.name,
  due: f.sla_deadline,
  row: true,
})

/**
 * What the answer counted: the filter of the Findings page as chips, records,
 * and the way to that list. Taking a chip away asks the list again, as the
 * person and without the model.
 */
export function Found({
  search,
  total,
  rows,
}: {
  /** The query of the findings page. */
  search: string
  /** How many the answer counted, if it is known exactly. */
  total?: number
  /** The records the answer lists. */
  rows: AssistantCitation[]
}) {
  const { t } = useTranslation()
  const [now, setNow] = useState(search)
  const changed = now !== search
  const query = new URLSearchParams(now)
  const assignee = query.get('assigned_to')
  const views = useFindingQuickViews(changed)
  const list = useFindingsApi(
    {
      ...findingsPageRequest(query, views.data?.include_informational ?? false),
      page: 1,
      per_page: ROWS,
    },
    {
      // Unchanged, it is read only for the name of the person in the filter.
      enabled: changed ? !views.isLoading : !!assignee,
      keepPreviousData: true,
      onError: () => {},
    }
  )
  const reading = changed && (views.isLoading || list.isLoading)
  const failed = changed && !reading && !!list.error
  const read = changed && !failed ? list.data : undefined

  // The button that was pressed is gone: the focus goes to the way back.
  const back = useRef<HTMLButtonElement>(null)
  const whole = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (changed) back.current?.focus({ preventScroll: true })
  }, [now, changed])

  const shown = read
    ? read.data.map((f) =>
        rowOf(
          f,
          maskSensitiveText(
            displayTitle(
              {
                title: f.title ?? f.message,
                source: f.source as Finding['source'],
                filePath: f.file_path,
                ruleName: f.rule_name,
                message: f.message,
              },
              t
            )
          )
        )
      )
    : rows
  const count = changed ? (reading ? undefined : read?.total) : total
  return (
    <div ref={whole} tabIndex={-1} className="space-y-3 outline-none" data-testid="assistant-found">
      <Chips
        query={query}
        assigneeName={
          list.data?.data.find((f) => f.assigned_to === assignee)?.assigned_to_user?.name
        }
        onRemove={(param) =>
          setNow(
            SCOPES.includes(param)
              ? withScope(query, param).toString()
              : removeFilterParam(query, param).toString()
          )
        }
      />
      {changed && (
        <div className="flex items-center justify-between gap-2 text-sm">
          <p role="status">
            {failed
              ? t('assistant.found.failed', 'The list could not be read.')
              : reading
                ? t('assistant.found.reading', 'Reading the list')
                : t(
                    'assistant.found.now',
                    '{count, plural, one {# finding} other {# findings}} now',
                    { count: count ?? 0 }
                  )}
          </p>
          <span className="flex shrink-0 gap-1">
            {failed && (
              <Button variant="ghost" size="sm" onClick={() => void list.mutate()}>
                {t('assistant.found.again', 'Try again')}
              </Button>
            )}
            <Button
              ref={back}
              variant="ghost"
              size="sm"
              onClick={() => {
                setNow(search)
                whole.current?.focus({ preventScroll: true })
              }}
            >
              {t('assistant.found.back', 'Put back')}
            </Button>
          </span>
        </div>
      )}
      {!failed && (
        <div aria-busy={reading || undefined} className={cn(reading && 'opacity-60')}>
          <RecordRows rows={shown} />
        </div>
      )}
      <Link
        href={safeInternalHref(LIST + now) ?? '/findings'}
        className="block w-fit text-sm underline underline-offset-2 hover:text-foreground"
      >
        {count
          ? t(
              'assistant.openListed',
              '{count, plural, one {Open the finding} other {Open all # findings}} in the list',
              { count }
            )
          : t('assistant.openList', 'Open the list')}
      </Link>
    </div>
  )
}

function withScope(query: URLSearchParams, param: string): URLSearchParams {
  const next = new URLSearchParams(query)
  next.set(param, 'all')
  return next
}

/** The filter in the words of the Findings page. */
function Chips({
  query,
  assigneeName,
  onRemove,
}: {
  query: URLSearchParams
  assigneeName?: string
  onRemove: (param: string) => void
}) {
  const { t } = useTranslation()
  const { fieldLabel } = useFilterLabels()
  const owned = { fields: OWNED_FIELDS }
  const beyond = readFilters(query, owned, NOT_A_FIELD).unknown.length > 0
  const { contract, isLoading } = useFindingFilterContract(beyond)
  const known = withOwnedFields(contract)
  const { filters, unknown } = readFilters(query, known, NOT_A_FIELD)

  const plain = (param: string, field: string, value: string) => {
    const text = t('findings.filter.chipValue', '{field}: {values}', {
      field,
      values: toDisplayText(value, 80),
    })
    return (
      <RemovableFilterChip
        key={param}
        text={text}
        onRemove={() => onRemove(param)}
        removeLabel={t('findings.filter.remove', 'Remove filter {filter}', { filter: text })}
      />
    )
  }
  const lens = parseFindingLens(query.get('state'))
  const practice = parsePracticeView(query.get(PRACTICE_PARAM))
  const text = query.get('q')?.trim()
  return (
    <div
      role="group"
      aria-label={t('common.filterChips.label', 'Active filters')}
      className="flex min-w-0 flex-wrap items-center gap-1.5 empty:hidden"
      data-testid="assistant-filter"
    >
      <FindingContextChips
        assetId={query.get('asset_id')}
        scanId={query.get('scan_id')}
        cveId={query.get('cve_id')}
        ruleId={query.get('rule_id')}
        family={query.get('family')}
        findingType={query.get('finding_type')}
        componentId={query.get('component_id')}
        ownerId={query.get('asset_owner_id')}
        ownerUnassigned={query.get('asset_owner_id_null') === 'true'}
        assetGroupId={query.get('asset_group_id')}
        crownJewel={query.get('asset_crown_jewel') === 'true'}
        noOwner={query.get('no_owner') === 'true'}
        onRemove={onRemove}
      />
      {text && plain('q', t('common.search', 'Search'), text)}
      {filters.map((f) => {
        if (f.param === 'assigned_to' && assigneeName)
          return plain(f.param, fieldLabel(f.field), assigneeName)
        const field = paramMeaning(f.param, known)?.field
        return (
          field && (
            <FilterChip
              key={f.param}
              filter={f}
              field={field}
              onRemove={(x) => onRemove(x.param)}
            />
          )
        )
      })}
      {!isLoading && unknown.map((p) => plain(p, fieldLabel(p), query.get(p) ?? ''))}
      {practice !== DEFAULT_PRACTICE_VIEW &&
        practice !== 'all' &&
        plain(
          PRACTICE_PARAM,
          t('findings.baseChip.practice', 'Practice'),
          t(practiceLabelKey(practice), PRACTICE_VIEW_TEXT[practice].label)
        )}
      {lens !== 'all' &&
        plain(
          'state',
          t('findings.baseChip.state', 'State'),
          t(lensLabelKey(lens), FINDING_LENSES.find((l) => l.value === lens)?.label ?? lens)
        )}
    </div>
  )
}
