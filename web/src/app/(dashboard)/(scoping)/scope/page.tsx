'use client'

/**
 * Scoping › Scope (research/53, RFC-054): what scans may touch.
 *
 * Four views, picked from the strip's counts: In scope (entries), Out of
 * scope (exclusions, which always win), Not decided (found assets in neither
 * list, and shared provider addresses to settle) and Waiting (changes for a
 * second person, shown while the organization requires approvals or
 * something still waits). No inline toggles; widening actions say they may
 * need approval and go through step-up. The view and filters live in the URL.
 */

import { useCallback, useEffect, useEffectEvent, useState } from 'react'
import Link from '@/components/link'
import { formatNumber } from '@/lib/app-locale'
import { ListCount } from '@/features/shared/components/list-title-row'
import { PageLead } from '@/features/shared/components/page-lead'
import { ChevronDown, Plus, Settings2 } from 'lucide-react'
import { ScopeChangeChip } from '@/features/scope/components/scope-change-chip'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import {
  MetricStrip,
  GatedSectionTabs,
  PageHeader,
  PageStack,
  type MetricStripItem,
} from '@/features/shared'
import { SCOPE_SECTION_TABS } from '@/config/section-tabs'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useUrlFilter, useUrlParam } from '@/hooks/use-url-param'
import { useListParams } from '@/hooks/use-list-params'
import { Permission, useHasPermission } from '@/lib/permissions'
import { ScopeEntryDialog, useScopeAddMode } from '@/features/scope'
import {
  ScopeEntriesTable,
  SCOPE_PAGE_SIZES,
} from '@/features/scope/components/scope-entries-table'
import { ScopeExclusionsTable } from '@/features/scope/components/scope-exclusions-table'
import { ScopeExclusionDialog } from '@/features/scope/components/scope-exclusion-dialog'
import { noLongerOursPattern } from '@/features/scope/lib/exclusion-kind'
import { entryStatus } from '@/features/scope/lib/scope-entry'
import {
  setScopeTargetActive,
  sumStatusCounts,
  useScopeStatusCounts,
} from '@/features/scope/api/use-scope-api'
import type { ApiScopeTarget, ScopeExclusionKind } from '@/features/scope/api/scope-api.types'
import { ScopeApprovals } from '@/features/scope/components/scope-approvals'
import { ScopeOnboarding } from '@/features/scope/components/scope-onboarding'
import { ScopeProviderAddressesCard } from '@/features/scope/components/scope-provider-addresses-card'
import { ScopeCheckTool } from '@/features/scope/components/scope-check-tool'
import { notDecidedMode, notDecidedText } from '@/features/scope/components/scope-check-results'
import { useScopeStatsApi } from '@/features/scope/api/use-scope-api'
import { parseScopeView, type ScopeView } from '@/features/scope/lib/scope-view'
import { AssetsQueue } from '@/features/assets/components/attention/attention-assets-queue'
import type { InventoryFilters } from '@/features/assets/lib/inventory-url'
import { useTranslation } from '@/context/i18n-provider'

/** Not decided: found assets that no entry covers and no exclusion removes. */
const NOT_DECIDED: InventoryFilters = { scopeStatus: ['not_covered'] }

export default function ScopePage() {
  const { t } = useTranslation()
  const canWrite = useHasPermission(Permission.ScopeWrite)
  // Add applies at once except under Strict scan approval, where a member
  // without scope:approve requests (and only when requests are accepted).
  const { settings, entriesNeedApproval, isRequest, canAdd } = useScopeAddMode()

  // `?view=`, or an older link's `?tab=` (entries, exclusions, approvals).
  const viewParam = useUrlParam('view')
  const [, setViewParam] = useUrlFilter('view', 'in')
  const [legacyTab, setLegacyTab] = useUrlFilter('tab', '')
  const requested = parseScopeView(viewParam ?? legacyTab)

  const [q, setQ] = useUrlFilter('q', '')
  // `?check=<targets>` opens "Is it in scope?" filled in (asset menu, palette).
  const checkRequest = useUrlParam('check')
  const [, setCheckParam] = useUrlFilter('check', '')
  const [kind, setKind] = useUrlFilter('kind', 'all')
  const [status, setStatus] = useUrlFilter('status', 'all')
  const [provider, setProvider] = useUrlFilter('provider', 'all')
  const list = useListParams({ pageSizes: SCOPE_PAGE_SIZES })
  const { page, perPage, setPage } = list
  const [searchInput, setSearchInput] = useState(q)
  const debounced = useSearchQuery(searchInput).term
  const commitSearch = useEffectEvent((next: string) => {
    if (next !== q) {
      setQ(next)
      setPage(1)
    }
  })
  useEffect(() => {
    commitSearch(debounced)
  }, [debounced])

  const [addOpen, setAddOpen] = useState(false)
  const [excludeOpen, setExcludeOpen] = useState(false)
  // "No longer ours" on an entry: the exclusion dialog opens prefilled, and
  // the entry is deactivated once the exclusion is saved (research/320).
  const [excludeInitial, setExcludeInitial] = useState<
    { pattern: string; kind: ScopeExclusionKind } | undefined
  >(undefined)
  const [retireEntry, setRetireEntry] = useState<ApiScopeTarget | null>(null)
  const noLongerOurs = (entry: ApiScopeTarget) => {
    const pattern = noLongerOursPattern(entry)
    if (!pattern) return
    setExcludeInitial({ pattern, kind: 'not_ours' })
    setRetireEntry(entry)
    setExcludeOpen(true)
  }
  const openExclude = (open: boolean) => {
    setExcludeOpen(open)
    if (!open) {
      setExcludeInitial(undefined)
      setRetireEntry(null)
    }
  }

  const selectView = (next: ScopeView) => {
    if (next === view) return
    setSearchInput('')
    setQ('')
    setKind('all')
    setStatus('all')
    setPage(1)
    setLegacyTab('')
    setViewParam(next)
  }
  const onPagination = list.setPagination

  // The add dialogs' "Show it" for an existing row: its view, searched.
  const showExisting = (href: string) => {
    const p = new URL(href, 'http://local').searchParams
    const next = p.get('q') ?? ''
    setSearchInput(next)
    setQ(next)
    setKind('all')
    setStatus(p.get('status') ?? 'all')
    setPage(1)
    setLegacyTab('')
    setViewParam(parseScopeView(p.get('view') ?? p.get('tab')))
  }

  // Counts for the strip: two requests (entries, exclusions), each counting
  // every status; the lists load their own rows. While the entries list is
  // shown it carries the entry counts itself.
  const [listCounts, setListCounts] = useState<{
    counts?: Record<string, number>
    unknown: boolean
  }>({ unknown: false })
  const onListCounts = useCallback(
    (next: Record<string, number> | undefined, unknown: boolean) =>
      setListCounts({ counts: next, unknown }),
    []
  )
  const counts = useScopeStatusCounts(requested === 'in', true)
  const entryCounts = counts.targets ?? listCounts.counts
  const inUnknown =
    !entryCounts && (requested === 'in' ? listCounts.unknown : counts.targetsUnknown)
  const notMeasured = t('scope.strip.notMeasured', 'Not measured')
  const inEntries = entryCounts
    ? sumStatusCounts(entryCounts, ['active', 'pending', 'expired', 'inactive'])
    : undefined
  const outRows = counts.exclusions
    ? sumStatusCounts(counts.exclusions, ['active', 'pending', 'inactive', 'expired', 'rejected'])
    : undefined
  const pending = (entryCounts?.pending ?? 0) + (counts.exclusions?.pending ?? 0)
  const pendingUnknown = inUnknown || counts.exclusionsUnknown
  // Both counts were read: until then the tile is blank, not 0.
  const pendingRead = !!entryCounts && !!counts.exclusions
  // Without approvals in force and nothing waiting there is nothing to decide.
  const showApprovals = entriesNeedApproval || pending > 0
  const view: ScopeView = requested === 'waiting' && !showApprovals ? 'in' : requested

  // The strip is the view switch: each tile is one view with its count.
  // In and Out count rules (every row, whatever its status), Not decided
  // counts found assets (GET /scope/stats, the internet-facing inventory the
  // caller may see), Waiting counts changes. A count the server does not
  // send, or that could not be read, says "Not measured", never a guess; asset and rule counts never
  // share a label ("Covers n known assets" under In scope).
  const stats = useScopeStatsApi()
  const inventory = stats.data as
    (typeof stats.data & { inventory_not_covered?: number; scoped?: boolean }) | undefined
  const covered = inventory?.inventory_in_scope
  const undecidedCount = inventory?.inventory_not_covered
  const metrics: MetricStripItem[] = [
    {
      key: 'in',
      label: t('scope.view.in', 'In scope'),
      value: inEntries ?? (inUnknown ? notMeasured : ''),
      hint:
        typeof covered !== 'number'
          ? undefined
          : inventory?.scoped
            ? t(
                'scope.view.inCoversPart',
                'Covers {count, plural, one {# known asset} other {# known assets}} in your part',
                { count: covered }
              )
            : t(
                'scope.view.inCovers',
                'Covers {count, plural, one {# known asset} other {# known assets}}',
                { count: covered }
              ),
      description: t('scope.view.inHint', 'We test these.'),
      onClick: () => selectView('in'),
      active: view === 'in',
    },
    {
      key: 'out',
      label: t('scope.view.out', 'Out of scope'),
      value: outRows ?? (counts.exclusionsUnknown ? notMeasured : ''),
      description: t(
        'scope.view.outHint',
        'Always wins: no new scan starts, one that is already running may still finish.'
      ),
      onClick: () => selectView('out'),
      active: view === 'out',
    },
    {
      key: 'undecided',
      label: t('scope.view.undecided', 'Not decided'),
      value:
        typeof undecidedCount === 'number' || stats.isLoading
          ? (undecidedCount ?? '')
          : notMeasured,
      description: inventory?.scoped
        ? t('scope.view.undecidedPartHint', 'Found in your part, in neither list.')
        : t('scope.view.undecidedHint', 'Found, in neither list.'),
      onClick: () => selectView('undecided'),
      active: view === 'undecided',
    },
    ...(showApprovals
      ? ([
          {
            key: 'waiting',
            label: t('scope.view.waiting', 'Waiting'),
            value: pendingRead ? pending : pendingUnknown ? notMeasured : '',
            tone: pending > 0 ? 'warning' : 'default',
            description: t('scope.view.waitingHint', 'Changes that need another person.'),
            onClick: () => selectView('waiting'),
            active: view === 'waiting',
          },
        ] satisfies MetricStripItem[])
      : []),
  ]
  const undecided = notDecidedText(
    t,
    notDecidedMode(
      (settings as { unclassified_scans_effective?: string } | undefined)
        ?.unclassified_scans_effective
    )
  )

  const addLabel = isRequest
    ? t('scope.entry.titleRequest', 'Request access')
    : t('scope.entry.titleAdd', 'Add to scope')
  // One Add that never changes with the view: into scope or out of it.
  const addLabelShort = t('scope.add', 'Add')
  const addItems: ActionMenuEntry[] = [
    ...(canAdd ? [{ id: 'in', label: addLabel, onSelect: () => setAddOpen(true) }] : []),
    ...(canWrite
      ? [
          {
            id: 'out',
            label: t('scope.putOut', 'Put out of scope'),
            onSelect: () => openExclude(true),
          },
        ]
      : []),
  ]
  const primary = addItems.length > 0 && (
    <ActionMenu
      items={addItems}
      title={addLabelShort}
      label={addLabelShort}
      trigger={
        <Button size="sm">
          <Plus className="h-4 w-4" aria-hidden />
          {addLabelShort}
          <ChevronDown className="h-4 w-4" aria-hidden />
        </Button>
      }
    />
  )

  const query = { search: q, kind, status, provider, page, perPage }

  return (
    <Main>
      <PageStack>
        <PageHeader title={t('scope.title', 'Scope')}>
          <Button asChild variant="outline" size="sm">
            <Link href="/settings/scope">
              <Settings2 className="h-4 w-4" />
              {t('scope.policy', 'Policy')}
            </Link>
          </Button>
          <ScopeCheckTool request={checkRequest} onClosed={() => setCheckParam('')} />
          {primary}
        </PageHeader>
        <GatedSectionTabs tabs={SCOPE_SECTION_TABS} label={t('scope.sections', 'Scope sections')} />
        <PageLead
          title={t('scope.view.in', 'In scope')}
          count={
            <ListCount
              failed={!!inUnknown && 'said-below'}
              total={inEntries ?? 0}
              loading={inEntries === undefined}
            />
          }
          state={
            pendingUnknown || inEntries === undefined || !counts.exclusions
              ? undefined
              : t('scope.lead.waiting', '{n} waiting for approval', { n: formatNumber(pending) })
          }
          help={t(
            'scope.description',
            'What scans may touch at full intensity. Assets no entry covers get what Scan unclassified assets allows, and an exclusion always wins.'
          )}
        />

        {/* metric-error-ok: the strip is the view switch and stays usable; a failed summary read or count read shows "Not measured" on its tile, never 0 */}
        <MetricStrip items={metrics} />
        <ScopeChangeChip />

        {view === 'in' ? (
          <ScopeEntriesTable
            onNoLongerOurs={noLongerOurs}
            onStatusCounts={onListCounts}
            query={query}
            searchInput={searchInput}
            onSearchInput={setSearchInput}
            onKindChange={(v) => {
              setKind(v)
              setPage(1)
            }}
            onStatusChange={(v) => {
              setStatus(v)
              setPage(1)
            }}
            onProviderChange={(v) => {
              setProvider(v)
              setPage(1)
            }}
            onPagination={onPagination}
            emptyAction={
              <ScopeOnboarding
                activeProof={settings?.active_proof}
                canAdd={canAdd}
                onAdd={() => setAddOpen(true)}
                onExclude={canWrite ? () => openExclude(true) : undefined}
              />
            }
          />
        ) : view === 'out' ? (
          <ScopeExclusionsTable
            query={query}
            searchInput={searchInput}
            onSearchInput={setSearchInput}
            onKindChange={(v) => {
              setKind(v)
              setPage(1)
            }}
            onStatusChange={(v) => {
              setStatus(v)
              setPage(1)
            }}
            onPagination={onPagination}
          />
        ) : view === 'undecided' ? (
          <>
            {/* What scans do with these today, and where to change it. */}
            <p className="text-sm text-muted-foreground" data-testid="scope-undecided-policy">
              {undecided.label}.{' '}
              <Link
                href="/settings/scope"
                className="text-primary underline-offset-4 hover:underline"
              >
                {t('scope.view.change', 'Change')}
              </Link>
            </p>
            {/* Scope entries on provider shared addresses: only while there
                is something to decide (they are held until answered). */}
            <ScopeProviderAddressesCard enabled={(inEntries ?? 0) > 0} />
            <AssetsQueue
              base={NOT_DECIDED}
              emptyTitle={t('scope.view.undecidedEmpty', 'Nothing to decide')}
              emptyHint={t(
                'scope.view.undecidedEmptyHint',
                'Every found asset is in scope or out of scope.'
              )}
            />
          </>
        ) : (
          <ScopeApprovals />
        )}
      </PageStack>
      <ScopeEntryDialog open={addOpen} onOpenChange={setAddOpen} onShowExisting={showExisting} />
      <ScopeExclusionDialog
        open={excludeOpen}
        onOpenChange={openExclude}
        onShowExisting={showExisting}
        initial={excludeInitial}
        onCreated={() => {
          // Deactivating narrows scope: no step-up, no approval.
          if (retireEntry?.id && entryStatus(retireEntry) === 'active')
            void setScopeTargetActive(retireEntry.id, false).catch(() => undefined)
        }}
      />
    </Main>
  )
}
