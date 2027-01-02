'use client'

/**
 * Scope › In scope: the scope entries (RFC-054 §6.1, research/53 §4.2).
 *
 * Each row says what the entry covers, whether it authorizes probes now
 * (pill: Active, Pending n of m, Expires in…, Expired, Inactive, Rejected),
 * the deepest probe it allows, why it exists and who added it. There is no
 * inline toggle (SC5): status changes are labelled actions in the row menu,
 * and a widening action says it may need approval. Pending entries are
 * listed with their pill and decided on the Approvals tab; where approvals
 * are no longer required a leftover pending entry can be put in effect.
 */

import { BreakText } from '@/features/shared/components/break-text'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import { useEffect, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { useRouter } from 'next/navigation'
import {
  Ban,
  CalendarClock,
  GitBranch,
  Inbox,
  KeyRound,
  Pencil,
  Radar,
  Power,
  PowerOff,
  Trash2,
} from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'

import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import {
  ActorChip,
  DataTable,
  DataTableRowActions,
  StackedCell,
  type RowAction,
} from '@/features/shared'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  invalidateScopeCache,
  setScopeTargetActive,
  updateScopeTarget,
  useDeleteScopeTargetApi,
  useScopeSettingsApi,
  useScopeTargetProvidersApi,
  useScopeTargetsApi,
} from '../api/use-scope-api'
import { countsUnknown } from '../lib/status-counts'
import type { ApiScopeTarget } from '../api/scope-api.types'
import type { AssetEdge } from '@/features/assets/types/asset.types'
import {
  blockedBy,
  changeBlocked,
  correctionBlocked,
  noFurtherNamesText,
} from '../lib/change-access'
import { scopeErrorMessage } from '../lib/scope-codes'
import { noLongerOursPattern } from '../lib/exclusion-kind'
import {
  authorizedByText,
  ciTrustManaged,
  connectionHref,
  coversText,
  entryStatus,
  expiryText,
  plainName,
  SCOPE_ENTRY_STATUS_HINT,
  SCOPE_ENTRY_STATUS_LABEL,
  SCOPE_ENTRY_STATUS_TONE,
  TIER_LABEL,
  type ScopeEntryStatus,
} from '../lib/scope-entry'
import { ScopeEntryEditDialog } from './scope-entry-edit-dialog'
import { useScopeEntriesBulk } from './scope-entries-bulk'
import { EdgeLabel } from './edge-label'
import { ScopeListFilters } from './scope-list-filters'
import { ScopeRowCard } from './scope-row-card'
import {
  scopeKindIcon,
  scopeKindOf,
  scopeTargetTypeLabel,
  storedTypesFor,
} from './scope-target-type'
import { ScopeSensorHint } from './scope-sensor-field'

export const SCOPE_PAGE_SIZES = [10, 20, 30, 50, 100]

/** Where scan approval governance (Off, On, Strict) is set. */
const SCAN_APPROVAL_HREF = '/settings/scanning/scan-approval'

/** English fallback; the key is scope.entries.perScanHint. */
const PER_SCAN_HINT =
  'Scan intensity is chosen on each scan. Entry ceilings apply only in Strict governance.'

/**
 * Statuses the In scope tab lists. Every live entry is listed, pending ones
 * too (with their pill), so an entry is never invisible; they are decided on
 * the Approvals tab. Rejected requests are reached through the status filter.
 */
export const IN_SCOPE_DEFAULT: ScopeEntryStatus[] = ['active', 'pending', 'expired', 'inactive']
export const IN_SCOPE_STATUSES: ScopeEntryStatus[] = [
  'active',
  'pending',
  'expired',
  'inactive',
  'rejected',
  'superseded',
]

export interface ScopeListQuery {
  search: string
  kind: string
  status: string
  /** Entries on this provider's shared addresses (entries only; 'all': any). */
  provider?: string
  page: number
  perPage: number
}

interface ScopeEntriesTableProps {
  query: ScopeListQuery
  searchInput: string
  onSearchInput: (v: string) => void
  onKindChange: (v: string) => void
  onStatusChange: (v: string) => void
  /** The shared provider filter changed. */
  onProviderChange?: (v: string) => void
  onPagination: (p: { pageIndex: number; pageSize: number }) => void
  /** Shown when nothing is in scope yet (onboarding). */
  emptyAction?: React.ReactNode
  /** The page's switch of which scope list is shown, drawn at the toolbar's end. */
  leading?: React.ReactNode
  /**
   * "No longer ours" on an entry (research/320): the page opens the
   * exclusion dialog prefilled for it.
   */
  onNoLongerOurs?: (entry: ApiScopeTarget) => void
  /** Every entry counted per status, as the list's own answer carries them. */
  onStatusCounts?: (counts: Record<string, number> | undefined, unknown: boolean) => void
}

/** What removing an entry does; adding it back waits only with approvals on. */
export function removeEntryText(
  t: (key: string, fallback?: string) => string,
  needsApproval: boolean
): string {
  const text = t(
    'confirm.scopeEntry.removeDesc',
    'Its assets, findings and history stay, but scans stop reaching what only it covers.'
  )
  if (!needsApproval) return text
  return `${text} ${t('confirm.scopeEntry.removeReadd', 'Adding it back needs approval.')}`
}

export function ScopeEntriesTable({
  query,
  searchInput,
  onSearchInput,
  onKindChange,
  onStatusChange,
  onProviderChange,
  onPagination,
  emptyAction,
  leading,
  onNoLongerOurs,
  onStatusCounts,
}: ScopeEntriesTableProps) {
  const { t } = useTranslation()
  const canApprove = useHasPermission(Permission.ScopeApprove)
  const router = useRouter()
  const { data: settings } = useScopeSettingsApi()
  const renewDays = settings?.one_off_max_days ?? 7
  // Unknown (still loading) counts as Strict.
  const needsApproval = settings?.approval_policy?.entries_need_approval ?? true
  // Entry tier ceilings limit probes only under Strict scan approval;
  // elsewhere each scan picks its intensity. Unknown counts as Strict.
  const tierCeilings = settings?.approval_policy?.tier_ceilings ?? true
  const kind = scopeKindOf(query.kind)

  const provider = query.provider && query.provider !== 'all' ? query.provider : undefined
  const listFilters = useMemo(
    () => ({
      search: query.search || undefined,
      target_type: kind ? storedTypesFor(kind) : undefined,
      status: query.status !== 'all' ? query.status : IN_SCOPE_DEFAULT.join(','),
      provider,
    }),
    [query.search, kind, query.status, provider]
  )
  const { data, error, isLoading, mutate } = useScopeTargetsApi({
    ...listFilters,
    page: query.page,
    per_page: query.perPage,
    include: 'status_counts',
  })
  // The provider list is only needed in the filters: load it when they open
  // (or a provider filter is already set), not with every page view.
  const [providersWanted, setProvidersWanted] = useState(false)
  const { data: providerData } = useScopeTargetProvidersApi(providersWanted || !!provider)
  const providerOptions = (providerData?.providers ?? []).map((p) => ({
    value: p.provider ?? '',
    label:
      p.class === 'edge'
        ? t('scope.filter.providerEdge', '{provider} edge', { provider: p.provider ?? '' })
        : t('scope.filter.providerShared', '{provider} shared', { provider: p.provider ?? '' }),
  }))
  const entries = data?.data ?? []
  const statusCounts = data?.status_counts
  const noCounts = countsUnknown({ data, error })
  useEffect(() => {
    onStatusCounts?.(statusCounts, noCounts)
  }, [statusCounts, noCounts, onStatusCounts])

  const [editEntry, setEditEntry] = useState<ApiScopeTarget | null>(null)
  const [deleteEntry, setDeleteEntry] = useState<ApiScopeTarget | null>(null)
  const { trigger: removeTarget, isMutating: removing } = useDeleteScopeTargetApi(
    deleteEntry?.id ?? ''
  )

  const act = async (fn: () => Promise<unknown>, done: string, fail: string) => {
    try {
      await fn()
      await invalidateScopeCache()
      toast.success(done)
    } catch (err) {
      toast.error(scopeErrorMessage(t, err, fail))
    }
  }

  const actionsFor = (e: ApiScopeTarget): RowAction[] => {
    const id = e.id ?? ''
    const st = entryStatus(e)
    if (ciTrustManaged(e)) {
      // A CI/CD connection keeps this entry: it changes there (Block, or the
      // connection's rules), and an exclusion keeps one repository out.
      const connections = e.managed_by ?? []
      return connections.map((m) => ({
        label:
          connections.length === 1
            ? t('scope.ciTrust.openTrust', 'Open its CI/CD connection')
            : t('scope.ciTrust.openNamed', 'Open connection {name}', {
                name: plainName(m.trust_name ?? ''),
              }),
        icon: KeyRound,
        onClick: () => router.push(connectionHref(m.trust_config_id)),
        permission: Permission.CIRead,
      }))
    }
    const blocked = changeBlocked(t, e)
    const correction = correctionBlocked(t, e)
    // A replaced entry keeps its history as it was: it is not edited.
    const out: RowAction[] =
      st === 'superseded'
        ? []
        : [
            blockedBy(correction, {
              label: t('scope.entries.act.edit', 'Edit'),
              icon: Pencil,
              onClick: () => setEditEntry(e),
              permission: Permission.ScopeWrite,
            }),
          ]
    const add = (action: RowAction) => out.push(blockedBy(blocked, action))
    if (e.discovery_off === 'can_turn_on') {
      add({
        label: t('scope.entries.act.discover', 'Find further names'),
        icon: Radar,
        onClick: () =>
          void act(
            () => updateScopeTarget(id, { discovery: true }),
            t('scope.entries.toast.discovers', '{pattern} finds further names.', {
              pattern: e.pattern ?? '',
            }),
            t('scope.existing.failed', 'The change was not saved.')
          ),
        permission: Permission.ScopeWrite,
      })
    }
    if (st === 'active') {
      add({
        label: t('scope.entries.act.deactivate', 'Deactivate'),
        icon: PowerOff,
        onClick: () =>
          void act(
            () => setScopeTargetActive(id, false),
            t('scope.entries.toast.deactivated', '{pattern} deactivated.', {
              pattern: e.pattern ?? '',
            }),
            t('scope.existing.failed', 'The change was not saved.')
          ),
        permission: Permission.ScopeWrite,
      })
    }
    if (st === 'pending' && needsApproval) {
      out.push({
        label: t('scope.existing.openApprovals', 'Open approvals'),
        icon: Inbox,
        onClick: () => router.push('/scope?view=waiting'),
      })
    }
    if (st === 'pending' && !needsApproval) {
      add({
        label: t('scope.existing.putInEffect', 'Put in effect'),
        icon: Power,
        onClick: () =>
          void act(
            () => setScopeTargetActive(id, true),
            t('scope.existing.done', '{pattern} updated', { pattern: e.pattern ?? '' }),
            t('scope.existing.failed', 'The change was not saved.')
          ),
        permission: Permission.ScopeWrite,
      })
    }
    if (st === 'inactive') {
      add({
        label: t('scope.entries.act.activate', 'Activate (may need approval)'),
        icon: Power,
        onClick: () =>
          void act(
            () => setScopeTargetActive(id, true),
            t('scope.entries.toast.activated', '{pattern} activated.', {
              pattern: e.pattern ?? '',
            }),
            t('scope.existing.failed', 'The change was not saved.')
          ),
        disabled: !canApprove,
        disabledReason: t(
          'scope.entries.activateNeedsApprover',
          'Activating widens scope: only a scope approver can do it.'
        ),
      })
    }
    if (st === 'expired' || (st === 'active' && e.expires_at)) {
      add({
        label: t('scope.entries.act.extend', 'Extend by {n} days (may need approval)', {
          n: renewDays,
        }),
        icon: CalendarClock,
        onClick: () =>
          void act(
            () => updateScopeTarget(id, { expires_in_days: renewDays }),
            t('scope.entries.toast.extended', '{pattern} extended.', { pattern: e.pattern ?? '' }),
            t('scope.entries.extendFailed', 'Could not extend the entry.')
          ),
        disabled: !canApprove,
        disabledReason: t(
          'scope.entries.extendNeedsApprover',
          'A later expiry widens scope: only a scope approver can do it.'
        ),
      })
    }
    if (onNoLongerOurs && noLongerOursPattern(e)) {
      add({
        label: t('scope.entries.act.noLongerOurs', 'No longer ours'),
        icon: Ban,
        onClick: () => onNoLongerOurs(e),
        permission: Permission.ScopeWrite,
      })
    }
    if (e.target_type === 'repository') {
      out.push({
        label: t('scope.ciTrust.setUp', 'Set up CI for these repositories'),
        icon: GitBranch,
        onClick: () => router.push(connectionHref()),
        permission: Permission.CIWrite,
      })
    }
    out.push(
      blockedBy(correction, {
        label: t('scope.entries.act.remove', 'Remove'),
        icon: Trash2,
        onClick: () => setDeleteEntry(e),
        destructive: true,
        separatorBefore: true,
        permission: Permission.ScopeDelete,
      })
    )
    return out
  }

  const columns: ColumnDef<ApiScopeTarget>[] = [
    {
      accessorKey: 'pattern',
      meta: { kind: 'name' },
      header: t('scope.col.entry', 'Entry'),
      enableHiding: false,
      cell: ({ row }) => (
        <div className="min-w-0 space-y-0.5">
          <StackedCell
            primary={
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <code className="break-words rounded bg-muted px-1.5 py-0.5 text-sm">
                  <BreakText>{row.original.pattern}</BreakText>
                </code>
                <EntryEdgeLabel entry={row.original} />
              </div>
            }
            secondary={
              // Not in the phone card's two-line title, where it was cut
              // mid-line (the card has the kind; the full sentence is in the
              // row's Edit).
              coversText(row.original, t) ? (
                <span className="in-data-[slot=mobile-card-title]:hidden">
                  {t('scope.col.covers', 'Covers {what}', { what: coversText(row.original, t) })}
                </span>
              ) : undefined
            }
          />
          {row.original.discovery_off && (
            <p className="text-xs text-muted-foreground in-data-[slot=mobile-card-title]:hidden">
              {noFurtherNamesText(t, row.original.discovery_off === 'can_turn_on')}
            </p>
          )}
          <CIEvidence entry={row.original} />
          <ScopeSensorHint entry={row.original} />
        </div>
      ),
    },
    {
      accessorKey: 'target_type',
      meta: { kind: 'status', dropOrder: 2, label: t('scope.col.kind', 'Kind') },
      header: t('scope.col.kind', 'Kind'),
      cell: ({ row }) => (
        <div className="flex items-center gap-2 text-muted-foreground">
          {scopeKindIcon(row.original.target_type)}
          <span className="whitespace-nowrap text-sm text-foreground">
            {scopeTargetTypeLabel(row.original.target_type ?? '', t)}
          </span>
        </div>
      ),
    },
    {
      accessorKey: 'status',
      meta: { kind: 'status' },
      header: t('scope.col.status', 'Status'),
      cell: ({ row }) => {
        const e = row.original
        const st = entryStatus(e)
        return (
          <span
            className="inline-flex flex-wrap items-center gap-x-2 gap-y-1"
            title={t(`scope.entry.status.${st}.hint`, SCOPE_ENTRY_STATUS_HINT[st])}
          >
            <StatusLozenge
              tone={SCOPE_ENTRY_STATUS_TONE[st].tone}
              icon={SCOPE_ENTRY_STATUS_TONE[st].icon}
              label={t(`scope.entry.status.${st}.label`, SCOPE_ENTRY_STATUS_LABEL[st])}
              value={st}
            />
            {e.expires_at && (
              <span className="text-xs text-muted-foreground">
                {expiryText(e.expires_at, undefined, t)}
              </span>
            )}
          </span>
        )
      },
    },
    {
      accessorKey: 'max_tier',
      meta: {
        kind: 'status',
        dropOrder: 1,
        label: t('scope.entries.deepestProbe', 'Deepest probe'),
      },
      header: t('scope.entries.deepestProbe', 'Deepest probe'),
      cell: ({ row }) =>
        tierCeilings ? (
          <span className="text-sm">
            {t(
              `scope.tier.label.${row.original.max_tier ?? 't1'}`,
              TIER_LABEL[row.original.max_tier ?? 't1'] ?? '-'
            )}
          </span>
        ) : (
          <span
            className="text-sm text-muted-foreground"
            title={t('scope.entries.perScanHint', PER_SCAN_HINT)}
          >
            {t('scope.entries.perScan', 'Set per scan')}
          </span>
        ),
    },

    {
      // What authorizes probing, and who added it; the reason is in the
      // row's Edit (and this cell's tooltip).
      id: 'authorized_by',
      // A sentence and the person who added the entry: free text, which the
      // table cuts with an ellipsis (and this cell's tooltip) when room is short.
      meta: { kind: 'text' },
      header: t('scope.col.authorizedBy', 'Authorized by'),
      cell: ({ row }) => {
        const e = row.original
        const why = e.reason || e.description
        return (
          <div className="min-w-0" title={why || undefined}>
            <StackedCell
              primary={<span className="font-normal">{authorizedByText(e, t)}</span>}
              secondary={
                <ActorChip actor={e.created_by} at={e.created_at} compact className="max-w-full" />
              }
            />
          </div>
        )
      },
    },
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableHiding: false,
      cell: ({ row }) => (
        <DataTableRowActions
          title={row.original.pattern ?? ''}
          label={t('scope.col.actionsFor', 'Actions for {pattern}', {
            pattern: row.original.pattern ?? '',
          })}
          actions={actionsFor(row.original)}
        />
      ),
    },
  ]

  const filtersActive =
    !!query.search || query.kind !== 'all' || query.status !== 'all' || !!provider
  const entriesBulk = useScopeEntriesBulk({
    total: data?.total ?? 0,
    filters: listFilters,
    needsApproval,
  })

  const filters = (
    <ScopeListFilters
      kind={kind ?? 'all'}
      status={query.status}
      onKindChange={onKindChange}
      onStatusChange={onStatusChange}
      provider={query.provider ?? 'all'}
      providers={providerOptions}
      onOpen={() => setProvidersWanted(true)}
      onProviderChange={onProviderChange}
      statuses={IN_SCOPE_STATUSES.map((s) => ({
        value: s,
        label: t(`scope.entry.status.${s}.label`, SCOPE_ENTRY_STATUS_LABEL[s]),
      }))}
    />
  )

  const entryStatusChip = (e: ApiScopeTarget) => {
    const st = entryStatus(e)
    return (
      <StatusLozenge
        tone={SCOPE_ENTRY_STATUS_TONE[st].tone}
        icon={SCOPE_ENTRY_STATUS_TONE[st].icon}
        label={t(`scope.entry.status.${st}.label`, SCOPE_ENTRY_STATUS_LABEL[st])}
        value={st}
      />
    )
  }

  return (
    <>
      {isLoading && !data ? (
        <div className="space-y-2 rounded-xl border p-3">
          {[1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : !filtersActive && data && entries.length === 0 && emptyAction ? (
        emptyAction
      ) : (
        <div className="space-y-2">
          <DataTable
            columns={columns}
            data={entries}
            error={!data ? error : undefined}
            errorTitle={t('scope.entries.errorTitle', 'the scope')}
            onRetry={() => void mutate()}
            getRowId={(r) => r.id ?? r.pattern ?? ''}
            showSearch={false}
            search={{
              value: searchInput,
              onChange: onSearchInput,
              placeholder: t('scope.entries.search', 'Search entries…'),
              label: t('scope.entries.searchLabel', 'Search scope entries'),
            }}
            toolbarEnd={leading}
            // When the table still scrolls sideways the row menu stays in view.
            pinActions
            filter={filters}
            bulk={entriesBulk.bulk}
            resetSelectionKey={`${entriesBulk.resetKey}:${JSON.stringify(listFilters)}`}
            mobileRow={(e, selection) => (
              <ScopeRowCard
                pattern={e.pattern ?? ''}
                status={entryStatusChip(e)}
                summary={
                  e.discovery_off
                    ? noFurtherNamesText(t, e.discovery_off === 'can_turn_on')
                    : coversText(e, t) &&
                      t('scope.col.covers', 'Covers {what}', { what: coversText(e, t) })
                }
                note={<ScopeSensorHint entry={e} />}
                facts={[
                  scopeTargetTypeLabel(e.target_type ?? '', t),
                  ...(e.expires_at ? [expiryText(e.expires_at, undefined, t)] : []),
                  tierCeilings
                    ? t(
                        `scope.tier.label.${e.max_tier ?? 't1'}`,
                        TIER_LABEL[e.max_tier ?? 't1'] ?? '-'
                      )
                    : t('scope.entries.perScan', 'Set per scan'),
                  authorizedByText(e, t),
                  ...(ciTrustManaged(e) ? [ciEvidenceText(e, t)] : []),
                ]}
                selection={selection}
                selectLabel={t('scope.col.selectEntry', 'Select {pattern}', {
                  pattern: e.pattern ?? '',
                })}
                actions={
                  <DataTableRowActions
                    title={e.pattern ?? ''}
                    label={t('scope.col.actionsFor', 'Actions for {pattern}', {
                      pattern: e.pattern ?? '',
                    })}
                    actions={actionsFor(e)}
                  />
                }
              />
            )}
            manualPagination
            rowCount={data?.total ?? 0}
            pagination={{ pageIndex: query.page - 1, pageSize: query.perPage }}
            onPaginationChange={onPagination}
            pageSizeOptions={SCOPE_PAGE_SIZES}
            emptyMessage={
              filtersActive
                ? t('scope.entries.noMatch', 'No entries match')
                : t('scope.entries.emptyTitle', 'Nothing is in scope yet')
            }
            emptyDescription={
              filtersActive
                ? t('scope.filter.tryAnother', 'Try another search, kind or status.')
                : t(
                    'scope.entries.emptyDescription',
                    "Targets no entry covers get what Scan unclassified assets allows; an entry gives them the scan's full intensity."
                  )
            }
          />
          {/* A note under the list, not a row above it: the rows come first. */}
          {!tierCeilings && (
            <p className="text-xs text-muted-foreground" data-testid="scope-tier-per-scan-note">
              {t('scope.entries.perScanHint', PER_SCAN_HINT)}{' '}
              <Link href={SCAN_APPROVAL_HREF} className="link-inline">
                {t('scope.entries.governanceLink', 'Scan approval settings')}
              </Link>
            </p>
          )}
        </div>
      )}

      {entriesBulk.dialogs}
      <ScopeEntryEditDialog entry={editEntry} onOpenChange={(o) => !o && setEditEntry(null)} />

      <ConfirmDialog
        open={!!deleteEntry}
        onOpenChange={(open) => !open && setDeleteEntry(null)}
        title={t('confirm.scopeEntry.removeTitle', 'Remove {pattern} from scope?', {
          pattern: deleteEntry?.pattern ?? '',
        })}
        desc={removeEntryText(t, needsApproval)}
        confirmText={t('scope.entries.act.remove', 'Remove')}
        destructive
        isLoading={removing}
        handleConfirm={async () => {
          try {
            await removeTarget()
            await invalidateScopeCache()
            toast.success(
              t('scope.entries.toast.removed', '{pattern} removed from scope.', {
                pattern: deleteEntry?.pattern ?? '',
              })
            )
            setDeleteEntry(null)
          } catch (err) {
            toast.error(
              scopeErrorMessage(
                t,
                err,
                t('scope.entries.removeFailed', 'Could not remove the entry.')
              )
            )
          }
        }}
      />
    </>
  )
}

export { ciTrustManaged }

/**
 * Whether a verified pipeline ran under an entry a connection manages. The
 * connection itself is named once, in "Authorized by".
 */
function CIEvidence({ entry }: { entry: ApiScopeTarget }) {
  const { t } = useTranslation()
  if (!ciTrustManaged(entry)) return null
  return (
    <p className="text-xs text-muted-foreground" data-testid="scope-ci-evidence">
      {ciEvidenceText(entry, t)}
    </p>
  )
}

function ciEvidenceText(entry: ApiScopeTarget, t: ReturnType<typeof useTranslation>['t']): string {
  return entry.managed_by?.some((m) => m.seen_at)
    ? t('scope.ciTrust.seen', 'Seen in a verified pipeline')
    : t('scope.ciTrust.notSeen', 'No verified pipeline yet')
}

/**
 * The edge label of an entry wholly inside a provider's published range, or a
 * name under a provider's host suffix (API `edge`). The generated contract
 * types `class` as a string, so it is narrowed to the known classes here and
 * an unknown class shows no label.
 */
const EDGE_CLASSES: readonly AssetEdge['class'][] = ['edge', 'saas_hosting', 'cloud_shared']

function EntryEdgeLabel({ entry }: { entry: ApiScopeTarget & { edge?: unknown } }) {
  const edge = entry.edge as Partial<AssetEdge> | undefined
  if (!edge?.provider || !edge.class || !EDGE_CLASSES.includes(edge.class)) return null
  return <EdgeLabel edge={edge as AssetEdge} />
}
