'use client'

/**
 * Scope › Out of scope: the exclusions (RFC-054 §6.2). An exclusion always
 * wins over an entry. Lifting one (deactivate, remove) widens scope, so it
 * needs step-up and, in the Strict scan approval mode, the exclusion-approve
 * permission (in Off and On scope:write is enough, RFC-073 §6); the menu
 * says so;
 * putting one back narrows and applies at once. Pending exclusions are
 * decided on the Approvals tab.
 *
 * A path exclusion (RFC-056 §5) also shows its testing mode; "Testing
 * mode…" opens the two-step dialog (exclusion approvers only, step-up).
 */

import { BreakText } from '@/features/shared/components/break-text'
import { useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { useRouter } from 'next/navigation'
import { Ban, FlaskConical, Inbox, Power, PowerOff, Route, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { Skeleton } from '@/components/ui/skeleton'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import {
  ActorChip,
  DataTable,
  DataTableRowActions,
  TonePill,
  type PillTone,
  type RowAction,
} from '@/features/shared'
import { Permission, useHasPermission } from '@/lib/permissions'
import { undoToast } from '@/lib/undo-toast'
import {
  deleteScopeExclusion,
  invalidateScopeCache,
  setScopeExclusionActive,
  useScopeExclusionsApi,
  useScopeSettingsApi,
} from '../api/use-scope-api'
import type { ApiScopeExclusion } from '../api/scope-api.types'
import {
  blockedBy,
  changeBlocked,
  correctionBlocked,
  exclusionWaitText,
} from '../lib/change-access'
import { scopeExclusionKindLabel } from '../lib/exclusion-kind'
import { scopeErrorMessage, scopeErrorText, type Translate } from '../lib/scope-codes'
import { coversText, expiryText } from '../lib/scope-entry'
import {
  effectiveTesting,
  isPathExclusion,
  methodsText,
  pathRuleLabel,
  TESTING_HINT,
  TESTING_LABEL,
  TESTING_TONE,
  type PathExclusion,
} from '../lib/path-exclusion'
import { useCriticalConfirm } from './critical-closures'
import { ExclusionTestingDialog } from './exclusion-testing-dialog'
import {
  scopeKindIcon,
  scopeKindOf,
  scopeTargetTypeLabel,
  storedTypesFor,
  EXCLUSION_KINDS,
} from './scope-target-type'
import { SCOPE_PAGE_SIZES, type ScopeListQuery } from './scope-entries-table'
import { ScopeListFilters } from './scope-list-filters'
import { ScopeRowCard } from './scope-row-card'

const EXCLUSION_STATUS_TONE: Record<string, PillTone> = {
  active: 'success',
  pending: 'warning',
  inactive: 'muted',
  rejected: 'destructive',
  expired: 'muted',
}

/** Label and hint of an exclusion status; an unknown status reads as lifted. */
function exclusionStatusText(t: Translate, s: string): { label: string; hint: string } {
  const key = `scope.exclusion.status.${s}`
  switch (s) {
    case 'active':
      return { label: t(`${key}.label`, 'Excluded'), hint: t(`${key}.hint`, 'Scans skip it.') }
    case 'pending':
      return {
        label: t(`${key}.label`, 'Pending approval'),
        hint: t(
          `${key}.hint`,
          'Scans still reach it until another approver approves the exclusion.'
        ),
      }
    case 'rejected':
      return {
        label: t(`${key}.label`, 'Rejected'),
        hint: t(`${key}.hint`, 'Declined: never took effect.'),
      }
    case 'expired':
      return {
        label: t(`${key}.label`, 'Ended'),
        hint: t(`${key}.hint`, 'Its end date passed: scans may reach it.'),
      }
    case 'inactive':
      return {
        label: t(`${key}.label`, 'Lifted'),
        hint: t(`${key}.hint`, 'Not in effect: scans may reach it.'),
      }
    default:
      return {
        label: t(`${key}.label`, s),
        hint: t(`${key}.hint`, 'Not in effect: scans may reach it.'),
      }
  }
}

const waitsForFullAccess = (x: ApiScopeExclusion) => x.status === 'pending' && !!x.needs_full_access

/** It waits for a reason worth a sentence of its own. */
const saysWhyItWaits = (x: ApiScopeExclusion) =>
  waitsForFullAccess(x) || (x.status === 'pending' && !!x.needs_confirm)

/**
 * Statuses the Out of scope tab lists: every exclusion, pending and rejected
 * ones too (with their pill), so one is never invisible; pending ones are
 * decided on the Approvals tab.
 */
const OUT_STATUSES = ['active', 'pending', 'inactive', 'expired', 'rejected']

interface ScopeExclusionsTableProps {
  query: ScopeListQuery
  searchInput: string
  onSearchInput: (v: string) => void
  onKindChange: (v: string) => void
  onStatusChange: (v: string) => void
  onPagination: (p: { pageIndex: number; pageSize: number }) => void
  /** The page's switch of which scope list is shown, drawn at the toolbar's end. */
  leading?: React.ReactNode
}

export function ScopeExclusionsTable({
  query,
  searchInput,
  onSearchInput,
  onKindChange,
  onStatusChange,
  onPagination,
  leading,
}: ScopeExclusionsTableProps) {
  const { t } = useTranslation()
  const canApproveExclusions = useHasPermission(Permission.ScopeExclusionsApprove)
  const canWrite = useHasPermission(Permission.ScopeWrite)
  const router = useRouter()
  const { data: settings } = useScopeSettingsApi()
  // Lifting needs the approval permission only in Strict (unknown: Strict).
  const needsReview = settings?.approval_policy?.entries_need_approval ?? true
  const canLift = canApproveExclusions || (!needsReview && canWrite)
  const kind = scopeKindOf(query.kind)
  const { data, error, isLoading, mutate } = useScopeExclusionsApi({
    search: query.search || undefined,
    exclusion_type: kind ? storedTypesFor(kind, 'exclusions') : undefined,
    // The strip's "Exclusions in effect" opens this list with status=active.
    status: query.status && query.status !== 'all' ? query.status : OUT_STATUSES.join(','),
    page: query.page,
    per_page: query.perPage,
  })
  const rows = data?.data ?? []
  const [removing, setRemoving] = useState<ApiScopeExclusion | null>(null)
  const [lifting, setLifting] = useState<ApiScopeExclusion | null>(null)
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState<PathExclusion | null>(null)

  const critical = useCriticalConfirm()

  const statusLabel = (s: string) => exclusionStatusText(t, s).label

  const putInEffect = (x: ApiScopeExclusion) =>
    critical.ask(x.pattern ?? '', (confirm) => setScopeExclusionActive(x.id ?? '', true, confirm))

  const act = async (fn: () => Promise<unknown>, done: string) => {
    try {
      if ((await fn()) === false) return // the person decided against it
      await invalidateScopeCache()
      toast.success(done)
    } catch (err) {
      toast.error(
        scopeErrorMessage(t, err, t('scope.existing.failed', 'The change was not saved.'))
      )
    }
  }

  /** Lifts after the question; Undo puts the exclusion back. */
  const lift = async (x: ApiScopeExclusion) => {
    const id = x.id ?? ''
    const pattern = x.pattern ?? ''
    setBusy(true)
    try {
      await setScopeExclusionActive(id, false)
      undoToast({
        t,
        message: t('scope.exclusion.toast.lifted', '{pattern} lifted.', { pattern }),
        undo: async () => {
          if (!(await putInEffect(x)))
            throw new Error(t('scope.exclusion.notPutBack', 'It was not put back in effect.'))
        },
        undoneMessage: t('scope.exclusion.toast.excludedAgain', '{pattern} excluded again.', {
          pattern,
        }),
        failedMessage: t('scope.existing.failed', 'The change was not saved.'),
        onUndone: () => void invalidateScopeCache(),
      })
    } catch (err) {
      toast.error(
        scopeErrorMessage(t, err, t('scope.existing.failed', 'The change was not saved.'))
      )
    }
    await invalidateScopeCache()
    setBusy(false)
    setLifting(null)
  }

  const actionsFor = (x: ApiScopeExclusion): RowAction[] => {
    const blocked =
      changeBlocked(t, x) ??
      (waitsForFullAccess(x) && settings?.change_access !== 'all'
        ? scopeErrorText(t, 'SCOPE_ENTRY_NEEDS_FULL_ACCESS')
        : undefined)
    const out: RowAction[] = []
    const add = (action: RowAction) => out.push(blockedBy(blocked, action))
    if (isPathExclusion(x) && x.status === 'active') {
      add({
        label: t('scope.exclusion.act.testing', 'Testing mode…'),
        icon: FlaskConical,
        onClick: () => setTesting(x as PathExclusion),
        disabled: !canApproveExclusions,
        disabledReason: t(
          'scope.exclusion.testingNeedsApprover',
          'Changing how a path may be tested needs the exclusion approve permission.'
        ),
      })
    }
    if (x.status === 'active') {
      add({
        label: t('scope.exclusion.act.lift', 'Lift (scans may reach it)'),
        icon: PowerOff,
        onClick: () => setLifting(x),
        disabled: !canLift,
        disabledReason: needsReview
          ? t(
              'scope.exclusion.liftNeedsApprover',
              'Lifting an exclusion widens scope: it needs the exclusion approve permission.'
            )
          : t(
              'scope.exclusion.liftNeedsWrite',
              'Lifting an exclusion needs the scope write permission.'
            ),
      })
    } else if (x.status === 'pending' && needsReview) {
      out.push({
        label: t('scope.existing.openApprovals', 'Open approvals'),
        icon: Inbox,
        onClick: () => router.push('/scope?view=waiting'),
      })
    } else if (x.status === 'pending') {
      add({
        label: t('scope.existing.putInEffect', 'Put in effect'),
        icon: Power,
        onClick: () =>
          void act(
            () => putInEffect(x),
            t('scope.existing.done', '{pattern} updated', { pattern: x.pattern ?? '' })
          ),
        permission: Permission.ScopeWrite,
      })
    } else if (x.status === 'inactive') {
      add({
        label: t('scope.exclusion.act.putBack', 'Put back in effect'),
        icon: Power,
        onClick: () =>
          void act(
            () => putInEffect(x),
            t('scope.exclusion.toast.excludedAgain', '{pattern} excluded again.', {
              pattern: x.pattern ?? '',
            })
          ),
        permission: Permission.ScopeWrite,
      })
    }
    // In effect it is lifted, which keeps the record; removing deletes it.
    if (x.status !== 'active') {
      out.push(
        blockedBy(correctionBlocked(t, x), {
          label: t('scope.exclusion.act.remove', 'Remove from the list'),
          icon: Trash2,
          onClick: () => setRemoving(x),
          destructive: true,
          separatorBefore: out.length > 0,
          permission: Permission.ScopeDelete,
        })
      )
    }
    return out
  }

  const columns: ColumnDef<ApiScopeExclusion>[] = [
    {
      accessorKey: 'pattern',
      meta: { kind: 'name' },
      header: t('scope.col.outOfScope', 'Out of scope'),
      enableHiding: false,
      cell: ({ row }) => {
        const x = row.original as PathExclusion
        if (isPathExclusion(x))
          return (
            <div className="min-w-0 space-y-0.5">
              <code className="break-words rounded bg-muted px-1.5 py-0.5 text-sm">
                <BreakText>{pathRuleLabel(x)}</BreakText>
              </code>
              <p className="text-xs text-muted-foreground">
                {t(
                  'scope.exclusion.blocks',
                  'Blocks {methods} under this path. The rest of the host stays in scope.',
                  {
                    methods: x.methods?.length
                      ? methodsText(x.methods)
                      : t('scope.exclusion.everyMethod', 'every method'),
                  }
                )}
              </p>
            </div>
          )
        return (
          <div className="min-w-0 space-y-0.5">
            <code className="break-words rounded bg-muted px-1.5 py-0.5 text-sm">
              <BreakText>{x.pattern}</BreakText>
            </code>
            <p className="text-xs text-muted-foreground">
              {t('scope.col.covers', 'Covers {what}', {
                what: coversText({ pattern: x.pattern, target_type: x.exclusion_type }, t),
              })}
            </p>
          </div>
        )
      },
    },
    {
      accessorKey: 'exclusion_type',
      meta: { kind: 'status' },
      header: t('scope.col.kind', 'Kind'),
      cell: ({ row }) => (
        <div className="flex items-center gap-2 text-muted-foreground">
          {isPathExclusion(row.original) ? (
            <Route className="h-4 w-4" />
          ) : (
            (scopeKindIcon(row.original.exclusion_type) ?? <Ban className="h-4 w-4" />)
          )}
          <span className="whitespace-nowrap text-sm text-foreground">
            {isPathExclusion(row.original)
              ? t('scope.exclusion.webPath', 'Web path')
              : scopeTargetTypeLabel(row.original.exclusion_type ?? '', t)}
          </span>
        </div>
      ),
    },
    {
      id: 'why',
      meta: { kind: 'text' },
      header: t('scope.col.why', 'Why'),
      // The reason stays with the why (one line, whole text in the tooltip).
      cell: ({ row }) => (
        <div className="min-w-0 space-y-0.5" title={row.original.reason || undefined}>
          <span className="whitespace-nowrap text-sm" data-testid="exclusion-why">
            {scopeExclusionKindLabel(t, (row.original as { kind?: string }).kind)}
          </span>
          {row.original.reason && (
            <p className="line-clamp-1 text-xs text-muted-foreground">{row.original.reason}</p>
          )}
        </div>
      ),
    },
    {
      accessorKey: 'status',
      meta: { kind: 'status' },
      header: t('scope.col.status', 'Status'),
      cell: ({ row }) => {
        const x = row.original as PathExclusion
        const tone = EXCLUSION_STATUS_TONE[x.status ?? ''] ?? EXCLUSION_STATUS_TONE.inactive
        const mode = effectiveTesting(x)
        return (
          <div className="flex flex-col items-start gap-1">
            <TonePill
              tone={tone}
              label={statusLabel(x.status ?? 'inactive')}
              title={
                saysWhyItWaits(x)
                  ? exclusionWaitText(t, x)
                  : exclusionStatusText(t, x.status ?? 'inactive').hint
              }
              detail={x.expires_at ? expiryText(x.expires_at, undefined, t) : undefined}
              state={x.status}
            />
            {saysWhyItWaits(x) && (
              <p className="max-w-64 whitespace-normal text-xs text-muted-foreground">
                {exclusionWaitText(t, x)}
              </p>
            )}
            {isPathExclusion(x) && x.status === 'active' && (
              <TonePill
                tone={TESTING_TONE[mode]}
                label={t('scope.exclusion.testingPill', 'Testing: {mode}', {
                  mode: t(`scope.testing.label.${mode}`, TESTING_LABEL[mode]).toLowerCase(),
                })}
                title={t(`scope.testing.hint.${mode}`, TESTING_HINT[mode])}
                detail={
                  mode !== 'blocked' && x.testing_until
                    ? expiryText(x.testing_until, undefined, t, 'blocked')
                    : undefined
                }
                state={`testing-${mode}`}
              />
            )}
          </div>
        )
      },
    },
    {
      accessorKey: 'created_by',
      meta: { kind: 'owner' },
      header: t('scope.col.addedBy', 'Added by'),
      cell: ({ row }) => (
        <div className="max-w-64 min-w-0">
          <ActorChip
            actor={row.original.created_by}
            at={row.original.created_at}
            className="max-w-full"
          />
        </div>
      ),
    },
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableHiding: false,
      cell: ({ row }) => (
        <DataTableRowActions
          keepMenu
          title={row.original.pattern ?? ''}
          label={t('scope.col.actionsFor', 'Actions for {pattern}', {
            pattern: row.original.pattern ?? '',
          })}
          actions={actionsFor(row.original)}
        />
      ),
    },
  ]

  // The strip's "Exclusions in effect" sets status=active, so status counts here.
  const filtersActive = !!query.search || query.kind !== 'all' || query.status !== 'all'

  return (
    <>
      {isLoading && !data ? (
        <div className="space-y-2 rounded-xl border p-3">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : (
        <DataTable
          columns={columns}
          data={rows}
          error={!data ? error : undefined}
          errorTitle={t('scope.exclusion.errorTitle', 'the exclusions')}
          onRetry={() => void mutate()}
          getRowId={(r) => r.id ?? r.pattern ?? ''}
          showSearch={false}
          search={{
            value: searchInput,
            onChange: onSearchInput,
            placeholder: t('scope.exclusion.search', 'Search exclusions…'),
            label: t('scope.exclusion.searchLabel', 'Search exclusions'),
          }}
          toolbarEnd={leading}
          // When the table still scrolls sideways the row menu stays in view.
          pinActions
          filter={
            <ScopeListFilters
              kind={kind ?? 'all'}
              status={query.status}
              onKindChange={onKindChange}
              onStatusChange={onStatusChange}
              kinds={EXCLUSION_KINDS}
              statuses={OUT_STATUSES.map((s) => ({ value: s, label: statusLabel(s) }))}
            />
          }
          mobileRow={(x, selection) => {
            const tone = EXCLUSION_STATUS_TONE[x.status ?? ''] ?? EXCLUSION_STATUS_TONE.inactive
            const path = isPathExclusion(x as PathExclusion)
            return (
              <ScopeRowCard
                pattern={path ? pathRuleLabel(x as PathExclusion) : (x.pattern ?? '')}
                status={
                  <TonePill
                    tone={tone}
                    label={statusLabel(x.status ?? 'inactive')}
                    state={x.status}
                  />
                }
                summary={saysWhyItWaits(x) ? exclusionWaitText(t, x) : x.reason || undefined}
                facts={[
                  path
                    ? t('scope.exclusion.webPath', 'Web path')
                    : scopeTargetTypeLabel(x.exclusion_type ?? '', t),
                  scopeExclusionKindLabel(t, (x as { kind?: string }).kind),
                  ...(x.expires_at ? [expiryText(x.expires_at, undefined, t)] : []),
                ]}
                selection={selection}
                selectLabel={t('scope.col.selectEntry', 'Select {pattern}', {
                  pattern: x.pattern ?? '',
                })}
                actions={
                  <DataTableRowActions
                    keepMenu
                    title={x.pattern ?? ''}
                    label={t('scope.col.actionsFor', 'Actions for {pattern}', {
                      pattern: x.pattern ?? '',
                    })}
                    actions={actionsFor(x)}
                  />
                }
              />
            )
          }}
          manualPagination
          rowCount={data?.total ?? 0}
          pagination={{ pageIndex: query.page - 1, pageSize: query.perPage }}
          onPaginationChange={onPagination}
          pageSizeOptions={SCOPE_PAGE_SIZES}
          emptyMessage={
            filtersActive
              ? t('scope.exclusion.noMatch', 'No exclusions match')
              : t('scope.exclusion.emptyTitle', 'Nothing is excluded')
          }
          emptyDescription={
            filtersActive
              ? t('scope.filter.tryAnother', 'Try another search, kind or status.')
              : t(
                  'scope.exclusion.emptyDescription',
                  'Add systems scans must never touch: fragile production hosts, partners’ systems, payment gateways.'
                )
          }
        />
      )}
      <ExclusionTestingDialog exclusion={testing} onOpenChange={(o) => !o && setTesting(null)} />
      <ConfirmDialog
        open={!!lifting}
        onOpenChange={(o) => !o && setLifting(null)}
        title={t('confirm.scopeExclusion.liftTitle', 'Lift the exclusion {pattern}?', {
          pattern: lifting?.pattern ?? '',
        })}
        desc={t(
          'confirm.scopeExclusion.liftDesc',
          'Scans may reach {pattern} again, starting with the next scan.',
          { pattern: lifting?.pattern ?? '' }
        )}
        confirmText={t('confirm.scopeExclusion.liftConfirm', 'Lift')}
        destructive
        isLoading={busy}
        handleConfirm={() => {
          if (lifting) void lift(lifting)
        }}
      />
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(o) => !o && setRemoving(null)}
        title={t('confirm.scopeExclusion.removeTitle', 'Remove {pattern} from the list?', {
          pattern: removing?.pattern ?? '',
        })}
        desc={t('confirm.scopeExclusion.removeRecordDesc', 'The record of {pattern} is removed.', {
          pattern: removing?.pattern ?? '',
        })}
        confirmText={t('scope.exclusion.act.remove', 'Remove from the list')}
        destructive
        isLoading={busy}
        handleConfirm={async () => {
          if (!removing?.id) return
          setBusy(true)
          await act(
            () => deleteScopeExclusion(removing.id!),
            t('scope.exclusion.toast.removed', '{pattern} removed from the list.', {
              pattern: removing.pattern ?? '',
            })
          )
          setBusy(false)
          setRemoving(null)
        }}
      />
      {critical.dialog}
    </>
  )
}
