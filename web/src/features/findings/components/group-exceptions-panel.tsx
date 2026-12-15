'use client'

/**
 * Group exceptions in the approvals inbox: one row per exception (source
 * task, status, tier and sign-offs, member count, deadline) and a side panel
 * with its members and the decision (approve, reject with a reason, cancel
 * by the requester, leave one member out with a reason, and the sole
 * member's own approval). Approvers can select several groups and approve or
 * reject them at once. See server/docs/rfcs/RFC-111-approval-policy.md.
 * The API decides who may act; the UI hides what the caller could not do.
 */

import { useCallback, useMemo, useState, type ReactNode } from 'react'
import { type ColumnDef, type PaginationState } from '@tanstack/react-table'
import { Ban, Check, Loader2, ShieldCheck, X } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ReasonNeededHint, useReasonNeeded } from '@/components/ui/reason-needed'
import { DataTable } from '@/features/shared/components/data-table/data-table'
import type { DataTableColumnMeta } from '@/features/shared/components/data-table/column-meta'
import { ApprovalStatusLozenge } from '@/features/shared/components/approval-status-lozenge'
import { NoAccessState } from '@/features/shared/components/no-access-state'
import { accessStateOf } from '@/lib/api/access-state'
import { QueueDecideBy } from '@/features/shared/components/queue'
import { SeverityBadge } from '@/features/shared/components/severity-badge'
import type { Severity } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { formatRelative } from '@/lib/format-date'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { QueueReasonDialog } from '@/features/shared/components/queue'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import {
  approvalBatchApi,
  useApprovalBatch,
  useApprovalBatches,
  type ApprovalBatch,
  type ApprovalBatchMember,
} from '../api/use-approval-batches'
import {
  notApprovedMemberCount,
  selectionLabelFilter,
  waitingMemberCount,
} from '../lib/group-exception-count'
import type { ApprovalStatus } from '../types/finding.types'
import { approveErrorOutcome, approveResultOutcome, kindLabel } from '../lib/approval-policy'
import { closureReasonLabel } from '../lib/closure'
import { ApprovalTierCell } from './approval-tier-cell'
import { RequesterCell } from './approval-requester-cell'
import { formatDate, formatNumber } from '@/lib/app-locale'
import { useApprovalBulkDecide } from './approval-bulk-decide'
import { FindingSelfApproveDialog } from './finding-self-approve-dialog'

type Translate = ReturnType<typeof useTranslation>['t']

const STATUS_STYLES: Record<string, string> = {
  pending: 'bg-warning/15 text-warning border-warning/30',
  approved: 'bg-success/15 text-success border-success/30',
  rejected: 'bg-destructive/15 text-destructive border-destructive/30',
  canceled: 'bg-muted text-muted-foreground border-border',
  expired: 'bg-muted text-muted-foreground border-border',
}

const STATUS_FALLBACK: Record<string, string> = {
  pending: 'Pending',
  approved: 'Approved',
  rejected: 'Rejected',
  canceled: 'Withdrawn',
  expired: 'Expired',
}

const CVE_IN_LABEL = /CVE-\d{4}-\d{4,19}/g

/**
 * Where a group exception was asked from: its remediation task, or the
 * vulnerabilities it was asked on (the label names their CVE ids).
 */
export function batchSourceHref(
  batch: Pick<ApprovalBatch, 'source_type' | 'source_id' | 'source_title'>
): string | null {
  if (batch.source_type === 'vulnerability_selection') {
    const cves = (batch.source_title ?? '').match(CVE_IN_LABEL) ?? []
    if (cves.length === 1) return `/vulnerabilities/${encodeURIComponent(cves[0])}`
    return cves.length > 1
      ? `/vulnerabilities?cve_id=${encodeURIComponent(cves.join(','))}`
      : '/vulnerabilities'
  }
  // A selection of findings has no page of its own: its findings are listed
  // in the group's sheet.
  if (batch.source_type === 'selection') return null
  return `/remediation/tasks/${encodeURIComponent(batch.source_id)}`
}

/**
 * The name of a group exception: its task's title, the CVE ids it was asked
 * on, or for a selection of findings how many of them the decision still
 * changes (never the number selected when it was asked, which goes stale as
 * soon as one is left out).
 */
export function batchSourceTitle(batch: ApprovalBatch, t: Translate): string {
  if (batch.source_type === 'vulnerability_selection') {
    return (
      batch.source_title ||
      t('findingApprovals.group.untitledSelection', 'Selected vulnerabilities')
    )
  }
  const filter = batch.source_type === 'selection' ? selectionLabelFilter(batch.source_title) : null
  if (filter !== null) {
    const count = waitingMemberCount(batch)
    return filter
      ? t(
          'findingApprovals.group.selectionTitleFiltered',
          '{count, plural, one {# selected finding} other {# selected findings}}, filter: {filter}',
          { count, filter }
        )
      : t(
          'findingApprovals.group.selectionTitle',
          '{count, plural, one {# selected finding} other {# selected findings}}',
          { count }
        )
  }
  return batch.source_title || t('findingApprovals.group.untitledTask', 'Remediation task')
}

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation()
  return (
    <Badge variant="outline" className={cn('text-xs', STATUS_STYLES[status])}>
      {t(`findings.approvals.status.${status}`, STATUS_FALLBACK[status] ?? status)}
    </Badge>
  )
}

function ago(iso: string | null | undefined, locale: string): string {
  return formatRelative(iso, '-', locale)
}

/** What a group exception decision did, for its toast. */
function appliedDescription(t: Translate, batch: ApprovalBatch): string {
  const canceled = batch.canceled?.length ?? 0
  const base = t(
    'findingApprovals.group.appliedDesc',
    '{count, plural, one {# finding} other {# findings}} moved to {kind}.',
    {
      count: batch.applied ?? batch.member_count,
      kind: kindLabel(t, batch.requested_status),
    }
  )
  return canceled > 0
    ? `${base} ${t(
        'findingApprovals.group.canceledDesc',
        '{count} left out because they changed meanwhile.',
        { count: canceled }
      )}`
    : base
}

interface GroupExceptionsPanelProps {
  status?: ApprovalStatus
  pagination: PaginationState
  onPaginationChange: (p: PaginationState) => void
  currentUserId: string | undefined
  /** The group exception shown in the side panel. */
  openId: string | null
  onOpenChange: (id: string | null) => void
  /** After a decision: refresh other lists and badges. */
  onDecided?: () => void | Promise<unknown>
  /** The page's list toolbar (status lens, refresh), shared with its other list. */
  toolbarStart?: ReactNode
  toolbarEnd?: ReactNode
}

export function GroupExceptionsPanel({
  status,
  pagination,
  onPaginationChange,
  currentUserId,
  openId,
  onOpenChange,
  onDecided,
  toolbarStart,
  toolbarEnd,
}: GroupExceptionsPanelProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const { data, isLoading, isValidating, error, mutate } = useApprovalBatches(
    pagination.pageIndex + 1,
    pagination.pageSize,
    status
  )
  const rows = useMemo(() => data?.data ?? [], [data?.data])
  const pageCount = data ? Math.max(1, Math.ceil(data.total / pagination.pageSize)) : 1

  const columns = useMemo<ColumnDef<ApprovalBatch>[]>(() => {
    const label = {
      source: t('findingApprovals.group.col.source', 'Request'),
      status: t('findings.approvals.col.status', 'Status'),
      kind: t('findings.approvals.col.requestedStatus', 'Requested status'),
      tier: t('findings.approvals.col.tier', 'Approval'),
      requester: t('findings.approvals.col.requester', 'Requester'),
      members: t('findingApprovals.group.col.members', 'Findings'),
      decideBy: t('findings.approvals.col.decideBy', 'Decide by'),
      actions: t('findingApprovals.group.col.actions', 'Open'),
    }
    const meta = (m: DataTableColumnMeta) => m
    return [
      {
        // The row's name: the task or selection the exception was asked from.
        id: 'task',
        meta: meta({ kind: 'name', pin: 'start', label: label.source }),
        header: label.source,
        enableHiding: false,
        cell: ({ row }) => {
          const href = batchSourceHref(row.original)
          const title = batchSourceTitle(row.original, t)
          return href ? (
            <Link
              href={href}
              className="block truncate text-sm font-medium hover:underline"
              title={title}
            >
              {title}
            </Link>
          ) : (
            <button
              type="button"
              onClick={() => onOpenChange(row.original.id)}
              className="block max-w-full truncate text-left text-sm font-medium hover:underline"
              title={title}
            >
              {title}
            </button>
          )
        },
      },
      {
        id: 'status',
        meta: meta({ kind: 'status', label: label.status }),
        header: label.status,
        cell: ({ row }) => (
          <ApprovalStatusLozenge
            status={row.original.status}
            label={t(
              `findings.approvals.status.${row.original.status}`,
              STATUS_FALLBACK[row.original.status] ?? row.original.status
            )}
          />
        ),
      },
      {
        id: 'kind',
        meta: meta({ kind: 'text', label: label.kind }),
        header: label.kind,
        cell: ({ row }) => (
          <span className="text-sm whitespace-nowrap">
            {kindLabel(t, row.original.requested_status)}
          </span>
        ),
      },
      {
        id: 'tier',
        meta: meta({ kind: 'text', dropOrder: 1, label: label.tier }),
        header: label.tier,
        cell: ({ row }) => <ApprovalTierCell approval={row.original} showSingleProgress inline />,
      },
      {
        id: 'requester',
        meta: meta({ kind: 'owner', dropOrder: 2, label: label.requester }),
        header: label.requester,
        cell: ({ row }) => (
          <div className="truncate">
            <RequesterCell
              approval={{
                requested_by: row.original.requested_by ?? '',
                requested_by_name: row.original.requested_by_name,
              }}
              currentUserId={currentUserId}
            />
          </div>
        ),
      },
      {
        id: 'members',
        meta: meta({ kind: 'number', label: label.members }),
        header: label.members,
        cell: ({ row }) => {
          // A decided group counts what it did: the findings approved, and
          // how many were left out (never the number it was asked for).
          const leftOut = notApprovedMemberCount(row.original)
          return (
            <span className="flex flex-col text-sm tabular-nums">
              <span>{formatNumber(waitingMemberCount(row.original))}</span>
              {leftOut > 0 && (
                <span className="text-cap text-muted-foreground">
                  {t('findingApprovals.group.leftOutCount', '{count} left out', {
                    count: formatNumber(leftOut),
                  })}
                </span>
              )}
            </span>
          )
        },
      },
      {
        id: 'decide_by',
        meta: meta({ kind: 'due', label: label.decideBy }),
        header: label.decideBy,
        cell: ({ row }) => (
          <QueueDecideBy
            value={row.original.status === 'pending' ? row.original.decide_by : undefined}
          />
        ),
      },
      {
        id: 'actions',
        meta: meta({ kind: 'decisions', label: label.actions }),
        header: () => <span className="sr-only">{label.actions}</span>,
        enableHiding: false,
        cell: ({ row }) => (
          <Button
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(row.original.id)}
            aria-label={t('findingApprovals.group.viewNamed', 'View {name}', {
              name: batchSourceTitle(row.original, t),
            })}
          >
            {t('findingApprovals.group.view', 'View')}
          </Button>
        ),
      },
    ]
  }, [currentUserId, onOpenChange, t])

  const decided = useCallback(async () => {
    await Promise.all([mutate(), onDecided?.()])
  }, [mutate, onDecided])

  // Approve or reject the selected groups at once.
  const groupName = useCallback((b: ApprovalBatch) => batchSourceTitle(b, t), [t])
  const bulkDecide = useApprovalBulkDecide<ApprovalBatch>({
    kind: 'batch',
    idOf: (b) => b.id,
    nameOf: groupName,
    canDecide: can(Permission.FindingsApprove) && (status === undefined || status === 'pending'),
    onDecided: decided,
  })

  return (
    <>
      {!data && accessStateOf(error) === 'no_access' ? (
        <NoAccessState title={t('findingApprovals.group.subject', 'group exceptions')} />
      ) : (
        <DataTable
          columns={columns}
          data={rows}
          caption={t('findingApprovals.group.viewGroups', 'Group exceptions')}
          isLoading={isLoading && !data}
          isRefreshing={isValidating && !!data}
          error={error}
          onRetry={() => void mutate()}
          errorTitle={t('findingApprovals.group.subject', 'group exceptions')}
          paginationNoun={t('findingApprovals.group.paginationNoun', 'group exceptions')}
          manualPagination
          pageCount={pageCount}
          rowCount={data?.total ?? 0}
          pagination={pagination}
          onPaginationChange={onPaginationChange}
          getRowId={(row) => row.id}
          showSearch={false}
          toolbarStart={toolbarStart}
          toolbarEnd={toolbarEnd}
          bulk={bulkDecide.bulk}
          resetSelectionKey={bulkDecide.resetKey}
          showSelectionCount={false}
          emptyMessage={t('findingApprovals.group.empty', 'No group exceptions')}
          emptyDescription={t(
            'findingApprovals.group.emptyDesc',
            'An exception asked for on a remediation task appears here.'
          )}
        />
      )}
      <GroupExceptionSheet
        id={openId}
        onOpenChange={(open) => !open && onOpenChange(null)}
        currentUserId={currentUserId}
        onDecided={decided}
      />
      {bulkDecide.dialogs}
    </>
  )
}

/** One group exception: its details, members and the decision. */
export function GroupExceptionSheet({
  id,
  onOpenChange,
  currentUserId,
  onDecided,
}: {
  id: string | null
  onOpenChange: (open: boolean) => void
  currentUserId: string | undefined
  onDecided?: () => void | Promise<unknown>
}) {
  const { t, locale } = useTranslation()
  const { data: batch, error, isLoading, mutate } = useApprovalBatch(id)
  const [busy, setBusy] = useState<null | 'approve' | 'reject' | 'cancel'>(null)
  const [rejectOpen, setRejectOpen] = useState(false)
  const [reason, setReason] = useState('')
  const reasonNeeded = useReasonNeeded(reason)
  const [cancelOpen, setCancelOpen] = useState(false)
  const [approveOpen, setApproveOpen] = useState(false)
  const [selfApproveOpen, setSelfApproveOpen] = useState(false)
  // "Leave out": one member rejected with a reason, the rest stays pending.
  const [leaveOut, setLeaveOut] = useState<ApprovalBatchMember | null>(null)
  const [leaveReason, setLeaveReason] = useState('')
  const [leaveError, setLeaveError] = useState<string | null>(null)
  const [leaving, setLeaving] = useState(false)

  const pending = batch?.status === 'pending'
  // The four-eyes rule: someone else decides your own request.
  const own = !!batch?.requested_by && batch.requested_by === currentUserId
  const remaining = batch ? batch.approvals_required - batch.approvals_collected : 0
  // The findings the decision still changes: a member left out is no longer
  // part of it (the group's member_count keeps every member it started with).
  const waiting = batch ? waitingMemberCount(batch) : 0
  const sourceHref = batch ? batchSourceHref(batch) : null

  const after = async () => {
    await Promise.all([mutate(), onDecided?.()])
  }

  const approve = async () => {
    if (!batch || busy) return
    setBusy('approve')
    try {
      // A re-authentication prompt (STEP_UP_REQUIRED) is answered by the API
      // client, which retries once; a cancelled prompt ends up below.
      const res = await approvalBatchApi.approve(batch.id)
      const outcome = approveResultOutcome(res)
      if (outcome.kind === 'recorded') {
        toast.success(t('findings.approvals.toast.signed', 'Your approval is recorded'), {
          description: t(
            'findingApprovals.group.signedDesc',
            '{count, plural, one {# more approval} other {# more approvals}} needed before the findings change.',
            { count: outcome.remaining }
          ),
        })
      } else {
        toast.success(t('findingApprovals.group.approved', 'Group exception approved'), {
          description: appliedDescription(t, res),
        })
      }
      setApproveOpen(false)
      await after()
    } catch (err) {
      const outcome = approveErrorOutcome(t, err)
      toast.error(
        outcome.kind === 'refused'
          ? outcome.message
          : getErrorMessage(
              err,
              t('findings.approvals.toast.approveFailed', 'Failed to approve request')
            )
      )
      if (outcome.kind === 'refused') await after()
    } finally {
      setBusy(null)
    }
  }

  const reject = async () => {
    if (!batch || busy || !reason.trim()) return
    setBusy('reject')
    try {
      await approvalBatchApi.reject(batch.id, reason.trim())
      toast.success(t('findingApprovals.group.rejected', 'Group exception rejected'))
      setRejectOpen(false)
      setReason('')
      await after()
    } catch (err) {
      const outcome = approveErrorOutcome(t, err)
      toast.error(
        outcome.kind === 'refused'
          ? outcome.message
          : getErrorMessage(
              err,
              t('findings.approvals.toast.rejectFailed', 'Failed to reject request')
            )
      )
    } finally {
      setBusy(null)
    }
  }

  const confirmLeaveOut = async () => {
    if (!batch || !leaveOut || leaving || !leaveReason.trim()) return
    setLeaving(true)
    setLeaveError(null)
    try {
      const res = await approvalBatchApi.leaveOut(batch.id, leaveOut.finding_id, leaveReason.trim())
      toast.success(t('findingApprovals.group.leftOut', 'Left out of the group'), {
        description:
          res?.status === 'rejected'
            ? t(
                'findingApprovals.group.leftOutClosed',
                'No finding is left waiting, so the group is closed as rejected.'
              )
            : t(
                'findingApprovals.group.leftOutDesc',
                'The requester sees your reason. The rest of the group still waits for a decision.'
              ),
      })
      setLeaveOut(null)
      setLeaveReason('')
      await after()
    } catch (err) {
      // The dialog stays open with the reason as typed.
      const outcome = approveErrorOutcome(t, err)
      setLeaveError(
        outcome.kind === 'refused'
          ? outcome.message
          : getErrorMessage(
              err,
              t('findingApprovals.group.leaveOutFailed', 'Could not leave the finding out')
            )
      )
    } finally {
      setLeaving(false)
    }
  }

  const cancel = async () => {
    if (!batch || busy) return
    setBusy('cancel')
    try {
      await approvalBatchApi.cancel(batch.id)
      toast.success(t('findingApprovals.group.canceled', 'Group exception canceled'))
      setCancelOpen(false)
      await after()
    } catch (err) {
      const outcome = approveErrorOutcome(t, err)
      toast.error(
        outcome.kind === 'refused'
          ? outcome.message
          : getErrorMessage(
              err,
              t('findings.approvals.toast.cancelFailed', 'The request could not be withdrawn')
            )
      )
    } finally {
      setBusy(null)
    }
  }

  return (
    <>
      <Sheet open={!!id} onOpenChange={onOpenChange}>
        <SheetContent side="right" className="w-full sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>{t('findingApprovals.group.sheetTitle', 'Group exception')}</SheetTitle>
            <SheetDescription>
              {batch ? (
                sourceHref ? (
                  <Link href={sourceHref} className="hover:underline">
                    {batchSourceTitle(batch, t)}
                  </Link>
                ) : (
                  batchSourceTitle(batch, t)
                )
              ) : (
                t('findingApprovals.group.loading', 'Loading…')
              )}
            </SheetDescription>
          </SheetHeader>
          <SheetBody className="space-y-4">
            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {getErrorMessage(
                  error,
                  t('findingApprovals.group.loadFailed', 'Could not load this group exception.')
                )}
              </p>
            ) : isLoading || !batch ? (
              <Skeleton className="h-48 w-full" />
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={batch.status} />
                  <Badge variant="outline" className="text-xs">
                    {kindLabel(t, batch.requested_status)}
                  </Badge>
                  <ApprovalTierCell approval={batch} showSingleProgress />
                </div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                  <dt className="text-muted-foreground">
                    {t('findings.approvalDialog.reasonLabel', 'Reason:')}
                  </dt>
                  <dd>{closureReasonLabel(t, batch.closure_reason)}</dd>
                  {batch.expires_at && (
                    <>
                      <dt className="text-muted-foreground">
                        {t('findings.approvalDialog.expires', 'Expires:')}
                      </dt>
                      <dd>{formatDate(new Date(batch.expires_at))}</dd>
                    </>
                  )}
                  {pending && (
                    <>
                      <dt className="text-muted-foreground">
                        {t('findingApprovals.group.decideBy', 'Decide by')}
                      </dt>
                      <dd>{ago(batch.decide_by, locale)}</dd>
                    </>
                  )}
                  <dt className="text-muted-foreground">
                    {t('findings.approvals.col.created', 'Created')}
                  </dt>
                  <dd>{ago(batch.created_at, locale)}</dd>
                </dl>
                <p className="rounded-md border bg-muted/50 p-2 text-sm whitespace-pre-wrap break-words">
                  {batch.justification}
                </p>
                {batch.rejection_reason && (
                  <p className="text-sm">
                    <span className="text-muted-foreground">
                      {t('findingApprovals.group.rejectionReason', 'Rejected because:')}
                    </span>{' '}
                    {batch.rejection_reason}
                  </p>
                )}
                <section className="space-y-2">
                  <h3 className="text-sm font-semibold">
                    {t(
                      'findingApprovals.group.memberCount',
                      '{count, plural, one {# finding} other {# findings}}',
                      {
                        count: waiting,
                      }
                    )}
                  </h3>
                  <ul className="divide-y rounded-md border text-sm" data-testid="batch-members">
                    {(batch.members ?? []).map((m) => (
                      <li
                        key={m.approval_id}
                        className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2"
                      >
                        <Link
                          href={`/findings/${encodeURIComponent(m.finding_id)}`}
                          className="min-w-0 flex-1 basis-40 truncate hover:underline"
                          title={m.title}
                        >
                          {m.title || m.finding_id}
                        </Link>
                        {m.severity && <SeverityBadge severity={m.severity as Severity} />}
                        {m.status !== 'pending' && <StatusBadge status={m.status} />}
                        {m.expires_at && (
                          <span className="text-xs whitespace-nowrap text-muted-foreground">
                            {t('findingApprovals.group.endsOn', 'ends {date}', {
                              date: formatDate(new Date(m.expires_at)),
                            })}
                          </span>
                        )}
                        {/* An approver leaves one finding out; the group's
                            requester cancels the group instead. */}
                        {pending && !own && m.status === 'pending' && (
                          <Can permission={Permission.FindingsApprove}>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => {
                                setLeaveReason('')
                                setLeaveError(null)
                                setLeaveOut(m)
                              }}
                              disabled={!!busy || leaving}
                              aria-label={t(
                                'findingApprovals.group.leaveOutNamed',
                                'Leave out {name}',
                                {
                                  name: m.title || m.finding_id,
                                }
                              )}
                              data-testid="batch-member-leave-out"
                            >
                              {t('findingApprovals.group.leaveOut', 'Leave out')}
                            </Button>
                          </Can>
                        )}
                      </li>
                    ))}
                  </ul>
                </section>
                {pending && own && !batch.self_approval_available && (
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'findings.approvals.ownRequestHint',
                      'Another approver must decide your own request.'
                    )}
                  </p>
                )}
              </>
            )}
          </SheetBody>
          {batch && pending && (
            <SheetFooter className="flex-row flex-wrap justify-end gap-2">
              {own && (
                <Can permission={Permission.FindingsWrite}>
                  <Button variant="outline" onClick={() => setCancelOpen(true)} disabled={!!busy}>
                    <Ban className="h-4 w-4" aria-hidden />
                    {t('findings.approvals.action.cancel', 'Withdraw request')}
                  </Button>
                </Can>
              )}
              {/* The organization's sole member and owner: nobody else can
                  decide their group, so they approve it with a code. */}
              {own && batch.self_approval_available && (
                <Can permission={Permission.FindingsApprove}>
                  <Button
                    onClick={() => setSelfApproveOpen(true)}
                    disabled={!!busy}
                    data-testid="batch-self-approve"
                  >
                    <ShieldCheck className="h-4 w-4" aria-hidden />
                    {t('findingApprovals.selfApprove.cardAction', 'Approve myself')}
                  </Button>
                </Can>
              )}
              {!own && (
                <Can permission={Permission.FindingsApprove}>
                  <Button
                    variant="outline"
                    onClick={() => {
                      setReason('')
                      setRejectOpen(true)
                    }}
                    disabled={!!busy}
                  >
                    <X className="h-4 w-4 text-destructive" aria-hidden />
                    {t('findings.approvals.action.reject', 'Reject')}
                  </Button>
                  <Button onClick={() => setApproveOpen(true)} disabled={!!busy}>
                    {busy === 'approve' ? (
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
                    ) : (
                      <Check className="h-4 w-4" aria-hidden />
                    )}
                    {remaining > 1
                      ? t('findingApprovals.group.approveSign', 'Add my approval')
                      : t(
                          'findingApprovals.group.approveAll',
                          'Approve {count, plural, one {# finding} other {# findings}}',
                          {
                            count: waiting,
                          }
                        )}
                  </Button>
                </Can>
              )}
            </SheetFooter>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={rejectOpen} onOpenChange={(v) => !busy && setRejectOpen(v)}>
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle>
              {t('findingApprovals.group.rejectTitle', 'Reject group exception')}
            </DialogTitle>
            <DialogDescription>
              {t(
                'findingApprovals.group.rejectDesc',
                'Every finding keeps its status. Give a reason; the requester sees it.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody className="grid gap-2">
            <Textarea
              aria-label={t('findings.approvals.rejectPlaceholder', 'Reason for rejection…')}
              placeholder={t('findings.approvals.rejectPlaceholder', 'Reason for rejection…')}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={3}
              maxLength={2000}
              aria-required
              aria-describedby={reasonNeeded ? 'group-reject-reason-needed' : undefined}
            />
            <div className="flex items-start justify-between gap-3">
              <ReasonNeededHint id="group-reject-reason-needed" reason={reasonNeeded} />
              <p className="ms-auto text-end text-xs text-muted-foreground">{reason.length}/2000</p>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRejectOpen(false)} disabled={!!busy}>
              {t('findings.approvals.cancel', 'Cancel')}
            </Button>
            <Button
              variant="destructive"
              onClick={() => void reject()}
              disabled={!!busy || !!reasonNeeded}
              aria-describedby={reasonNeeded ? 'group-reject-reason-needed' : undefined}
            >
              {busy === 'reject' && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
              {t('findings.approvals.action.reject', 'Reject')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={approveOpen}
        onOpenChange={setApproveOpen}
        title={t(
          'findingApprovals.group.approveConfirmTitle',
          'Approve the exception for {count} findings?',
          { count: waiting }
        )}
        desc={
          remaining > 1
            ? t(
                'findingApprovals.group.approveConfirmDescMore',
                'Your approval is recorded. The findings change status after {count} more approvals.',
                { count: remaining - 1 }
              )
            : t(
                'findingApprovals.group.approveConfirmDesc',
                'This is the last approval needed: {count, plural, one {the # finding still in the group changes} other {the # findings still in the group change}} to the requested status now.',
                { count: waiting }
              )
        }
        confirmText={
          remaining > 1
            ? t('findingApprovals.group.approveSign', 'Add my approval')
            : t(
                'findingApprovals.group.approveAll',
                'Approve {count, plural, one {# finding} other {# findings}}',
                {
                  count: waiting,
                }
              )
        }
        isLoading={busy === 'approve'}
        handleConfirm={approve}
      />

      <QueueReasonDialog
        open={leaveOut !== null}
        onOpenChange={(o) => !o && !leaving && setLeaveOut(null)}
        title={t('findingApprovals.group.leaveOutTitle', 'Leave this finding out?')}
        description={t(
          'findingApprovals.group.leaveOutDesc',
          'Its request is rejected and the finding keeps its status. The rest of the group still waits for a decision. Give a reason; the requester sees it.'
        )}
        summary={
          leaveOut ? (
            <p className="rounded-md border bg-muted/50 p-2 text-sm break-words">
              {leaveOut.title || leaveOut.finding_id}
            </p>
          ) : null
        }
        reason={leaveReason}
        onReasonChange={setLeaveReason}
        reasonLabel={t('findings.approvals.rejectPlaceholder', 'Reason for rejection…')}
        maxLength={2000}
        error={leaveError}
        busy={leaving}
        confirmLabel={t('findingApprovals.group.leaveOut', 'Leave out')}
        busyLabel={t('findings.approvals.rejecting', 'Rejecting…')}
        cancelLabel={t('findings.approvals.cancel', 'Cancel')}
        onConfirm={() => void confirmLeaveOut()}
      />

      {selfApproveOpen && batch && (
        <FindingSelfApproveDialog
          batch={batch}
          onOpenChange={setSelfApproveOpen}
          onApproved={() => void after()}
        />
      )}

      <ConfirmDialog
        open={cancelOpen}
        onOpenChange={setCancelOpen}
        title={t('findingApprovals.group.cancelTitle', 'Cancel this group exception?')}
        desc={t(
          'findingApprovals.group.cancelDesc',
          'Every finding keeps its current status. Ask again if needed.'
        )}
        cancelBtnText={t('confirm.findingApproval.keep', 'Keep request')}
        confirmText={t('confirm.findingApproval.cancel', 'Withdraw request')}
        destructive
        isLoading={busy === 'cancel'}
        handleConfirm={cancel}
      />
    </>
  )
}
