'use client'

/**
 * Scope › Approvals (research/53 §4.4, D8): every scope change waiting for a
 * second person, entries and exclusions in one table (the shared DataTable
 * with its bulk bar; a queue card per change on a phone). Each row says who
 * asked, when, why, what it covers and for how long, and the approvals so
 * far. The requester sees their own changes with "waiting for another
 * approver"; approve is disabled with that reason instead of failing.
 *
 * Several changes can be approved at once: the server checks each one
 * (permission, not the requester, not twice) and asks for step-up on the
 * first; the re-authentication window then covers the rest.
 *
 * An entry also says who can still approve it (named for people who may see
 * the members, otherwise counted), how many approvals it still needs, and
 * offers "Remind approvers" (once an hour). When nobody else can approve it,
 * its owner-requester may approve it with a reason and an authenticator code
 * (RFC-054 §7).
 */

import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useCallback, useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { BellRing, CheckCheck, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { useTranslation } from '@/context/i18n-provider'
import { ConfirmDialog, ConfirmSample } from '@/components/confirm-dialog'
import { ActorChip, EmptyState, RelativeTime, TonePill } from '@/features/shared'
import { DataTable, type DataTableBulk } from '@/features/shared/components/data-table'
import { QueueCard, QueueDecisionActions } from '@/features/shared/components/queue'
import { useDisplayUser } from '@/hooks/use-display-user'
import { Permission, useHasPermission } from '@/lib/permissions'
import {
  approveScopeTarget,
  decideScopeExclusion,
  invalidateScopeAndZonesCache,
  invalidateScopeCache,
  rejectScopeTarget,
  remindScopeApprovers,
  useScopeExclusionsApi,
  useScopeSettingsApi,
  useScopeTargetsApi,
} from '../api/use-scope-api'
import type { ApiScopeExclusion, ApiScopeTarget } from '../api/scope-api.types'
import { changeBlocked, exclusionWaitText } from '../lib/change-access'
import { scopeErrorMessage } from '../lib/scope-codes'
import { canApproveEntry, coversText, expiryText, TIER_LABEL } from '../lib/scope-entry'
import { useCriticalConfirm } from './critical-closures'
import { scopeTargetTypeLabel } from './scope-target-type'
import { ScopeSelfApproveDialog } from './scope-self-approve-dialog'
import { ScopeAttestations } from './scope-attestations'
import { scopeSensorWaitingText } from './scope-sensor-field'

type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** English with `{var}` filled: the default when no catalog is passed. */
const english: Translate = (_key, fallback = '', vars = {}) =>
  Object.entries(vars).reduce((s, [k, v]) => s.split(`{${k}}`).join(String(v)), fallback)

/** Who can still approve a pending entry, as one sentence. */
export function approversText(entry: ApiScopeTarget, t: Translate = english): string | null {
  const a = entry.approval
  if (!a) return null
  const left = a.remaining ?? 0
  const missing =
    left === 1
      ? t('scope.approvers.needs1', 'Needs 1 more approval')
      : t('scope.approvers.needsN', 'Needs {n} more approvals', { n: left })
  const needs = a.needs_full_access
    ? `${missing}. ${t('scope.approvers.fullAccess', 'The approver needs access to all assets')}`
    : missing
  const count = a.eligible_approver_count ?? 0
  if (count === 0) {
    return `${needs}. ${t('scope.approvers.nobody', 'Nobody else in your organization can approve it.')}`
  }
  const names = (a.eligible_approvers ?? []).map((p) => p.name).filter(Boolean)
  if (names.length > 0) {
    return `${needs}. ${t('scope.approvers.names', 'Can approve: {names}.', { names: names.join(', ') })}`
  }
  return `${needs}. ${
    count === 1
      ? t('scope.approvers.count1', '1 member can approve it.')
      : t('scope.approvers.countN', '{n} members can approve it.', { n: count })
  }`
}

export function RemindButton({ entry }: { entry: ApiScopeTarget }) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  // The API sends can_remind_at only while the next reminder is not due yet.
  const tooSoon = !!entry.approval?.can_remind_at
  if ((entry.approval?.eligible_approver_count ?? 0) === 0) return null
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={busy || tooSoon}
      title={tooSoon ? t('scope.error.REMINDER_TOO_SOON') : undefined}
      onClick={async () => {
        setBusy(true)
        try {
          const res = await remindScopeApprovers(entry.id ?? '')
          await invalidateScopeCache()
          toast.success(
            res?.reminded === 1
              ? t('scope.approvers.reminded1', 'Reminded 1 approver')
              : t('scope.approvers.remindedN', 'Reminded {n} approvers', { n: res?.reminded ?? 0 })
          )
        } catch (err) {
          toast.error(
            scopeErrorMessage(
              t,
              err,
              t('scope.approvers.remindFailed', 'Could not send the reminder.')
            )
          )
        } finally {
          setBusy(false)
        }
      }}
    >
      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <BellRing className="h-4 w-4" />}
      {t('scope.approvers.remind', 'Remind approvers')}
    </Button>
  )
}

export type PendingChange =
  | { kind: 'entry'; id: string; item: ApiScopeTarget }
  | { kind: 'exclusion'; id: string; item: ApiScopeExclusion }

/** Why the caller may not approve a change, or null when they may. */
export function approveBlocker(
  c: PendingChange,
  userId: string | undefined,
  perms: { entries: boolean; exclusions: boolean },
  t: Translate = english
): string | null {
  const reach = changeBlocked(t, c.item)
  const mayDecide = c.kind === 'entry' ? perms.entries : perms.exclusions
  if (mayDecide && reach && c.item.created_by?.id !== userId) return reach
  const own = () =>
    t('scope.approvals.blocker.own', 'You requested this; another approver must approve it.')
  if (c.kind === 'entry') {
    if (!perms.entries)
      return t(
        'scope.approvals.blocker.entries',
        'Only a scope approver can approve scope entries.'
      )
    if (c.item.created_by?.id === userId) return own()
    if (!canApproveEntry(c.item, userId))
      return t(
        'scope.approvals.blocker.already',
        'You already approved this; it waits for another approver.'
      )
    return null
  }
  if (!perms.exclusions)
    return t(
      'scope.approvals.blocker.exclusions',
      'Only an exclusion approver can approve exclusions.'
    )
  if (c.item.created_by?.id === userId) return own()
  return null
}

export function usePendingScopeChanges() {
  const entries = useScopeTargetsApi({ status: 'pending', per_page: 100 })
  const exclusions = useScopeExclusionsApi({ status: 'pending', per_page: 100 })
  const changes = useMemo<PendingChange[]>(() => {
    const out: PendingChange[] = [
      ...(entries.data?.data ?? []).map((item) => ({
        kind: 'entry' as const,
        id: item.id ?? '',
        item,
      })),
      ...(exclusions.data?.data ?? []).map((item) => ({
        kind: 'exclusion' as const,
        id: item.id ?? '',
        item,
      })),
    ]
    // Oldest first: the change that has waited longest is decided first.
    return out.sort((a, b) => (a.item.created_at ?? '').localeCompare(b.item.created_at ?? ''))
  }, [entries.data, exclusions.data])
  const total = (entries.data?.total ?? 0) + (exclusions.data?.total ?? 0)
  return {
    changes,
    total,
    isLoading: entries.isLoading || exclusions.isLoading,
    // Either read failing is the list failing: the table says so, with Retry.
    error: entries.error ?? exclusions.error,
    retry: () => {
      void entries.mutate()
      void exclusions.mutate()
    },
  }
}

/** The row key of a change (entries and exclusions share one list). */
function changeKey(c: PendingChange): string {
  return `${c.kind}:${c.id}`
}

export function ScopeApprovals() {
  const { t } = useTranslation()
  const user = useDisplayUser()
  const canApproveEntries = useHasPermission(Permission.ScopeApprove)
  const canApproveExclusions = useHasPermission(Permission.ScopeExclusionsApprove)
  const perms = useMemo(
    () => ({ entries: canApproveEntries, exclusions: canApproveExclusions }),
    [canApproveEntries, canApproveExclusions]
  )
  const { data: settings } = useScopeSettingsApi()
  const canWrite = useHasPermission(Permission.ScopeWrite)
  const { changes, isLoading, error, retry } = usePendingScopeChanges()
  const [selfApprove, setSelfApprove] = useState<ApiScopeTarget | null>(null)
  const [chosen, setChosen] = useState<PendingChange[]>([])
  const [decided, setDecided] = useState(0)
  const [busy, setBusy] = useState(false)
  const [reminding, setReminding] = useState<string | null>(null)
  // A rejection answers someone's request, so it asks first.
  const [pendingReject, setPendingReject] = useState<PendingChange[] | null>(null)
  // An approval widens (or narrows) what scans may reach, so it asks first.
  const [pendingApprove, setPendingApprove] = useState<PendingChange[] | null>(null)
  const critical = useCriticalConfirm()
  const meId = user?.id

  const decide = async (list: PendingChange[], approve: boolean) => {
    setBusy(true)
    // One question at a time: an approval may ask about critical findings.
    setPendingApprove(null)
    let done = 0
    for (const c of list) {
      try {
        if (c.kind === 'entry') {
          await (approve ? approveScopeTarget(c.id) : rejectScopeTarget(c.id))
        } else if (!approve) {
          await decideScopeExclusion(c.id, false)
        } else if (
          !(await critical.ask(c.item.pattern ?? '', (confirm) =>
            decideScopeExclusion(c.id, true, confirm)
          ))
        ) {
          continue // it stays in the queue
        }
        done += 1
      } catch (err) {
        toast.error(
          `${c.item.pattern}: ${scopeErrorMessage(t, err, t('scope.approvals.notSaved', 'not saved'))}`
        )
      }
    }
    const sensorJoins =
      approve && list.some((c) => c.kind === 'entry' && c.item.sensor === 'on_approval')
    await (sensorJoins ? invalidateScopeAndZonesCache() : invalidateScopeCache())
    setDecided((n) => n + 1)
    setPendingReject(null)
    setBusy(false)
    if (done > 0)
      toast.success(
        approve
          ? done === 1
            ? t('scope.approvals.approvedOne', '1 change approved')
            : t('scope.approvals.approvedMany', '{count} changes approved', { count: done })
          : done === 1
            ? t('scope.approvals.rejectedOne', '1 change rejected')
            : t('scope.approvals.rejectedMany', '{count} changes rejected', { count: done })
      )
  }

  const remind = useCallback(
    async (entry: ApiScopeTarget) => {
      setReminding(entry.id ?? null)
      try {
        const res = await remindScopeApprovers(entry.id ?? '')
        await invalidateScopeCache()
        toast.success(
          res?.reminded === 1
            ? t('scope.approvers.reminded1', 'Reminded 1 approver')
            : t('scope.approvers.remindedN', 'Reminded {n} approvers', { n: res?.reminded ?? 0 })
        )
      } catch (err) {
        toast.error(
          scopeErrorMessage(
            t,
            err,
            t('scope.approvers.remindFailed', 'Could not send the reminder.')
          )
        )
      } finally {
        setReminding(null)
      }
    },
    [t]
  )

  /** Approve, Reject and More for one change; a blocked approve says why. */
  const decisions = useCallback(
    (c: PendingChange, layout: 'row' | 'compact') => {
      const e = c.item
      const isEntry = c.kind === 'entry'
      const mayDecide = isEntry ? perms.entries : perms.exclusions
      const blocker = approveBlocker(c, meId, perms, t)
      const mine = e.created_by?.id === meId
      const menu: ActionMenuEntry[] = []
      // Already approved by this viewer: the approve waits for someone else,
      // and a rejection stays possible.
      if (mayDecide && blocker && !mine && !changeBlocked(t, c.item))
        menu.push({
          id: 'reject',
          label: t('scope.approvals.reject', 'Reject'),
          destructive: true,
          onSelect: () => setPendingReject([c]),
        })
      if (isEntry && canWrite && (c.item.approval?.eligible_approver_count ?? 0) > 0)
        menu.push({
          id: 'remind',
          label: t('scope.approvers.remind', 'Remind approvers'),
          disabledReason: c.item.approval?.can_remind_at
            ? t('scope.error.REMINDER_TOO_SOON')
            : undefined,
          onSelect: () => void remind(c.item),
        })
      if (isEntry && c.item.approval?.self_approval_available)
        menu.push({
          id: 'self-approve',
          label: t('scope.approvals.selfApprove', 'Approve as the only owner'),
          onSelect: () => setSelfApprove(c.item),
        })
      if (!mayDecide && menu.length === 0)
        // Without the approve permission there is nothing to click: say
        // where it stands instead of showing dead buttons.
        return (
          <span className="text-meta" data-slot="approval-waiting">
            {!isEntry && c.item.needs_confirm
              ? exclusionWaitText(t, c.item)
              : mine
                ? t('scope.approvals.youAsked', 'You asked for this. It waits for an approver.')
                : t('scope.approvals.waiting', 'Waiting for an approver.')}
          </span>
        )
      return (
        <QueueDecisionActions
          name={e.pattern ?? ''}
          itemId={changeKey(c)}
          layout={layout}
          canDecide={mayDecide}
          own={!!blocker}
          ownLabel={mine ? undefined : t('scope.approvals.youApproved', 'You approved')}
          ownReason={blocker ?? undefined}
          busy={busy || reminding === c.id}
          onApprove={() => setPendingApprove([c])}
          onReject={() => setPendingReject([c])}
          approveLabel={t('scope.approvals.approve', 'Approve')}
          rejectLabel={t('scope.approvals.reject', 'Reject')}
          menu={menu.length > 0 ? menu : undefined}
        />
      )
    },
    [busy, canWrite, meId, perms, remind, reminding, t]
  )

  const columns = useMemo<ColumnDef<PendingChange>[]>(() => {
    const label = {
      change: t('scope.approvals.col.change', 'Change'),
      asked: t('scope.approvals.col.askedBy', 'Asked by'),
      approvals: t('scope.approvals.col.approvals', 'Approvals'),
      decide: t('scope.approvals.col.decide', 'Decide'),
    }
    return [
      {
        id: 'change',
        meta: { kind: 'name', label: label.change },
        header: label.change,
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => <ChangeCell c={row.original} />,
      },
      {
        id: 'asked',
        meta: { kind: 'owner', label: label.asked },
        header: label.asked,
        enableSorting: false,
        cell: ({ row }) => (
          <div className="min-w-0 space-y-0.5">
            <ActorChip actor={row.original.item.created_by} compact />
            {row.original.item.created_at && (
              <div className="text-meta">
                <RelativeTime date={row.original.item.created_at} past />
              </div>
            )}
          </div>
        ),
      },
      {
        id: 'approvals',
        meta: { kind: 'text', label: label.approvals, dropOrder: 1 },
        header: label.approvals,
        enableSorting: false,
        cell: ({ row }) => <ApprovalsCell c={row.original} />,
      },
      {
        id: 'decide',
        meta: { kind: 'decisions', label: label.decide },
        header: () => <span className="sr-only">{label.decide}</span>,
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => decisions(row.original, 'row'),
      },
    ]
  }, [decisions, t])

  if (!isLoading && !error && changes.length === 0) {
    const n = settings?.effective_widening_approvals ?? 0
    return (
      <div className="space-y-6">
        <ScopeAttestations />
        <EmptyState
          icon={CheckCheck}
          title={t('scope.approvals.emptyTitle', 'No changes wait for approval')}
          description={
            settings?.approval_policy?.entries_need_approval === false
              ? t(
                  'scope.approvals.noneNeeded',
                  'Scope entries need no approval while scan approval is not Strict: changes that widen scope take effect at once.'
                )
              : n > 1
                ? t(
                    'scope.approvals.requiredN',
                    'Your organization requires {n} approvals for changes that widen scope (Scope policy).',
                    { n }
                  )
                : n === 1
                  ? t(
                      'scope.approvals.required1',
                      'Your organization requires 1 approval for changes that widen scope (Scope policy).'
                    )
                  : t(
                      'scope.approvals.immediate',
                      'Changes that widen scope take effect at once in your organization (Scope policy).'
                    )
          }
        />
      </div>
    )
  }

  // A bulk decision acts on the chosen changes this viewer may decide; the
  // dialog lists exactly those (the server checks each one again).
  const approvable = chosen.filter((c) => !approveBlocker(c, meId, perms, t))
  const rejectable = chosen.filter(
    (c) => (c.kind === 'entry' ? perms.entries : perms.exclusions) && c.item.created_by?.id !== meId
  )
  const skippedNote = (n: number) =>
    n > 0
      ? t('scope.approvals.skipped', '{count} of the selected you may not decide are left out.', {
          count: n,
        })
      : undefined
  const bulk: DataTableBulk<PendingChange> | undefined =
    perms.entries || perms.exclusions
      ? {
          rowLabel: (c) => c.item.pattern ?? '',
          noun: (count) =>
            t(
              'scope.approvals.bulkNoun',
              '{count, plural, one {change} other {changes}} selected',
              {
                count,
              }
            ),
          onSelectionChange: (sel) => setChosen(sel && sel.kind === 'ids' ? sel.rows : []),
          actions: (
            <>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy || approvable.length === 0}
                onClick={() => setPendingApprove(approvable)}
              >
                {t('scope.approvals.approve', 'Approve')}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={busy || rejectable.length === 0}
                onClick={() => setPendingReject(rejectable)}
              >
                {t('scope.approvals.reject', 'Reject')}
              </Button>
            </>
          ),
        }
      : undefined
  const rejectMany = (pendingReject?.length ?? 0) > 1

  return (
    <div className="space-y-3">
      <ScopeAttestations />
      {settings?.approval_policy?.entries_need_approval === false && (
        <p
          className="rounded-md border bg-muted/40 px-3 py-2 text-sm text-muted-foreground"
          data-testid="approvals-left-over"
        >
          {t(
            'scope.approvals.leftOver',
            'Scope changes need no approval while scan approval is not Strict. These were submitted earlier: they take effect automatically within the hour, or put one in effect now from the In scope or Out of scope list. Reject one you do not want.'
          )}
        </p>
      )}
      <DataTable
        columns={columns}
        data={changes}
        getRowId={changeKey}
        caption={t('scope.approvals.listLabel', 'Changes waiting for approval')}
        isLoading={isLoading && changes.length === 0}
        error={error}
        onRetry={retry}
        errorTitle={t('scope.approvals.errorTitle', 'the changes waiting for approval')}
        columnSizing="content"
        sizingKey={changes.length}
        showSearch={false}
        showColumnToggle={false}
        showSelectionCount={false}
        showPagination={changes.length > 25}
        bulk={bulk}
        resetSelectionKey={decided}
        mobileRow={(c, selection) => (
          <QueueCard
            data-testid="approval-phone-card"
            title={<ChangeTitle c={c} />}
            selection={selection}
            selectLabel={t('scope.approvals.selectOne', 'Select {pattern}', {
              pattern: c.item.pattern ?? '',
            })}
            reason={<ChangeDetail c={c} />}
            meta={[
              <span key="asked" className="inline-flex items-center gap-1">
                {t('scope.approvals.askedBy', 'Asked by')}{' '}
                <ActorChip actor={c.item.created_by} compact />
              </span>,
              <ApprovalsCell key="approvals" c={c} />,
            ]}
            actions={decisions(c, 'compact')}
          />
        )}
      />
      {selfApprove && (
        <ScopeSelfApproveDialog entry={selfApprove} onOpenChange={() => setSelfApprove(null)} />
      )}
      <ConfirmDialog
        open={pendingApprove !== null}
        onOpenChange={(o) => !o && setPendingApprove(null)}
        title={
          pendingApprove?.length === 1
            ? t('confirm.scopeChange.approveTitle', 'Approve the change to {pattern}?', {
                pattern: pendingApprove[0].item.pattern ?? '',
              })
            : t('confirm.scopeChange.approveManyTitle', 'Approve {count} scope changes?', {
                count: pendingApprove?.length ?? 0,
              })
        }
        desc={[
          t(
            'confirm.scopeChange.approveDesc',
            'The requested change is applied to your scope, so scans may start reaching new targets or stop reaching excluded ones. The change stays in the audit log, and you can remove the entry afterwards.'
          ),
          pendingApprove && pendingApprove.length > 1
            ? skippedNote(chosen.length - pendingApprove.length)
            : undefined,
        ]
          .filter(Boolean)
          .join(' ')}
        confirmText={
          pendingApprove?.length === 1
            ? t('confirm.scopeChange.approveButton', 'Approve change')
            : t('confirm.scopeChange.approveManyButton', 'Approve {count} changes', {
                count: pendingApprove?.length ?? 0,
              })
        }
        isLoading={busy}
        handleConfirm={() => (pendingApprove ? decide(pendingApprove, true) : undefined)}
      >
        {pendingApprove && pendingApprove.length > 1 && (
          <ConfirmSample
            names={pendingApprove.map((c) => c.item.pattern ?? '')}
            total={pendingApprove.length}
          />
        )}
      </ConfirmDialog>
      {critical.dialog}
      <ConfirmDialog
        open={pendingReject !== null}
        onOpenChange={(o) => !o && setPendingReject(null)}
        destructive
        title={
          rejectMany
            ? t('confirm.scopeChange.rejectManyTitle', 'Reject {count} scope changes?', {
                count: pendingReject?.length ?? 0,
              })
            : t('confirm.scopeChange.rejectTitle', 'Reject the change to {pattern}?', {
                pattern: pendingReject?.[0]?.item.pattern ?? '',
              })
        }
        desc={[
          t(
            'confirm.scopeChange.rejectDesc',
            'The requested change is not applied and leaves the approval queue. To make it later, it has to be requested again.'
          ),
          rejectMany ? skippedNote(chosen.length - (pendingReject?.length ?? 0)) : undefined,
        ]
          .filter(Boolean)
          .join(' ')}
        confirmText={
          rejectMany
            ? t(
                'confirm.scopeChange.rejectManyButton',
                'Reject {count, plural, one {# change} other {# changes}}',
                {
                  count: pendingReject?.length ?? 0,
                }
              )
            : t('confirm.reject', 'Reject')
        }
        isLoading={busy}
        handleConfirm={() => (pendingReject ? decide(pendingReject, false) : undefined)}
      >
        {rejectMany && pendingReject && (
          <ConfirmSample
            names={pendingReject.map((c) => c.item.pattern ?? '')}
            total={pendingReject.length}
          />
        )}
      </ConfirmDialog>
    </div>
  )
}

/** What the change does and to which pattern. */
function ChangeTitle({ c }: { c: PendingChange }) {
  const { t } = useTranslation()
  const isEntry = c.kind === 'entry'
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-2">
      <TonePill
        tone={isEntry ? 'info' : 'muted'}
        label={
          isEntry
            ? t('scope.approvals.adds', 'Adds to scope')
            : t('scope.approvals.putsOut', 'Puts out of scope')
        }
      />
      <code className="break-all text-sm font-medium">{c.item.pattern}</code>
    </div>
  )
}

/** What it covers, for how long, and why it was asked. */
function ChangeDetail({ c }: { c: PendingChange }) {
  const { t } = useTranslation()
  const line =
    c.kind === 'entry'
      ? t('scope.approvals.entryLine', 'Covers {what}, {kind}, {tier}, {until}', {
          what: coversText(c.item, t),
          kind: scopeTargetTypeLabel(c.item.target_type ?? '', t),
          tier: t(
            `scope.tier.label.${c.item.max_tier ?? 't1'}`,
            TIER_LABEL[c.item.max_tier ?? 't1'] ?? ''
          ),
          until: c.item.expires_at
            ? expiryText(c.item.expires_at, undefined, t)
            : t('scope.approvals.permanent', 'permanent'),
        })
      : c.item.expires_at
        ? t('scope.approvals.exclusionLineUntil', 'Scans would never touch {what}, {until}', {
            what: coversText({ pattern: c.item.pattern, target_type: c.item.exclusion_type }, t),
            until: expiryText(c.item.expires_at, undefined, t),
          })
        : t('scope.approvals.exclusionLine', 'Scans would never touch {what}', {
            what: coversText({ pattern: c.item.pattern, target_type: c.item.exclusion_type }, t),
          })
  return (
    <div className="min-w-0 space-y-0.5">
      <p className="text-meta break-words">{line}</p>
      {c.kind === 'entry' && c.item.sensor === 'on_approval' && (
        <p className="text-meta break-words" data-testid="scope-sensor-waiting">
          {scopeSensorWaitingText(c.item, t)}
        </p>
      )}
      {c.item.reason && <p className="break-words text-sm">&ldquo;{c.item.reason}&rdquo;</p>}
    </div>
  )
}

function ChangeCell({ c }: { c: PendingChange }) {
  return (
    <div className="min-w-0 space-y-1">
      <ChangeTitle c={c} />
      <ChangeDetail c={c} />
    </div>
  )
}

/** "1 of 2 approvals", who approved, and who can still approve. */
function ApprovalsCell({ c }: { c: PendingChange }) {
  const { t } = useTranslation()
  if (c.kind !== 'entry') return <EmptyCell />
  const approvals = c.item.approvals ?? []
  const who = approversText(c.item, t)
  return (
    <div className="min-w-0 space-y-0.5">
      <span className="text-sm">
        {t('scope.approvals.progress', '{count} of {required} approvals', {
          count: approvals.length,
          required: c.item.approvals_required ?? 1,
        })}
      </span>
      {approvals.map((a) => (
        <div key={a.user_id} className="text-meta inline-flex items-center gap-1">
          {t('scope.approvals.approvedBy', 'approved by')}{' '}
          <ActorChip actor={a.user_id} at={a.approved_at} compact />
        </div>
      ))}
      {who && (
        <p className="text-meta break-words" data-testid="approvers-line">
          {who}
        </p>
      )}
    </div>
  )
}
