'use client'

/**
 * Status, severity and assignee of one finding: optimistic local state, the
 * API writes, Undo toasts, and the approval rule — a status that needs
 * approval (false positive, accepted risk) opens the ApprovalDialog instead
 * of writing. The detail page and the findings drawer both use it, so the
 * rules cannot differ between them.
 *
 * Render `dialogs` once next to the controls.
 */

import { useEffect, useRef, useState, type ReactNode } from 'react'
import { toast } from 'sonner'

import { undoToast } from '@/lib/undo-toast'
import { getErrorMessage } from '@/lib/api/error-handler'
import type { Severity } from '@/features/shared/types'
import { mutate as mutateSWR } from '@/lib/swr-mutate'
import type { ApiFinding } from '../api/finding-api.types'
import {
  findingDetailKey,
  invalidateFindingsCache,
  useAssignFindingApi,
  useUnassignFindingApi,
  useUpdateFindingSeverityApi,
  useUpdateFindingStatusApi,
} from '../api/use-findings-api'
import { ApprovalDialog } from '../components/approval-dialog'
import { SeverityChangeDialog } from '../components/severity-change-dialog'
import { fetchTransitions } from '../api/triage-api'
import type { TransitionDecision } from '../api/use-finding-transitions'
import { subStatusName, useSubStatusCatalog } from '../api/use-finding-lifecycles'
import {
  LifecycleMoveDialog,
  type LifecycleMoveInput,
} from '../components/lifecycle/lifecycle-move-dialog'
import {
  StatusNoteDialog,
  needsStatusNote,
  type NotedStatus,
} from '../components/status-note-dialog'
import {
  FINDING_STATUS_CONFIG,
  SEVERITY_CONFIG,
  requiresApproval,
  type FindingStatus,
  type FindingUser,
} from '../types'
import { useTranslation } from '@/context/i18n-provider'
import { FINDINGS_CLOSED_STATUSES } from '@/features/findings/lib/list-defaults'
import { hasWayBack } from '@/features/findings/lib/way-back'
import {
  isFindingChanged,
  writeOverUnrelatedChange,
} from '@/features/findings/lib/finding-conflict'

export interface FindingTriageTarget {
  id: string
  status: FindingStatus
  severity: Severity
  assignee?: FindingUser
  /** Longest risk acceptance the API allows for this finding, in days. */
  maxAcceptanceDays?: number
  /** The organization's sub-status inside the status. */
  subStatusId?: string
  /** Version of the finding shown; writes are refused when it moved on. */
  rowVersion?: number
  /** The severity the tools reported (the restore target of an override). */
  sourceSeverity?: string
}

export interface UseFindingTriageOptions {
  onStatusChange?: (status: FindingStatus) => void
  onSeverityChange?: (severity: Severity) => void
  onAssigneeChange?: (assignee: FindingUser | null) => void
}

/** Whether the server offers the way back to `to` now. Unknown counts as no. */
async function canGoBack(findingId: string, to: FindingStatus): Promise<boolean> {
  try {
    return hasWayBack((await fetchTransitions(findingId)).transitions, to)
  } catch {
    return false
  }
}

export function useFindingTriage(finding: FindingTriageTarget, opts: UseFindingTriageOptions = {}) {
  const { t, locale } = useTranslation()
  const [status, setStatus] = useState<FindingStatus>(finding.status)
  const [subStatusId, setSubStatusId] = useState<string | undefined>(finding.subStatusId)
  // A move the organization's lifecycle asks details for waits here.
  const [moveTarget, setMoveTarget] = useState<TransitionDecision | null>(null)
  const catalog = useSubStatusCatalog(!!moveTarget?.to_sub_status_id)
  const [severity, setSeverity] = useState<Severity>(finding.severity)
  const [assignee, setAssignee] = useState<FindingUser | undefined>(finding.assignee)
  const [approvalTarget, setApprovalTarget] = useState<FindingStatus | null>(null)
  // A fix claim or a resolve waits here for its note (the API requires one).
  const [noteTarget, setNoteTarget] = useState<NotedStatus | null>(null)
  // A severity change waits here for its reason (the API requires one).
  const [severityTarget, setSeverityTarget] = useState<{ to: string; restore: boolean } | null>(
    null
  )

  // Follow the server after a revalidation or when another finding is shown.
  //
  // The parent rebuilds `finding` (and a fresh `assignee` object) on every
  // render. The effects therefore compare by VALUE and return `prev` when
  // nothing changed, so React bails out instead of scheduling another render.
  // Calling setState unconditionally with the new object reference — as this
  // used to — set a new value every render and looped ("Maximum update depth
  // exceeded"). Assignee is compared by id (the only stable identity on the
  // rebuilt object); the effect still re-runs cheaply each render, but no longer
  // re-renders.
  useEffect(() => {
    setStatus((prev) => (prev === finding.status ? prev : finding.status))
  }, [finding.id, finding.status])
  useEffect(() => {
    setSubStatusId((prev) => (prev === finding.subStatusId ? prev : finding.subStatusId))
  }, [finding.id, finding.subStatusId])
  useEffect(() => {
    setSeverity((prev) => (prev === finding.severity ? prev : finding.severity))
  }, [finding.id, finding.severity])
  useEffect(() => {
    setAssignee((prev) => {
      if ((prev?.id ?? null) !== (finding.assignee?.id ?? null)) return finding.assignee
      // Same person: take the name once the enriched record arrives (the list
      // row seeds an assignee without one), never replace a name with none.
      if (prev && finding.assignee?.name && prev.name !== finding.assignee.name) {
        return finding.assignee
      }
      return prev
    })
  }, [finding.id, finding.assignee])

  // The version the person decided on: sent as If-Match so a write never
  // overwrites a change someone else made since the finding was loaded. It
  // follows the loaded finding and each write's response.
  const rowVersion = useRef<number | undefined>(finding.rowVersion)
  useEffect(() => {
    rowVersion.current = finding.rowVersion
  }, [finding.id, finding.rowVersion])
  const wrote = (updated?: { row_version?: number } | null) => {
    if (updated && typeof updated.row_version === 'number') rowVersion.current = updated.row_version
  }
  const adoptVersion = (v: number) => {
    rowVersion.current = v
  }
  // Someone else changed the finding: reload it and say so (nothing written).
  const changedMeanwhile = async (error: unknown): Promise<boolean> => {
    if (!isFindingChanged(error)) return false
    toast.info(
      t(
        'findings.conflict.changed',
        'Someone else changed this finding. It has been reloaded; check it and try again.'
      )
    )
    await invalidateFindingsCache()
    return true
  }

  const { trigger: updateStatus, isMutating: statusBusy } = useUpdateFindingStatusApi(finding.id)
  const { trigger: updateSeverity, isMutating: severityBusy } = useUpdateFindingSeverityApi(
    finding.id
  )
  const { trigger: assignUser, isMutating: assigning } = useAssignFindingApi(finding.id)
  const { trigger: unassignUser, isMutating: unassigning } = useUnassignFindingApi(finding.id)

  // Undo runs from a toast, long after the render that defined it: it must
  // call the latest changeStatus, whose state is the status after the move
  // (the render's own copy still sees the old one and would treat the undo as
  // "already there").
  const changeStatusRef = useRef<(next: FindingStatus, isUndo?: boolean) => Promise<void>>(
    async () => {}
  )

  const changeStatus = async (
    next: FindingStatus,
    isUndo = false,
    note?: string,
    move?: TransitionDecision,
    input?: LifecycleMoveInput
  ) => {
    const toSub = move?.to_sub_status_id
    // A label change inside the status is a move too (sub-status only).
    if (next === status && (toSub ?? '') === (subStatusId ?? '')) return
    if (requiresApproval(next)) {
      setApprovalTarget(next)
      return
    }
    // The organization's lifecycle asks for a longer note or fields: one
    // dialog collects them (and the platform's note, when it needs one).
    if (
      !isUndo &&
      !input &&
      move &&
      ((move.note_min_len ?? 0) > 0 || (move.fields?.length ?? 0) > 0)
    ) {
      setMoveTarget(move)
      return
    }
    // An undo asks for the note too: the API refuses these statuses without one.
    if (!input && note === undefined && needsStatusNote(next)) {
      setNoteTarget(next)
      return
    }
    const previous = status
    const previousSub = subStatusId
    setStatus(next)
    setSubStatusId(toSub)
    try {
      // A change elsewhere on the finding (a comment, a watcher) is not a
      // conflict with a status move: only another status is.
      const updated = await writeOverUnrelatedChange(
        () =>
          updateStatus({
            rowVersion: rowVersion.current,
            status: next,
            resolution: input?.note ?? note,
            ...(toSub ? { sub_status_id: toSub } : {}),
            ...(input?.fields ? { fields: input.fields } : {}),
          }),
        (cur) => next !== previous && cur.status === previous,
        adoptVersion
      )
      setSubStatusId(updated?.sub_status_id)
      wrote(updated)
      opts.onStatusChange?.(next)
      await invalidateFindingsCache()
      // No Undo on a closing move (resolve): reverting it is a reopen, which
      // a person makes deliberately from the status control. No Undo either
      // where the lifecycle has no way back (confirmed to new): a button that
      // always fails is worse than none.
      const closing = (FINDINGS_CLOSED_STATUSES as readonly string[]).includes(next)
      const statusMessage = t('findings.triage.statusUpdated', 'Status updated to {status}', {
        status: t(FINDING_STATUS_CONFIG[next].labelKey, FINDING_STATUS_CONFIG[next].label),
      })
      const undoable = !isUndo && !closing && (await canGoBack(finding.id, previous))
      if (!undoable) toast.success(statusMessage, { duration: 3000 })
      else
        undoToast({
          message: statusMessage,
          t,
          // changeStatus reports its own result and never rejects.
          undoneMessage: false,
          undo: () => changeStatusRef.current(previous, true),
        })
    } catch (error) {
      setStatus(previous)
      setSubStatusId(previousSub)
      if (await changedMeanwhile(error)) return
      toast.error(
        getErrorMessage(error, t('findings.triage.statusFailed', 'Failed to update status'))
      )
    }
  }

  useEffect(() => {
    changeStatusRef.current = changeStatus
  })

  // A severity change asks for its reason first; the answer carries the
  // recomputed priority, SLA deadline and reason, written into the finding's
  // cache at once (then everything about findings revalidates). A downgrade
  // the organization's policy does not let this person decide alone comes
  // back as a pending request: the severity stays.
  const submitSeverity = async (target: { to: string; restore: boolean }, reason: string) => {
    try {
      const shown = severity
      const updated = await writeOverUnrelatedChange(
        () =>
          updateSeverity(
            target.restore
              ? { restore: true, reason, rowVersion: rowVersion.current }
              : { severity: target.to as Severity, reason, rowVersion: rowVersion.current }
          ),
        (cur) => cur.severity === shown,
        adoptVersion
      )
      wrote(updated)
      setSeverityTarget(null)
      if (updated) {
        await mutateSWR(
          findingDetailKey(finding.id),
          (cur?: ApiFinding) =>
            cur
              ? {
                  ...cur,
                  severity: updated.severity,
                  source_severity: updated.source_severity,
                  severity_override: updated.severity_override,
                  pending_severity_request: updated.pending_severity_request,
                  priority_class: updated.priority_class,
                  priority_class_reason: updated.priority_class_reason,
                  sla_deadline: updated.sla_deadline,
                  sla_status: updated.sla_status,
                }
              : cur,
          { revalidate: false }
        )
      }
      await invalidateFindingsCache()
      if (updated?.pending_severity_request) {
        toast.info(
          t(
            'findings.triage.severityPending',
            'The change to {severity} waits for approval; the severity stays until then',
            { severity: t(`severity.${target.to}`, target.to) }
          )
        )
        return
      }
      const next = (updated?.severity ?? target.to) as Severity
      setSeverity(next)
      opts.onSeverityChange?.(next)
      toast.success(
        t('findings.triage.severityUpdated', 'Severity updated to {severity}', {
          severity: t(`severity.${next}`, SEVERITY_CONFIG[next]?.label ?? next),
        })
      )
    } catch (error) {
      if (await changedMeanwhile(error)) return
      toast.error(
        getErrorMessage(error, t('findings.triage.severityFailed', 'Failed to update severity'))
      )
    }
  }

  const changeSeverity = (next: Severity) => {
    if (next === severity) return
    setSeverityTarget({ to: next, restore: false })
  }

  const restoreSeverity = () => {
    if (!finding.sourceSeverity) return
    setSeverityTarget({ to: finding.sourceSeverity, restore: true })
  }

  const changeAssignee = async (next: FindingUser | null, isUndo = false) => {
    if ((next?.id ?? null) === (assignee?.id ?? null)) return
    const previous = assignee ?? null
    setAssignee(next ?? undefined)
    try {
      const unchanged = (cur: { assigneeId?: string | null }) =>
        (cur.assigneeId ?? null) === (previous?.id ?? null)
      if (next)
        wrote(
          await writeOverUnrelatedChange(
            () => assignUser({ user_id: next.id, rowVersion: rowVersion.current }),
            unchanged,
            adoptVersion
          )
        )
      else
        wrote(
          await writeOverUnrelatedChange(
            () => unassignUser({ rowVersion: rowVersion.current }),
            unchanged,
            adoptVersion
          )
        )
      opts.onAssigneeChange?.(next)
      await invalidateFindingsCache()
      const assigneeMessage = next
        ? t('findings.triage.assignedTo', 'Assigned to {name}', { name: next.name })
        : t('findings.triage.unassigned', 'Unassigned')
      if (isUndo) toast.success(assigneeMessage, { duration: 3000 })
      else
        undoToast({
          message: assigneeMessage,
          t,
          undoneMessage: false,
          undo: () => changeAssignee(previous, true),
        })
    } catch (error) {
      setAssignee(previous ?? undefined)
      if (await changedMeanwhile(error)) return
      toast.error(
        getErrorMessage(
          error,
          next
            ? t('findings.triage.assignFailed', 'Failed to assign')
            : t('findings.triage.unassignFailed', 'Failed to unassign')
        )
      )
    }
  }

  // The dialog is mounted only while a status waits for approval, so it is
  // always open when rendered; closing it clears the pending status.
  const noteDialog: ReactNode = noteTarget ? (
    <StatusNoteDialog
      status={noteTarget}
      open
      onOpenChange={(open) => {
        if (!open) setNoteTarget(null)
      }}
      onConfirm={(note) => {
        const target = noteTarget
        setNoteTarget(null)
        void changeStatus(target, false, note)
      }}
    />
  ) : null

  const moveSub = moveTarget?.to_sub_status_id
    ? catalog.get(moveTarget.to_sub_status_id)
    : undefined
  const moveDialog: ReactNode = moveTarget ? (
    <LifecycleMoveDialog
      open
      move={moveTarget}
      targetLabel={
        moveTarget.name ||
        (moveSub
          ? subStatusName(moveSub, locale)
          : t(
              FINDING_STATUS_CONFIG[moveTarget.to].labelKey,
              FINDING_STATUS_CONFIG[moveTarget.to].label
            ))
      }
      noteRequired={needsStatusNote(moveTarget.to)}
      onOpenChange={(open) => {
        if (!open) setMoveTarget(null)
      }}
      onConfirm={(input) => {
        const target = moveTarget
        setMoveTarget(null)
        void changeStatus(target.to, false, undefined, target, input)
      }}
    />
  ) : null

  const approvalDialog: ReactNode = approvalTarget ? (
    <ApprovalDialog
      findingId={finding.id}
      targetStatus={approvalTarget}
      maxAcceptanceDays={finding.maxAcceptanceDays}
      open
      onOpenChange={(open) => {
        if (!open) setApprovalTarget(null)
      }}
      onSuccess={() => void invalidateFindingsCache()}
    />
  ) : null

  const severityDialog: ReactNode = severityTarget ? (
    <SeverityChangeDialog
      open
      from={severity}
      to={severityTarget.to}
      restore={severityTarget.restore}
      busy={severityBusy}
      onOpenChange={(open) => {
        if (!open) setSeverityTarget(null)
      }}
      onConfirm={(reason) => void submitSeverity(severityTarget, reason)}
    />
  ) : null

  const dialogs: ReactNode = (
    <>
      {approvalDialog}
      {severityDialog}
      {noteDialog}
      {moveDialog}
    </>
  )

  return {
    status,
    subStatusId,
    severity,
    assignee,
    changeStatus: (s: FindingStatus, move?: TransitionDecision) =>
      void changeStatus(s, false, undefined, move),
    changeSeverity: (s: Severity) => changeSeverity(s),
    restoreSeverity,
    changeAssignee: (u: FindingUser | null) => void changeAssignee(u),
    statusBusy,
    severityBusy,
    assigneeBusy: assigning || unassigning,
    dialogs,
  }
}

export type FindingTriage = ReturnType<typeof useFindingTriage>
