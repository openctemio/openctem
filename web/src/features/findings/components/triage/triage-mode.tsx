'use client'

/**
 * Triage mode (`/findings/triage?<list query>`): the findings of one list
 * query, one at a time, decided from the keyboard. The default queue is
 * Needs triage (status new) in priority order.
 *
 * - The queue is read in windows through the findings list API, so the
 *   server applies the caller's tenant and data scope on every read.
 * - Each decision calls the per-finding endpoint the finding page calls,
 *   with the shown version as If-Match: a finding someone else changed is
 *   reloaded (412), never overwritten. False positive and risk acceptance
 *   stay approval requests decided by the organization's policy.
 * - Moving on costs one read (the finding), plus a window every 25.
 *
 * Design: research/234 §5.2 (D2).
 */

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useRouter } from 'next/navigation'
import { useUrlParams, useUrlSettled } from '@/hooks/use-url-param'
import { useIsMobile } from '@/hooks/use-mobile'
import { toast } from 'sonner'
import { Main } from '@/components/layout'
import { useBreadcrumbTitle } from '@/components/layout/breadcrumb-title'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PageHeader } from '@/features/shared/components/page-header'
import { PageStack } from '@/features/shared/components/page-stack'
import { useQueueAnnouncer } from '@/features/shared/components/queue'
import { ErrorState } from '@/features/shared/components/error-state'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { useCanMutate } from '@/lib/permissions'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import {
  cancelApproval,
  fetchFinding,
  fetchTransitions,
  requestRetest,
  writeFindingAssignee,
  writeFindingStatus,
} from '../../api/triage-api'
import { isRetestable, useFindingRetests } from '../../api/use-finding-retests'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { toDisplayText } from '@/lib/untrusted-text'
import { AddFindingsToTaskDialog } from '@/features/remediation-hub/components/add-findings-to-task-dialog'
import { mutate as mutateCache } from '@/lib/swr-mutate'
import { findingDetailKey, useFindingApi } from '../../api/use-findings-api'
import type { ApiFinding } from '../../api/finding-api.types'
import { refreshFindingQuickViews } from '../../api/use-quick-views'
import type { TransitionDecision } from '../../api/use-finding-transitions'
import { useTriageSession } from '../../hooks/use-triage-session'
import { isFindingChanged } from '../../lib/finding-conflict'
import { isTriageLocked } from '../../lib/finding-detail'
import { methodReason } from '../detail/verification-plan-text'
import { firstReason } from '../../lib/transition-reasons'
import { hasWayBack } from '../../lib/way-back'
import { triageActionFor, type TriageAction } from '../../lib/triage-keys'
import {
  QUICK_VIEW_KEYS,
  QUICK_VIEW_LABELS,
  quickViewLabelKey,
  type QuickViewKey,
} from '../../lib/quick-views'
import {
  TRIAGE_DEFAULT_QUERY,
  TRIAGE_LIST_PATH,
  changedElsewhere,
  clearSession,
  progress as progressOf,
  safeReturnPath,
  triageQuery,
  undoCount,
  type TriageUndo,
} from '../../lib/triage-session'
import { FINDING_STATUS_CONFIG, requiresApproval, type FindingStatus } from '../../types'
import { ApprovalDialog } from '../approval-dialog'
import { AssigneeSelect, type AssigneeUser } from '../assignee-select'
import { LifecycleMoveDialog, type LifecycleMoveInput } from '../lifecycle/lifecycle-move-dialog'
import { TriageDecisionPanel, TriagePhoneBar } from './triage-decision-panel'
import { TriageFindingSkeleton, TriageFindingView } from './triage-finding-view'
import { RetestConfirmDialog } from '../detail/retest-confirm-dialog'
import { TriageKeysDialog } from './triage-keys-dialog'
import { OUTCOME_LABELS, TriageQueuePanel } from './triage-queue-panel'
import { TriageHeaderActions, TriageStatusLine } from './triage-top-bar'
import { TriageAiCard } from './triage-ai-card'
import { TriageReceiptDialog } from './triage-receipt-dialog'

type RequestTarget = 'false_positive' | 'accepted'

/** Findings passed over one after another replace one note, not a stack of them. */
const PASSED_OVER_TOAST = 'triage-passed-over'

export function TriageMode() {
  const { t } = useTranslation()
  const router = useRouter()
  // The header breadcrumb names this page in the reader's language.
  useBreadcrumbTitle(t('findings.triageMode.title', 'Triage'))
  // Read only once the address bar holds this page's URL (see useUrlSettled).
  const params = useUrlParams()
  const settled = useUrlSettled()
  const search = params.toString()
  const query = useMemo(() => (settled ? triageQuery(search) : null), [settled, search])
  const {
    session,
    loadError,
    loadingWindow,
    direction,
    next,
    prev,
    go,
    decide,
    lastUndo,
    reverted,
    dropUndo,
    keepFinal,
    retry,
  } = useTriageSession(query)

  const current =
    session && session.index < session.items.length ? session.items[session.index] : null
  const {
    data: loaded,
    error: findingError,
    mutate: reloadFinding,
  } = useFindingApi(current?.id ?? null, {
    // A finding that left the caller's scope answers 404: it is passed over
    // with a note below, not announced by the generic error toast.
    onError: () => {},
  })
  const shown = loaded && current && loaded.id === current.id ? loaded : null

  const [showEvidence, setShowEvidence] = useState(false)
  const [keysOpen, setKeysOpen] = useState(false)
  const [queueOpen, setQueueOpen] = useState(false)
  const [requestTarget, setRequestTarget] = useState<RequestTarget | null>(null)
  // A status move the lifecycle gives a note or fields: the confirm of the
  // shown finding, or the inverse move of an Undo.
  const [moveTarget, setMoveTarget] = useState<{
    move: TransitionDecision
    undo?: { entry: TriageUndo; rowVersion?: number }
  } | null>(null)
  const [requestNote, setRequestNote] = useState<string | undefined>(undefined)
  const [taskOpen, setTaskOpen] = useState(false)
  const [receiptOpen, setReceiptOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  // Every outcome is said in one polite status region: each toast of this
  // mode, each decision ("Confirmed: <title>") and each undo.
  const { announce, region } = useQueueAnnouncer()
  const say = useCallback(
    (kind: 'info' | 'error', text: string, toastId?: string) => {
      if (kind === 'info') toast.info(text, toastId ? { id: toastId } : undefined)
      else toast.error(text)
      announce(text)
    },
    [announce]
  )
  const titleOf = useCallback(
    (id: string) => session?.items.find((item) => item.id === id)?.title ?? '',
    [session]
  )
  const record = useCallback(
    (...args: Parameters<typeof decide>) => {
      decide(...args)
      const [id, outcome] = args
      const label = OUTCOME_LABELS[outcome]
      announce(
        t('findings.triageMode.announce.decided', '{outcome}: {title}', {
          outcome: t(label.key, label.fallback),
          title: titleOf(id),
        })
      )
    },
    [decide, announce, titleOf, t]
  )
  const undone = useCallback(
    (entry: TriageUndo) => {
      reverted(entry)
      announce(
        t('findings.triageMode.announce.undone', 'Undone: {title}', { title: titleOf(entry.id) })
      )
    },
    [reverted, announce, titleOf, t]
  )
  const assignRef = useRef<HTMLDivElement>(null)
  const centreRef = useRef<HTMLDivElement>(null)
  const currentId = current?.id
  useEffect(() => {
    setShowEvidence(false)
    // After a decision, focus leaves the control that made it (the assignee
    // picker keeps focus on its trigger) for the next finding, so the keys
    // keep working and a screen reader reads the new finding.
    const active = typeof document === 'undefined' ? null : document.activeElement
    if (active && active.closest('[data-testid="triage-decision"]')) {
      centreRef.current?.focus({ preventScroll: true })
    }
  }, [currentId])

  const canConfirm = useCanMutate('PATCH /api/v1/findings/{id}/status')
  const canRequest = useCanMutate('POST /api/v1/findings/{id}/approvals')
  const canAssign = useCanMutate('POST /api/v1/findings/{id}/assign')
  const canTaskPermission = useCanMutate('POST /api/v1/remediation/tasks')
  const remediationEnabled = useModuleEnabled('remediation')
  const canTask = canTaskPermission && remediationEnabled
  const canVerify = useCanMutate('POST /api/v1/findings/{id}/retests')
  const locked = shown ? isTriageLocked(shown.source) : false
  // The server says whether a retest would run now. Asked only for a finding
  // this person could retest.
  const mayRetest =
    !!shown &&
    !locked &&
    canVerify &&
    isRetestable({ toolName: shown.tool_name, ruleId: shown.rule_id, status: shown.status })
  const { data: retests } = useFindingRetests(mayRetest ? shown.id : null)
  const canRetest = mayRetest && retests?.can_retest === true
  const retestOffReason =
    mayRetest && retests && !canRetest
      ? methodReason(t, toDisplayText(retests.reason, 160))
      : undefined
  // The finding the question is about.
  const [retestId, setRetestId] = useState<string | null>(null)

  const outcome = current && session ? session.outcomes[current.id] : undefined
  const isChanged = !!(current && shown && changedElsewhere(current, shown, outcome))
  const gone =
    !!current &&
    findingError instanceof ApiClientError &&
    (findingError.statusCode === 404 || findingError.statusCode === 403)

  // A finding someone else changed since the queue loaded, or that left the
  // caller's scope, is passed over on the way forward with a note. On the way
  // back it stays on screen with the note.
  useEffect(() => {
    // While one of our own writes is in flight the new version is ours.
    if (!current || busy || outcome === 'changed' || direction.current !== 'forward') return
    if (isChanged && shown) {
      const cfg = FINDING_STATUS_CONFIG[shown.status]
      say(
        'info',
        t(
          'findings.triageMode.changedSkipped',
          'Changed by someone else (now {status}). Skipped.',
          {
            status: cfg ? t(cfg.labelKey, cfg.label) : shown.status,
          }
        ),
        PASSED_OVER_TOAST
      )
      decide(current.id, 'changed')
    } else if (gone) {
      say(
        'info',
        t('findings.triageMode.goneSkipped', 'No longer available to you. Skipped.'),
        PASSED_OVER_TOAST
      )
      decide(current.id, 'changed')
    }
  }, [current, busy, outcome, isChanged, gone, shown, decide, direction, say, t])

  // A write's answer is the finding as it is now: keep it as the cached
  // detail, so coming back to it (k, Undo) shows and writes on that version.
  const cacheFinding = useCallback((f: ApiFinding | undefined) => {
    if (f?.id) void mutateCache(findingDetailKey(f.id), f, { revalidate: false })
  }, [])

  const reportWriteError = useCallback(
    (error: unknown, fallback: string) => {
      if (isFindingChanged(error)) {
        say(
          'info',
          t(
            'findings.conflict.changed',
            'Someone else changed this finding. It has been reloaded; check it and try again.'
          )
        )
        void reloadFinding()
        return
      }
      say('error', getErrorMessage(error, fallback))
    },
    [reloadFinding, say, t]
  )

  // A status decision the lifecycle cannot walk back is marked as soon as that
  // is known: the toolbar never counts it ("1 to undo") and then refuses, and
  // Undo says that this finding was not undone. Read the same way Undo reads
  // it; an unknown answer keeps the entry (Undo then says if it cannot).
  const markIfFinal = useCallback(
    async (entry: TriageUndo) => {
      const back = entry.previousStatus
      if (!back) return
      try {
        const moves = (await fetchTransitions(entry.id)).transitions
        if (!hasWayBack(moves, back)) keepFinal(entry)
      } catch {
        // Unknown: keep it.
      }
    },
    [keepFinal]
  )

  const writeConfirm = useCallback(
    async (move: TransitionDecision, input?: LifecycleMoveInput) => {
      if (!shown) return
      setBusy(true)
      try {
        const updated = await writeFindingStatus(
          shown.id,
          {
            status: 'confirmed',
            ...(input?.note ? { resolution: input.note } : {}),
            ...(move.to_sub_status_id ? { sub_status_id: move.to_sub_status_id } : {}),
            ...(input?.fields ? { fields: input.fields } : {}),
          },
          shown.row_version
        )
        const entry: TriageUndo = {
          id: shown.id,
          outcome: 'confirmed',
          previousStatus: shown.status,
        }
        record(shown.id, 'confirmed', entry)
        cacheFinding(updated)
        void markIfFinal(entry)
      } catch (error) {
        reportWriteError(error, t('findings.triage.statusFailed', 'Failed to update status'))
      } finally {
        setBusy(false)
      }
    },
    [shown, record, cacheFinding, reportWriteError, markIfFinal, t]
  )

  // Every status decision asks the lifecycle first (the finding page's
  // status menu does the same): a blocked move shows its reason and writes
  // nothing. Returns the move, or undefined after saying why not.
  const allowedMove = useCallback(
    async (
      findingId: string,
      to: FindingStatus,
      opts?: { quiet?: boolean }
    ): Promise<TransitionDecision | undefined> => {
      setBusy(true)
      try {
        const moves = (await fetchTransitions(findingId)).transitions.filter((m) => m.to === to)
        const wantRequest = requiresApproval(to)
        const ok = (m: TransitionDecision) =>
          m.allowed && (wantRequest ? true : m.mode !== 'request')
        const move = moves.find((m) => ok(m) && !m.to_sub_status_id) ?? moves.find(ok)
        if (!move && !opts?.quiet) {
          say(
            'error',
            firstReason(t, moves[0]?.blocked) ??
              t(
                'findings.triageMode.moveNotAllowed',
                "Not possible from this finding's current status."
              )
          )
        }
        return move
      } catch (error) {
        say(
          'error',
          getErrorMessage(error, t('findings.triage.statusFailed', 'Failed to update status'))
        )
        return undefined
      } finally {
        setBusy(false)
      }
    },
    [say, t]
  )

  const confirm = useCallback(async () => {
    if (!shown || busy || locked || !canConfirm) return
    const move = await allowedMove(shown.id, 'confirmed')
    if (!move) return
    // The organization's lifecycle asks a note or fields for this move.
    if ((move.note_min_len ?? 0) > 0 || (move.fields?.length ?? 0) > 0) {
      setMoveTarget({ move })
      return
    }
    await writeConfirm(move)
  }, [shown, busy, locked, canConfirm, allowedMove, writeConfirm])

  // False positive and acceptance open the approval request only when the
  // lifecycle allows the move from the current status.
  const request = useCallback(
    async (to: RequestTarget) => {
      if (!shown || busy || locked || !canRequest) return
      if (await allowedMove(shown.id, to)) {
        setRequestNote(undefined)
        setRequestTarget(to)
      }
    },
    [shown, busy, locked, canRequest, allowedMove]
  )

  const assign = useCallback(
    async (user: AssigneeUser | null) => {
      if (!shown) return
      if ((user?.id ?? null) === (shown.assigned_to ?? null)) return
      setBusy(true)
      try {
        const updated = await writeFindingAssignee(shown.id, user?.id ?? null, shown.row_version)
        if (user)
          record(shown.id, 'assigned', {
            id: shown.id,
            outcome: 'assigned',
            previousAssigneeId: shown.assigned_to ?? null,
          })
        cacheFinding(updated)
      } catch (error) {
        reportWriteError(error, t('findings.triage.assignFailed', 'Failed to assign'))
      } finally {
        setBusy(false)
      }
    },
    [shown, record, cacheFinding, reportWriteError, t]
  )

  const askRetest = useCallback(() => {
    if (shown && !busy && canRetest) setRetestId(shown.id)
  }, [shown, busy, canRetest])

  const retest = useCallback(async () => {
    if (!retestId) return
    setRetestId(null)
    setBusy(true)
    try {
      await requestRetest(retestId)
      record(retestId, 'retest_requested', {
        id: retestId,
        outcome: 'retest_requested',
        final: true,
      })
    } catch (error) {
      say(
        'error',
        getErrorMessage(error, t('findings.triageMode.retestFailed', 'Retest failed to start'))
      )
    } finally {
      setBusy(false)
    }
  }, [retestId, record, say, t])

  // Writes an inverse status move of an Undo on the finding's current version.
  const writeUndoMove = useCallback(
    async (
      entry: TriageUndo,
      move: TransitionDecision,
      rowVersion?: number,
      input?: LifecycleMoveInput
    ) => {
      setBusy(true)
      try {
        const updated = await writeFindingStatus(
          entry.id,
          {
            status: move.to,
            ...(input?.note ? { resolution: input.note } : {}),
            ...(move.to_sub_status_id ? { sub_status_id: move.to_sub_status_id } : {}),
            ...(input?.fields ? { fields: input.fields } : {}),
          },
          rowVersion
        )
        cacheFinding(updated)
        undone(entry)
      } catch (error) {
        reportWriteError(error, t('findings.triageMode.undoFailed', 'Could not undo'))
      } finally {
        setBusy(false)
      }
    },
    [undone, cacheFinding, reportWriteError, t]
  )

  /**
   * Walks the newest decision back through its inverse request, which the
   * server checks like any other: a request is cancelled (never deleted), an
   * assignment goes back to the previous person, a status moves back when
   * the lifecycle allows it. A decision with no inverse says so, by the
   * finding's name, and leaves the stack; the older decision before it needs
   * another press, so Undo never changes a finding the person did not expect.
   */
  const undo = useCallback(async () => {
    const entry = lastUndo()
    if (!entry || busy) return
    const sayNotUndone = () => {
      const label = OUTCOME_LABELS[entry.outcome]
      say(
        'info',
        t(
          'findings.triageMode.undoNoInverse',
          'Not undone: "{title}" stays {outcome}. Open the finding to change it.',
          {
            title: toDisplayText(titleOf(entry.id), 120),
            outcome: t(label.key, label.fallback),
          }
        )
      )
      dropUndo(entry)
    }
    if (entry.final) {
      sayNotUndone()
      return
    }
    try {
      switch (entry.outcome) {
        case 'skipped':
        case 'changed':
          undone(entry)
          return
        case 'fp_requested':
        case 'accept_requested':
          if (!entry.approvalId) break
          setBusy(true)
          await cancelApproval(entry.approvalId)
          cacheFinding(await fetchFinding(entry.id))
          undone(entry)
          return
        case 'assigned': {
          setBusy(true)
          const now = await fetchFinding(entry.id)
          cacheFinding(
            await writeFindingAssignee(entry.id, entry.previousAssigneeId ?? null, now.row_version)
          )
          undone(entry)
          return
        }
        case 'confirmed':
        case 'fp_applied':
        case 'accept_applied': {
          if (!entry.previousStatus) break
          setBusy(true)
          const now = await fetchFinding(entry.id)
          setBusy(false)
          // Quiet: when the lifecycle has no way back, the one toast below says
          // so (not a second, red one for the same thing).
          const move = await allowedMove(entry.id, entry.previousStatus, { quiet: true })
          if (!move) {
            sayNotUndone()
            return
          }
          if ((move.note_min_len ?? 0) > 0 || (move.fields?.length ?? 0) > 0) {
            setMoveTarget({ move, undo: { entry, rowVersion: now.row_version } })
            return
          }
          await writeUndoMove(entry, move, now.row_version)
          return
        }
      }
      sayNotUndone()
    } catch (error) {
      reportWriteError(error, t('findings.triageMode.undoFailed', 'Could not undo'))
    } finally {
      setBusy(false)
    }
  }, [
    lastUndo,
    busy,
    undone,
    dropUndo,
    allowedMove,
    writeUndoMove,
    cacheFinding,
    reportWriteError,
    say,
    titleOf,
    t,
  ])

  const leave = useCallback(() => {
    void refreshFindingQuickViews()
    const fromList = session?.fromList === true
    const to = safeReturnPath(session?.returnTo ?? TRIAGE_LIST_PATH)
    clearSession()
    // Back in history restores the list with its filters and scroll.
    if (fromList && typeof window !== 'undefined' && window.history.length > 1) router.back()
    else router.push(to)
  }, [session, router])

  // Exit shows the session's receipt first when something was decided.
  const exit = useCallback(() => {
    const p = session ? progressOf(session) : null
    if (p && p.decided + p.sentForApproval > 0) setReceiptOpen(true)
    else leave()
  }, [session, leave])

  const onAction = useCallback(
    (action: TriageAction) => {
      switch (action) {
        case 'next':
          next()
          return
        case 'prev':
          prev()
          return
        case 'exit':
          exit()
          return
        case 'help':
          setKeysOpen(true)
          return
        case 'queue':
          if (session && session.items.length > 0) setQueueOpen((v) => !v)
          return
        case 'evidence':
          if (shown) setShowEvidence((v) => !v)
          return
        case 'openPage':
          if (current) router.push(`/findings/${encodeURIComponent(current.id)}`)
          return
        case 'skip':
          if (current && !busy)
            record(current.id, 'skipped', { id: current.id, outcome: 'skipped' })
          return
        case 'undo':
          void undo()
          return
        case 'task':
          if (shown && !locked && canTask && !busy) setTaskOpen(true)
          return
        case 'retest':
          askRetest()
          return
        case 'confirm':
          void confirm()
          return
        case 'falsePositive':
          void request('false_positive')
          return
        case 'accept':
          void request('accepted')
          return
        case 'assign':
          if (shown && !locked && canAssign && !busy)
            assignRef.current?.querySelector<HTMLButtonElement>('button')?.click()
          return
      }
    },
    [
      next,
      prev,
      exit,
      shown,
      current,
      busy,
      locked,
      canAssign,
      canTask,
      confirm,
      request,
      askRetest,
      undo,
      record,
      router,
      session,
    ]
  )

  // One listener for the page's life; it calls the latest handler.
  // Updated in the commit (not after paint): a key pressed right after the
  // next finding appears must act on that finding.
  const onActionRef = useRef(onAction)
  useLayoutEffect(() => {
    onActionRef.current = onAction
  })
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const action = triageActionFor(e)
      if (!action) return
      e.preventDefault()
      onActionRef.current(action)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const viewKey = session?.viewKey
  const queueLabel =
    viewKey && (QUICK_VIEW_KEYS as readonly string[]).includes(viewKey)
      ? t(quickViewLabelKey(viewKey), QUICK_VIEW_LABELS[viewKey as QuickViewKey])
      : query === TRIAGE_DEFAULT_QUERY
        ? t('findings.quickView.needs_triage', 'Needs triage')
        : t('findings.triageMode.thisView', 'Selected view')
  const progress = session ? progressOf(session) : null
  const isPhone = useIsMobile()
  const done = !!session && session.exhausted && session.index >= session.items.length

  // The queue could not be read and nothing is on screen: the error and its Retry only.
  const queueFailed = !!loadError && (!session || session.items.length === 0)
  const showQueue = !!session && session.items.length > 0
  const showPanel = !done && !queueFailed
  let centre: React.ReactNode
  if (queueFailed) {
    centre = (
      <ErrorState
        title={t('findings.triageMode.queueTitle', 'the triage queue')}
        error={loadError}
        onRetry={retry}
      />
    )
  } else if (!session || (!current && !done) || (current && !shown && !gone)) {
    centre = <TriageFindingSkeleton />
  } else if (done) {
    centre = (
      <div className="mx-auto max-w-md space-y-3 py-12 text-center" data-testid="triage-done">
        <h2 className="text-section">
          {session.items.length === 0
            ? t('findings.triageMode.emptyTitle', 'Nothing to triage here')
            : t('findings.triageMode.doneTitle', 'Queue done')}
        </h2>
        <p className="text-sm text-muted-foreground">
          {session.items.length === 0
            ? t('findings.triageMode.emptyBody', 'No finding in this view waits for a decision.')
            : t(
                'findings.triageMode.doneBody',
                '{decided} decided, {sent} sent for approval, {skipped} skipped.',
                {
                  decided: progress?.decided ?? 0,
                  sent: progress?.sentForApproval ?? 0,
                  skipped: progress?.skipped ?? 0,
                }
              )}
        </p>
        {/* Undo last stays in the page header. */}
        <Button onClick={leave}>{t('findings.triageMode.backToList', 'Back to the list')}</Button>
      </div>
    )
  } else if (gone) {
    centre = (
      <p className="py-12 text-center text-sm text-muted-foreground" role="note">
        {t('findings.triageMode.gone', 'This finding is no longer available to you.')}
      </p>
    )
  } else if (shown) {
    const note =
      isChanged || outcome === 'changed' ? (
        <p
          className="rounded-md border bg-muted/50 p-2 text-sm"
          role="note"
          data-testid="triage-changed"
        >
          {t(
            'findings.triageMode.changedNote',
            'Someone else changed this finding after the queue loaded. Check it before you decide.'
          )}
        </p>
      ) : undefined
    centre = (
      <TriageFindingView
        finding={shown}
        showEvidence={showEvidence}
        onToggleEvidence={() => onAction('evidence')}
        onOpenPage={() => onAction('openPage')}
        note={note}
        advisory={
          <TriageAiCard
            findingId={shown.id}
            canRequest={canRequest && !locked}
            onApplyFalsePositive={() => {
              void (async () => {
                if (await allowedMove(shown.id, 'false_positive')) {
                  setRequestNote(undefined)
                  setRequestTarget('false_positive')
                }
              })()
            }}
          />
        }
      />
    )
  }

  const decisionState = {
    lockedReason: locked
      ? t(
          'findings.triageMode.locked',
          'Findings people reported are decided in their own workflow. Open the full page.'
        )
      : undefined,
    // Nothing to decide until a finding is on screen (first load, a failed queue).
    canConfirm: canConfirm && !!shown,
    canRequest: canRequest && !!shown,
    canAssign: canAssign && !!shown,
    canTask: canTask && !!shown,
    canRetest,
    retestOffReason,
    busy,
    canPrev: !!session && session.index > 0,
    canNext: !!session && session.index < session.items.length,
  }

  // One finding at a time: the finding, then its decision under it in the
  // same card. The queue opens on demand in a side sheet (Queue, `q`), never
  // as a permanent column. On a phone the other decisions are folded and
  // Previous, Skip and Confirm sit in a bar at the bottom of the screen.
  return (
    <Main>
      <PageStack>
        <PageHeader title={t('findings.triageMode.title', 'Triage')}>
          <TriageHeaderActions
            undoCount={session ? undoCount(session) : 0}
            busy={busy}
            queueOpen={queueOpen}
            hasQueue={showQueue}
            queueFailed={queueFailed}
            onUndo={() => onAction('undo')}
            onQueue={() => onAction('queue')}
            onHelp={() => onAction('help')}
            onExit={() => onAction('exit')}
          />
        </PageHeader>
        {/* How long the queue is and how far along is not known when it could not be read. */}
        {!queueFailed && <TriageStatusLine queueLabel={queueLabel} progress={progress} />}
        <div
          ref={centreRef}
          tabIndex={-1}
          className="min-w-0 space-y-6 outline-none md:rounded-lg md:border md:bg-card md:p-6"
          aria-busy={loadingWindow || undefined}
        >
          {!!loadError && !!session && session.items.length > 0 && (
            <p className="mb-3 text-sm text-destructive" role="alert">
              {t('findings.triageMode.windowFailed', 'The next findings could not be loaded.')}{' '}
              <button type="button" className="underline" onClick={retry}>
                {t('common.retry', 'Retry')}
              </button>
            </p>
          )}
          {centre}
          {showPanel && (
            <TriageDecisionPanel
              state={decisionState}
              onAction={onAction}
              phone={isPhone}
              className={isPhone ? undefined : 'border-t pt-6'}
              assignControl={
                <div ref={assignRef}>
                  <AssigneeSelect
                    findingId={shown?.id}
                    value={
                      shown?.assigned_to && shown.assigned_to_user
                        ? {
                            id: shown.assigned_to,
                            name: shown.assigned_to_user.name,
                            email: shown.assigned_to_user.email,
                          }
                        : null
                    }
                    onChange={(u) => void assign(u)}
                    disabled={!shown || locked || !canAssign || busy}
                    placeholder={t('findings.triageMode.assignPlaceholder', 'Choose a person')}
                    layout="field"
                  />
                </div>
              }
            />
          )}
        </div>
        {showPanel && isPhone && <TriagePhoneBar state={decisionState} onAction={onAction} />}
      </PageStack>
      {region}
      {showQueue && (
        <Sheet open={queueOpen} onOpenChange={setQueueOpen}>
          <SheetContent side="right" data-testid="triage-queue-sheet">
            <SheetHeader>
              <SheetTitle>{t('findings.triageMode.queue', 'Queue')}</SheetTitle>
              <SheetDescription>
                {t('findings.triageMode.queueOrder', 'Queue, in the list order')}
              </SheetDescription>
            </SheetHeader>
            <SheetBody>
              <TriageQueuePanel
                session={session}
                onSelect={(i) => {
                  setQueueOpen(false)
                  go(i, i < session.index ? 'back' : 'forward')
                }}
              />
            </SheetBody>
          </SheetContent>
        </Sheet>
      )}

      {shown && requestTarget && (
        <ApprovalDialog
          findingId={shown.id}
          targetStatus={requestTarget}
          maxAcceptanceDays={shown.max_acceptance_days}
          initialJustification={requestNote}
          open
          onOpenChange={(open) => {
            if (!open) setRequestTarget(null)
          }}
          onSuccess={(result) => {
            const alone = result?.single_person === true
            const outcome =
              requestTarget === 'false_positive'
                ? alone
                  ? 'fp_applied'
                  : 'fp_requested'
                : alone
                  ? 'accept_applied'
                  : 'accept_requested'
            const entry: TriageUndo = {
              id: shown.id,
              outcome,
              previousStatus: shown.status,
              ...(result?.id ? { approvalId: result.id } : {}),
            }
            record(shown.id, outcome, entry)
            // An applied decision is walked back by a status move: count it
            // only when the lifecycle has one (a request is cancelled instead).
            if (alone) void markIfFinal(entry)
          }}
        />
      )}
      {moveTarget && (
        <LifecycleMoveDialog
          open
          move={moveTarget.move}
          targetLabel={
            moveTarget.move.name ||
            t(
              FINDING_STATUS_CONFIG[moveTarget.move.to].labelKey,
              FINDING_STATUS_CONFIG[moveTarget.move.to].label
            )
          }
          noteRequired={false}
          onOpenChange={(open) => {
            if (!open) setMoveTarget(null)
          }}
          onConfirm={(input) => {
            const target = moveTarget
            setMoveTarget(null)
            if (target.undo)
              void writeUndoMove(target.undo.entry, target.move, target.undo.rowVersion, input)
            else void writeConfirm(target.move, input)
          }}
        />
      )}
      {shown && taskOpen && (
        <AddFindingsToTaskDialog
          open
          onOpenChange={(open) => {
            if (!open) setTaskOpen(false)
          }}
          findings={[{ id: shown.id, title: current?.title ?? shown.id }]}
          onDone={() =>
            record(shown.id, 'tasked', { id: shown.id, outcome: 'tasked', final: true })
          }
        />
      )}
      <RetestConfirmDialog
        open={retestId !== null}
        onOpenChange={(open) => {
          if (!open) setRetestId(null)
        }}
        onConfirm={retest}
      />
      {session && (
        <TriageReceiptDialog
          open={receiptOpen}
          onOpenChange={setReceiptOpen}
          session={session}
          onLeave={() => {
            setReceiptOpen(false)
            leave()
          }}
        />
      )}
      <TriageKeysDialog open={keysOpen} onOpenChange={setKeysOpen} />
    </Main>
  )
}
