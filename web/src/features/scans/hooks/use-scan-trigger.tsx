'use client'

/**
 * The one way to trigger a scan from the web (research 20 §4.2a, G19).
 *
 * Live use showed two "Trigger" clicks 12 s apart creating a second manual
 * run while the first was still running on the same host. Every Trigger
 * button (list row menu, scan drawer, scan page) now goes through this hook:
 *
 * - a second click on the same scan while its trigger is in flight is
 *   ignored, across every button on the page (the in-flight set is shared);
 * - before posting, the scan's latest run is read; if it is still pending or
 *   running the user is asked whether to start another run, with the run's
 *   progress and a way to open it, instead of a silent duplicate;
 * - otherwise the user confirms once: a run sends scan traffic to the scan's
 *   targets right away, so no button starts one with a single click.
 *
 * A second manual run stays allowed (owner decision D4 skips only scheduled
 * overlaps); this is a guard for people, not an authorization rule. The
 * backend remains the authority on who may trigger (scans:write +
 * scans:execute).
 */

import { useCallback, useState, useSyncExternalStore } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { isNeverOpensRefusal, waitsSummary } from '@/features/scan-windows'
import { triggerErrorHint } from '@/features/scan-zones'
import { refusedFromError, ScopeRefusalPanel, type ScopeRefusal } from '@/features/scope'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { get, post } from '@/lib/api/client'
import { ApiClientError } from '@/lib/api/error-handler'
import { scanEndpoints } from '@/lib/api/endpoints'
import { getErrorMessage } from '@/lib/api/error-handler'
import { invalidateScanConfigsCache } from '@/lib/api/scan-hooks'
import type { ScanRun } from '@/lib/api/scan-types'
import { formatScanDate } from '../lib/format'
import { isRunInProgress, runTaskProgress } from '../lib/run-display'

export interface TriggerableScan {
  id: string
  name: string
}

// Scans whose trigger is in flight, shared by every hook instance so the
// drawer and the page cannot both fire for one scan.
const inFlight = new Set<string>()
const listeners = new Set<() => void>()
function emit() {
  for (const l of listeners) l()
}
function subscribe(l: () => void) {
  listeners.add(l)
  return () => {
    listeners.delete(l)
  }
}
let snapshot = ''
function getSnapshot() {
  return snapshot
}
function setInFlight(id: string, on: boolean) {
  if (on) inFlight.add(id)
  else inFlight.delete(id)
  snapshot = [...inFlight].sort().join(',')
  emit()
}

/** Test seam: forget every in-flight trigger. */
export function resetScanTriggerStateForTests() {
  inFlight.clear()
  snapshot = ''
  emit()
}

function isNotFound(err: unknown): boolean {
  return (
    typeof err === 'object' && err !== null && (err as { statusCode?: unknown }).statusCode === 404
  )
}

/** The scan's latest run when it is still pending or running, else null. */
async function activeRunOf(scanId: string): Promise<ScanRun | null> {
  try {
    const run = await get<ScanRun>(scanEndpoints.latestRun(scanId))
    return run && isRunInProgress(run) ? run : null
  } catch (err) {
    // No run yet is a 404. Any other failure must not block the trigger:
    // the check is a convenience, and the trigger itself still reports errors.
    if (!isNotFound(err)) console.warn('latest run check failed', err)
    return null
  }
}

export interface UseScanTriggerOptions {
  /** Called after a run was started. */
  onTriggered?: (scan: TriggerableScan) => void
  /**
   * Called after every answer of the trigger, started or refused, so a run
   * history refreshes either way. A refused manual trigger (no sensor online,
   * targets out of scope...) creates no run; it is shown as the refusal.
   */
  onSettled?: (scan: TriggerableScan) => void
  /** Offered in the "already running" dialog to open the active run. */
  onViewRun?: (runId: string) => void
}

export function useScanTrigger({ onTriggered, onSettled, onViewRun }: UseScanTriggerOptions = {}) {
  const { t } = useTranslation()
  const busy = useSyncExternalStore(subscribe, getSnapshot, () => '')
  const [pending, setPending] = useState<{ scan: TriggerableScan; run: ScanRun } | null>(null)
  // The scan the user is being asked to run now (no run in progress).
  const [confirming, setConfirming] = useState<TriggerableScan | null>(null)
  // A trigger the scope gate refused: each target, why, and the fixes
  // (TARGET_OUT_OF_SCOPE details, RFC-054 §6.5), as in the scan dialogs.
  const [refusal, setRefusal] = useState<{ scan: TriggerableScan; refused: ScopeRefusal[] } | null>(
    null
  )

  const fire = useCallback(
    async (scan: TriggerableScan) => {
      try {
        const run = await post<ScanRun | undefined>(scanEndpoints.trigger(scan.id), {})
        const waits = run?.window_waits
        if (waits && (waits.waiting_count ?? 0) > 0) {
          // The run started; some targets wait for their scan windows.
          toast.success(t('scans.trigger.triggered', undefined, { name: scan.name }), {
            description: waitsSummary(waits, t),
          })
        } else {
          toast.success(t('scans.trigger.triggered', undefined, { name: scan.name }))
        }
        onTriggered?.(scan)
        onSettled?.(scan)
        await invalidateScanConfigsCache()
      } catch (error) {
        // A refused manual run creates no run: refresh the lists anyway.
        onSettled?.(scan)
        void invalidateScanConfigsCache()
        const refused = refusedFromError(error)
        if (refused.length > 0) {
          setRefusal({ scan, refused })
          setInFlight(scan.id, false)
          return
        }
        toast.error(
          getErrorMessage(error, t('scans.trigger.failed', undefined, { name: scan.name })),
          {
            description: isNeverOpensRefusal(error)
              ? t(
                  'scanWindows.trigger.neverHint',
                  'Change the scan windows in Settings > Scan windows, or remove these targets from the scan.'
                )
              : (triggerErrorHint(error) ?? refusalFix(error, t)),
          }
        )
      }
      setInFlight(scan.id, false)
    },
    [onTriggered, onSettled, t]
  )

  const trigger = useCallback(async (scan: TriggerableScan) => {
    if (inFlight.has(scan.id)) return
    setInFlight(scan.id, true)
    const active = await activeRunOf(scan.id)
    if (active) {
      // Stays in flight until the user answers.
      setPending({ scan, run: active })
      return
    }
    // Stays in flight until the user answers.
    setConfirming(scan)
  }, [])

  const isTriggering = useCallback((scanId: string) => busy.split(',').includes(scanId), [busy])

  const dismiss = useCallback(() => {
    if (pending) setInFlight(pending.scan.id, false)
    setPending(null)
  }, [pending])

  const dismissConfirm = useCallback(() => {
    if (confirming) setInFlight(confirming.id, false)
    setConfirming(null)
  }, [confirming])

  const progress = pending ? runTaskProgress(pending.run.task_summary, t) : null
  const started = pending?.run.started_at || pending?.run.created_at

  const dialog = (
    <>
      <ConfirmDialog
        open={!!confirming}
        onOpenChange={(open) => {
          if (!open) dismissConfirm()
        }}
        title={t('confirm.scan.runNowTitle', undefined, { name: confirming?.name ?? '' })}
        desc={t('confirm.scan.runNowDesc')}
        confirmText={t('confirm.scan.runNowBtn')}
        handleConfirm={() => {
          const scan = confirming
          setConfirming(null)
          if (scan) void fire(scan)
        }}
      />
      <ConfirmDialog
        open={!!pending}
        onOpenChange={(open) => {
          if (!open) dismiss()
        }}
        title={t('scans.trigger.inProgressTitle')}
        desc={
          pending ? (
            <div className="space-y-2">
              <p>
                {t('scans.trigger.hasRun', undefined, {
                  name: pending.scan.name,
                  state:
                    pending.run.status === 'pending'
                      ? t('scans.trigger.waiting')
                      : t('scans.trigger.stillRunning'),
                  started: started
                    ? t('scans.trigger.startedAt', undefined, { time: formatScanDate(started) })
                    : '',
                  progress: progress ? `, ${progress.label}` : '',
                })}
              </p>
              <p>{t('scans.trigger.sameTargets')}</p>
              {onViewRun && (
                <Button
                  variant="link"
                  className="h-auto p-0"
                  onClick={() => {
                    const runId = pending.run.id
                    dismiss()
                    onViewRun(runId)
                  }}
                >
                  {t('scans.trigger.viewRunning')}
                </Button>
              )}
            </div>
          ) : (
            ''
          )
        }
        confirmText={t('scans.trigger.startAnother')}
        handleConfirm={() => {
          const p = pending
          setPending(null)
          if (p) void fire(p.scan)
        }}
      />
      <Dialog open={!!refusal} onOpenChange={(open) => !open && setRefusal(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {refusal ? t('scans.trigger.notStarted', undefined, { name: refusal.scan.name }) : ''}
            </DialogTitle>
            <DialogDescription>{t('scans.trigger.refusedDesc')}</DialogDescription>
          </DialogHeader>
          <DialogBody>
            {refusal && (
              <ScopeRefusalPanel refused={refusal.refused} onApplied={() => setRefusal(null)} />
            )}
          </DialogBody>
        </DialogContent>
      </Dialog>
    </>
  )

  return { trigger, isTriggering, dialog }
}

/**
 * What to do about a refused run start, from its code (the run failure
 * catalog's fix text), or undefined for a code without one. A code the error
 * catalog already words (errors.<code>) gets no second line: the toast's
 * sentence then already says what happens next, and the fix would repeat it
 * ("It runs once an approver approves it" twice).
 */
export function refusalFix(
  error: unknown,
  t: (key: string, fallback?: string) => string
): string | undefined {
  if (!(error instanceof ApiClientError) || !error.code) return undefined
  if (t(`errors.${error.code}`, '')) return undefined
  const fix = t(`scans.failure.${error.code}.fix`, '')
  return fix || undefined
}
