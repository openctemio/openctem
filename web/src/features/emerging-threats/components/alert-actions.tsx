'use client'

/** Triage actions and "Start response" of one alert. */

import { useMemo, useState } from 'react'
import { ListChecks, MoreHorizontal, Radar, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Can, Permission, useHasPermission } from '@/lib/permissions'
import { LazyScanAssetsDialog } from '@/features/scans/components/lazy-dialogs'
import type { ScanCandidate } from '@/features/scans/components/scan-assets-dialog'
import { setAlertState, useRevalidateEmergingThreats } from '../api'
import {
  splitTaskable,
  type EmergingThreatDetail,
  type NotAffectedReason,
  type TargetState,
} from '../types'
import { NotAffectedDialog } from './not-affected-dialog'
import { ResponseDialog } from './response-dialog'

/** One action on an alert, drawn as a button or a menu entry. */
export interface AlertAction {
  id: 'acknowledge' | 'remediating' | 'not-affected' | 'reopen' | 'task' | 'scan'
  label: string
  icon?: LucideIcon
  run: () => void
  /** Shown but not usable, with this as the reason. */
  disabledReason?: string
}

/**
 * The one main action: the next step for the alert's state and what it
 * recommends. An open alert with findings to plan gets "Start response", or "Scan affected assets" first when the version is not certain
 * (the recommendation is to confirm); a new alert with nothing to plan is
 * acknowledged, an acknowledged one marked remediating, and a remediating
 * one scanned again to check the fix. A closed alert has none: Reopen is in
 * the menu.
 */
export function pickPrimary(
  alert: Pick<EmergingThreatDetail, 'state' | 'recommended_action'>,
  actions: AlertAction[]
): AlertAction | null {
  const usable = (id: AlertAction['id']) => actions.find((a) => a.id === id && !a.disabledReason)
  const open = alert.state === 'new' || alert.state === 'acknowledged'
  // A CVE its source rejected has nothing to fix: no task is the main action.
  if (alert.recommended_action === 'no_action') return null
  if (open && alert.recommended_action === 'confirm' && usable('scan')) return usable('scan')!
  if (open && usable('task')) return usable('task')!
  if (alert.state === 'new' && usable('acknowledge')) return usable('acknowledge')!
  if (alert.state === 'acknowledged' && usable('remediating')) return usable('remediating')!
  if (alert.state === 'remediating' && usable('scan')) return usable('scan')!
  return null
}

/**
 * The actions of one alert and their dialogs, shared by the full page and
 * the quick-view sheet: `primary` is the one main action, `rest` the others
 * in the order they are used (state moves, then the task, then the scan).
 */
export function useAlertActions(alert: EmergingThreatDetail) {
  const { t } = useTranslation()
  const revalidate = useRevalidateEmergingThreats()
  const canTriage = useHasPermission(Permission.FindingsTriage)
  const canTask = useHasPermission(Permission.RemediationWrite)
  const canScanWrite = useHasPermission(Permission.ScansWrite)
  const canScanExecute = useHasPermission(Permission.ScansExecute)
  const canScan = canScanWrite && canScanExecute
  const [busy, setBusy] = useState(false)
  const [naOpen, setNaOpen] = useState(false)
  const [taskOpen, setTaskOpen] = useState(false)
  // A new key per opening: the dialog starts again from the plan.
  const [taskKey, setTaskKey] = useState(0)
  const [scanOpen, setScanOpen] = useState(false)
  const { eligible } = useMemo(() => splitTaskable(alert.assets), [alert.assets])
  const candidates = useMemo(() => scanCandidates(alert), [alert])
  const { state } = alert

  const move = async (
    target: TargetState,
    extra?: { reason: NotAffectedReason; note?: string }
  ) => {
    setBusy(true)
    try {
      await setAlertState(alert.id, target, extra)
      toast.success(t(`emergingThreats.toast.${target}`))
      setNaOpen(false)
      await revalidate()
    } catch (err) {
      toast.error(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const canAcknowledge = state === 'new'
  const canRemediate = state === 'new' || state === 'acknowledged'
  const canNotAffected = state === 'new' || state === 'acknowledged' || state === 'remediating'
  const canReopen = state !== 'new'

  const busyReason = busy ? t('emergingThreats.actions.busy') : undefined
  const all: AlertAction[] = []
  if (canTriage) {
    if (canAcknowledge)
      all.push({
        id: 'acknowledge',
        label: t('emergingThreats.actions.acknowledge'),
        run: () => void move('acknowledged'),
        disabledReason: busyReason,
      })
    if (canRemediate)
      all.push({
        id: 'remediating',
        label: t('emergingThreats.actions.remediating'),
        run: () => void move('remediating'),
        disabledReason: busyReason,
      })
    if (canNotAffected && alert.can_suppress)
      all.push({
        id: 'not-affected',
        label: t('emergingThreats.actions.notAffected'),
        run: () => setNaOpen(true),
        disabledReason: busyReason,
      })
    if (canReopen)
      all.push({
        id: 'reopen',
        label: t('emergingThreats.actions.reopen'),
        run: () => void move('new'),
        disabledReason: busyReason,
      })
  }
  if (canTask)
    all.push({
      id: 'task',
      label: t('emergingThreats.response.start'),
      icon: ListChecks,
      run: () => {
        setTaskKey((k) => k + 1)
        setTaskOpen(true)
      },
      disabledReason: eligible.length === 0 ? t('emergingThreats.task.nothingToAdd') : undefined,
    })
  if (canScan)
    all.push({
      id: 'scan',
      label: t('emergingThreats.scan.affected'),
      icon: Radar,
      run: () => setScanOpen(true),
      disabledReason: candidates.length === 0 ? t('emergingThreats.scan.none') : undefined,
    })

  const primary = pickPrimary(alert, all)
  const rest = all.filter((a) => a !== primary)

  const dialogs = (
    <>
      {canTask && (
        <ResponseDialog key={taskKey} alert={alert} open={taskOpen} onOpenChange={setTaskOpen} />
      )}
      {canScan && (
        <LazyScanAssetsDialog
          open={scanOpen}
          onOpenChange={setScanOpen}
          candidates={candidates}
          title={t('emergingThreats.scan.title', undefined, { vulnId: alert.vuln_id })}
        />
      )}
      <NotAffectedDialog
        open={naOpen}
        onOpenChange={setNaOpen}
        vulnId={alert.vuln_id}
        busy={busy}
        onConfirm={(reason, note) => void move('not_affected', { reason, note })}
      />
    </>
  )

  return { primary, rest, dialogs }
}

/** The main action as a kit button (no size override). */
export function AlertActionButton({
  action,
  variant,
}: {
  action: AlertAction
  variant?: 'outline'
}) {
  const Icon = action.icon
  return (
    <Button
      variant={variant}
      disabled={!!action.disabledReason}
      title={action.disabledReason}
      onClick={action.run}
    >
      {Icon && <Icon className="h-4 w-4" aria-hidden />}
      {action.label}
    </Button>
  )
}

/**
 * The actions on the full page. From xl every action is a button (the main
 * one filled); below xl (phone, tablet, a laptop with the sidebar open) the
 * buttons took two or three rows, so there it is the main action and a More
 * menu. The quick-view sheet uses `useAlertActions` with its header instead.
 */
export function AlertActions({ alert }: { alert: EmergingThreatDetail }) {
  const { t } = useTranslation()
  const { primary, rest, dialogs } = useAlertActions(alert)
  const menuItems: ActionMenuEntry[] = rest.map((a) => ({
    id: a.id,
    label: a.label,
    icon: a.icon,
    onSelect: a.run,
    disabledReason: a.disabledReason,
    section: a.id === 'task' || a.id === 'scan' ? a.id : 'state',
  }))
  // One main action and More at every width: from 1280 px the other moves
  // stood beside it as four equal buttons, so none of them read as the next
  // step. An action that cannot run waits in the menu with its reason.
  return (
    <div className="flex flex-wrap items-center gap-2">
      {primary && <AlertActionButton action={primary} />}
      {menuItems.length > 0 && (
        <ActionMenu
          title={alert.vuln_id}
          label={t('emergingThreats.actions.menu', undefined, { vulnId: alert.vuln_id })}
          items={menuItems}
          trigger={
            <Button size="icon" variant="outline" aria-label={t('emergingThreats.actions.more')}>
              <MoreHorizontal className="h-4 w-4" aria-hidden />
            </Button>
          }
        />
      )}
      {dialogs}
    </div>
  )
}

/** Why "Mark not affected" is missing, shown when the alert reaches beyond the caller's scope. */
export function OutOfScopeHint({ alert }: { alert: EmergingThreatDetail }) {
  const { t } = useTranslation()
  const eligibleState =
    alert.state === 'new' || alert.state === 'acknowledged' || alert.state === 'remediating'
  if (alert.can_suppress || !eligibleState) return null
  return (
    <Can permission={Permission.FindingsTriage}>
      <p className="text-xs text-muted-foreground">{t('emergingThreats.actions.outOfScopeHint')}</p>
    </Can>
  )
}

/** The count line shown on the detail next to the actions. */
export function TaskCoverageNote({ alert }: { alert: EmergingThreatDetail }) {
  const { t } = useTranslation()
  const { alreadyInTask } = useMemo(() => splitTaskable(alert.assets), [alert.assets])
  if (alreadyInTask.length === 0) return null
  return (
    <p className="text-xs text-muted-foreground">
      {t('emergingThreats.task.alreadyInTask', undefined, { n: alreadyInTask.length })}
    </p>
  )
}

/** Asset types a quick scan takes by name (the asset page's rule). */
const SCANNABLE_TYPES = new Set(['domain', 'subdomain', 'ip_address'])

/** The affected assets a quick scan can verify: domains, subdomains and IP addresses. */
export function scanCandidates(alert: Pick<EmergingThreatDetail, 'assets'>): ScanCandidate[] {
  const seen = new Set<string>()
  const out: ScanCandidate[] = []
  for (const a of alert.assets) {
    if (!SCANNABLE_TYPES.has(a.asset_type) || seen.has(a.asset_id)) continue
    seen.add(a.asset_id)
    out.push({ id: a.asset_id, label: a.asset_name, target: a.asset_name.trim() })
  }
  return out
}
