'use client'

import { useState, type ReactNode } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { Loader2, Pause, Play, Power } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { GatedButton } from '@/features/shared/components/gated-button'
import { post } from '@/lib/api/client'
import { scanEndpoints } from '@/lib/api/endpoints'
import { getErrorMessage } from '@/lib/api/error-handler'
import { invalidateScanConfigsCache } from '@/lib/api/scan-hooks'
import type { ScanConfig } from '@/lib/api/scan-types'
import { Can, Permission } from '@/lib/permissions'
import { useScanTrigger } from '../hooks/use-scan-trigger'
import { scanRunGate } from '../lib/run-gate'
import { hasSchedule, isManagedScan, scheduleOn } from '../lib/scan-status'
import { enTranslate, type Translate } from '../lib/translate'
import { ScheduleOnConfirm } from './schedule-on-confirm'

/**
 * A scan's run and schedule controls, the same on the scan page and in the
 * scan drawer:
 *
 * - Run now: any enabled scan, paused or not (pausing turns the schedule
 *   off; it does not stop a person running the scan). Needs scans:write and
 *   scans:execute, as the API does.
 * - Turn schedule on / off: only a scan with a schedule. A manual scan has no
 *   schedule to switch.
 * - Enable: a disabled scan, which runs for nobody.
 * - A managed scan (a platform policy owns it) has none of them.
 *
 * `run` is the main action (Run now, or Enable for a disabled scan),
 * `schedule` the schedule switch (an outline button), `dialogs` the
 * confirmations both need: render all three, the page header places them.
 */
export function useScanControls(
  config: ScanConfig,
  {
    onViewRun,
    onChanged,
  }: {
    onViewRun?: (runId: string) => void
    onChanged?: () => void
  } = {}
): { run: ReactNode; schedule: ReactNode; dialogs: ReactNode } {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  // The schedule-on / enable question (these start scans); off needs none.
  const [askActivate, setAskActivate] = useState(false)
  const { trigger, isTriggering, dialog } = useScanTrigger({
    onViewRun,
    // Started or refused (a refusal is recorded as a blocked run): the
    // page's run history refreshes either way.
    onSettled: onChanged,
  })
  const triggering = isTriggering(config.id)
  // A scan waiting for approval cannot be started (the API refuses it): the
  // button says so instead of failing after the confirm.
  const runGate = scanRunGate(config, t)

  // A platform policy owns a managed scan: no Run now, no schedule switch, no
  // enable here (the API refuses them with SCAN_MANAGED_BY_POLICY).
  if (isManagedScan(config)) return { run: null, schedule: null, dialogs: null }

  const setState = async (action: 'pause' | 'activate', done: string) => {
    setBusy(true)
    try {
      await post(
        action === 'pause' ? scanEndpoints.pause(config.id) : scanEndpoints.activate(config.id),
        {}
      )
      toast.success(done)
      await invalidateScanConfigsCache()
      onChanged?.()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('scans.controls.updateFailed', undefined, { name: config.name }))
      )
    } finally {
      setBusy(false)
    }
  }

  if (config.status === 'disabled') {
    return {
      run: (
        <Can permission={Permission.ScansWrite} mode="disable">
          <Button size="sm" onClick={() => setAskActivate(true)} disabled={busy}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Power className="h-4 w-4" />}
            {t('scans.controls.enable')}
          </Button>
        </Can>
      ),
      schedule: null,
      dialogs: (
        <ScheduleOnConfirm
          name={config.name}
          kind="enable"
          open={askActivate}
          onOpenChange={setAskActivate}
          onConfirm={() =>
            setState('activate', t('scans.controls.enabled', undefined, { name: config.name }))
          }
        />
      ),
    }
  }

  const on = scheduleOn(config)
  return {
    run: (
      <Can permission={[Permission.ScansWrite, Permission.ScansExecute]} requireAll mode="disable">
        <GatedButton
          size="sm"
          allowed={runGate.allowed}
          reason={runGate.reason}
          onClick={() => void trigger(config)}
          disabled={triggering || busy}
          aria-busy={triggering}
        >
          {triggering ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          {t('scans.controls.runNow')}
        </GatedButton>
      </Can>
    ),
    schedule: hasSchedule(config) ? (
      <Can permission={Permission.ScansWrite} mode="disable">
        <Button
          size="sm"
          variant="outline"
          onClick={() =>
            on
              ? void setState(
                  'pause',
                  t('scans.controls.scheduleOff', undefined, { name: config.name })
                )
              : setAskActivate(true)
          }
          disabled={busy || triggering}
        >
          {busy ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : on ? (
            <Pause className="h-4 w-4" />
          ) : (
            <Play className="h-4 w-4" />
          )}
          {on ? t('scans.controls.turnScheduleOff') : t('scans.controls.turnScheduleOn')}
        </Button>
      </Can>
    ) : null,
    dialogs: (
      <>
        <ScheduleOnConfirm
          name={config.name}
          open={askActivate}
          onOpenChange={setAskActivate}
          onConfirm={() =>
            setState('activate', t('scans.controls.scheduleOn', undefined, { name: config.name }))
          }
        />
        {dialog}
      </>
    ),
  }
}

/** The controls in a row (the scan drawer's actions). */
export function ScanControls({
  config,
  onViewRun,
  onChanged,
}: {
  config: ScanConfig
  onViewRun?: (runId: string) => void
  onChanged?: () => void
}) {
  const { run, schedule, dialogs } = useScanControls(config, { onViewRun, onChanged })
  if (!run && !schedule) return null
  return (
    <>
      {run}
      {schedule}
      {dialogs}
    </>
  )
}

/**
 * The configuration's state in words, for headers: never a run state.
 * Manual scans: "Manual" (or "Disabled"). Scheduled: "Schedule on/off".
 */
export function scanStateLabel(
  config: Pick<ScanConfig, 'status' | 'schedule_type'> &
    Partial<Pick<ScanConfig, 'managed_by' | 'owner_state'>>,
  t: Translate = enTranslate
): string {
  // A managed scan is never "Manual": its policy decides when it runs.
  if (isManagedScan(config)) return t('scans.managed.state')
  if (config.status === 'disabled') return t('scans.state.disabled')
  if (!hasSchedule(config)) return t('scans.state.manual')
  return scheduleOn(config) ? t('scans.state.scheduleOn') : t('scans.state.scheduleOff')
}
