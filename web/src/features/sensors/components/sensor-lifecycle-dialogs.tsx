'use client'

import { useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { ConfirmDialog, ConfirmSample, bulkTypeToConfirm } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import type { ScanZone } from '@/lib/api/scan-zone-types'
import {
  invalidateSensorsCache,
  useDeleteRemovedSensor,
  usePauseSensor,
  useRevokeSensor,
} from '@/lib/api/sensor-hooks'
import type { Sensor } from '@/lib/api/sensor-types'

import { sensorName } from '../lib/format'
import { pauseCover } from '../lib/pause-cover'
import { sensorActions } from '../lib/sensor-actions'
import type { FleetThresholds } from '../lib/sensor-state'
import { useSensorActionPerms } from '../lib/use-sensor-action-perms'
import { REMOVE_SENSOR_COMMAND } from './sensor-delete-details'
import { Snippet } from './sensor-install-snippets'

/** What the page asks about: pause or remove one or several, delete one for good. */
export type SensorLifecycleAction =
  { kind: 'pause' | 'remove'; sensors: Sensor[] } | { kind: 'delete'; sensor: Sensor }

export interface SensorLifecycleDialogsProps {
  action: SensorLifecycleAction | null
  /** Closes (null) or switches between Pause and Remove. */
  onActionChange: (action: SensorLifecycleAction | null) => void
  /** The sensors in use and the zones, to say who scans instead. */
  fleet?: Sensor[]
  zones?: Pick<ScanZone, 'name' | 'sensor_ids'>[]
  now: number
  thresholds?: FleetThresholds
  /** After a change went through (close a drawer, reset a selection). */
  onDone?: (kind: SensorLifecycleAction['kind'], ids: string[]) => void
}

const NONE: never[] = []

/** The Pause, Remove and Delete-for-good dialogs, shared by the list, the menu and the editor. */
export function SensorLifecycleDialogs(props: SensorLifecycleDialogsProps) {
  const { action } = props
  if (!action) return null
  // Keyed by what is asked, so another question starts with empty fields.
  const ids = action.kind === 'delete' ? action.sensor.id : action.sensors.map((s) => s.id).join()
  const key = `${action.kind}:${ids}`
  if (action.kind === 'delete') return <DeleteDialog key={key} {...props} sensor={action.sensor} />
  if (action.kind === 'pause') return <PauseDialog key={key} {...props} sensors={action.sensors} />
  return <RemoveDialog key={key} {...props} sensors={action.sensors} />
}

/** Runs one call per sensor; one failure does not stop the others. */
async function each(sensors: Sensor[], run: (s: Sensor) => Promise<unknown>) {
  const done: Sensor[] = []
  let error: unknown
  for (const s of sensors) {
    try {
      await run(s)
      done.push(s)
    } catch (err) {
      error = err
    }
  }
  return { done, error }
}

function PauseDialog({
  sensors,
  onActionChange,
  fleet = NONE,
  zones = NONE,
  now,
  thresholds,
  onDone,
}: SensorLifecycleDialogsProps & { sensors: Sensor[] }) {
  const { t } = useTranslation()
  const ids = { manual: useId(), at: useId(), when: useId(), reason: useId() }
  const perms = useSensorActionPerms()
  const { trigger: pause } = usePauseSensor()
  const [mode, setMode] = useState<'manual' | 'at'>('manual')
  const [when, setWhen] = useState('')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)

  const single = sensors.length === 1 ? sensors[0] : null
  const until = mode === 'at' && when ? new Date(when) : null
  const past = !!until && !(until.getTime() > now)
  const ready = mode === 'manual' || (!!until && !past)
  const canRemove = sensors.some((s) => sensorActions(s, perms).remove)
  const cover = pauseCover(sensors, fleet, zones, now, thresholds)
  const close = () => !busy && onActionChange(null)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!ready || busy) return
    setBusy(true)
    const body = {
      ...(until ? { until: until.toISOString() } : {}),
      ...(reason.trim() ? { reason: reason.trim() } : {}),
    }
    const { done, error } = await each(sensors, (s) => pause({ id: s.id, ...body }))
    await invalidateSensorsCache()
    setBusy(false)
    if (error) toast.error(getErrorMessage(error, t('confirm.sensor.pauseFailed')))
    if (done.length === 0) return
    toast.success(
      single
        ? t('confirm.sensor.paused', undefined, { name: sensorName(single, t) })
        : t('confirm.sensor.pausedMany', undefined, { count: done.length })
    )
    onActionChange(null)
    onDone?.(
      'pause',
      done.map((s) => s.id)
    )
  }

  return (
    <Dialog open onOpenChange={(open) => !open && close()}>
      <DialogContent size="sm" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>
            {single
              ? t('confirm.sensor.pauseTitle', undefined, { name: sensorName(single, t) })
              : t('confirm.sensor.pauseManyTitle', undefined, { count: sensors.length })}
          </DialogTitle>
        </DialogHeader>
        <form onSubmit={submit} className="contents">
          <DialogBody className="space-y-4">
            <div className="space-y-1 text-sm">
              <p>{t(single ? 'confirm.sensor.pauseDesc' : 'confirm.sensor.pauseManyDesc')}</p>
              {cover.map(({ zone, others }) => (
                <p key={zone} className="text-muted-foreground">
                  {others.length === 0
                    ? t('confirm.sensor.coverNone', undefined, { zone })
                    : t(
                        others.length === 1
                          ? 'confirm.sensor.coverOne'
                          : 'confirm.sensor.coverMany',
                        undefined,
                        { zone, names: others.join(', ') }
                      )}
                </p>
              ))}
              <p className="text-muted-foreground">{t('confirm.sensor.pauseLongHint')}</p>
            </div>
            <fieldset className="space-y-2">
              <legend className="mb-2 text-sm font-medium">
                {t('confirm.sensor.resumeLabel')}
              </legend>
              <RadioGroup value={mode} onValueChange={(v) => setMode(v as 'manual' | 'at')}>
                <div className="flex items-center gap-2">
                  <RadioGroupItem value="manual" id={ids.manual} />
                  <Label htmlFor={ids.manual} className="font-normal">
                    {t('confirm.sensor.resumeManual')}
                  </Label>
                </div>
                <div className="flex items-center gap-2">
                  <RadioGroupItem value="at" id={ids.at} />
                  <Label htmlFor={ids.at} className="font-normal">
                    {t('confirm.sensor.resumeAt')}
                  </Label>
                </div>
              </RadioGroup>
              {mode === 'at' && (
                <div className="space-y-1 ps-6">
                  <Input
                    id={ids.when}
                    type="datetime-local"
                    value={when}
                    onChange={(e) => setWhen(e.target.value)}
                    aria-label={t('confirm.sensor.resumeAtInput')}
                    aria-invalid={past || undefined}
                  />
                  {past && (
                    <p className="text-sm text-destructive">{t('confirm.sensor.resumePast')}</p>
                  )}
                </div>
              )}
            </fieldset>
            <div className="space-y-2">
              <Label htmlFor={ids.reason}>{t('confirm.sensor.pauseReason')}</Label>
              <Input
                id={ids.reason}
                value={reason}
                maxLength={200}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
            {canRemove && (
              <Button
                type="button"
                variant="link"
                size="inline"
                className="justify-start whitespace-normal"
                onClick={() => onActionChange({ kind: 'remove', sensors })}
              >
                {t('confirm.sensor.pauseKeyStolen')}
              </Button>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close} disabled={busy}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={!ready || busy}>
              {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
              {t('confirm.sensor.pause')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function RemoveDialog({
  sensors,
  onActionChange,
  onDone,
}: SensorLifecycleDialogsProps & { sensors: Sensor[] }) {
  const { t } = useTranslation()
  const perms = useSensorActionPerms()
  const { trigger: remove } = useRevokeSensor()
  const [removed, setRemoved] = useState<Sensor[] | null>(null)

  const single = sensors.length === 1 ? sensors[0] : null
  const canPause = sensors.some((s) => sensorActions(s, perms).pause)

  const submit = async () => {
    const { done, error } = await each(sensors, (s) => remove(s.id))
    await invalidateSensorsCache()
    if (error) toast.error(getErrorMessage(error, t('confirm.sensor.removeFailed')))
    if (done.length === 0) return
    setRemoved(done)
    onDone?.(
      'remove',
      done.map((s) => s.id)
    )
  }

  if (removed) {
    const one = removed.length === 1 ? removed[0] : null
    const host = one ? one.ip_address || one.hostname : undefined
    return (
      <Dialog open onOpenChange={(open) => !open && onActionChange(null)}>
        <DialogContent size="sm" aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>
              {one
                ? t('confirm.sensor.removedTitle', undefined, { name: sensorName(one, t) })
                : t('confirm.sensor.removedManyTitle', undefined, { count: removed.length })}
            </DialogTitle>
          </DialogHeader>
          <DialogBody className="space-y-2">
            <p className="text-sm">
              {!one
                ? t('confirm.sensor.removedManyProgram')
                : host
                  ? t('confirm.sensor.removedProgram', undefined, { host })
                  : t('confirm.sensor.removedProgramNoHost')}
            </p>
            <Snippet text={REMOVE_SENSOR_COMMAND} label={t('confirm.sensor.removeProgramLabel')} />
          </DialogBody>
          <DialogFooter>
            <Button type="button" onClick={() => onActionChange(null)}>
              {t('confirm.sensor.removedDone')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    )
  }

  return (
    <ConfirmDialog
      open
      onOpenChange={(open) => !open && onActionChange(null)}
      title={
        single
          ? t('confirm.sensor.removeTitle', undefined, { name: sensorName(single, t) })
          : t('confirm.sensor.removeManyTitle', undefined, { count: sensors.length })
      }
      desc={t(single ? 'confirm.sensor.removeDesc' : 'confirm.sensor.removeManyDesc')}
      confirmText={t('confirm.sensor.remove')}
      destructive
      // One sensor needs no typing: its host can be added again. A large
      // selection asks for the count, like every other bulk action.
      typeToConfirm={single ? undefined : bulkTypeToConfirm(sensors.length)}
      handleConfirm={submit}
    >
      {!single && <ConfirmSample names={sensors.map((s) => sensorName(s, t))} />}
      {canPause && (
        <p className="text-sm">
          {t('confirm.sensor.removePauseHint')}{' '}
          <Button
            type="button"
            variant="link"
            size="inline"
            onClick={() => onActionChange({ kind: 'pause', sensors })}
          >
            {t('confirm.sensor.removePauseLink')}
          </Button>
        </p>
      )}
    </ConfirmDialog>
  )
}

function DeleteDialog({
  sensor,
  onActionChange,
  onDone,
}: SensorLifecycleDialogsProps & { sensor: Sensor }) {
  const { t } = useTranslation()
  const { trigger: deleteForGood } = useDeleteRemovedSensor()
  const name = sensorName(sensor, t)

  const submit = async () => {
    try {
      await deleteForGood(sensor.id)
    } catch (err) {
      toast.error(getErrorMessage(err, t('confirm.sensor.deleteForGoodFailed')))
      return
    }
    await invalidateSensorsCache()
    toast.success(t('confirm.sensor.deletedForGood', undefined, { name }))
    onActionChange(null)
    onDone?.('delete', [sensor.id])
  }

  return (
    <ConfirmDialog
      open
      onOpenChange={(open) => !open && onActionChange(null)}
      title={t('confirm.sensor.deleteForGoodTitle', undefined, { name })}
      desc={t('confirm.sensor.deleteForGoodDesc')}
      confirmText={t('confirm.sensor.deleteForGood')}
      destructive
      typeToConfirm={sensor.name}
      handleConfirm={submit}
    />
  )
}
