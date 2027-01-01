'use client'

/**
 * Which sensor reaches a private address or range in scope
 * (server/docs/specs/private-range-sensor.md).
 *
 * Scope says what may be scanned; a scan zone says which sensor reaches it.
 * The scope dialog asks both in one place: `ScopeSensorField` is its line,
 * `ScopeSensorHint` the same question on an entry that has no sensor yet
 * (added through the API, by import, or with "Choose later").
 *
 * The server decides which values need a sensor and who may choose one; for
 * anyone else the line is information only.
 */

import { useEffect, useId, useMemo, useState } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { useAllSensors } from '@/lib/api/sensor-hooks'
import { sensorRoleOf } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'
import { chooseScopeSensor, invalidateScopeAndZonesCache } from '../api/use-scope-api'
import type { ApiScopeTarget } from '../api/scope-api.types'
import { scopeErrorMessage } from '../lib/scope-codes'

/** The choice to leave the range without a sensor for now. */
export const CHOOSE_LATER = 'later'

/**
 * The sensor question of a form: whether it is asked, the choice (the only
 * sensor is chosen from the start) and what to send.
 */
export function useScopeSensorChoice(asked: boolean) {
  const mayChoose = useHasPermission(Permission.ScanZonesWrite)
  const { data, isLoading, error } = useAllSensors(undefined, asked && mayChoose)
  const sensors = useMemo(
    () =>
      (data?.items ?? [])
        .filter((s) => s.status !== 'revoked' && sensorRoleOf(s.type) === 'scanner')
        .sort((a, b) => a.name.localeCompare(b.name)),
    [data?.items]
  )
  const [picked, setPicked] = useState('')
  const value = picked || (sensors.length === 1 ? sensors[0].id : '')
  return {
    mayChoose,
    sensors,
    loading: isLoading && !data,
    failed: !!error && !data,
    value,
    setValue: setPicked,
    /** Several sensors and no answer yet. */
    unanswered: asked && mayChoose && sensors.length > 0 && !value,
    /** The sensor to send, if any. */
    sensorId: asked && mayChoose && value && value !== CHOOSE_LATER ? value : undefined,
  }
}

export type ScopeSensorChoice = ReturnType<typeof useScopeSensorChoice>

/** "Which sensor reaches it?": a select, or what is missing to answer it. */
export function ScopeSensorField({
  choice,
  allowLater = true,
}: {
  choice: ScopeSensorChoice
  allowLater?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  const { mayChoose, sensors, loading, failed, value, setValue } = choice
  return (
    <div className="space-y-2" data-testid="scope-sensor">
      {mayChoose && sensors.length > 0 ? (
        <>
          <Label htmlFor={id}>{t('scope.sensor.which', 'Which sensor reaches it?')}</Label>
          <Select value={value} onValueChange={setValue}>
            <SelectTrigger id={id} className="w-full sm:w-80">
              <SelectValue placeholder={t('scope.sensor.pick', 'Choose a sensor')} />
            </SelectTrigger>
            <SelectContent>
              {sensors.map((s) => (
                <SelectItem key={s.id} value={s.id}>
                  {s.name}
                </SelectItem>
              ))}
              {allowLater && (
                <SelectItem value={CHOOSE_LATER}>
                  {t('scope.sensor.later', 'Choose later')}
                </SelectItem>
              )}
            </SelectContent>
          </Select>
        </>
      ) : (
        <>
          <p className="text-sm font-medium">
            {t('scope.sensor.which', 'Which sensor reaches it?')}
          </p>
          {!mayChoose ? (
            <p className="text-xs text-muted-foreground">
              {t('scope.sensor.adminChooses', 'An administrator still has to choose the sensor.')}
            </p>
          ) : loading ? (
            <p className="text-xs text-muted-foreground">{t('common.loading', 'Loading...')}</p>
          ) : failed ? (
            <p className="text-xs text-muted-foreground">
              {t(
                'scope.sensor.listFailed',
                'The sensors could not be loaded. You can choose one later.'
              )}
            </p>
          ) : (
            <p className="text-xs text-muted-foreground">
              {t('scope.sensor.none', 'You have no sensor yet.')}{' '}
              <Link href="/sensors" className="link-inline">
                {t('scope.sensor.add', 'Add a sensor')}
              </Link>
            </p>
          )}
        </>
      )}
    </div>
  )
}

/** A range no scan zone can hold in one piece. */
export function ScopeSensorTooWide() {
  const { t } = useTranslation()
  return (
    <p className="text-xs text-muted-foreground" data-testid="scope-sensor-too-wide">
      {t('scope.sensor.tooWide', 'Split this range to choose a sensor.')}
    </p>
  )
}

/** On an entry: nothing reaches its range yet, or a sensor joins on approval. */
export function ScopeSensorHint({ entry }: { entry: ApiScopeTarget }) {
  const { t } = useTranslation()
  const mayChoose = useHasPermission(Permission.ScanZonesWrite)
  const [open, setOpen] = useState(false)
  if (entry.sensor === 'on_approval')
    return (
      <p className="text-xs text-muted-foreground" data-testid="scope-sensor-waiting">
        {scopeSensorWaitingText(entry, t)}
      </p>
    )
  if (entry.sensor === 'too_wide') return <ScopeSensorTooWide />
  if (entry.sensor !== 'missing') return null
  return (
    // The sentence has its own line, and wraps, so it never runs over the
    // next column.
    <div
      className="flex flex-col items-start gap-1 text-xs whitespace-normal"
      data-testid="scope-sensor-missing"
    >
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warning" aria-hidden />
        {t('scope.sensor.missing', 'No sensor reaches this range')}
      </span>
      {mayChoose && (
        <button type="button" className="link-inline" onClick={() => setOpen(true)}>
          {t('scope.sensor.choose', 'Choose sensor')}
        </button>
      )}
      {open && <ChooseSensorDialog entry={entry} onClose={() => setOpen(false)} />}
    </div>
  )
}

type Translate = ReturnType<typeof useTranslation>['t']

/** What the approval also does. The API leaves the name out for a person who may not read sensors. */
export function scopeSensorWaitingText(entry: ApiScopeTarget, t: Translate): string {
  const name = entry.sensor_choice?.name
  return name
    ? t('scope.sensor.onApproval', 'On approval, {sensor} scans this range.', { sensor: name })
    : t(
        'scope.sensor.onApprovalUnnamed',
        'On approval, a sensor of your organization scans this range.'
      )
}

function ChooseSensorDialog({ entry, onClose }: { entry: ApiScopeTarget; onClose: () => void }) {
  const { t } = useTranslation()
  const choice = useScopeSensorChoice(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const failed = t(
    'scope.sensor.failed',
    'The sensor was not saved. Try again, or set it up on the scan zones page.'
  )
  const save = async () => {
    if (!choice.sensorId) {
      setError(t('scope.sensor.errPick', 'Choose a sensor.'))
      return
    }
    setSaving(true)
    setError(null)
    try {
      const out = await chooseScopeSensor(entry.id ?? '', choice.sensorId)
      if (out?.sensor === 'failed') {
        setError(failed)
        return
      }
      await invalidateScopeAndZonesCache()
      if (out?.sensor === 'not_needed' && out.status !== 'active' && out.status !== 'pending') {
        // The refreshed row has no question any more, and this dialog goes with it.
        toast.warning(
          t(
            'scope.sensor.notInEffect',
            'This entry is not in effect any more, so no sensor was saved.'
          )
        )
        onClose()
        return
      }
      toast.success(t('scope.sensor.saved', 'Sensor saved'))
      onClose()
    } catch (err) {
      setError(scopeErrorMessage(t, err, failed))
    } finally {
      setSaving(false)
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('scope.sensor.choose', 'Choose sensor')}</DialogTitle>
          <DialogDescription className="break-words">{entry.pattern}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <ScopeSensorField choice={choice} allowLater={false} />
        </DialogBody>
        <DialogSubmitError message={error} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={saving}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button onClick={() => void save()} disabled={saving || choice.sensors.length === 0}>
            {saving && <Loader2 className="h-4 w-4 animate-spin" />}
            {t('common.save', 'Save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Tells after an add what is still missing for the range. */
export function useScopeSensorToast() {
  const { t } = useTranslation()
  return (state: string | undefined) => {
    if (state === 'failed')
      toast.warning(
        t('scope.sensor.addedFailed', 'The entry is saved, but its sensor is not. Choose it again.')
      )
    else if (state === 'missing')
      toast.warning(t('scope.sensor.missing', 'No sensor reaches this range'))
  }
}

/** Forgets the choice when the form opens again. */
export function useResetSensorChoice(open: boolean, setValue: (v: string) => void) {
  useEffect(() => {
    if (open) setValue('')
  }, [open, setValue])
}
