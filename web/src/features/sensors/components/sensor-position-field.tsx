'use client'

/**
 * Where a sensor stands: inside the network it scans, or on the internet.
 * One question for the approval form, the sensor's details and the console.
 * Only results from the internet count as the view from outside, so nothing
 * is filled in for a sensor nobody answered for.
 */

import { useCallback, useId, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'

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
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { invalidateSensorsCache, setSensorPosition } from '@/lib/api/sensor-hooks'
import type { Sensor, SensorPosition } from '@/lib/api/sensor-types'

const POSITIONS: SensorPosition[] = ['inside', 'outside']

/** The name of a position; "Not known" when nobody said it. */
export function usePositionLabel() {
  const { t } = useTranslation()
  return useCallback(
    (p?: string) =>
      p === 'inside'
        ? t('sensors.position.inside', 'Inside the network')
        : p === 'outside'
          ? t('sensors.position.outside', 'On the internet')
          : t('sensors.position.unknown', 'Not known'),
    [t]
  )
}

export function SensorPositionField({
  value,
  onChange,
  disabled,
}: {
  /** undefined: nobody answered yet, and nothing is preselected. */
  value?: SensorPosition
  onChange: (p: SensorPosition) => void
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const label = usePositionLabel()
  const id = useId()
  const hints: Record<SensorPosition, string> = {
    inside: t(
      'sensors.position.insideHint',
      'Results are labelled “Scanned from inside the network”.'
    ),
    outside: t('sensors.position.outsideHint', 'Results count as the view from outside.'),
  }
  return (
    <div className="space-y-2" data-testid="sensor-position">
      <p id={`${id}-label`} className="text-sm font-medium">
        {t('sensors.position.question', 'Where does this sensor stand?')}
      </p>
      <RadioGroup
        value={value ?? ''}
        onValueChange={(v) => onChange(v as SensorPosition)}
        disabled={disabled}
        aria-labelledby={`${id}-label`}
        className="gap-2"
      >
        {POSITIONS.map((p) => (
          <div key={p} className="flex items-start gap-2">
            <RadioGroupItem
              value={p}
              id={`${id}-${p}`}
              className="mt-0.5"
              aria-describedby={`${id}-${p}-hint`}
            />
            <div className="min-w-0">
              <Label htmlFor={`${id}-${p}`} className="font-normal">
                {label(p)}
              </Label>
              <p id={`${id}-${p}-hint`} className="text-xs text-muted-foreground">
                {hints[p]}
              </p>
            </div>
          </div>
        ))}
      </RadioGroup>
    </div>
  )
}

/** The value in the sensor's details, with the way to say or change it. */
export function SensorPositionValue({ sensor, canManage }: { sensor: Sensor; canManage: boolean }) {
  const { t } = useTranslation()
  const label = usePositionLabel()
  const [open, setOpen] = useState(false)
  return (
    <span className="flex flex-wrap items-baseline gap-x-2">
      <span className={sensor.position ? undefined : 'text-muted-foreground'}>
        {label(sensor.position)}
      </span>
      {canManage && sensor.status !== 'revoked' && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="h-auto p-0"
          onClick={() => setOpen(true)}
        >
          {sensor.position
            ? t('sensors.position.change', 'Change')
            : t('sensors.position.set', 'Set where it stands')}
        </Button>
      )}
      {open && <SensorPositionDialog sensor={sensor} onClose={() => setOpen(false)} />}
    </span>
  )
}

function SensorPositionDialog({ sensor, onClose }: { sensor: Sensor; onClose: () => void }) {
  const { t } = useTranslation()
  const [value, setValue] = useState(sensor.position)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const unchanged = value === sensor.position

  const save = async () => {
    if (!value) return
    setBusy(true)
    setError(null)
    try {
      await setSensorPosition(sensor.id, value)
      await invalidateSensorsCache()
      toast.success(t('sensors.position.saved', 'Saved where {name} stands', { name: sensor.name }))
      onClose()
    } catch (err) {
      setError(getErrorMessage(err, t('sensors.position.saveFailed', 'Could not save. Try again.')))
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(next) => !next && !busy && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="break-words">{sensor.name}</DialogTitle>
          <DialogDescription>
            {t(
              'sensors.position.fromNowOn',
              'For work it takes from now on. What it reported before keeps its label.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-3">
          <SensorPositionField value={value} onChange={setValue} disabled={busy} />
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button type="button" onClick={() => void save()} disabled={busy || unchanged}>
            {busy && <Loader2 className="h-4 w-4 animate-spin" />}
            {t('common.save', 'Save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
