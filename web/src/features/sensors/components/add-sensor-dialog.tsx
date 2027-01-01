'use client'

import { Plus, ShieldCheck } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useTranslation } from '@/context/i18n-provider'
import type { Sensor } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'

import { SensorDialogBody } from './sensor-dialog-body'
import { SensorOnboardingPanel } from './sensor-onboarding-panel'

/** The page-header entry point; hidden without sensors:pair. */
export function AddSensorButton({
  onClick,
  compact = false,
}: {
  onClick: () => void
  /**
   * In a page header: an icon button that keeps its name on a phone, the
   * label from 768 px.
   */
  compact?: boolean
}) {
  const { t } = useTranslation()
  const canPair = useHasPermission(Permission.SensorsPair)
  if (!canPair) return null
  if (compact) {
    return (
      <Button size="sm" iconOnlyBelow="md" onClick={onClick} aria-label={t('sensors.onboard.add')}>
        <Plus className="h-4 w-4" aria-hidden />
        <span className="sr-only md:not-sr-only">{t('sensors.onboard.add')}</span>
      </Button>
    )
  }
  return (
    <Button size="sm" onClick={onClick}>
      <Plus className="h-4 w-4" />
      {t('sensors.onboard.add')}
    </Button>
  )
}

/** Page-header link to the approve page (/activate); hidden without sensors:pair, as the route is. */
export function ApproveSensorButton() {
  const { t } = useTranslation()
  const canPair = useHasPermission(Permission.SensorsPair)
  if (!canPair) return null
  return (
    <Button asChild variant="outline" size="sm" iconOnlyBelow="md">
      <Link href="/activate" aria-label={t('sensors.list.approve')}>
        <ShieldCheck className="h-4 w-4" aria-hidden />
        <span className="sr-only md:not-sr-only">{t('sensors.list.approve')}</span>
      </Link>
    </Button>
  )
}

/** "Add sensor" from the page header: the onboarding panel in a dialog. */
export function AddSensorDialog({
  open,
  onOpenChange,
  canInstallWithKey,
  onInstallWithKey,
  onOpenSensor,
  footer,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  canInstallWithKey?: boolean
  onInstallWithKey?: () => void
  onOpenSensor?: (sensor: Sensor) => void
  /** Under the ways to add: where things that are not sensors are (CI pipelines). */
  footer?: React.ReactNode
}) {
  const { t } = useTranslation()
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>{t('sensors.onboard.add')}</DialogTitle>
          <DialogDescription>{t('sensors.onboard.description')}</DialogDescription>
        </DialogHeader>
        <SensorDialogBody className="py-4">
          <SensorOnboardingPanel
            canInstallWithKey={canInstallWithKey}
            onInstallWithKey={onInstallWithKey}
            onOpenSensor={onOpenSensor}
            onDone={() => onOpenChange(false)}
          />
          {footer}
        </SensorDialogBody>
      </DialogContent>
    </Dialog>
  )
}
