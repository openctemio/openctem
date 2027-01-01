'use client'

/**
 * System > Platform scanning: instance scan zones (RFC-100 §6.1). A zone is
 * a set of private ranges, the shared sensors that serve it and the
 * organizations it is assigned to: an organization's internal targets go to
 * shared sensors only inside a zone assigned to it, and only while "Shared
 * sensors may scan internal zones" is on. Any administrator sees the zones;
 * a super admin changes them with a reason and an authenticator code.
 */

import { useId, useState, type FormEvent } from 'react'
import { Loader2, Plus } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { isCodeRefusal, ReasonAndCodeFields, useReasonAndCode } from './step-up-code-hint'
import { AdminApiError } from '@console/lib/admin-api/client'
import {
  createInstanceScanZone,
  deleteInstanceScanZone,
  setInstanceScanZoneOrganizations,
  setInstanceScanZoneSensors,
  updateInstanceScanZone,
  type InstanceScanZone,
} from '../api/use-instance-scan-zones'
import { RoleRequiredNotice } from './role-required-notice'
import { EmptyState } from '@/features/shared/components/empty-state'

/** Splits a textarea into trimmed, non-empty, distinct lines. */
export function lines(value: string): string[] {
  return Array.from(
    new Set(
      value
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
  )
}

function sameSet(a: string[], b: string[]) {
  return a.length === b.length && a.every((v) => b.includes(v))
}

export interface InstanceScanZonesCardProps {
  zones: InstanceScanZone[]
  canEdit: boolean
  onChanged: () => Promise<unknown> | void
}

export function InstanceScanZonesCard({ zones, canEdit, onChanged }: InstanceScanZonesCardProps) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState<InstanceScanZone | 'new' | null>(null)

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <CardTitle>{t('admin.instanceZones.title')}</CardTitle>
            <CardDescription>{t('admin.instanceZones.desc')}</CardDescription>
          </div>
          {canEdit && (
            <Button size="sm" variant="outline" onClick={() => setEditing('new')}>
              <Plus className="me-2 size-4" />
              {t('admin.instanceZones.add')}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {zones.length === 0 ? (
          <EmptyState
            card={false}
            // Under the card's own title and description: a short block.
            className="py-2"
            title={t('admin.instanceZones.emptyTitle')}
            description={t('admin.instanceZones.empty')}
          />
        ) : (
          <ul className="divide-y rounded-md border">
            {zones.map((z) => (
              <li key={z.id} className="flex flex-wrap items-center justify-between gap-3 p-3">
                <div className="min-w-0 space-y-1">
                  <p className="font-medium break-words">{z.name}</p>
                  <p className="text-body break-words text-muted-foreground">
                    {z.ranges.join(', ')}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Badge variant="secondary">
                      {t('admin.instanceZones.sensorCount', undefined, {
                        count: z.sensor_ids.length,
                      })}
                    </Badge>
                    <Badge variant="secondary">
                      {t('admin.instanceZones.orgCount', undefined, {
                        count: z.organization_ids.length,
                      })}
                    </Badge>
                  </div>
                </div>
                {canEdit && (
                  <Button size="sm" variant="outline" onClick={() => setEditing(z)}>
                    {t('admin.instanceZones.edit')}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
        <p className="text-sm text-muted-foreground">{t('admin.instanceZones.signedHint')}</p>
        {!canEdit && <RoleRequiredNotice needed="super_admin" />}
      </CardContent>
      {editing && (
        <ZoneDialog
          zone={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null)
            await onChanged()
          }}
        />
      )}
    </Card>
  )
}

function ZoneDialog({
  zone,
  onClose,
  onSaved,
}: {
  zone: InstanceScanZone | null
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const { t } = useTranslation()
  const id = useId()
  const [name, setName] = useState(zone?.name ?? '')
  const [description, setDescription] = useState(zone?.description ?? '')
  const [ranges, setRanges] = useState((zone?.ranges ?? []).join('\n'))
  const [sensors, setSensors] = useState((zone?.sensor_ids ?? []).join('\n'))
  const [orgs, setOrgs] = useState((zone?.organization_ids ?? []).join('\n'))
  // Mounted only while the dialog is open, so it starts empty every time.
  const rc = useReasonAndCode(true, { rideWindow: true, fillReason: true })
  const [busy, setBusy] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // A key alone does not confirm here: a code, or the open window.
  const codeGiven = rc.codeHidden || rc.code.trim().length >= 6

  const ready = name.trim() !== '' && lines(ranges).length > 0 && rc.reasonOk && codeGiven

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
      toast.success(t('admin.instanceZones.saved'))
      await onSaved()
    } catch (e) {
      setError(
        e instanceof AdminApiError || e instanceof Error
          ? e.message
          : t('admin.instanceZones.saveFailed')
      )
      // A code is good for one request: whatever came back, type a new one.
      if (isCodeRefusal(e)) rc.revealCode()
      rc.setCode('')
    } finally {
      setBusy(false)
      setConfirmDelete(false)
    }
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const confirm = { reason: rc.reason.trim(), totp_code: rc.submitCode }
    void run(async () => {
      const body = {
        name: name.trim(),
        description: description.trim(),
        ranges: lines(ranges),
        ...confirm,
      }
      const saved = zone
        ? await updateInstanceScanZone(zone.id, body)
        : await createInstanceScanZone(body)
      // The first request confirmed the code; the next ones run in the
      // console session's step-up window.
      if (!sameSet(lines(sensors), saved.sensor_ids)) {
        await setInstanceScanZoneSensors(saved.id, { ids: lines(sensors), ...confirm })
      }
      if (!sameSet(lines(orgs), saved.organization_ids)) {
        await setInstanceScanZoneOrganizations(saved.id, { ids: lines(orgs), ...confirm })
      }
    })
  }

  const remove = () => {
    if (!zone) return undefined
    return run(() =>
      deleteInstanceScanZone(zone.id, { reason: rc.reason.trim(), totp_code: rc.submitCode })
    )
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent size="lg">
        <DialogForm onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>
              {zone ? t('admin.instanceZones.editTitle') : t('admin.instanceZones.addTitle')}
            </DialogTitle>
            <DialogDescription>{t('admin.instanceZones.dialogDesc')}</DialogDescription>
          </DialogHeader>
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor={`${id}-name`}>{t('admin.instanceZones.name')}</Label>
              <Input
                id={`${id}-name`}
                value={name}
                maxLength={100}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${id}-desc`}>{t('admin.instanceZones.description')}</Label>
              <Input
                id={`${id}-desc`}
                value={description}
                maxLength={1000}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${id}-ranges`}>{t('admin.instanceZones.ranges')}</Label>
              <Textarea
                id={`${id}-ranges`}
                rows={3}
                value={ranges}
                onChange={(e) => setRanges(e.target.value)}
              />
              <p className="text-sm text-muted-foreground">{t('admin.instanceZones.rangesHint')}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${id}-sensors`}>{t('admin.instanceZones.sensors')}</Label>
              <Textarea
                id={`${id}-sensors`}
                rows={2}
                value={sensors}
                onChange={(e) => setSensors(e.target.value)}
              />
              <p className="text-sm text-muted-foreground">
                {t('admin.instanceZones.sensorsHint')}
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${id}-orgs`}>{t('admin.instanceZones.organizations')}</Label>
              <Textarea
                id={`${id}-orgs`}
                rows={2}
                value={orgs}
                onChange={(e) => setOrgs(e.target.value)}
              />
              <p className="text-sm text-muted-foreground">
                {t('admin.instanceZones.organizationsHint')}
              </p>
            </div>
            <ReasonAndCodeFields id={id} state={rc} codeRequired />
          </DialogBody>
          <DialogSubmitError message={error} />
          <DialogFooter className="flex-wrap gap-2">
            {zone && (
              <Button
                type="button"
                variant="destructive"
                className="me-auto"
                disabled={busy || !rc.reasonOk || (!rc.codeHidden && rc.code.trim().length < 6)}
                onClick={() => setConfirmDelete(true)}
              >
                {t('admin.instanceZones.delete')}
              </Button>
            )}
            <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
              {t('admin.instanceZones.cancel')}
            </Button>
            <Button type="submit" disabled={busy || !ready}>
              {busy && <Loader2 className="me-1.5 size-4 animate-spin" />}
              {t('admin.scanPolicy.save')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
      {zone && (
        <ConfirmDialog
          open={confirmDelete}
          onOpenChange={setConfirmDelete}
          destructive
          title={t('admin.instanceZones.deleteTitle', 'Delete the scan zone {name}?', {
            name: zone.name,
          })}
          desc={t(
            'admin.instanceZones.deleteDesc',
            'Organizations assigned to this zone can no longer send internal targets to shared sensors through it. Its ranges and sensor and organization assignments are removed. You can create the zone again.'
          )}
          confirmText={t('admin.instanceZones.deleteButton', 'Delete scan zone')}
          typeToConfirm={zone.name.trim() && zone.name.length <= 64 ? zone.name : zone.id}
          handleConfirm={remove}
        />
      )}
    </Dialog>
  )
}
