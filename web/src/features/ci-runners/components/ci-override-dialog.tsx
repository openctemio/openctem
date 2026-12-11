'use client'

/**
 * The break-glass dialog: let one commit of one repository pass the CI gate
 * for a limited time (api RFC-051). Opened from the gate settings (empty) or
 * from a failed run (repository and commit prefilled). The API requires the
 * CI override permission and a fresh step-up; this dialog is not the
 * authority.
 */

import { useEffect, useState } from 'react'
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
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { CIRepositoryPicker } from './ci-repository-picker'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useCreateGateOverride } from '../api/use-ci'

export interface CIOverrideDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Prefill (a failed run's repository and commit). */
  initialAssetId?: string
  initialSha?: string
  onCreated?: () => void
}

export function CIOverrideDialog({
  open,
  onOpenChange,
  initialAssetId = '',
  initialSha = '',
  onCreated,
}: CIOverrideDialogProps) {
  const { t } = useTranslation()
  const { trigger: create, isMutating } = useCreateGateOverride()
  const [assetId, setAssetId] = useState(initialAssetId)
  const [sha, setSha] = useState(initialSha)
  const [reason, setReason] = useState('')
  const [hours, setHours] = useState('24')
  // A field says what is wrong once the person has been in it (typed or left
  // it), so the greyed button is never the only sign.
  const [touched, setTouched] = useState<Record<string, boolean>>({})
  const touch = (k: string) => setTouched((prev) => ({ ...prev, [k]: true }))

  // Each opening starts from the prefill, never from a previous draft.
  useEffect(() => {
    if (open) {
      setAssetId(initialAssetId)
      setSha(initialSha)
      setReason('')
      setHours('24')
      setTouched({})
    }
  }, [open, initialAssetId, initialSha])

  const hoursValue = Number(hours)
  const shaOk = /^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(sha.trim())
  const reasonOk = reason.trim().length >= 10
  const hoursOk =
    hours.trim() !== '' && Number.isInteger(hoursValue) && hoursValue >= 1 && hoursValue <= 168
  const invalid = !assetId.trim() || !shaOk || !reasonOk || !hoursOk
  const errShow = (k: string, ok: boolean) => touched[k] && !ok

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('scans.ci.breakGlass.tab', 'Break-glass')}</DialogTitle>
          <DialogDescription>
            {t(
              'scans.ci.breakGlass.dialogDescription',
              'The commit passes the gate until the override expires or is revoked.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-3">
            <Field label={t('scans.ci.col.repository', 'Repository')} id="ov-asset">
              <CIRepositoryPicker id="ov-asset" value={assetId} onChange={setAssetId} />
            </Field>
            <Field
              label={t('scans.ci.breakGlass.commit', 'Commit')}
              id="ov-sha"
              hint={t(
                'scans.ci.breakGlass.commitHint',
                'The full commit id (40 or 64 characters). The override covers exactly this commit.'
              )}
              error={
                errShow('sha', shaOk)
                  ? t(
                      'scans.ci.breakGlass.errCommit',
                      'Use the full commit id: 40 or 64 letters and digits (0 to 9, a to f).'
                    )
                  : undefined
              }
            >
              <Input
                id="ov-sha"
                className="font-mono"
                value={sha}
                {...fieldErrorProps('ov-sha', errShow('sha', shaOk) ? 'x' : undefined).control}
                onChange={(e) => setSha(e.target.value)}
                onBlur={() => touch('sha')}
              />
            </Field>
            <Field
              label={t('scans.ci.breakGlass.reason', 'Reason')}
              id="ov-reason"
              hint={t(
                'scans.ci.breakGlass.reasonHint',
                'At least 10 characters; recorded in the audit log.'
              )}
              error={
                errShow('reason', reasonOk)
                  ? t('scans.ci.breakGlass.errReason', 'Write at least 10 characters.')
                  : undefined
              }
            >
              <Textarea
                id="ov-reason"
                value={reason}
                {...fieldErrorProps('ov-reason', errShow('reason', reasonOk) ? 'x' : undefined)
                  .control}
                onChange={(e) => setReason(e.target.value)}
                onBlur={() => touch('reason')}
              />
            </Field>
            <Field
              label={t('scans.ci.breakGlass.hours', 'Hours (1 to 168)')}
              id="ov-hours"
              error={
                errShow('hours', hoursOk)
                  ? t(
                      'scans.ci.breakGlass.errHours',
                      'Enter a whole number of hours from 1 to 168.'
                    )
                  : undefined
              }
            >
              <Input
                id="ov-hours"
                inputMode="numeric"
                value={hours}
                {...fieldErrorProps('ov-hours', errShow('hours', hoursOk) ? 'x' : undefined)
                  .control}
                onChange={(e) => setHours(e.target.value)}
                onBlur={() => touch('hours')}
              />
            </Field>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button
            variant="destructive"
            disabled={invalid || isMutating}
            onClick={async () => {
              try {
                await create({
                  repository_asset_id: assetId.trim(),
                  commit_sha: sha.trim(),
                  reason: reason.trim(),
                  expires_in_hours: hoursValue,
                })
                toast.success(t('scans.ci.breakGlass.created', 'Override created'), {
                  description: t(
                    'scans.ci.breakGlass.rerun',
                    'Re-run the pipeline on this commit: its next run passes the gate and the check turns green.'
                  ),
                })
                onOpenChange(false)
                onCreated?.()
              } catch (e) {
                toast.error(getErrorMessage(e))
              }
            }}
          >
            {t('scans.ci.breakGlass.submit', 'Override the gate')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function Field({
  label,
  id,
  hint,
  error,
  children,
}: {
  label: string
  id: string
  hint?: string
  error?: string
  children: React.ReactNode
}) {
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      {children}
      <FieldError {...fieldErrorProps(id, error).message} />
      {!error && hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}
