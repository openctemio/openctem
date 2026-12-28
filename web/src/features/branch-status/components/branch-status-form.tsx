'use client'

import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsRow, SettingsSection } from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  MAX_STALE_DAYS,
  MIN_STALE_DAYS,
  parseStaleDays,
  updateBranchStateSettings,
  type BranchStateSettings,
} from '../api'

export interface BranchStatusFormStatus {
  dirty: boolean
  submitting: boolean
}

export function BranchStatusForm({
  initial,
  formId,
  canEdit,
  onSaved,
  onStatusChange,
}: {
  initial: BranchStateSettings
  formId: string
  canEdit: boolean
  onSaved?: (s: BranchStateSettings) => void
  onStatusChange?: (s: BranchStatusFormStatus) => void
}) {
  const { t } = useTranslation()
  const [raw, setRaw] = useState(String(initial.stale_after_days))
  const [submitting, setSubmitting] = useState(false)
  const days = parseStaleDays(raw)
  const dirty = raw !== String(initial.stale_after_days)

  useEffect(() => {
    onStatusChange?.({ dirty, submitting })
  }, [dirty, submitting, onStatusChange])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canEdit || days === null) return
    setSubmitting(true)
    try {
      const saved = await updateBranchStateSettings(days)
      toast.success(t('settings.branchStatus.saved', 'Branch status saved.'))
      onSaved?.(saved)
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('settings.branchStatus.saveFailed', 'The branch status could not be saved.')
        )
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form id={formId} onSubmit={submit} className="flex min-w-0 flex-col gap-section">
      <SettingsSection
        framed
        title={t('settings.branchStatus.section', 'Not scanned')}
        description={t(
          'settings.branchStatus.help',
          "An open finding on a branch that was not scanned for longer than this reads 'Not scanned since <date>' on the finding page. It changes no status."
        )}
      >
        <SettingsRow
          label={
            <label htmlFor="branch-stale-days">
              {t('settings.branchStatus.days', 'Days without a scan')}
            </label>
          }
          hint={
            days === null ? (
              <span id="branch-stale-days-error" role="alert" className="text-destructive">
                {t('settings.branchStatus.range', 'Enter a whole number from {min} to {max}.', {
                  min: MIN_STALE_DAYS,
                  max: MAX_STALE_DAYS,
                })}
              </span>
            ) : undefined
          }
        >
          <Input
            id="branch-stale-days"
            type="number"
            inputMode="numeric"
            min={MIN_STALE_DAYS}
            max={MAX_STALE_DAYS}
            value={raw}
            disabled={!canEdit}
            aria-invalid={days === null}
            aria-describedby={days === null ? 'branch-stale-days-error' : undefined}
            className="w-field-short"
            onChange={(e) => setRaw(e.target.value)}
          />
        </SettingsRow>
      </SettingsSection>
    </form>
  )
}
