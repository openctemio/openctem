'use client'

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'

import { PERSON_CLOSURE_REASONS, closureReasonLabel } from '../lib/closure'
import type { FindingStatus } from '../types'

/**
 * The reason a person gives for closing findings without a fix: the
 * closure reason catalog of the status (false-positive justifications for
 * false_positive, accepted-risk reasons for accepted). One picker for every
 * flow that asks for it (a dismissal, an exception, a suppression rule), so
 * the choices and their plain-word labels stay the same everywhere.
 */
export function ClosureReasonSelect({
  id,
  status,
  value,
  onChange,
  error,
  required,
}: {
  id: string
  /** The closure status whose reasons are offered. */
  status: Extract<FindingStatus, 'false_positive' | 'accepted'>
  value: string
  onChange: (reason: string) => void
  /** Shown under the field, wired to the control for screen readers. */
  error?: string | null
  required?: boolean
}) {
  const { t } = useTranslation()
  const reasons = PERSON_CLOSURE_REASONS[status] ?? []
  const err = fieldErrorProps(id, error)
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>
        {t('findings.approvalDialog.reason', 'Reason')}
        {required && <span className="text-destructive"> *</span>}
      </Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger id={id} {...err.control}>
          <SelectValue
            placeholder={t('findings.approvalDialog.reasonPlaceholder', 'Choose a reason')}
          />
        </SelectTrigger>
        <SelectContent>
          {reasons.map((r) => (
            <SelectItem key={r} value={r}>
              {closureReasonLabel(t, r)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <FieldError {...err.message} />
    </div>
  )
}

/** Whether a reason belongs to the catalog of a status. */
export function isClosureReasonOf(
  status: Extract<FindingStatus, 'false_positive' | 'accepted'>,
  reason: string
): boolean {
  return (PERSON_CLOSURE_REASONS[status] ?? []).some((r) => r === reason)
}
