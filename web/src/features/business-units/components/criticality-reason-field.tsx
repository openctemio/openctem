'use client'

import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'

/**
 * The reason asked for when an edit lowers the criticality of a business
 * unit or service (it is kept in the audit log). Shared by both forms.
 */
export function CriticalityReasonField({
  id,
  value,
  onChange,
  error,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  error?: string
}) {
  const { t } = useTranslation()
  const err = fieldErrorProps(id, error)
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{t('businessContext.lower.reason', 'Why lower it? *')}</Label>
      <Textarea
        id={id}
        value={value}
        maxLength={1000}
        rows={2}
        onChange={(e) => onChange(e.target.value)}
        {...err.control}
      />
      <p className="text-xs text-muted-foreground">
        {t(
          'businessContext.lower.help',
          'Lowering it can lower the priority of findings on its assets. The reason goes to the audit log.'
        )}
      </p>
      <FieldError {...err.message} />
    </div>
  )
}

/** The note shown instead of the control when the caller may not change it. */
export function ContextLockedNote() {
  const { t } = useTranslation()
  return (
    <p className="text-xs text-muted-foreground">
      {t(
        'businessContext.lower.locked',
        'Only an owner, an admin or a program lead can change criticality, parent or assets.'
      )}
    </p>
  )
}
