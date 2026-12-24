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
          'Lowering it can lower the priority of its findings; say why.'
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

/**
 * What Critical does to the assets of a unit or service: the classifier treats
 * them as crown jewels (server/internal/app/finding/priority_classification.go).
 * Shown under the control while Critical is chosen.
 */
export function CriticalAssetsNote({ id, criticality }: { id: string; criticality: string }) {
  const { t } = useTranslation()
  if (criticality !== 'critical') return null
  return (
    <p id={id} className="text-xs text-muted-foreground">
      {t(
        'businessContext.criticalNote',
        'When findings are ranked, its assets count as crown jewels: a known exploited vulnerability on them is P0, even when it cannot be reached.'
      )}
    </p>
  )
}
