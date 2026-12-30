'use client'

import { useTranslation } from '@/context/i18n-provider'
import { breakLongWords } from '@/features/shared/components/break-text'
import { DetailField, DetailFieldGrid } from '@/features/shared/components/detail-sheet'
import {
  auditFieldLabel,
  HIDDEN_VALUE,
  type AuditFieldChange,
} from '@/features/organization/lib/audit-changes'

/** What an audit event changed: each field with its value before and after. */
export function AuditChangesList({ changes }: { changes: AuditFieldChange[] }) {
  const { t } = useTranslation()
  const show = (value: unknown): string => {
    if (value === undefined || value === null || value === '') {
      return t('auditLog.detail.notSet', 'Not set')
    }
    if (value === HIDDEN_VALUE) return t('auditLog.detail.hiddenValue', 'Changed, value not shown')
    if (value === true) return t('auditLog.detail.yes', 'Yes')
    if (value === false) return t('auditLog.detail.no', 'No')
    if (Array.isArray(value) && value.every((v) => typeof v !== 'object')) {
      return value.length ? value.join(', ') : t('auditLog.detail.emptyList', 'Empty list')
    }
    return typeof value === 'object' ? JSON.stringify(value) : String(value)
  }
  return (
    <ul className="divide-y rounded-lg border">
      {changes.map((c) => (
        <li key={c.field} className="space-y-1.5 px-3 py-2.5 text-sm">
          <p className="font-medium break-words" title={c.field}>
            {auditFieldLabel(c.field)}
          </p>
          <DetailFieldGrid className="grid-cols-2">
            <DetailField label={t('auditLog.detail.before', 'Before')}>
              <span className="break-words">{breakLongWords(show(c.before))}</span>
            </DetailField>
            <DetailField label={t('auditLog.detail.after', 'After')}>
              <span className="break-words">{breakLongWords(show(c.after))}</span>
            </DetailField>
          </DetailFieldGrid>
        </li>
      ))}
    </ul>
  )
}
