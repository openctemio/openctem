'use client'

import { useTranslation } from '@/context/i18n-provider'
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
          <dl className="grid grid-cols-2 gap-4">
            <div className="min-w-0">
              <dt className="text-cap text-muted-foreground">
                {t('auditLog.detail.before', 'Before')}
              </dt>
              <dd className="[overflow-wrap:anywhere] text-muted-foreground">{show(c.before)}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-cap text-muted-foreground">
                {t('auditLog.detail.after', 'After')}
              </dt>
              <dd className="[overflow-wrap:anywhere]">{show(c.after)}</dd>
            </div>
          </dl>
        </li>
      ))}
    </ul>
  )
}
