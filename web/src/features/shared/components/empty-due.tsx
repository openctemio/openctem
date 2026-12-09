'use client'

import { EmptyCell } from './empty-cell'
import { useTranslation } from '@/context/i18n-provider'

/**
 * A due date, deadline or end date that is not set: the shared empty value
 * with the one wording for it ("No due date"). Every list, sheet and card that
 * can lack a due date draws it here, so the word does not differ by page.
 */
export function EmptyDue({ className }: { className?: string }) {
  const { t } = useTranslation()
  return <EmptyCell className={className} title={t('common.emptyDue.title', 'No due date')} />
}
