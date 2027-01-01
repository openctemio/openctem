'use client'

/**
 * Checklist items assigned to me (server/docs/architecture/my-work.md): one
 * row per checklist with items that have no result, its figure the one the
 * campaign's tab shows after the click. Nothing is drawn without such a row.
 */

import { ChevronRight, ListChecks } from 'lucide-react'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { safeHref } from '@/lib/safe-href'
import { checklistHref, type AssignedChecklist } from '../lib/queues'

export function ChecklistRows({ rows }: { rows: AssignedChecklist[] }) {
  const { t } = useTranslation()
  if (rows.length === 0) return null
  return (
    <ul
      aria-label={t('myWork.checklists.label', 'Checklist items assigned to you')}
      className="divide-y rounded-lg border bg-card"
    >
      {rows.map((row) => (
        <li key={row.checklist_id}>
          <Link
            href={safeHref(checklistHref(row)) ?? '/campaigns'}
            className="flex items-center gap-3 px-3 py-2.5 hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          >
            <ListChecks className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span className="min-w-0 flex-1">
              <span className="block text-sm font-medium">
                {t('myWork.checklists.title', 'Checklist, {count} items left', {
                  count: row.items_left,
                })}
              </span>
              <span className="block text-xs wrap-break-word text-muted-foreground">
                {row.campaign_name}, {row.checklist_name}
              </span>
            </span>
            <ChevronRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          </Link>
        </li>
      ))}
    </ul>
  )
}
