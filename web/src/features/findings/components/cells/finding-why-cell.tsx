'use client'

import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { priorityReasonFirst, priorityReasonText } from '@/features/findings/lib/priority-reason'

/**
 * The Why cell of a findings row: the first part of the priority reason the
 * server wrote, worded in the page's language. The whole reason is the
 * tooltip; a screen reader hears the whole reason once (the short part is
 * hidden from it). The reason is plain text from the server, rendered as
 * React text. No reason: the table's empty cell.
 */
export function FindingWhyCell({ reason }: { reason: string | null | undefined }) {
  const { t } = useTranslation()
  const first = priorityReasonFirst(reason, t)
  if (!first) return <EmptyCell title={t('findings.why.none', 'No reason given')} />
  const full = priorityReasonText(reason, t)
  return (
    // `relative`: the whole reason kept for screen readers (placed at the end
    // of the long line) is then clipped by this cell's box. Without it, it is
    // placed against the table frame and reaches past the frame's edge.
    <span
      data-slot="finding-why-cell"
      title={full}
      className="relative block min-w-0 truncate text-sm"
    >
      <span data-slot="finding-why-first" aria-hidden="true">
        {first}
      </span>
      <span className="sr-only">{full}</span>
    </span>
  )
}
