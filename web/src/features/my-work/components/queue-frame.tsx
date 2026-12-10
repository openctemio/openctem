'use client'

import type { ReactNode } from 'react'
import Link from '@/components/link'
import { safeInternalHref } from '@/lib/safe-href'
import { useTranslation } from '@/context/i18n-provider'
import { formatCount } from '@/lib/format-metric'

/**
 * The card every My Work queue sits in: a toolbar line (the queue's locked
 * rule and quick chips at the start; the result count and the queue's
 * actions at the end), the rows, and a footer with the queue's rule and keys.
 */
export function QueueFrame({
  label,
  toolbar,
  primary,
  secondary,
  footer,
  shown,
  total,
  moreHref,
  children,
}: {
  label: string
  /** Locked and quick chips (start of the toolbar line). */
  toolbar?: ReactNode
  /** The one primary action of the queue. */
  primary?: ReactNode
  /** Other actions (View all, Triage these). */
  secondary?: ReactNode
  footer?: ReactNode
  /** Rows on screen, and how many the queue holds. */
  shown: number
  total: number
  /** The full list behind the shown rows, linked beside the count. */
  moreHref?: string
  children: ReactNode
}) {
  const { t, locale } = useTranslation()
  // The count is the list title row's; this line says only when the queue
  // holds more than is on screen.
  const note =
    total > shown
      ? t('myWork.topOf', 'Top {shown} of {total}', {
          shown,
          total: formatCount(total, locale),
        })
      : null
  return (
    <section aria-label={label} className="min-w-0 overflow-hidden rounded-lg border bg-card">
      <div className="flex min-w-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        {/* The chips give way first, so the queue's action keeps the line's
            end on a phone instead of a line of its own. */}
        <div className="flex min-w-0 flex-1 basis-40 flex-wrap items-center gap-1.5">{toolbar}</div>
        <div className="ms-auto flex shrink-0 flex-wrap items-center gap-2">
          <span className="text-meta text-muted-foreground tabular-nums" aria-live="polite">
            {note}
          </span>
          {note && moreHref && (
            <Link
              href={safeInternalHref(moreHref) ?? '/findings'}
              className="text-meta underline-offset-4 hover:underline"
            >
              {t('myWork.viewAllCount', 'View all {total} in Findings', {
                total: formatCount(total, locale),
              })}
            </Link>
          )}
          {secondary}
          {primary}
        </div>
      </div>
      {children}
      {footer && (
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t px-4 py-2 text-meta text-muted-foreground">
          {footer}
        </div>
      )}
    </section>
  )
}
