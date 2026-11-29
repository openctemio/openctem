'use client'

import type { ReactNode } from 'react'
import Link from '@/components/link'
import { ChevronRight } from 'lucide-react'
import { Checkbox } from '@/components/ui/checkbox'
import { cn } from '@/lib/utils'
import { safeHref } from '@/lib/safe-href'
import type { MobileRowSelection } from '../data-table/data-table'
import { MetaLine } from '../text-layout'

/**
 * A queue item on a phone, laid out like every other phone card of a list:
 * the row's name and state on the first line, the controls at the end of
 * the card, and the text always at the full card width.
 *
 *   [ ] Title, up to two lines .......................... [State]
 *       (a title too long to share its line takes the full width, and the
 *       state moves under it: never a title cut beside a chip)
 *       The reason, two lines at most
 *       Key fact ...................................... [Approve] [...]
 *       (a key fact too long to share the line takes the full width, and the
 *       controls move to their own line under it, at the end)
 *
 * - `state`: the state chip at the end of the title line (Pending, the
 *   severity of a finding waiting to close).
 * - `meta`: the key facts, most important first. The first shares the line
 *   with `actions`; the rest wrap on a line of their own under the reason
 *   (words wrap, nothing is cut with an ellipsis). A card with no controls
 *   keeps all of them on one wrapping line.
 * - `actions`: the decision controls (`QueueDecisionActions layout="card"`:
 *   the main action and More) at the end of the facts line.
 * - `href`: where the item opens. When `actions` draws nothing (no
 *   permission, a decided request) a chevron to it stands in their place, so
 *   the end of the card still says what a tap does. The chevron is a pointer
 *   target only: the title is the item's link for the keyboard and screen
 *   readers.
 * - `selection`: the row's checkbox in the list's select mode (the second
 *   argument of `DataTable`'s `mobileRow`), named by `selectLabel`.
 */
export function QueueCard({
  title,
  state,
  meta,
  reason,
  actions,
  href: rawHref,
  className,
  selection,
  selectLabel,
  'data-testid': testId,
}: {
  title: ReactNode
  /** The item's state chip, at the end of the title line. */
  state?: ReactNode
  /** The key facts, one line: null and false items are left out. */
  meta?: ReactNode[]
  /** The requester's reason or the evidence (with its AI mark when an AI wrote it). */
  reason?: ReactNode
  /** The decision controls; drawing nothing leaves the place to the chevron. */
  actions?: ReactNode
  /** Where the item opens (the chevron's target). */
  href?: string
  className?: string
  /** The row's selection (the second argument of `DataTable`'s `mobileRow`). */
  selection?: MobileRowSelection
  /** The checkbox's accessible name, e.g. "Select {title}". */
  selectLabel?: string
  'data-testid'?: string
}) {
  // The href comes from row data: a `javascript:` or other unsafe value draws no link.
  const href = safeHref(rawHref)
  const selectable = !!selection?.selectable
  const facts = (meta ?? []).filter((m) => m !== null && m !== undefined && m !== false && m !== '')
  const end = !!actions || !!href
  // With controls at the end, only the first fact shares their line (the
  // controls take about half the width of a phone); the others wrap under the
  // reason, whole words, never cut. Without controls all facts share one line.
  const key = end ? facts.slice(0, 1) : facts
  const more = end ? facts.slice(1) : []
  return (
    <div
      data-slot="queue-card"
      data-testid={testId}
      data-state={selectable && selection?.selected ? 'selected' : undefined}
      className={cn('flex min-w-0 items-start gap-3 p-3 data-[state=selected]:bg-muted', className)}
    >
      {selectable && (
        <Checkbox
          className="mt-0.5 shrink-0"
          checked={selection?.selected}
          onCheckedChange={(v) => selection?.onSelectedChange(!!v)}
          aria-label={selectLabel}
        />
      )}
      <div className="grid min-w-0 flex-1 gap-1.5">
        {/* The state shares the title's line while the whole title fits
            beside it; a longer title takes the full card width and the state
            moves under it (flex-wrap with the title's own width as its basis),
            so a title is never cut to leave room for a chip. */}
        <div
          data-slot="queue-card-head"
          className="flex min-w-0 flex-wrap items-start gap-x-2 gap-y-1"
        >
          <div data-slot="queue-card-title" className="min-w-0 flex-[1_1_auto] *:max-w-none">
            {title}
          </div>
          {state ? (
            <div
              data-slot="queue-card-state"
              className="flex shrink-0 flex-wrap items-center gap-1.5"
            >
              {state}
            </div>
          ) : null}
        </div>
        {reason ? (
          <div data-slot="queue-card-reason" className="min-w-0">
            {reason}
          </div>
        ) : null}
        {more.length > 0 ? (
          <div data-slot="queue-card-more" className="min-w-0">
            <MetaLine className="items-center gap-y-0.5" items={more} />
          </div>
        ) : null}
        {key.length > 0 || end ? (
          // The line wraps: a short fact (an age, a date) keeps the controls
          // beside it, while a long one (an asset name, a scope) takes the full
          // card width and the controls move to their own line under it, at the
          // end. The fact is never squeezed into a narrow column.
          <div
            data-slot="queue-card-line"
            className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1"
          >
            <div data-slot="queue-card-meta" className="min-w-0 flex-auto">
              {key.length > 0 && <MetaLine className="items-center" items={key} />}
            </div>
            {actions ? (
              // `peer`: the chevron shows only while this draws nothing.
              <div
                data-slot="queue-card-actions"
                className="peer ms-auto flex shrink-0 empty:hidden"
              >
                {actions}
              </div>
            ) : null}
            {href ? (
              <Link
                href={href}
                data-slot="queue-card-open"
                tabIndex={-1}
                aria-hidden="true"
                className={cn(
                  '-me-2 ms-auto size-control-touch shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-muted',
                  actions ? 'hidden peer-empty:inline-flex' : 'inline-flex'
                )}
              >
                <ChevronRight className="size-4 rtl:rotate-180" />
              </Link>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  )
}
