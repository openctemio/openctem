import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * The vertical rhythm of a page (research/244). Put a page's blocks (the
 * `PageHeader`, its tabs, banners, a `MetricStrip`, the list) in one
 * `PageStack` and the stack owns every gap between them:
 *
 * - 24px (`gap-page`, `--sp-page`) between any two blocks;
 * - 16px (`--sp-section`) from a `PageHeader` to the tab strip right under it
 *   (route `SectionTabs` or in-page `Tabs`);
 * - over route `SectionTabs`, the header's description holds two lines from
 *   sm, so the strip stays put from one tab to the next.
 *
 * Blocks carry no vertical margin of their own; the stack zeroes any that a
 * child still has. The gap used to live on the block below (`mt-5`), so when
 * that block rendered nothing (a banner with no windows) the next block sat
 * flush against the tabs. A block that renders `null` takes no gap here. Do
 * not wrap an optional block in an empty `<div>`: an empty element still
 * takes a gap.
 *
 * A tab panel or a component that renders several blocks wraps them in its
 * own `PageStack`; nested stacks keep the same rhythm. Inline Radix `Tabs`
 * directly inside a stack get the same 24px between the strip and the panel.
 * A list section shown in one step (`ListSettle`) is transparent: its blocks
 * follow these rules as if they were the stack's own children.
 */
/**
 * The width of a page (web/docs/ui-style-contract.md, "Page widths"):
 *
 * - `full` (the default): the whole main area. Lists, tables, queues,
 *   dashboards, graphs, overviews and record pages; wide screens show more
 *   of them.
 * - `form`: one centred column (`--page-form`) for settings and a single
 *   record's form. From a main area of `--page-wide-from` it is `--page-wide`
 *   and each settings section's heading stands beside its rows.
 * - `wide`: a centred `--page-wide` column for an editor or a wizard that
 *   has its own side column.
 * - `prose`: a reading page (`--page-prose`).
 *
 * Only a page's outer stack declares a width. The rules live in globals.css
 * ("Page widths"), so the shell's notices line up with the same column.
 */
export type PageWidth = 'full' | 'form' | 'wide' | 'prose'

export function PageStack({
  className,
  width = 'full',
  ...props
}: ComponentProps<'div'> & { width?: PageWidth }) {
  return (
    <div
      data-slot="page-stack"
      data-page-width={width === 'full' ? undefined : width}
      className={cn(
        'flex min-w-0 flex-col gap-page',
        '[&>*]:my-0!',
        // Tabs right under the header sit at the tight gap (--sp-section, 16px)
        // instead of the page gap (--sp-page): the margin is the difference of
        // the two tokens, so it follows either one.
        '[&>[data-slot=page-header]+[data-slot=page-tabs]]:mt-[calc(var(--sp-section)-var(--sp-page))]!',
        // In-page tabs right under the header sit as close as route tabs.
        '[&>[data-slot=page-header]+[data-slot=tabs]]:mt-[calc(var(--sp-section)-var(--sp-page))]!',
        '[&>[data-slot=tabs]]:gap-page',
        // Route tabs: each tab is its own page with its own description, so a
        // one-line description on one tab and a two-line one on the next moved
        // the strip 20px when switching (owner rule: nothing in a list header
        // moves). Over route tabs the description keeps two lines' height.
        // From sm only: a phone wraps every description to more lines anyway.
        'sm:[&>[data-slot=page-header]:has(+[data-slot=page-tabs])_[data-slot=page-header-description]>div]:min-h-[2lh]',
        // The same rules through a list section shown in one step (ListSettle,
        // `display: contents` once shown).
        '[&>[data-settle=list]>*]:my-0!',
        '[&>[data-slot=page-header]+[data-settle=list]>[data-slot=tabs]:first-child]:mt-[calc(var(--sp-section)-var(--sp-page))]!',
        '[&>[data-settle=list]>[data-slot=page-header]+[data-slot=tabs]]:mt-[calc(var(--sp-section)-var(--sp-page))]!',
        '[&>[data-settle=list]>[data-slot=tabs]]:gap-page',
        className
      )}
      {...props}
    />
  )
}
