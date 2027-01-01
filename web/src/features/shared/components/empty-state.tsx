'use client'

import { SearchX, type LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { OneFilledAction } from './one-filled-action'

interface EmptyStateProps {
  /** Small muted icon above the title. Optional. */
  icon?: LucideIcon
  /** What is empty, in plain words ("No service accounts yet"). */
  title: ReactNode
  /** One line: why it is empty or what to do next. */
  description?: ReactNode
  /**
   * At most one next step (a kit Button or a link). When the text names a
   * step, the step is here: the person never reads "Create a team" without a
   * way to do it. Hide it from someone who may not take it, or pass it
   * disabled with the reason (`Can mode="disable"`, `GatedButton`).
   */
  action?: ReactNode
  /**
   * The action is also the page header's main action. Below this width the
   * header draws it as an icon only (`sm`, the `PageHeader` default, or `md`
   * for a button with `iconOnlyBelow="md"`), so the empty state shows it
   * there with its label; from that width on the header's labelled button is
   * the one button for the job and the empty state leaves it out.
   */
  headerIconBelow?: 'sm' | 'md'
  /**
   * Draw a bordered box (default true). Inside another card, table or list
   * frame the box drops its own border and background, so it never nests.
   */
  card?: boolean
  /**
   * The list is empty because of a search or filters: show "No results" and
   * "Clear filters" instead of the first-use text above.
   */
  filtered?: boolean
  /** Clears the search and filters; with `filtered` it adds the "Clear filters" button. */
  onClearFilters?: () => void
  className?: string
  /** Test hook on the block (`data-testid`). */
  'data-testid'?: string
}

/** Inside a card, a table cell or a list frame, the box loses its own frame. */
const NESTED =
  'in-data-[slot=card]:rounded-none in-data-[slot=card]:border-0 in-data-[slot=card]:bg-transparent in-data-[slot=card]:shadow-none in-data-[slot=table-empty]:rounded-none in-data-[slot=table-empty]:border-0 in-data-[slot=table-empty]:bg-transparent'

/**
 * The shared empty state: a short block sized to its content (small icon,
 * title, one line, at most one action), never a tall blank box. Three kinds
 * (docs/ui-style-contract.md, "Empty"): no data yet (first use, the setup
 * action), no results (`filtered`, "Clear filters") and not enough data.
 *
 * Its action is filled only when no other filled button is on the screen;
 * beside the page's main action it is an outline button (`OneFilledAction`).
 */
export function EmptyState({
  icon,
  title,
  description,
  action,
  card = true,
  filtered = false,
  onClearFilters,
  className,
  headerIconBelow,
  'data-testid': testId,
}: EmptyStateProps) {
  if (filtered) {
    return <NoResultsState card={card} onClearFilters={onClearFilters} className={className} />
  }
  return (
    <EmptyBlock
      icon={icon}
      title={title}
      description={description}
      action={action}
      actionClassName={
        headerIconBelow === 'md' ? 'md:hidden' : headerIconBelow === 'sm' ? 'sm:hidden' : undefined
      }
      card={card}
      className={className}
      testId={testId}
    />
  )
}

interface NoResultsStateProps {
  /** Defaults to "No results". */
  title?: string
  /** Defaults to "Nothing matches the search or filters." */
  hint?: ReactNode
  /** Adds the "Clear filters" button. */
  onClearFilters?: () => void
  /**
   * The one next step in place of Clear filters: the list's add action for
   * what was searched ("Prove example.com" when no proved domain matches a
   * typed domain). It opens the same add surface as the toolbar's add
   * action, prefilled.
   */
  action?: ReactNode
  card?: boolean
  className?: string
}

/** The "no results" kind: a search or filters left nothing to show. */
export function NoResultsState({
  title,
  hint,
  onClearFilters,
  action,
  card = true,
  className,
}: NoResultsStateProps) {
  const { t } = useTranslation()
  return (
    <EmptyBlock
      kind="no-results"
      icon={SearchX}
      title={title ?? t('common.empty.noResults', 'No results')}
      description={
        hint ?? t('common.empty.noResultsHint', 'Nothing matches the search or filters.')
      }
      action={
        action ??
        (onClearFilters ? (
          <Button variant="outline" size="sm" onClick={onClearFilters}>
            {t('common.table.clearFilters', 'Clear filters')}
          </Button>
        ) : undefined)
      }
      card={card}
      className={className}
    />
  )
}

function EmptyBlock({
  kind = 'empty',
  icon: Icon,
  title,
  description,
  action,
  actionClassName,
  card,
  className,
  testId,
}: {
  kind?: 'empty' | 'no-results'
  icon?: LucideIcon
  title: ReactNode
  description?: ReactNode
  action?: ReactNode
  /** Where the action shows (`headerIconBelow`). */
  actionClassName?: string
  card: boolean
  className?: string
  testId?: string
}) {
  return (
    <div
      data-slot="empty-state"
      data-kind={kind}
      data-testid={testId}
      className={cn(
        'flex w-full min-w-0 flex-col items-center gap-1 px-4 py-8 text-center',
        card && cn('rounded-lg border bg-card text-card-foreground', NESTED),
        className
      )}
    >
      {Icon && <Icon aria-hidden className="mb-1 size-6 shrink-0 text-muted-foreground" />}
      <p className="text-body font-medium text-balance">{title}</p>
      {description && <p className="text-body text-muted-foreground text-pretty">{description}</p>}
      {action && (
        // `empty:hidden`: an action hidden from this person (`Can`) leaves no gap.
        <OneFilledAction
          data-slot="empty-state-action"
          className={cn('mt-3 empty:hidden', actionClassName)}
        >
          {action}
        </OneFilledAction>
      )}
    </div>
  )
}
