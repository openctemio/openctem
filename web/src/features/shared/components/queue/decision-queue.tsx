'use client'

/**
 * The decision queue: a page where a person works through several reasons
 * ("No owner", "Names found outside every entry") one after another, without
 * leaving the page. One component for every such page (Assets › Needs
 * attention, Attack surface › Review).
 *
 * - From 1440 px: the reasons as one bordered list at the start, the selected
 *   reason's rows beside it (the caller's table and bulk actions). The detail
 *   takes the rest of the content width, so a wide screen has no dead room.
 * - Below 1440 px: the list is the page; a reason opens as a full view with
 *   Back (the address holds the reason, so the browser's Back works too).
 * - Reasons with work are listed in the caller's order (by impact, fixed: a
 *   row never moves when a count changes). Reasons at 0 fold into one quiet
 *   "All clear" line. "View" entries (All items, Not ours) are always listed,
 *   after the work, and never fold.
 * - Selecting is a link to the reason's own address (`href`): deep links,
 *   reload and Back keep it. With no reason in the address, a wide screen
 *   shows the first reason with work once every count is known.
 *
 * The page says how many reasons have work in its `PageLead`, over the queue.
 *
 * Counts come from the caller, from the same read the reason's rows use, so
 * they are the reader's own data scope.
 */

import { createContext, useContext, type ElementType, type ReactNode } from 'react'
import { CheckCircle2, ChevronLeft } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useIsSplitWide } from '@/hooks/use-mobile'
import { formatNumber } from '@/lib/app-locale'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { ListCount } from '../list-title-row'
import { QueueEmpty } from './queue-empty'

export interface DecisionQueueReason {
  id: string
  label: string
  /** One sentence: why this matters. Shown under the label and in the detail head. */
  why?: string
  /** Items waiting; `undefined` while loading. */
  count?: number
  /** The server stopped counting (the count reads "10,000+"). */
  capped?: boolean
  /** The count with its unit for assistive technology ("1,401 assets"). */
  countLabel?: string
  icon?: ElementType
  /** The reason's own address (a route, or `?reason=` on the page). */
  href: string
  /**
   * `work` (default): a reason that holds things to do; folds into "All
   * clear" at 0. `view`: a fixed entry (All items, Not ours) that is always
   * listed and is never counted as work.
   */
  kind?: 'work' | 'view'
}

/** Whether a reason has work waiting (a view never does). */
export function hasWork(r: DecisionQueueReason): boolean {
  return (r.kind ?? 'work') === 'work' && (r.count ?? 0) > 0
}

/**
 * The reason a wide screen shows: the one in the address when it exists, else
 * the first with work (once every work count is known), else the first view
 * entry, else the first reason. `null` while the counts that decide it load.
 */
export function pickReason(
  reasons: readonly DecisionQueueReason[],
  selectedId: string | undefined
): DecisionQueueReason | null {
  const explicit = selectedId ? reasons.find((r) => r.id === selectedId) : undefined
  if (explicit) return explicit
  // In list order: a reason is picked only once every reason before it has
  // its count, so the pane never opens one reason and then jumps to another
  // (nor reads the rows of each on the way).
  for (const r of reasons) {
    if ((r.kind ?? 'work') !== 'work') continue
    if (r.count === undefined) return null
    if (r.count > 0) return r
  }
  return reasons.find((r) => r.kind === 'view') ?? reasons[0] ?? null
}

interface DetailContext {
  reason: DecisionQueueReason
  /** Below 1440 px the detail is a full view with Back. */
  pushed: boolean
  backHref: string
  backLabel: string
}

const DecisionQueueContext = createContext<DetailContext | null>(null)

/** Below 1440 px: one pane at a time (the table needs the width). */
function useOnePane(): boolean {
  return !useIsSplitWide()
}

export interface DecisionQueueProps {
  /** Accessible name of the reasons list ("Reasons"). */
  listLabel: string
  reasons: readonly DecisionQueueReason[]
  /** The reason in the address, if any. */
  selectedId?: string
  /** Where Back goes below 1440 px: the list itself. */
  backHref: string
  backLabel: string
  /**
   * Set when there is nothing the queue could check yet (the organization has
   * no assets): shown instead of the reasons, so counts at 0 never read as
   * work that is done.
   */
  firstRun?: { title: string; hint?: string; action?: ReactNode }
  /**
   * The selected reason's rows (table, bulk actions, dialogs). Called only for
   * the reason on screen, so nothing else is requested. Starts with
   * `<DecisionQueueHeader />`.
   */
  children: (reason: DecisionQueueReason) => ReactNode
  'data-testid'?: string
}

export function DecisionQueue({
  listLabel,
  reasons,
  selectedId,
  backHref,
  backLabel,
  firstRun,
  children,
  'data-testid': testId = 'decision-queue',
}: DecisionQueueProps) {
  const onePane = useOnePane()
  if (firstRun) {
    return (
      <div data-testid={testId} data-layout="first-run">
        <QueueEmpty kind="first-run" {...firstRun} />
      </div>
    )
  }
  const explicit = selectedId ? reasons.find((r) => r.id === selectedId) : undefined
  const current = onePane ? (explicit ?? null) : pickReason(reasons, selectedId)

  const list = (
    <ReasonList
      label={listLabel}
      reasons={reasons}
      selectedId={onePane ? undefined : current?.id}
    />
  )
  const detail = current ? (
    <DecisionQueueContext.Provider
      value={{ reason: current, pushed: onePane, backHref, backLabel }}
    >
      <section
        aria-label={current.label}
        data-slot="decision-queue-detail"
        data-reason={current.id}
        className="flex min-w-0 flex-col gap-4"
      >
        {children(current)}
      </section>
    </DecisionQueueContext.Provider>
  ) : null

  if (onePane) {
    return (
      <div data-testid={testId} data-layout="pushed" className="flex min-w-0 flex-col gap-4">
        {detail ?? list}
      </div>
    )
  }
  return (
    <div
      data-testid={testId}
      data-layout="split"
      // The list keeps one width; the detail takes the rest of the content
      // area, however wide the screen.
      className="grid min-w-0 grid-cols-[minmax(300px,360px)_minmax(0,1fr)] items-start gap-6 2xl:grid-cols-[400px_minmax(0,1fr)]"
    >
      {list}
      {detail ?? (
        <div
          className="flex flex-col gap-3"
          aria-busy="true"
          data-slot="decision-queue-detail-loading"
        >
          <Skeleton className="h-control w-64" />
          <Skeleton className="h-64 w-full" />
        </div>
      )}
    </div>
  )
}

function ReasonList({
  label,
  reasons,
  selectedId,
}: {
  label: string
  reasons: readonly DecisionQueueReason[]
  selectedId?: string
}) {
  const { t } = useTranslation()
  // A work reason at 0 folds into "All clear" unless it is the one on screen.
  const folded = reasons.filter(
    (r) => (r.kind ?? 'work') === 'work' && r.count === 0 && r.id !== selectedId
  )
  const listed = reasons.filter((r) => !folded.includes(r))
  const work = listed.filter((r) => (r.kind ?? 'work') === 'work')
  const views = listed.filter((r) => r.kind === 'view')
  return (
    <nav aria-label={label} className="flex min-w-0 flex-col gap-2" data-slot="decision-queue-list">
      <ul className="divide-y overflow-hidden rounded-lg border bg-card">
        {[...work, ...views].map((r) => (
          <ReasonRow key={r.id} reason={r} selected={r.id === selectedId} />
        ))}
        {folded.length > 0 && (
          <li
            className="flex items-start gap-3 px-4 py-3 text-body text-muted-foreground"
            data-testid="decision-queue-all-clear"
          >
            <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-hidden />
            <span className="min-w-0">
              {t('common.decisionQueue.allClear', 'All clear: {names}', {
                names: folded.map((r) => r.label).join(', '),
              })}
            </span>
          </li>
        )}
      </ul>
    </nav>
  )
}

function ReasonRow({ reason, selected }: { reason: DecisionQueueReason; selected: boolean }) {
  const Icon = reason.icon
  const known = reason.count !== undefined
  return (
    <li>
      <Link
        href={safeHref(reason.href) ?? '#'}
        scroll={false}
        aria-current={selected ? 'page' : undefined}
        data-testid={`decision-reason-${reason.id}`}
        className={cn(
          'flex min-h-14 items-center gap-3 px-4 py-3 outline-none transition-colors hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
          selected && 'bg-muted hover:bg-muted'
        )}
      >
        {Icon && <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />}
        <span className="min-w-0 flex-1">
          <span className="block text-body font-medium">{reason.label}</span>
          {reason.why && (
            <span className="line-clamp-2 block text-meta text-muted-foreground">{reason.why}</span>
          )}
        </span>
        <span
          className="shrink-0 text-section tabular-nums"
          data-testid={`decision-count-${reason.id}`}
          aria-label={known ? reason.countLabel : undefined}
        >
          {known ? (
            `${formatNumber(reason.count as number)}${reason.capped ? '+' : ''}`
          ) : reason.kind === 'view' ? null : (
            // A view may have no count; a work reason's count is loading.
            <Skeleton className="h-4 w-8" />
          )}
        </span>
      </Link>
    </li>
  )
}

/** The reason the detail pane shows; for the caller's body inside `DecisionQueue`. */
export function useDecisionQueueReason(): DecisionQueueReason | null {
  return useContext(DecisionQueueContext)?.reason ?? null
}

/**
 * The head of the detail pane: Back (below 1440 px), the reason as the
 * heading, its count, the why line, and the reason's own actions at the end
 * (Open in the inventory, Scan, Approve all). The count is the body's live
 * total when given, else the list's.
 */
export function DecisionQueueHeader({
  count,
  capped,
  loading,
  failed = false,
  countLabel,
  actions,
}: {
  count?: number
  capped?: boolean
  loading?: boolean
  /** The queue could not be read: the message below says so, no number stands here. */
  failed?: boolean
  countLabel?: string
  actions?: ReactNode
}) {
  const ctx = useContext(DecisionQueueContext)
  if (!ctx) return null
  const { reason, pushed, backHref, backLabel } = ctx
  const n = count ?? reason.count
  return (
    <div className="flex flex-col gap-1" data-testid="decision-queue-header">
      <div className="flex min-w-0 items-center gap-x-3">
        {pushed && (
          <Button asChild variant="ghost" size="icon">
            <Link href={safeHref(backHref) ?? '#'} aria-label={backLabel} scroll={false}>
              <ChevronLeft className="size-4 rtl:rotate-180" aria-hidden />
            </Link>
          </Button>
        )}
        <h2 className="min-w-0 truncate text-section" title={reason.label}>
          {reason.label}
        </h2>
        <ListCount
          total={n ?? 0}
          capped={capped ?? reason.capped}
          loading={loading || n === undefined}
          failed={failed && 'said-below'}
          label={countLabel ?? reason.countLabel}
        />
        {actions && <div className="ms-auto flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {reason.why && <p className="text-body text-muted-foreground">{reason.why}</p>}
    </div>
  )
}
