'use client'

import * as React from 'react'

import { TableSkeleton } from '@/components/list-page-parts'
import { useBootstrapPending } from '@/context/bootstrap-provider'

/**
 * Shows a page's skeleton until the blocks that load their own data have
 * answered, then shows the page in one step, so a band or a side panel that
 * arrives a moment after the main record does not push what the reader is
 * already looking at (cumulative layout shift).
 *
 * The children mount at once, hidden, so their requests start in parallel
 * with nothing waiting on the group. A block opts in with
 * `useSettleSignal(isLoading)`; outside a group the hook does nothing, so a
 * shared block (watchers, a side panel) can call it everywhere. The group
 * waits at most `maxWaitMs`: a slow block then loads in place as before.
 * After the first reveal the group never hides its children again.
 */
type Report = (id: symbol, pending: boolean) => void

const SettleContext = React.createContext<Report | null>(null)

export interface SettleGroupProps {
  /** What to show while waiting: a skeleton shaped like the page. */
  fallback: React.ReactNode
  children: React.ReactNode
  /** Longest wait for slow blocks, in ms. */
  maxWaitMs?: number
  /**
   * `list`: the group holds a list section inside a `PageStack`; the stack
   * applies its rules to the section's blocks as to its own children, and
   * the section waits laid out (see below) rather than `hidden`.
   */
  kind?: 'list'
}

export function SettleGroup({ fallback, children, maxWaitMs = 1500, kind }: SettleGroupProps) {
  const pending = React.useRef(new Set<symbol>())
  const [released, setReleased] = React.useState(false)
  const [tick, setTick] = React.useState(0)
  // Blocks whose request waits for the session (permissions, modules) have
  // no request yet, so they cannot report loading: wait for the session too.
  const sessionPending = useBootstrapPending()

  const report = React.useCallback<Report>((id, isPending) => {
    const set = pending.current
    const had = set.has(id)
    if (isPending && !had) set.add(id)
    else if (!isPending && had) set.delete(id)
    else return
    setTick((n) => n + 1)
  }, [])

  // Children report in their layout effects, before this effect runs, so the
  // first check already knows every block that is still loading.
  React.useEffect(() => {
    if (!released && !sessionPending && pending.current.size === 0) setReleased(true)
  }, [released, tick, sessionPending])

  React.useEffect(() => {
    if (released) return
    const timer = window.setTimeout(() => setReleased(true), maxWaitMs)
    return () => window.clearTimeout(timer)
  }, [released, maxWaitMs])

  return (
    <SettleContext.Provider value={released ? null : report}>
      {!released && fallback}
      {/* `contents` once shown: the blocks stay direct children of the
          page's layout (a PageStack's gaps apply to them). A list section
          waits laid out at its width but not drawn (no height, invisible):
          its toolbar and table measure themselves while they wait (folded
          filters, phone cards), so the first frame shown is already final. */}
      <div
        hidden={!released && kind !== 'list'}
        aria-hidden={!released || undefined}
        className={
          released ? 'contents' : kind === 'list' ? 'invisible h-0 overflow-hidden' : undefined
        }
        data-slot="settle-group"
        data-settle={kind}
        data-pending={released ? undefined : ''}
      >
        {children}
      </div>
    </SettleContext.Provider>
  )
}

/** Tells the enclosing `SettleGroup` (if any) whether this block is still loading. */
export function useSettleSignal(isPending: boolean) {
  const report = React.useContext(SettleContext)
  const id = React.useRef<symbol | null>(null)
  if (id.current === null) id.current = Symbol('settle')
  React.useLayoutEffect(() => {
    report?.(id.current as symbol, isPending)
  }, [report, isPending])
  React.useLayoutEffect(() => {
    const own = id.current as symbol
    return () => report?.(own, false)
  }, [report])
}

/** A `useSettleSignal` for data the page itself loads outside its blocks. */
export function SettleSignal({ pending }: { pending: boolean }) {
  useSettleSignal(pending)
  return null
}

/**
 * Longest wait of a list section for the blocks that shape its header, in ms:
 * a list's data comes later than a detail page's main record (its count and
 * its strip are separate requests), so it waits longer than the default.
 */
export const LIST_SETTLE_MAX_WAIT_MS = 3000

/**
 * The list section of a list page (everything from its metric strip or hint
 * lines through the title row, the toolbar and the table), shown in one step
 * once the blocks that decide the header's shape have answered (owner rule:
 * nothing in a list header moves, resizes or disappears once shown).
 *
 * A header block whose presence or tile set depends on data (a strip tile
 * shown only when there are zones, a hint line shown only when some sensors
 * look abandoned, a by-type grid that adds a category once it counts
 * anything) cannot reserve its room before the data say whether it exists.
 * So the section stays a skeleton until they have: `MetricStrip` reports its
 * own `loading`, other blocks call `useSettleSignal` (or the page renders a
 * `SettleSignal`). The list's rows do not hold the section; the table shows
 * its own loading rows.
 *
 * `header`: what the skeleton shows above it (a `PageHeader` whose
 * description carries late data, rendered without that data), so the page
 * title is there from the first paint when the header itself is in the
 * section.
 */
export function ListSettle({
  children,
  header,
  maxWaitMs = LIST_SETTLE_MAX_WAIT_MS,
}: {
  children: React.ReactNode
  header?: React.ReactNode
  maxWaitMs?: number
}) {
  return (
    <SettleGroup
      kind="list"
      maxWaitMs={maxWaitMs}
      fallback={
        <>
          {header}
          <div data-slot="list-settle-skeleton">
            <TableSkeleton />
          </div>
        </>
      }
    >
      {children}
    </SettleGroup>
  )
}
