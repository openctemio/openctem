'use client'

/**
 * Two panes side by side with a handle between them: a navigator (a tree, a
 * list of files) at the start and the detail of what it selects beside it.
 * The person drags the handle, or focuses it and uses the arrow keys (Home
 * and End for the narrowest and widest, a double click or Enter for the
 * default). The width is remembered per viewer in this browser under
 * `storageKey`; without storage it starts at the default every time.
 *
 * The start pane never takes more than `maxFraction` of the row, so the
 * detail always keeps room; the start pane's own content decides its height.
 * Below the caller's breakpoint the caller shows one pane at a time (`only`) or
 * renders something else.
 */

import * as React from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

export interface ResizableSplitProps {
  /** The navigator pane (start side). */
  start: React.ReactNode
  /** The detail pane. */
  children: React.ReactNode
  /** localStorage key of the remembered width (px); one key per screen. */
  storageKey: string
  /** Default width of the start pane in px. */
  defaultWidth?: number
  /** Narrowest start pane in px. */
  minWidth?: number
  /** Widest start pane as a fraction of the row. */
  maxFraction?: number
  /** Both panes take the height of their parent and scroll on their own. */
  fill?: boolean
  /**
   * Shows one pane alone (a folded list, or one screen after the other on a
   * phone). The other stays mounted and keeps its state.
   */
  only?: 'start' | 'detail'
  /** Accessible name of the handle ("Resize the path tree"). */
  handleLabel?: string
  className?: string
  'data-testid'?: string
}

const STEP = 16

function readWidth(key: string): number | null {
  try {
    const raw = window.localStorage.getItem(key)
    const n = raw == null ? NaN : Number(raw)
    return Number.isFinite(n) && n > 0 ? n : null
  } catch {
    return null
  }
}

function writeWidth(key: string, width: number) {
  try {
    window.localStorage.setItem(key, String(Math.round(width)))
  } catch {
    // Storage blocked (private window, policy): the width lasts this visit only.
  }
}

export function ResizableSplit({
  start,
  children,
  storageKey,
  defaultWidth = 320,
  minWidth = 224,
  maxFraction = 0.5,
  fill = false,
  only,
  handleLabel,
  className,
  'data-testid': testId,
}: ResizableSplitProps) {
  const { t } = useTranslation()
  const rowRef = React.useRef<HTMLDivElement>(null)
  const [width, setWidth] = React.useState<number>(() =>
    typeof window === 'undefined' ? defaultWidth : (readWidth(storageKey) ?? defaultWidth)
  )
  const [rowWidth, setRowWidth] = React.useState(0)

  React.useEffect(() => {
    const el = rowRef.current
    if (!el) return
    const measure = () => setRowWidth(el.clientWidth)
    measure()
    if (typeof ResizeObserver !== 'function') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const max = rowWidth > 0 ? Math.max(minWidth, Math.floor(rowWidth * maxFraction)) : Infinity
  const clamp = React.useCallback(
    (w: number) => Math.min(Math.max(w, minWidth), max),
    [minWidth, max]
  )
  const shown = clamp(width)

  const commit = (w: number) => {
    const next = clamp(w)
    setWidth(next)
    writeWidth(storageKey, next)
  }

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return
    e.preventDefault()
    const handle = e.currentTarget
    handle.setPointerCapture?.(e.pointerId)
    const rtl = getComputedStyle(handle).direction === 'rtl'
    const x0 = e.clientX
    const w0 = shown
    let last = w0
    const move = (ev: PointerEvent) => {
      last = clamp(w0 + (rtl ? x0 - ev.clientX : ev.clientX - x0))
      setWidth(last)
    }
    const up = () => {
      handle.removeEventListener('pointermove', move)
      handle.removeEventListener('pointerup', up)
      handle.removeEventListener('pointercancel', up)
      writeWidth(storageKey, last)
    }
    handle.addEventListener('pointermove', move)
    handle.addEventListener('pointerup', up)
    handle.addEventListener('pointercancel', up)
  }

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const rtl = getComputedStyle(e.currentTarget).direction === 'rtl'
    const grow = rtl ? 'ArrowLeft' : 'ArrowRight'
    const shrink = rtl ? 'ArrowRight' : 'ArrowLeft'
    switch (e.key) {
      case grow:
        commit(shown + STEP)
        break
      case shrink:
        commit(shown - STEP)
        break
      case 'Home':
        commit(minWidth)
        break
      case 'End':
        commit(max === Infinity ? shown : max)
        break
      case 'Enter':
        commit(defaultWidth)
        break
      default:
        return
    }
    e.preventDefault()
  }

  return (
    <div
      ref={rowRef}
      data-slot="resizable-split"
      data-testid={testId}
      className={cn('grid min-w-0', fill ? 'h-full' : 'items-start', className)}
      style={{
        gridTemplateColumns: only ? 'minmax(0,1fr)' : `${shown}px 0.75rem minmax(0,1fr)`,
      }}
    >
      <div
        data-slot="resizable-split-start"
        hidden={only === 'detail'}
        className={cn('min-w-0', fill && 'min-h-0')}
      >
        {start}
      </div>
      {/* The handle is the gap between the panes: a thin line that thickens on
          hover and focus, and a 12px target to grab. */}
      <div
        role="separator"
        hidden={only !== undefined}
        aria-orientation="vertical"
        aria-label={handleLabel ?? t('common.resizePanes', 'Resize panes')}
        aria-valuemin={minWidth}
        aria-valuemax={max === Infinity ? undefined : max}
        aria-valuenow={Math.round(shown)}
        tabIndex={0}
        onPointerDown={onPointerDown}
        onKeyDown={onKeyDown}
        onDoubleClick={() => commit(defaultWidth)}
        data-slot="resizable-split-handle"
        className={cn(
          'group/handle cursor-col-resize touch-none justify-center outline-none',
          !only && 'flex',
          fill
            ? 'h-full [&>span]:bg-border'
            : 'sticky top-[calc(var(--app-header-h,3.5rem)+0.5rem)] h-[calc(100dvh-var(--app-header-h,3.5rem)-2rem)] min-h-64',
          'focus-visible:[&>span]:bg-ring'
        )}
      >
        <span
          aria-hidden
          className="h-full w-px rounded-full bg-transparent transition-colors group-hover/handle:w-0.5 group-hover/handle:bg-border"
        />
      </div>
      <div
        data-slot="resizable-split-detail"
        hidden={only === 'start'}
        className={cn('min-w-0', fill && 'min-h-0')}
      >
        {children}
      </div>
    </div>
  )
}
