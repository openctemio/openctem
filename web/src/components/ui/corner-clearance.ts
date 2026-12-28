/**
 * Keeps what floats in the lower right corner of the screen (the Ask button and
 * its window) clear of the bars pages pin to the bottom edge: save bars, the
 * bar of selected rows, action bars. Each bar registers itself while it shows;
 * the corner rises above it only when the two would touch.
 */
import * as React from 'react'

/** The distance of a corner surface from the right and the lower edge. */
export const CORNER_EDGE = 16
/** The side of the round corner button. */
export const CORNER_BUTTON = 48
const BAR_GAP = 8

const bars = new Set<HTMLElement>()
const watchers = new Set<() => void>()

/** Registers a bar at the bottom of the screen while it is shown. */
export function useCornerBar(ref: React.RefObject<HTMLElement | null>, active = true): void {
  React.useEffect(() => {
    const el = ref.current
    if (!active || !el) return
    bars.add(el)
    watchers.forEach((w) => w())
    return () => {
      bars.delete(el)
      watchers.forEach((w) => w())
    }
  }, [ref, active])
}

/**
 * How far a corner surface of this width must rise. Only a bar that reaches the
 * strip where the button rests counts: a bar further up the page is part of the
 * page, and the page scrolls under the window.
 */
export function cornerLift(width: number): number {
  const right = window.innerWidth - CORNER_EDGE
  const left = right - width
  const rects = [...bars]
    .filter((el) => el.isConnected)
    .map((el) => el.getBoundingClientRect())
    .filter((r) => r.height > 0 && r.right > left && r.left < right)
    .sort((a, b) => b.top - a.top)
  let lift = 0
  for (const r of rects) {
    const foot = window.innerHeight - CORNER_EDGE - lift
    if (r.bottom > foot - CORNER_BUTTON - BAR_GAP && r.top < foot + BAR_GAP)
      lift = Math.max(lift, Math.ceil(window.innerHeight - r.top) + BAR_GAP - CORNER_EDGE)
  }
  return lift
}

/** `cornerLift`, followed while bars come and go, the page scrolls or the screen changes. */
export function useCornerLift(width: number): number {
  // Measured before the first frame, so a surface never starts too low.
  const [lift, setLift] = React.useState(() =>
    typeof window === 'undefined' ? 0 : cornerLift(width)
  )
  React.useEffect(() => {
    let frame = 0
    const measure = () => {
      frame = 0
      setLift(cornerLift(width))
    }
    const later = () => {
      if (!frame) frame = requestAnimationFrame(measure)
    }
    const sizes = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(later)
    const follow = () => {
      sizes?.disconnect()
      bars.forEach((el) => sizes?.observe(el))
      later()
    }
    // A bar that slides in is measured again where it comes to rest.
    const settled = (e: Event) => {
      if (e.target instanceof HTMLElement && bars.has(e.target)) later()
    }
    const scrolled = () => {
      if (bars.size > 0) later()
    }
    follow()
    watchers.add(follow)
    // Capture: the page scrolls inside its own container, not the window.
    window.addEventListener('scroll', scrolled, { capture: true, passive: true })
    window.addEventListener('resize', later)
    window.addEventListener('animationend', settled)
    return () => {
      if (frame) cancelAnimationFrame(frame)
      sizes?.disconnect()
      watchers.delete(follow)
      window.removeEventListener('scroll', scrolled, { capture: true })
      window.removeEventListener('resize', later)
      window.removeEventListener('animationend', settled)
    }
  }, [width])
  return lift
}

/** Room under the end of a page, so its last row scrolls clear of the button (`Main`). */
export const CORNER_SPACE_VAR = '--corner-space'
/** How far the toaster moves to the left of the button or the window. */
export const TOAST_CORNER_VAR = '--toast-corner-inset'
/** How far the toaster rises when there is no room beside the window. */
export const TOAST_CORNER_LIFT_VAR = '--toast-corner-lift'

const TOAST_ROOM = 356 + 2 * 24 // a toast and its distance from both sides
const COMPOSER_ROOM = 128 // the question box stays free under a toast

/** The widths of what stands in the corner: the button, and the window over it. */
const rooms = new Map<symbol, number>()

function setRoom() {
  const root = document.documentElement.style
  if (rooms.size === 0) {
    for (const name of [TOAST_CORNER_VAR, TOAST_CORNER_LIFT_VAR, CORNER_SPACE_VAR])
      root.removeProperty(name)
    return
  }
  const width = Math.max(...rooms.values())
  const beside = window.innerWidth - width - BAR_GAP >= TOAST_ROOM
  root.setProperty(TOAST_CORNER_VAR, beside ? `${width + BAR_GAP}px` : '0px')
  root.setProperty(TOAST_CORNER_LIFT_VAR, beside ? '0px' : `${COMPOSER_ROOM}px`)
  root.setProperty(CORNER_SPACE_VAR, `${CORNER_BUTTON + CORNER_EDGE}px`)
}

/** Tells the page and the toaster what stands in the corner; the widest counts. */
export function useCornerRoom(width: number): void {
  React.useEffect(() => {
    const id = Symbol()
    rooms.set(id, width)
    setRoom()
    window.addEventListener('resize', setRoom)
    return () => {
      window.removeEventListener('resize', setRoom)
      rooms.delete(id)
      setRoom()
    }
  }, [width])
}
