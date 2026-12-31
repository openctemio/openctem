'use client'

// The tab strip's look and scroll behaviour, without the tabs primitive:
// route-link strips (SectionTabs) and other sideways-scrolling rows use these
// without downloading the tabs component. components/ui/tabs.tsx re-exports
// everything here.
import * as React from 'react'
import { ChevronLeft, ChevronRight } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { formatNumber } from '@/lib/app-locale'

/**
 * The underline tab strip, shared by `TabsList` and route-link strips
 * (`SectionTabs`) so both look identical. It scrolls sideways when the tabs do
 * not fit; the fade on an edge (see `useTabStripScroll`) says more are hidden.
 * Tabs sit 20px apart on a phone (24px from `sm`): three tabs with counts fit
 * a 390px phone instead of cutting the last label by a few pixels.
 */
/**
 * The edge fade of a row that scrolls sideways: an edge with hidden items
 * fades out. `useTabStripScroll` sets the `data-fade-start` / `data-fade-end`
 * it reads. Shared by the tab strips and the filter chips row on a phone.
 */
export const EDGE_FADE_X_CLASS = [
  'data-[fade-end=true]:[mask-image:linear-gradient(to_right,black_calc(100%-2.5rem),transparent)]',
  'data-[fade-start=true]:[mask-image:linear-gradient(to_right,transparent,black_2.5rem)]',
  'data-[fade-start=true]:data-[fade-end=true]:[mask-image:linear-gradient(to_right,transparent,black_2.5rem,black_calc(100%-2.5rem),transparent)]',
  // Right to left: the start edge is the right one, so the gradients turn round.
  'rtl:data-[fade-end=true]:[mask-image:linear-gradient(to_left,black_calc(100%-2.5rem),transparent)]',
  'rtl:data-[fade-start=true]:[mask-image:linear-gradient(to_left,transparent,black_2.5rem)]',
  'rtl:data-[fade-start=true]:data-[fade-end=true]:[mask-image:linear-gradient(to_left,transparent,black_2.5rem,black_calc(100%-2.5rem),transparent)]',
].join(' ')

/** The fade in `EDGE_FADE_X_CLASS` is 2.5rem wide; in px for the scroll hook. */
function edgeFadeWidth(): number {
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize)
  return (Number.isFinite(rem) && rem > 0 ? rem : 16) * 2.5
}

// `peer/strip`: the scroll buttons of a `TabStripFrame` (its next siblings)
// show by the strip's fade marks. `data-icons=false` (useStripIconFold) hides
// the tabs' icons when the labels alone fit.
export const TAB_STRIP_CLASS = `peer/strip flex h-10 w-full max-w-full items-stretch justify-start gap-5 overflow-x-auto sm:gap-6 overflow-y-hidden overscroll-x-contain snap-x snap-proximity border-b text-muted-foreground no-scrollbar data-[icons=false]:[&_[data-slot=tabs-trigger]>svg]:hidden ${EDGE_FADE_X_CLASS}`

/** One underline tab in a `TAB_STRIP_CLASS` strip. */
export const TAB_CLASS =
  // The active underline is an inset shadow drawn inside the tab, right on top
  // of the strip's border. It used to be a border pulled down 1px (-mb-px),
  // which made every strip 1px taller than its box: on iOS that let the strip
  // scroll vertically and the tabs wobbled under a finger. shrink-0 keeps
  // labels whole; the strip scrolls sideways instead.
  'inline-flex shrink-0 snap-start items-center justify-center gap-1.5 whitespace-nowrap px-0.5 text-sm font-medium transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50 data-[state=active]:text-foreground data-[state=active]:shadow-[inset_0_-2px_0_var(--foreground)] aria-[current=page]:text-foreground aria-[current=page]:shadow-[inset_0_-2px_0_var(--foreground)] [&_svg]:size-4 [&_svg]:shrink-0' // design-ok: existing underline shadow and text size, moved only by snap-start

/**
 * Keeps a horizontally scrolling tab strip usable on narrow screens: marks
 * which edges have hidden tabs (drives the fade), and scrolls the active tab
 * (`data-state=active` or `aria-current=page`) into view on load and whenever
 * it changes, so a tab past the edge is never selected but invisible.
 */
export function useTabStripScroll(
  ref: React.RefObject<HTMLElement | null>,
  /** Re-attach when this changes (a strip that mounts after its owner). */
  attachKey?: unknown
) {
  React.useEffect(() => {
    const el = ref.current
    if (!el) return
    // Marks a page tab strip: a scroller whose edge fade is the cue that more
    // tabs are hidden, so the layout checks let it scroll (a toolbar may not).
    el.dataset.tabStrip = ''
    const update = () => {
      const x = Math.abs(el.scrollLeft)
      const max = el.scrollWidth - el.clientWidth
      el.dataset.fadeStart = String(x > 1)
      el.dataset.fadeEnd = String(max - x > 1)
    }
    const activeTab = () =>
      el.querySelector<HTMLElement>('[data-state="active"], [aria-current="page"]')
    /** Whether the active tab is in full view: inside the strip and clear of its fades. */
    const inView = (active: HTMLElement) => {
      const a = active.getBoundingClientRect()
      const s = el.getBoundingClientRect()
      // An edge with more tabs behind it fades over its last 2.5rem: a tab
      // under that fade is half hidden, so it counts as out of view too.
      const x = Math.abs(el.scrollLeft)
      const max = el.scrollWidth - el.clientWidth
      const fade = edgeFadeWidth()
      const start = s.left + (x > 1 ? fade : 0)
      const end = s.right - (max - x > 1 ? fade : 0)
      return a.left >= start && a.right <= end
    }
    // The user scrolled the active tab out of view: it stays there until the
    // user brings it back or opens another tab.
    let leftByUser = false
    // The user placed the row since it was last brought to the current tab.
    let placedByUser = false
    // Where the last reveal left the row. Scroll snapping may stop it short of
    // the middle, with the tab still under a fade; answering the scroll event of
    // our own move would then send the row back and forth for ever.
    let landed: number | null = null
    const revealActive = () => {
      const active = activeTab()
      if (!active) return
      leftByUser = false
      placedByUser = false
      if (!inView(active)) {
        const a = active.getBoundingClientRect()
        const s = el.getBoundingClientRect()
        // Centred (the browser clamps at the ends): a tab near the end then
        // brings the strip to its end, where the fade is off.
        const from = el.scrollLeft
        el.scrollBy({ left: a.left - s.left - (s.width - a.width) / 2, behavior: 'auto' })
        if (el.scrollLeft !== from) landed = el.scrollLeft
      }
      update()
    }
    // A place kept from the last page (`data-kept`) is the user's: it stays as
    // long as the current tab is whole, under a fade or not.
    const keptWhole = () => {
      const active = activeTab()
      if (el.dataset.kept === undefined || !active) return false
      const a = active.getBoundingClientRect()
      const s = el.getBoundingClientRect()
      return a.left >= s.left && a.right <= s.right
    }
    if (keptWhole()) {
      leftByUser = placedByUser = true
      landed = el.scrollLeft
    } else revealActive()
    update()
    // A scroll the user did not make (the browser restoring or re-snapping
    // the strip after a layout change or a back navigation, a script) must
    // not leave the current tab out of view: on a phone the strip was found
    // scrolled to its end with the active first tab hidden behind the fade.
    // The user's own swipe, wheel, keys or focus are left alone, including the
    // momentum that keeps a swipe going after the finger lifts.
    let userUntil = 0
    const byUser = () => {
      userUntil = Date.now() + 1500
    }
    // The frame's scroll buttons sit beside the strip, not in it: a press on
    // them is the user's too. Heard on the way down (capture), so input on the
    // strip reaches the frame whether or not the event bubbles.
    const userTarget = el.closest<HTMLElement>('[data-slot="tab-strip-frame"]') ?? el
    const onScroll = () => {
      if (Date.now() < userUntil) {
        userUntil = Date.now() + 600
        const active = activeTab()
        leftByUser = !!active && !inView(active)
        placedByUser = true
        update()
      } else {
        if (el.scrollLeft !== landed) revealActive()
        update()
      }
    }
    const userEvents = ['pointerdown', 'touchstart', 'wheel', 'keydown', 'focusin'] as const
    for (const type of userEvents)
      userTarget.addEventListener(type, byUser, { capture: true, passive: true })
    el.addEventListener('scroll', onScroll, { passive: true })
    // A page shown again from the back-forward cache keeps its old scroll.
    const onPageShow = (e: PageTransitionEvent) => {
      if (e.persisted) revealActive()
    }
    window.addEventListener('pageshow', onPageShow)
    // The strip keeps its own size when a tab grows (a count arrives, a label
    // is translated, a web font loads), so each tab is observed too: watching
    // only the strip left the end fade off while the last tab was cut.
    // When the strip's own width changes the active tab is revealed again: a
    // strip mounted while hidden (inside a `SettleGroup` that has not settled,
    // a closed sheet) measures 0 px wide on load, so the first reveal had
    // nothing to scroll and the active tab stayed off screen on a phone.
    // A tab that grows pushes the tabs after it: a page opened on its last tab
    // had that tab cut off once the counts of the others arrived. It is kept in
    // view, unless the user scrolled away from it.
    // The width is the frame's: the strip also narrows when its own scroll
    // button shows, mid-swipe, and that pulled the row back from the person.
    // So a change of the strip alone leaves a row the person placed, even one
    // whose current tab the button then cuts.
    let width = userTarget.clientWidth
    const resizedRow = () => {
      if (userTarget.clientWidth === width) return false
      width = userTarget.clientWidth
      return true
    }
    const onResize = (entries: readonly ResizeObserverEntry[] = []) => {
      const stripOnly = entries.length > 0 && entries.every((entry) => entry.target === el)
      if (resizedRow() || (!leftByUser && !(stripOnly && placedByUser))) revealActive()
      update()
    }
    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(onResize) : undefined
    const observeTabs = () => {
      if (!ro) return
      ro.disconnect()
      ro.observe(el)
      for (const tab of Array.from(el.children)) ro.observe(tab)
    }
    observeTabs()
    // Shown after mounting hidden (a `SettleGroup` releasing its children, a
    // panel opening): the resize observer reports the new width only at the
    // next frame, and a reader that measures in between (a layout check, an
    // assistive tool) saw the hidden state, "no hidden tabs", on a strip that
    // overflowed with no fade over the cut tab. An ancestor that changes its
    // `hidden`, class or style is what shows the strip, so the strip measures
    // again at once (a microtask, before any other task runs).
    const shown =
      typeof MutationObserver === 'function'
        ? new MutationObserver(() => {
            if (resizedRow()) revealActive()
            update()
          })
        : undefined
    for (let a = el.parentElement; a; a = a.parentElement) {
      shown?.observe(a, { attributes: true, attributeFilter: ['hidden', 'class', 'style'] })
    }
    const mo =
      typeof MutationObserver === 'function'
        ? new MutationObserver((records) => {
            if (records.some((r) => r.type === 'childList' && r.target === el)) observeTabs()
            revealActive()
          })
        : undefined
    mo?.observe(el, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['data-state', 'aria-current'],
    })
    return () => {
      delete el.dataset.tabStrip
      for (const type of userEvents) userTarget.removeEventListener(type, byUser, { capture: true })
      el.removeEventListener('scroll', onScroll)
      window.removeEventListener('pageshow', onPageShow)
      ro?.disconnect()
      shown?.disconnect()
      mo?.disconnect()
    }
  }, [ref, attachKey])
}

/**
 * The count shown in a tab ("Findings 12"). One look everywhere: a quiet pill
 * that follows the tab's own state. `tone="danger"` turns it red only while
 * the value is a positive number, the same rule as MetricStrip: a zero is good
 * news and stays neutral. Pass a string (e.g. "…") while loading; null/undefined
 * renders nothing. `pending` draws an empty pill of a one-digit count's width
 * while the count loads, so the tabs after it do not move when it arrives.
 */
export function TabsCount({
  value,
  pending = false,
  tone = 'default',
  className,
}: {
  value: number | string | null | undefined
  pending?: boolean
  tone?: 'default' | 'danger'
  className?: string
}) {
  if (pending)
    return (
      <span
        data-slot="tabs-count"
        data-pending=""
        aria-hidden
        className={cn(
          'inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-muted px-1.5 text-cap leading-none tabular-nums',
          className
        )}
      >
        <span className="invisible">0</span>
      </span>
    )
  if (value == null) return null
  const alarming = tone === 'danger' && typeof value === 'number' && value > 0
  return (
    <span
      data-slot="tabs-count"
      className={cn(
        'inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-muted px-1.5 text-xs font-medium leading-none tabular-nums text-muted-foreground', // design-ok: moved unchanged from tabs.tsx (TabsCount look)
        alarming && 'bg-destructive/10 text-destructive',
        className
      )}
    >
      {typeof value === 'number' ? formatNumber(value) : value}
    </span>
  )
}

/**
 * Drops the tabs' icons while the strip would scroll with them and fits
 * without them, the same rule as `SectionTabs`: the labels are what matters,
 * so a desktop strip of many tabs stays whole instead of hiding one behind
 * its edge. The icons come back once the strip is wide enough for them.
 * Measured before paint, so a strip that fits only without its icons never
 * shows them for a frame.
 */
export function useStripIconFold(ref: React.RefObject<HTMLElement | null>) {
  React.useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    // The strip's content width with its icons, recorded when they were dropped.
    let withIcons = 0
    const fit = () => {
      if (el.clientWidth === 0) return
      if (el.dataset.icons === 'false') {
        if (el.clientWidth >= withIcons) delete el.dataset.icons
        return
      }
      if (
        el.scrollWidth > el.clientWidth + 1 &&
        el.querySelector('[data-slot="tabs-trigger"] > svg')
      ) {
        withIcons = el.scrollWidth
        el.dataset.icons = 'false'
      }
    }
    fit()
    if (typeof ResizeObserver !== 'function') return
    const ro = new ResizeObserver(fit)
    ro.observe(el)
    for (const tab of Array.from(el.children)) ro.observe(tab)
    return () => ro.disconnect()
  }, [ref])
}

/**
 * The frame of every tab strip that may scroll (in-page `TabsList`, route
 * `SectionTabs`, wizard steps, section jump rows): the strip, then two scroll
 * buttons at its edges. On a fine pointer (a mouse or trackpad, where a
 * sideways swipe is not obvious) an edge with hidden tabs shows a chevron
 * button beside the strip; a click scrolls the strip by most of its width.
 * The buttons sit in the row, not over the strip, so the strip narrows by
 * their width and a button never covers a tab. On touch the edge fade alone is
 * the cue and the row is swiped. The buttons are pointer conveniences only
 * (keyboard users move with the arrow keys, which keep the focused tab in
 * view), so they are hidden from assistive technology and out of the tab
 * order.
 */
export function TabStripFrame({
  children,
  className,
}: {
  /** The strip (`TAB_STRIP_CLASS`), first: the buttons read its fade marks. */
  children: React.ReactNode
  className?: string
}) {
  return (
    <div
      data-slot="tab-strip-frame"
      // The strip (first child) takes what the shown buttons leave. The frame
      // draws the strip's rule, under the buttons too: the strip's own border
      // would fade out with its edge fade and leave a gap beside a button.
      className={cn(
        'relative flex min-w-0 max-w-full items-stretch shadow-[inset_0_-1px_0_var(--border)] [&>:first-child]:min-w-0 [&>:first-child]:border-b-transparent', // design-ok: the strip's 1px rule in the border token, moved to the frame
        className
      )}
    >
      {children}
      <TabStripScrollButton side="start" />
      <TabStripScrollButton side="end" />
    </div>
  )
}

function TabStripScrollButton({ side }: { side: 'start' | 'end' }) {
  const { t } = useTranslation()
  const onClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    const frame = e.currentTarget.closest('[data-slot="tab-strip-frame"]')
    const strip = frame?.querySelector<HTMLElement>('[data-tab-strip]')
    if (!strip) return
    const rtl = getComputedStyle(strip).direction === 'rtl'
    const towardEnd = side === 'end' ? 1 : -1
    strip.scrollBy({
      left: towardEnd * (rtl ? -1 : 1) * Math.max(strip.clientWidth * 0.7, 80),
      behavior: 'smooth',
    })
  }
  const Icon = side === 'start' ? ChevronLeft : ChevronRight
  return (
    <button
      type="button"
      tabIndex={-1}
      aria-hidden
      data-strip-scroll={side}
      onClick={onClick}
      title={
        side === 'start'
          ? t('common.tabStrip.earlier', 'Show earlier tabs')
          : t('common.tabStrip.more', 'Show more tabs')
      }
      className={cn(
        // In the row beside the strip (the frame's rule runs on under it).
        // The start button comes after the strip in the DOM (it reads the
        // strip's marks as a peer) and is drawn first. A square, centred: the
        // row stretches its items to 40px.
        'hidden size-8 shrink-0 cursor-pointer items-center self-center justify-center text-muted-foreground hover:text-foreground',
        side === 'start'
          ? 'order-first pointer-fine:peer-data-[fade-start=true]/strip:flex'
          : 'pointer-fine:peer-data-[fade-end=true]/strip:flex'
      )}
    >
      <Icon className="size-4 rtl:rotate-180" />
    </button>
  )
}
