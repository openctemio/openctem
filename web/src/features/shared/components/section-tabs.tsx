'use client'

import * as React from 'react'
import type { LucideIcon } from 'lucide-react'
import Link from '@/components/link'
import { usePathname } from 'next/navigation'
import {
  TAB_CLASS,
  TAB_STRIP_CLASS,
  TabStripFrame,
  TabsCount,
  useTabStripScroll,
} from '@/components/ui/tab-strip'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'

export interface SectionTab {
  label: string
  /** i18n key of the label; `label` is the English fallback. */
  labelKey?: string
  href: string
  /**
   * Optional icon before the label (research/244 D3, tab icon rule). A lucide
   * icon only: SectionTabs draws it at 16px with the default stroke, in the
   * tab's own text colour (muted, foreground when active), never coloured.
   * All tabs of one strip have an icon or none does; a strip that mixes them
   * draws no icons. Each icon is distinct within its strip and says what the
   * tab holds (no generic sparkles, wands or robots). The label is always
   * shown: an icon never replaces it.
   */
  icon?: LucideIcon
  /** Optional: also mark active when the pathname starts with this prefix (or any of these). */
  matchPrefix?: string | readonly string[]
  /**
   * Module the tab's route needs. Tabs of one section can belong to different
   * modules (Business context: Crown jewels | Services | Units); render those
   * strips with `GatedSectionTabs`, which hides a tab whose module is off.
   */
  module?: string
  /** Permission the tab's route needs (ANY of them when an array). */
  permission?: string | string[]
  /** Extra command-palette search words (older names of the page). */
  keywords?: readonly string[]
}

interface SectionTabsProps {
  tabs: readonly SectionTab[]
  className?: string
  /** Accessible name for the tab navigation. */
  label?: string
  /**
   * A count shown after a tab's label, keyed by the tab's href (Assets >
   * Suggestions shows the pending suggestions). A tab with a key here keeps
   * the count's place on every page: "…" while the value is `undefined`, "0"
   * for none, so the tabs after it never move. A tab without a key has none.
   */
  counts?: Readonly<Record<string, number | undefined>>
  /**
   * Words after a tab's count for screen readers only, keyed by href
   * ("assets waiting"): the tab is then read "Needs attention 462 assets
   * waiting". The visible label and number stay the start of the name
   * (WCAG 2.5.3 label in name), so this is never an `aria-label`.
   */
  countUnits?: Readonly<Record<string, string | undefined>>
  /**
   * A dot after a tab's label for something on that page that needs the
   * person's attention, keyed by href; the value is what screen readers hear
   * ("Two-factor authentication is off"). No entry, or `undefined`, no dot.
   */
  marks?: Readonly<Record<string, string | undefined>>
}

/** An icon and its gap to the label (16px + `gap-1.5`), in px. */
const ICON_WIDTH = 22

/**
 * Whether a strip may draw icons: every tab has one, and no two share one.
 * Exported for the governance test over `config/section-tabs.ts`.
 */
export function stripIconsAllowed(tabs: readonly SectionTab[]): boolean {
  if (tabs.length === 0 || !tabs.every((t) => t.icon)) return false
  return new Set(tabs.map((t) => t.icon)).size === tabs.length
}

/**
 * Whether the strip draws its icons: the strip allows them and every tab
 * with its icon fits `available` px. Otherwise the icons go first; tabs that
 * still do not fit scroll sideways (one swipe row with an edge fade), never
 * into a menu. `widths` are the tabs' widths without icons, `gap` the space
 * between two tabs.
 */
export function iconsFit(
  widths: readonly number[],
  available: number,
  gap: number,
  iconsAllowed: boolean
): boolean {
  if (!iconsAllowed || widths.length === 0) return false
  const total =
    widths.reduce((s, w) => s + w + ICON_WIDTH, 0) + Math.max(0, widths.length - 1) * gap
  return total <= available
}

/**
 * Where each strip was left, by its tabs: the scroll place and which edges had
 * hidden tabs. Lives as long as the browser tab.
 */
const stripPlace = new Map<string, { x: number; start: boolean; end: boolean }>()

/**
 * Each route draws its own copy of the strip, which would start again at its
 * first tab: the row a person swiped jumped back on every switch. The new
 * copy starts where the last one was, before anything is painted.
 *
 * The edge marks come back first: they show the frame's scroll buttons, which
 * take their width from the strip. A copy without them is wider, so the
 * browser cut the kept place short and the tabs moved once the buttons showed.
 */
function useKeptScroll(ref: React.RefObject<HTMLElement | null>, key: string, icons: boolean) {
  const keep = React.useCallback(() => {
    const nav = ref.current
    if (!nav || nav.clientWidth === 0) return
    const x = Math.abs(nav.scrollLeft)
    stripPlace.set(key, {
      x: nav.scrollLeft,
      start: x > 1,
      end: nav.scrollWidth - nav.clientWidth - x > 1,
    })
  }, [ref, key])

  React.useLayoutEffect(() => {
    const nav = ref.current
    if (!nav) return
    const kept = stripPlace.get(key)
    if (kept) {
      nav.dataset.fadeStart = String(kept.start)
      nav.dataset.fadeEnd = String(kept.end)
      nav.scrollLeft = kept.x
      // Tells the strip that this place is the person's, not one to re-centre.
      nav.dataset.kept = ''
    }
    nav.addEventListener('scroll', keep, { passive: true })
    return () => nav.removeEventListener('scroll', keep)
    // The icons change the strip's width, so the place is set again with them.
  }, [ref, key, icons, keep])

  // The marks also change without a scroll (a tab grows), so the place is read
  // once more as the strip goes.
  React.useLayoutEffect(() => () => keep(), [keep])
}

/**
 * Tabs whose items are routes (e.g. Remediation → Tasks | Solution families,
 * Account → Profile | Security | …). One underline strip, the page's only tab
 * row (research/249 R21). The active tab is derived from the pathname; the
 * most specific match wins, so `/account` is not active on `/account/security`.
 *
 * Tabs that do not fit drop their icons first, then the strip becomes one
 * swipe row (the shared `TAB_STRIP_CLASS` + `useTabStripScroll`): an edge
 * with hidden tabs fades, and the current tab is scrolled into view. The strip
 * sits in the same `TabStripFrame` as in-page `Tabs`, so on a mouse or
 * trackpad a cut edge also shows its scroll button. Tabs are never wrapped,
 * cut or folded into a menu; labels are always whole.
 */
export function SectionTabs({
  tabs,
  className,
  label = 'Sections',
  counts,
  countUnits,
  marks,
}: SectionTabsProps) {
  const pathname = usePathname()
  const { t } = useTranslation()
  const navRef = React.useRef<HTMLElement>(null)
  const measureRef = React.useRef<HTMLDivElement>(null)
  const iconsAllowed = stripIconsAllowed(tabs)

  if (process.env.NODE_ENV !== 'production' && tabs.some((tab) => tab.icon) && !iconsAllowed) {
    console.warn(`SectionTabs "${label}": every tab needs its own distinct icon, or none has one.`)
  }

  const matches = (tab: SectionTab) =>
    pathname === tab.href ||
    (typeof tab.matchPrefix === 'string'
      ? pathname.startsWith(tab.matchPrefix)
      : (tab.matchPrefix?.some((p) => pathname.startsWith(p)) ?? false)) ||
    pathname.startsWith(`${tab.href}/`)
  const active = tabs.filter(matches).sort((a, b) => b.href.length - a.href.length)[0]?.href

  // Before the first measurement icons are drawn when allowed (server render,
  // no flash on wide screens).
  const [icons, setIcons] = React.useState(iconsAllowed)

  const tabKey = JSON.stringify(tabs.map((tab) => tab.href))
  useKeptScroll(navRef, tabKey, icons)
  useTabStripScroll(navRef)

  const countKey = counts ? JSON.stringify(counts) : ''
  React.useLayoutEffect(() => {
    const nav = navRef.current
    const probe = measureRef.current
    if (!nav || !probe) return
    const measure = () => {
      // Not laid out (hidden, or a test DOM): keep the first guess.
      if (nav.clientWidth === 0) return
      const widths = Array.from(probe.querySelectorAll<HTMLElement>('[data-measure=tab]')).map(
        (el) => el.getBoundingClientRect().width
      )
      const gap = parseFloat(getComputedStyle(nav).columnGap) || 0
      setIcons(iconsFit(widths, nav.clientWidth, gap, iconsAllowed))
    }
    measure()
    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : undefined
    ro?.observe(nav)
    // The labels too: they change width when the web font arrives, and a page
    // measured before it kept icons that its siblings do not have room for.
    // Each label, not their row: the row is 0px wide whatever it holds.
    probe.querySelectorAll('[data-measure=tab]').forEach((el) => ro?.observe(el))
    return () => ro?.disconnect()
    // tabKey/countKey stand for tabs/counts (new arrays on every render).
  }, [tabKey, countKey, iconsAllowed, t])

  const text = (tab: SectionTab) => (tab.labelKey ? t(tab.labelKey, tab.label) : tab.label)
  const count = (tab: SectionTab) => {
    if (!counts || !(tab.href in counts)) return null
    const value = counts[tab.href]
    // Two digits wide whatever it holds: a count that arrives moves nothing.
    if (value === undefined) return <TabsCount value="…" className="min-w-7" />
    const unit = countUnits?.[tab.href]
    // The unit is read by assistive technology and shown on hover, so the
    // bare number is never the only explanation of what it counts.
    return (
      <span className="contents" title={unit ? `${value} ${unit}` : undefined}>
        <TabsCount value={value} className="min-w-7" />
        {unit && <span className="sr-only"> {unit}</span>}
      </span>
    )
  }

  const mark = (tab: SectionTab, spoken: boolean) => {
    const words = marks?.[tab.href]
    if (!words) return null
    return (
      <>
        <span
          aria-hidden
          data-slot="tab-mark"
          className="size-2 shrink-0 rounded-full bg-warning"
        />
        {spoken && <span className="sr-only">{words}</span>}
      </>
    )
  }

  return (
    // data-slot, twice: a `PageStack` places its child named page-tabs (16px
    // under the page header, 20px above the next block; the strip has no
    // margin of its own), and the layout checks find the strip itself by
    // nav[data-slot="page-tabs"].
    <div data-slot="page-tabs" className={cn('min-w-0', className)}>
      <TabStripFrame>
        <nav
          ref={navRef}
          data-slot="page-tabs"
          aria-label={label}
          data-icons={icons ? 'true' : 'false'}
          className={cn(TAB_STRIP_CLASS, 'relative')}
        >
          {tabs.map((tab) => {
            const Icon = icons ? tab.icon : undefined
            return (
              <Link
                key={tab.href}
                href={tab.href}
                aria-current={tab.href === active ? 'page' : undefined}
                className={TAB_CLASS}
              >
                {Icon && <Icon aria-hidden data-slot="tab-icon" />}
                {text(tab)}
                {count(tab)}
                {mark(tab, true)}
              </Link>
            )
          })}
          {/* Zero-size copy of every tab (no icons), measured to decide whether
          the icons fit. Hidden from assistive technology and pointer. */}
          <div
            ref={measureRef}
            aria-hidden
            inert
            className="pointer-events-none invisible absolute start-0 top-0 flex h-0 w-0 overflow-hidden whitespace-nowrap"
          >
            {tabs.map((tab) => (
              <span key={tab.href} data-measure="tab" className={TAB_CLASS}>
                {text(tab)}
                {count(tab)}
                {mark(tab, false)}
              </span>
            ))}
          </div>
        </nav>
      </TabStripFrame>
    </div>
  )
}
