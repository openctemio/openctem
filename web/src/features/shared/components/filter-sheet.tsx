'use client'

import * as React from 'react'
import type { ReactNode } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { cn } from '@/lib/utils'
import { drawsSomething } from './draws-something'

/**
 * On a phone a list toolbar's filter tokens (`ListToolbar` `start`) are not
 * drawn in the toolbar: they show at the top of the list's filter sheet. The
 * sheet offers a host for them; the toolbar whose Filters button opened the
 * sheet claims it (one sheet is open at a time) and renders its tokens there.
 * A sheet opened by anything else ("Show the filter panel") is claimed by
 * nobody: the page's one toolbar that lends tokens fills it. So a page never
 * draws a token of its toolbar in the sheet itself: it would show twice
 * (filter-sheet-once-governance.test.ts).
 */
type TokensHost = { owner: string | null; host: HTMLElement | null }
let tokensHost: TokensHost = { owner: null, host: null }
const tokensListeners = new Set<() => void>()
function setTokensHost(next: Partial<TokensHost>) {
  tokensHost = { ...tokensHost, ...next }
  tokensListeners.forEach((l) => l())
}
function subscribeTokensHost(l: () => void) {
  tokensListeners.add(l)
  return () => {
    tokensListeners.delete(l)
  }
}
const readTokensHost = () => tokensHost
/** The toolbars on the page that have tokens to lend. */
const lenders = new Set<string>()

/** The toolbar `owner` opens the sheet: its tokens show in it. */
export function claimFilterSheetTokens(owner: string) {
  setTokensHost({ owner })
}

/**
 * Where the toolbar `owner` renders its tokens while its sheet is open, else
 * null. `lends`: the list has a facet sheet and tokens to show in it.
 */
export function useFilterSheetTokensHost(owner: string, lends: boolean): HTMLElement | null {
  const s = React.useSyncExternalStore(subscribeTokensHost, readTokensHost, readTokensHost)
  React.useEffect(() => {
    if (!lends) return
    lenders.add(owner)
    return () => {
      lenders.delete(owner)
    }
  }, [owner, lends])
  if (s.owner !== null) return s.owner === owner ? s.host : null
  return lends && lenders.size === 1 && lenders.has(owner) ? s.host : null
}

/** The facet panel's "Clear all", lent to the sheet's header. */
type SheetClearAll = { activeCount: number; onClearAll: () => void }

/**
 * Inside a `FilterSheet`, a `FacetPanel` draws no heading of its own (the
 * sheet's title already names the filters) and hands its "Clear all" to the
 * sheet, which shows it beside the title.
 */
const FilterSheetContext = React.createContext<((clear: SheetClearAll | null) => void) | null>(null)

/** The setter for the sheet's Clear all, or null outside a `FilterSheet`. */
export function useFilterSheetClearAll() {
  return React.useContext(FilterSheetContext)
}

/**
 * In the sheet every filter token is a full-width field (a token sized for the
 * toolbar stopped at half the sheet on a phone): a select reads its key and
 * value from the start, with the chevron and its clear button at the end and
 * no room between them; its value is not cut to the toolbar's width. Only the
 * trigger grows: the clear button stays its square (it grew too, and its x
 * floated two-thirds across, owner report 2026-11-28). An on/off token is a
 * full-width row from the start.
 */
const SHEET_FIELDS_CLASS = [
  // The token's place in the toolbar (sized by every value) is not needed
  // in a full-width field.
  '[&_[data-slot=filter-select-slot]]:flex [&_[data-slot=filter-select-slot]]:w-full',
  '[&_[data-slot=filter-select-place]]:hidden',
  '[&_[data-slot=filter-select]]:static [&_[data-slot=filter-select]]:flex [&_[data-slot=filter-select]]:w-full',
  '[&_[data-slot=filter-select-trigger]]:min-w-0 [&_[data-slot=filter-select-trigger]]:flex-1',
  '[&_[data-slot=filter-select-trigger]>svg:last-child]:ms-auto',
  '[&_[data-slot=filter-select-value]]:max-w-none',
  '[&_[data-slot=filter-toggle]]:w-full [&_[data-slot=filter-toggle]]:justify-start',
].join(' ')

/**
 * The column a list toolbar's tokens take in a filter sheet (the facet sheet's
 * host above, and the toolbar's own sheet): one field per line, each the
 * sheet's width, a plain select trigger too.
 */
export const SHEET_TOKENS_CLASS =
  'flex flex-col items-stretch gap-2 [&_[data-slot=select-trigger]]:w-full'

/**
 * The filter panel below `lg`, opened by `FilterPanelToggle`'s sheet button.
 * One markup for every list page (it was the Findings sheet): the title, Clear
 * all and the close button in the fixed header, the facet list scrolling
 * between it and a footer that closes the sheet.
 *
 * On a phone it is a bottom sheet as tall as what it holds (two filters take
 * two rows, not the whole screen), up to the screen less a strip of page at
 * the top; longer content scrolls in the body. From `md` it is the side panel
 * the whole height of the window, where the facet lists are long.
 */
export function FilterSheet({
  open,
  onOpenChange,
  title,
  resultLabel,
  holdsTokens = false,
  children,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Title of the sheet, e.g. "Finding filters". */
  title: string
  /** Footer button text, e.g. "Show 12 findings". */
  resultLabel?: string
  /** The content is the toolbar's tokens (its own sheet): no host for lent ones. */
  holdsTokens?: boolean
  /** A `FacetPanel`, without the filters the toolbar lends. */
  children: ReactNode
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const [clearAll, setClearAll] = React.useState<SheetClearAll | null>(null)
  // The host leaves with the sheet, and so does the claim on it.
  const hostElRef = React.useRef<HTMLDivElement | null>(null)
  const hostRef = React.useCallback((el: HTMLDivElement | null) => {
    hostElRef.current = el
    setTokensHost(el ? { host: el } : { host: null, owner: null })
  }, [])
  // The tokens' band (with its divider) is drawn only while a token draws
  // something: a token that renders an empty box left a blank band and a
  // divider under the title.
  React.useLayoutEffect(() => {
    if (!open) return
    let frame = 0
    let observer: MutationObserver | null = null
    const mark = () => {
      const el = hostElRef.current
      if (!el) return
      el.removeAttribute('data-empty')
      const empty = !drawsSomething(el)
      el.toggleAttribute('data-empty', empty)
    }
    // The sheet's content mounts in a portal after this effect: wait a frame.
    frame = requestAnimationFrame(() => {
      mark()
      const el = hostElRef.current
      if (!el || typeof MutationObserver === 'undefined') return
      observer = new MutationObserver(mark)
      observer.observe(el, { subtree: true, childList: true })
    })
    return () => {
      cancelAnimationFrame(frame)
      observer?.disconnect()
    }
  }, [open])
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side={phone ? 'bottom' : 'left'}
        className={phone ? undefined : 'w-full'}
        data-slot="filter-sheet"
      >
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
        </SheetHeader>
        <SheetBody className={SHEET_FIELDS_CLASS}>
          {/* The list toolbar's filter tokens, on a phone (see above). */}
          {holdsTokens ? null : (
            <div
              ref={hostRef}
              data-slot="filter-sheet-tokens"
              className={cn(
                SHEET_TOKENS_CLASS,
                'mb-4 border-b pb-4 empty:hidden data-[empty]:hidden'
              )}
            />
          )}
          <FilterSheetContext.Provider value={setClearAll}>{children}</FilterSheetContext.Provider>
        </SheetBody>
        {/* Clear all beside the main action: one height on the row (beside the
            44 px close button in the header it would not be). */}
        <SheetFooter className="flex-row">
          {clearAll ? (
            <Button
              variant="outline"
              className="flex-1"
              data-slot="filter-sheet-clear-all"
              onClick={clearAll.onClearAll}
              disabled={clearAll.activeCount === 0}
            >
              {t('common.clearAll', 'Clear all')}
            </Button>
          ) : null}
          <Button className="flex-1" onClick={() => onOpenChange(false)}>
            {resultLabel ?? t('common.filterSheet.showResults', 'Show results')}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
