'use client'

import { useEffect, useRef, useState, type ReactNode, type RefObject } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { toDisplayBlock, toDisplayText } from '@/lib/untrusted-text'

/**
 * Where the page has no layout to measure (a test DOM, a tab not shown yet),
 * a text past this many characters is taken as cut.
 */
const LONG_TEXT = 140

export type ClampLines = 1 | 2 | 3 | 4

const CLAMP: Record<ClampLines, string> = {
  1: 'line-clamp-1',
  2: 'line-clamp-2',
  3: 'line-clamp-3',
  4: 'line-clamp-4',
}

/**
 * The house limits: a record's name shows at most two lines in a header or a
 * card, a description at most three. Data decides nothing about the height.
 */
export const TITLE_LINES: ClampLines = 2
export const DESCRIPTION_LINES: ClampLines = 3

export interface ClampState {
  /** The text is shown whole ("Show less" is offered). */
  open: boolean
  /** Spread on the text's element: the line clamp, and the whole text as its title while cut. */
  textProps: {
    className: string | undefined
    title: string | undefined
    'data-cut-tooltip': string | undefined
  }
  /** "Show more / Show less", or null when the text fits. Render it outside the text's element. */
  toggle: ReactNode
}

/**
 * The one clamp for a title or a description whose length comes from data:
 * at most `lines` lines with an ellipsis, the whole text as the hover title,
 * and "Show more" only when the text is really cut (measured, so a short text
 * on a wide screen gets no button). Headers use it directly, because the
 * button must sit outside their heading element; everything else uses
 * `ClampedText`.
 */
export function useClamp<T extends HTMLElement>(
  /** The element that holds the text (the caller's `useRef`, also put on that element). */
  ref: RefObject<T | null>,
  lines: ClampLines,
  /** The whole text, for the hover title and the measure fallback. */
  text: string,
  options: { expandable?: boolean } = {}
): ClampState {
  const { t } = useTranslation()
  const expandable = options.expandable ?? true
  const [open, setOpen] = useState(false)
  const [cut, setCut] = useState(false)

  useEffect(() => {
    const el = ref.current
    // While open nothing is clamped, so there is nothing to measure: the last
    // measure stands and "Show less" stays.
    if (!el || open) return
    const measure = () => {
      if (el.clientHeight === 0) setCut(text.length > LONG_TEXT)
      else {
        // A real cut hides at least one more line. Glyphs taller than a tight
        // line height (leading-none) overflow by a few pixels: not a cut.
        const style = getComputedStyle(el)
        const line = parseFloat(style.lineHeight) || parseFloat(style.fontSize) * 1.2 || 16
        setCut(el.scrollHeight - el.clientHeight > line / 2)
      }
    }
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [ref, open, text, lines])

  const clamped = !open
  return {
    open,
    textProps: {
      className: clamped ? CLAMP[lines] : undefined,
      title: clamped && cut && text ? text : undefined,
      // Cut on purpose: the whole text is the title and "Show more".
      'data-cut-tooltip': clamped ? '' : undefined,
    },
    toggle:
      expandable && cut ? (
        <button
          type="button"
          data-slot="clamp-toggle"
          aria-expanded={open}
          onClick={(e) => {
            e.stopPropagation()
            setOpen((v) => !v)
          }}
          className="text-primary mt-0.5 self-start rounded-sm text-xs font-normal max-sm:inline-flex max-sm:min-h-9 max-sm:items-center hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        >
          {open ? t('common.showLess', 'Show less') : t('common.showMore', 'Show more')}
        </button>
      ) : null,
  }
}

export interface ClampedTextProps {
  /**
   * The text. A string is escaped (`toDisplayText`) and never lost. A node
   * (a name drawn with `BreakText`) is shown as it is; pass its words as `text`.
   */
  children: ReactNode
  /** The whole text when `children` is not a string (hover title, measure fallback). */
  text?: string | null
  /** Lines shown before the text is cut (default 2). */
  lines?: ClampLines
  /** Element to render (default span; use p for a paragraph). */
  as?: 'p' | 'span' | 'div'
  /**
   * Offer "Show more" when the text is cut (default true). False inside a
   * control (a button, a row that opens the record): the record's own view
   * shows the whole text, and a button cannot sit inside a button.
   */
  expandable?: boolean
  /**
   * Break inside a word when one word alone is wider than the line (an e-mail
   * address, a host name as a title); default breaks at spaces first.
   */
  anywhere?: boolean
  /** Keep the text's own line breaks (a description section); default joins lines. */
  keepLines?: boolean
  className?: string
}

/**
 * Free text whose length comes from data: a card's title, a description, a
 * template's summary, a notification's preview. Shows the first lines with an
 * ellipsis; the whole text is the hover title, and a cut one has "Show more /
 * Show less" so a keyboard or phone reader gets it too. One component for
 * every card, so a 4,000-character description never grows a card past its row
 * and a preview is never cut mid-word with `.slice()`.
 */
export function ClampedText({
  children,
  text,
  lines = 2,
  as = 'span',
  expandable = true,
  anywhere = false,
  keepLines = false,
  className,
}: ClampedTextProps) {
  const isString = typeof children === 'string' || children === null || children === undefined
  const full = isString
    ? keepLines
      ? toDisplayBlock(children ?? '', 8000)
      : toDisplayText(children ?? '', 8000)
    : (text ?? '')
  const ref = useRef<HTMLSpanElement>(null)
  const clamp = useClamp(ref, lines, full, { expandable })
  if (isString && full.trim() === '') return null
  const Tag = as
  return (
    <Tag className={cn('block min-w-0', className)} data-slot="clamped-text">
      <span
        ref={ref}
        dir="auto"
        {...clamp.textProps}
        className={cn(
          'block [unicode-bidi:isolate]',
          anywhere ? '[overflow-wrap:anywhere]' : 'break-words',
          keepLines && 'whitespace-pre-line',
          clamp.textProps.className
        )}
      >
        {isString ? full : children}
      </span>
      {clamp.toggle}
    </Tag>
  )
}
