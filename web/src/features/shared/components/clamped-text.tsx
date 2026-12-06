'use client'

import { useState } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { toDisplayText } from '@/lib/untrusted-text'

/** Past this many characters a clamped text offers "Show more". */
const LONG_TEXT = 140

const CLAMP: Record<1 | 2 | 3 | 4, string> = {
  1: 'line-clamp-1',
  2: 'line-clamp-2',
  3: 'line-clamp-3',
  4: 'line-clamp-4',
}

export interface ClampedTextProps {
  /** The text. Stored text of any length: it is escaped and never lost. */
  children: string | null | undefined
  /** Lines shown before the text is cut (default 2). */
  lines?: 1 | 2 | 3 | 4
  /** Element to render (default span; use p for a paragraph). */
  as?: 'p' | 'span' | 'div'
  className?: string
}

/**
 * Free text inside a card (a description, a suggestion's title, a template's
 * summary). Shows the first lines with an ellipsis; the whole text is the
 * hover title, and a long one has "Show more / Show less" so a keyboard or
 * phone reader gets it too. One component for every card, so a 4,000-character
 * description never grows a card past its row.
 */
export function ClampedText({ children, lines = 2, as = 'span', className }: ClampedTextProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const full = toDisplayText(children ?? '', 8000)
  if (full.trim() === '') return null
  const Tag = as
  const long = full.length > LONG_TEXT
  return (
    <Tag className={cn('block min-w-0', className)} data-slot="clamped-text">
      <span
        dir="auto"
        title={open ? undefined : full}
        // Cut on purpose: the whole text is the title and "Show more".
        data-cut-tooltip={open ? undefined : ''}
        className={cn('block break-words [unicode-bidi:isolate]', !open && CLAMP[lines])}
      >
        {full}
      </span>
      {long && (
        <button
          type="button"
          aria-expanded={open}
          onClick={(e) => {
            e.stopPropagation()
            setOpen((v) => !v)
          }}
          className="text-primary mt-0.5 rounded-sm text-xs hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        >
          {open ? t('common.showLess', 'Show less') : t('common.showMore', 'Show more')}
        </button>
      )}
    </Tag>
  )
}
