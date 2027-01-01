'use client'

/**
 * The last change of a record: when, who and what. In a list cell only the
 * time is written and the rest is its tooltip; on a record page all three are
 * written. It is a change somebody or the platform made, never the time the
 * record was last written (`updated_at`).
 */

import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { formatAbsoluteTime } from '@/lib/format-metric'
import { toKnownDate } from '@/lib/known-date'
import { EmptyCell } from './empty-cell'
import { RelativeTime } from './relative-time'

export interface LastChangeProps {
  /** `cell`: a list column. `full`: a record page. */
  size: 'cell' | 'full'
  /** When; absent when no change is on record. */
  at?: string
  /** Who made it, as the record's history names them. */
  who?: ReactNode
  /** What they did, in the words of the history. */
  what?: string
  /** What to say when no change is on record. */
  empty: string
  /** Opens the history (`full` only). */
  onOpen?: () => void
  /** The name of that control for a screen reader, after the time. */
  openLabel?: string
}

export function LastChange({ size, at, who, what, empty, onOpen, openLabel }: LastChangeProps) {
  const { locale } = useTranslation()
  const when = toKnownDate(at)

  if (!when) {
    return size === 'cell' ? (
      <EmptyCell title={empty} />
    ) : (
      <span data-slot="last-change" className="text-muted-foreground">
        {empty}
      </span>
    )
  }

  if (size === 'cell') {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span
            data-slot="last-change"
            tabIndex={0}
            className="rounded-sm text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          >
            <RelativeTime date={when} past hint={false} />
          </span>
        </TooltipTrigger>
        <TooltipContent className="max-w-xs text-xs">
          <span className="block">{who}</span>
          <span className="block">{what}</span>
          <span className="mt-1 block tabular-nums">{formatAbsoluteTime(when, locale)}</span>
        </TooltipContent>
      </Tooltip>
    )
  }

  const time = <RelativeTime date={when} past />
  return (
    <span data-slot="last-change" className="block min-w-0">
      {onOpen ? (
        <Button variant="link" size="inline" onClick={onOpen}>
          {time}
          {openLabel && <span className="sr-only">, {openLabel}</span>}
        </Button>
      ) : (
        <span className="block">{time}</span>
      )}
      <span className="block text-xs text-muted-foreground">{who}</span>
      {what && <span className="block text-xs break-words text-muted-foreground">{what}</span>}
    </span>
  )
}
