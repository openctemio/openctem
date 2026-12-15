'use client'

import type { ReactNode } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

/**
 * Whether a name says nothing: missing, or text that is empty or only
 * spaces. A row, card or sheet title with such a name would be blank, with
 * nothing to read or click. Other content (an element) counts as a name.
 */
export function isBlankName(name: ReactNode): name is null | undefined | boolean | string {
  if (name === null || name === undefined || typeof name === 'boolean') return true
  return typeof name === 'string' && name.trim() === ''
}

/** The words shown for a blank name: the page's own ("Untitled rule") or "Untitled". */
export function useUntitledLabel(fallback?: string): string {
  const { t } = useTranslation()
  return fallback || t('common.untitled', 'Untitled')
}

export interface NameOrUntitledProps {
  /** The record's name, as the list shows it. */
  name: ReactNode
  /**
   * The words for a blank name, naming the kind of record ("Untitled rule").
   * Default: "Untitled".
   */
  fallback?: string
  className?: string
}

/**
 * A record's name, or, when the name is blank, muted words that say so
 * ("Untitled rule"): a row, card or title never shows nothing. Muted so it
 * does not read as a record that is really named "Untitled". A real name is
 * returned as it is, with no wrapper, so the caller's layout is unchanged.
 * Every shared name part (RowNameLink, StackedCell, DetailHeader, the phone
 * card title of DataTable) shows a blank name through this.
 */
export function NameOrUntitled({ name, fallback, className }: NameOrUntitledProps) {
  const label = useUntitledLabel(fallback)
  if (!isBlankName(name)) return <>{name}</>
  return (
    <span data-slot="name-fallback" className={cn('text-muted-foreground', className)}>
      {label}
    </span>
  )
}
