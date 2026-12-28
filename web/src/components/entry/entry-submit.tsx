'use client'

import { useSyncExternalStore, type ComponentProps } from 'react'

import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

/** No store to watch: it only tells the server's page from the live one. */
const noStore = () => () => {}

/**
 * The button that sends an entry form. Until the page is live it is disabled:
 * the browser then ignores Enter, instead of sending the form by itself and
 * loading the page again with empty fields. It looks the same meanwhile, so
 * nothing flashes when the page takes over.
 */
export function EntrySubmit({ disabled, className, ...props }: ComponentProps<typeof Button>) {
  const live = useSyncExternalStore(
    noStore,
    () => true,
    () => false
  )
  return (
    <Button
      variant="signal"
      {...props}
      type="submit"
      disabled={disabled || !live}
      className={cn(!live && !disabled && 'disabled:opacity-100', className)}
    />
  )
}
