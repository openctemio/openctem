'use client'

import { ChevronDown } from 'lucide-react'

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { cn } from '@/lib/utils'

/** A closed box with a title, for what most people do not need at once. */
export function Fold({
  title,
  aside,
  plain = false,
  defaultOpen,
  open,
  onOpenChange,
  children,
}: {
  title: string
  /** A short muted fact beside the title, read without opening. */
  aside?: React.ReactNode
  /** No border of its own: a row of a card of folds. */
  plain?: boolean
  defaultOpen?: boolean
  open?: boolean
  onOpenChange?: (open: boolean) => void
  children: React.ReactNode
}) {
  return (
    <Collapsible
      className={cn(!plain && 'rounded-lg border')}
      defaultOpen={defaultOpen}
      open={open}
      onOpenChange={onOpenChange}
    >
      <CollapsibleTrigger className="group flex min-h-11 w-full items-center justify-between gap-3 px-3 py-2 text-start text-sm font-medium">
        <span className="shrink-0">{title}</span>
        <span className="flex min-w-0 items-center justify-end gap-2">
          {aside && (
            <span className="min-w-0 text-end text-xs font-normal text-muted-foreground">
              {aside}
            </span>
          )}
          <ChevronDown
            className="h-4 w-4 shrink-0 transition-transform group-data-[state=open]:rotate-180"
            aria-hidden
          />
        </span>
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 border-t p-3 text-sm">{children}</CollapsibleContent>
    </Collapsible>
  )
}
