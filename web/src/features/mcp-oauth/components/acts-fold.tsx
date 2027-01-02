'use client'

import { type ReactNode, useState } from 'react'
import { ChevronDown } from 'lucide-react'

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { cn } from '@/lib/utils'

/** A closed part of the page: its name, what holds now, and the details once opened. */
export function ActsFold({
  title,
  summary,
  children,
}: {
  title: string
  summary: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-lg border">
      <CollapsibleTrigger className="text-body flex min-h-11 w-full items-center justify-between gap-3 px-4 py-2 text-start font-medium">
        <span className="min-w-0 flex-1">{title}</span>
        <span className="text-muted-foreground text-cap font-normal">{summary}</span>
        <ChevronDown
          className={cn('h-4 w-4 shrink-0 transition-transform', open && 'rotate-180')}
          aria-hidden
        />
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-4 border-t px-4 pt-4 pb-2">
        {children}
      </CollapsibleContent>
    </Collapsible>
  )
}
