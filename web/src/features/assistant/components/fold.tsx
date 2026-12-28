'use client'

import { useState, type ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { cn } from '@/lib/utils'

/** One quiet line that opens what stands behind it. */
export function Fold({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger className="inline-flex min-h-6 items-center gap-1 rounded text-xs text-muted-foreground hover:text-foreground">
        <ChevronRight
          aria-hidden
          className={cn(
            'size-3 transition-transform motion-reduce:transition-none',
            open && 'rotate-90'
          )}
        />
        {label}
      </CollapsibleTrigger>
      <CollapsibleContent className="pt-1 ps-4">{children}</CollapsibleContent>
    </Collapsible>
  )
}
