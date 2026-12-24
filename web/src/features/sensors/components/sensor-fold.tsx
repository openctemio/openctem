'use client'

import { ChevronDown } from 'lucide-react'

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'

/** A closed box with a title, for what most people do not need while adding a sensor. */
export function Fold({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Collapsible className="rounded-lg border">
      <CollapsibleTrigger className="flex min-h-11 w-full items-center justify-between gap-2 px-3 py-2 text-start text-sm font-medium">
        {title}
        <ChevronDown className="h-4 w-4 shrink-0" aria-hidden />
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 border-t p-3 text-sm">{children}</CollapsibleContent>
    </Collapsible>
  )
}
