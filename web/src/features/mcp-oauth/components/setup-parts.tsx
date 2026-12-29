'use client'

import type { ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { useTranslation } from '@/context/i18n-provider'

/** What the steps of every way to connect are made of. */

export function Text({ children }: { children: ReactNode }) {
  return <p className="text-muted-foreground text-sm [overflow-wrap:anywhere]">{children}</p>
}

/** Goes on where the page cannot know that the step is done. */
export function NextButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <Button type="button" size="sm" variant="outline" onClick={onClick}>
      {t('mcp.steps.next', 'Next')}
    </Button>
  )
}

/** Folded steps that most people do not need today. */
export function Folded({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Collapsible>
      <CollapsibleTrigger className="group flex items-center gap-1.5 text-start text-sm font-medium">
        <ChevronDown
          className="h-4 w-4 shrink-0 transition-transform group-data-[state=open]:rotate-180"
          aria-hidden
        />
        {title}
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 pt-3">{children}</CollapsibleContent>
    </Collapsible>
  )
}
