'use client'

import type { ReactNode } from 'react'
import { AlertTriangle, ChevronDown } from 'lucide-react'

import { Alert, AlertDescription } from '@/components/ui/alert'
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

export function Warning({ children }: { children: ReactNode }) {
  return (
    <Alert>
      <AlertTriangle className="text-warning" aria-hidden />
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  )
}

/**
 * Brings the sign-in back by hand to an application on another machine: the
 * browser cannot open the page after Allow, but its address holds the answer.
 */
export function PasteBack({
  before,
  hint,
  children,
}: {
  /** What comes before Allow, on the page that is read earlier. */
  before?: ReactNode
  hint?: ReactNode
  children?: ReactNode
}) {
  const { t } = useTranslation()
  return (
    <>
      <ol className="list-decimal space-y-2 ps-5 text-sm">
        {before && <li>{before}</li>}
        <li>
          {t('mcp.machine.failsRight', 'The next page does not load. That is right.')}{' '}
          {t(
            'mcp.machine.failsWhy',
            'It goes to localhost, the computer your browser runs on. The application waits on the other machine.'
          )}
        </li>
        <li>
          {t(
            'mcp.machine.paste',
            'Copy the whole address of that page, paste it into the terminal within 1 minute and press Enter.'
          )}
          {hint && <> {hint}</>}
        </li>
      </ol>
      {children}
      <Warning>
        {t('mcp.machine.secret', 'Send that address to nobody. It holds your sign-in code.')}
      </Warning>
    </>
  )
}
