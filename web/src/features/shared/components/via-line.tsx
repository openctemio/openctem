'use client'

import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { viaByItself, viaMark, viaRest, type ApiVia } from '../lib/via'
import { AIBadge } from '@/features/shared/components/ai-badge'

export interface ViaLineProps {
  /** The person who answers for it. Left out when the record names none. */
  person?: string
  /** The label of the record, as the API returns it. */
  via: ApiVia
  className?: string
}

/**
 * "Le Ha, via Claude" and one AI mark: who answers for something and what did
 * it, on one line of text. The one place that writes it; `viaSentence` gives
 * the same in plain words. Names wrap and are never cut. An AI agent nobody
 * gave the work to comes first ("Pentest, ran by itself"); a press tells who
 * answers for it, so nobody reads as having done it.
 */
export function ViaLine({ person, via, className }: ViaLineProps) {
  const { t } = useTranslation()
  const responsible = via.automatic ? toDisplayText(via.person?.name ?? '', 200) : ''
  const who = via.automatic ? '' : toDisplayText(person ?? '', 200)
  const mark = viaMark(via)
  const publisher = toDisplayText(via.publisher ?? '', 200)
  return (
    <span className={cn('break-words', className)} data-testid="via-line">
      {who && <span className="font-medium text-foreground">{who}</span>}
      <span
        className={who ? 'font-normal' : 'font-medium text-foreground'}
        title={publisher || undefined}
      >
        {responsible ? toDisplayText(via.name, 80) : viaRest(t, via, !!who)}
      </span>
      {responsible && (
        <Popover>
          <PopoverTrigger className="cursor-pointer rounded-sm underline decoration-dotted underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
            {viaByItself(t)}
          </PopoverTrigger>
          <PopoverContent className="w-auto max-w-[min(20rem,calc(100vw-2rem))] text-sm break-words">
            {t('components.via.responsible', '{name} is responsible for this AI agent.', {
              name: responsible,
            })}
          </PopoverContent>
        </Popover>
      )}
      {mark && (
        <>
          <span className="sr-only">,</span>{' '}
          <AIBadge source={mark} verb="mark" unverified={via.verified === false} />
        </>
      )}
    </span>
  )
}
