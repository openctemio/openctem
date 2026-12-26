'use client'

import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { viaMark, viaRest, type ApiVia } from '../lib/via'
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
 * the same in plain words. Names wrap and are never cut.
 */
export function ViaLine({ person, via, className }: ViaLineProps) {
  const { t } = useTranslation()
  const who = toDisplayText(person ?? '', 200)
  const mark = viaMark(via)
  const publisher = toDisplayText(via.publisher ?? '', 200)
  return (
    <span className={cn('break-words', className)} data-testid="via-line">
      {who && <span className="font-medium text-foreground">{who}</span>}
      <span
        className={who ? 'font-normal' : 'font-medium text-foreground'}
        title={publisher || undefined}
      >
        {viaRest(t, via, !!who)}
      </span>
      {mark && (
        <>
          <span className="sr-only">,</span>{' '}
          <AIBadge source={mark} verb="mark" unverified={via.verified === false} />
        </>
      )}
    </span>
  )
}
