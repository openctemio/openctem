'use client'

import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
import useSWR from 'swr'
import { useTranslation } from '@/context/i18n-provider'
import { LockedChip } from '@/features/shared/components/filter-chips-row'
import { get } from '@/lib/api/client'

interface ScopeEffects {
  applying: boolean
  failing: boolean
}

/** How often to ask while a change is being applied. */
const APPLYING_POLL_MS = 3000

/**
 * A scope change reaches the lists within about a minute. Until it has, this
 * chip says so, and `onApplied` reads the list again when it is done.
 */
export function ScopeChangeChip({ onApplied }: { onApplied?: () => void }) {
  const { t } = useTranslation()
  // A number, not a function of the data: SWR reads a function once, before the
  // first answer, and would never start asking again.
  const [pollMs, setPollMs] = useState(0)
  const { data } = useSWR<ScopeEffects>(
    '/api/v1/scope/effects',
    (url: string) => get<ScopeEffects>(url),
    { refreshInterval: pollMs, onError: () => {} }
  )
  const applying = !!data?.applying
  const wantedMs = applying ? APPLYING_POLL_MS : 0
  if (wantedMs !== pollMs) setPollMs(wantedMs)
  const wasApplying = useRef(false)
  useEffect(() => {
    if (wasApplying.current && !applying) onApplied?.()
    wasApplying.current = applying
  }, [applying, onApplied])

  if (!applying) return null
  return (
    <LockedChip data-testid="scope-change-chip" icon={data?.failing ? AlertTriangle : Loader2}>
      {data?.failing
        ? t('scope.change.failing', 'Scope change not applied yet, trying again')
        : t('scope.change.applying', 'Applying your scope change')}
    </LockedChip>
  )
}
