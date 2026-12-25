'use client'

/**
 * Whether this organization can use AI now, for the places that offer it.
 * The server decides again when the work is given. Kept apart from the pages:
 * the menu of every page reads it.
 */
import useSWR from 'swr'

import { useAIConfig } from '@/features/ai-triage/api/use-ai-triage-api'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { get } from '@/lib/api/client'
import { SWR_REFERENCE } from '@/lib/swr-config'
import type { CheckList } from '../types'

/** Findings can be given to the AI. A used-up month only makes the work wait. */
export function useAIUsable(): boolean {
  const { data } = useAIConfig()
  const moduleOn = useModuleEnabled('ai_triage')
  return moduleOn && (data?.isEnabled === true || data?.reason === 'budget_exhausted')
}

/** The menu row: AI is usable, or there is a work to come back to. */
export function useAIWorkShown(): boolean {
  const { data, error } = useAIConfig()
  const moduleOn = useModuleEnabled('ai_triage')
  const usable = useAIUsable()
  // useAIConfig has data only for a reader of AI answers, who may read this too.
  const { data: works } = useSWR<CheckList>(
    moduleOn && data && !usable ? '/api/v1/findings/ai-checks?page=1&per_page=1' : null,
    (url: string) => get<CheckList>(url),
    SWR_REFERENCE
  )
  if (!moduleOn) return false
  return usable || (works?.total ?? 0) > 0 || (!data && Boolean(error))
}
