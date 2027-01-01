'use client'

/**
 * Whether this person can use AI now (the organization has it set up and they
 * are on the list of who can), for the places that offer it.
 * The server decides again when the work is given. The answer comes with the
 * session bootstrap, so a page that offers AI sends no request for it.
 */
import { useAIConfig } from '@/features/ai-triage/api/use-ai-triage-api'
import type { AIConfig } from '@/features/ai-triage/types/ai-triage.types'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'

/** Findings can be given to the AI. A used-up month only makes the work wait. */
const usable = (c?: AIConfig) =>
  c?.isEnabled === true || c?.reason === 'budget_exhausted' || c?.reason === 'own_limit_reached'

export function useAIUsable(): boolean {
  const moduleOn = useModuleEnabled('ai_triage')
  const { data } = useAIConfig(undefined, moduleOn)
  return moduleOn && usable(data) && data?.yourRole !== 'none'
}

/** AI is set up, and this person is not on the list of who can use it. */
export function useNoAIAccess(): boolean {
  const { data } = useAIConfig()
  return usable(data) && data?.yourRole === 'none'
}

/** The setup was read, and AI cannot be used with it. */
export function useAINotSetUp(): boolean {
  const { data } = useAIConfig()
  return data !== undefined && !usable(data)
}
