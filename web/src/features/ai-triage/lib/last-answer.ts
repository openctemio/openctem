import type { AITriageResult } from '../types'

/** A run that was taken back, or that another run answers, did not fail. */
const NOT_A_FAILURE = new Set(['canceled', 'joined_other_run'])

/**
 * What a finding shows of its latest AI triage (API docs:
 * specs/ai-triage-failed-try.md): the last answer, which a newer run that waits,
 * runs or failed does not hide, and that newer run when it failed.
 */
export function shownTriage(latest: AITriageResult | null | undefined): {
  answer: AITriageResult | null
  failedTry: AITriageResult | null
} {
  if (!latest) return { answer: null, failedTry: null }
  if (latest.status === 'completed') return { answer: latest, failedTry: null }
  const failed = latest.status === 'failed' && !NOT_A_FAILURE.has(latest.errorCode ?? '')
  return { answer: latest.lastAnswer ?? null, failedTry: failed ? latest : null }
}
