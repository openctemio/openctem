import { put } from '@/lib/api/client'
import type { AnswerLook } from '../types'

/**
 * Leaves the finding as it is after reading this answer. It counts for everybody
 * and changes nothing on the finding. Refused with AI_ANSWER_REPLACED when a
 * newer answer is there.
 */
export function keepAnswer(findingId: string, answerId: string): Promise<AnswerLook> {
  return put<AnswerLook>(`/api/v1/findings/${encodeURIComponent(findingId)}/ai-triage/look`, {
    answer_id: answerId,
  })
}
