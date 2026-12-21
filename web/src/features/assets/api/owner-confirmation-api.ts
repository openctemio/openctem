import { post } from '@/lib/api/client'
import { endpoints } from '@/lib/api/endpoints'
import { OWNER_ANSWER_BATCH, type OwnerAnswer } from '../lib/owner-confirmation'

export interface OwnerAnswerResult {
  /** Assets the answer was stored for. */
  answered: number
  /** Assets left out: out of the caller's scope, not theirs to answer, or nothing to confirm. */
  skipped: number
}

/**
 * Answers the owner question for many assets, in batches of the API's limit
 * (every asset is sent, none is cut). "not_mine" never removes an owner: it
 * raises the asset for an administrator. A refused batch throws.
 */
export async function answerOwnerConfirmation(
  assetIds: string[],
  answer: OwnerAnswer,
  note?: string
): Promise<OwnerAnswerResult> {
  const total: OwnerAnswerResult = { answered: 0, skipped: 0 }
  for (let i = 0; i < assetIds.length; i += OWNER_ANSWER_BATCH) {
    const r = await post<OwnerAnswerResult>(endpoints.assets.ownerConfirmationBulk(), {
      asset_ids: assetIds.slice(i, i + OWNER_ANSWER_BATCH),
      answer,
      ...(note ? { note } : {}),
    })
    total.answered += r.answered ?? 0
    total.skipped += r.skipped ?? 0
  }
  return total
}
