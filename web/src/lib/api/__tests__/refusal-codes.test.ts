import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/errors.json'
import vi from '@/lib/i18n/dictionaries/vi/errors.json'
import { ApiClientError } from '../error-handler'
import { describeApiError } from '../error-message'
import { getDictionary, translate } from '@/lib/i18n'

/**
 * The refusals a control can still run into after the console has offered it
 * (a scan waiting for approval, no sensor with the tool, no connected Jira, an
 * approver who may not approve their own asset). A control is disabled with
 * the reason when the console can know (features/shared/lib/action-gate.ts);
 * when it cannot, the server's refusal is worded by `errors.<CODE>`, never
 * shown as the server's raw lowercase sentence. Add a code here when a control
 * is gated for it, so its sentence exists in both languages.
 */
const GATED_REFUSAL_CODES = [
  'SCAN_APPROVAL_PENDING',
  'NO_SENSOR_FOR_TOOL',
  'NO_TICKETING_INTEGRATION',
  'APPROVER_NOT_ELIGIBLE',
  'NETWORK_NEEDS_FULL_ACCESS',
] as const

describe('refusal codes behind gated controls', () => {
  it.each(GATED_REFUSAL_CODES)('%s has a sentence in English and Vietnamese', (code) => {
    expect((en as Record<string, string>)[`errors.${code}`]).toBeTruthy()
    expect((vi as Record<string, string>)[`errors.${code}`]).toBeTruthy()
  })

  it('every reason of an approver refusal has both sentences', () => {
    const reasons = Object.keys(en).filter((k) => k.startsWith('errors.APPROVER_NOT_ELIGIBLE.'))
    expect(reasons.length).toBeGreaterThanOrEqual(5)
    for (const k of reasons) expect((vi as Record<string, string>)[k]).toBeTruthy()
  })

  it('words a refusal in the console language, not the server sentence', () => {
    const t = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
      translate(getDictionary('en'), key, fallback, vars)
    const server = 'this scan is waiting for approval; it runs once approved'
    const approval = new ApiClientError(server, 'SCAN_APPROVAL_PENDING', 403)
    expect(describeApiError(approval, t).message).toBe(
      'This scan is waiting for approval. It runs once an approver approves it.'
    )
    const owner = new ApiClientError(
      'you own the asset of this finding; another person must approve',
      'APPROVER_NOT_ELIGIBLE',
      403,
      { reason: 'asset_owner' }
    )
    expect(describeApiError(owner, t).message).toMatch(/You own the asset/)
    const jira = new ApiClientError(
      'create campaign epic: validation error: no connected Jira integration configured for this tenant',
      'NO_TICKETING_INTEGRATION',
      400
    )
    expect(describeApiError(jira, t).message).toMatch(/Connect Jira in the ticketing settings/)
  })
})
