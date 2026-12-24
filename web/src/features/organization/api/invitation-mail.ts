import { tenantEndpoints } from '@/lib/api/endpoints'
import { fetcherWithOptions } from '@/lib/api/client'

/** Why the mail server did not take the invitation, as the API names it. */
export const INVITATION_MAIL_REASONS = [
  'unreachable',
  'sign_in_refused',
  'certificate',
  'message_refused',
  'failed',
] as const
export type InvitationMailReason = (typeof INVITATION_MAIL_REASONS)[number]

export type InvitationMailState =
  'sending' | 'handed_over' | 'refused' | 'given_up' | 'not_configured' | 'unknown'

/** `late`: still being sent when the page stopped asking. */
export interface InvitationMail {
  state: InvitationMailState | 'late'
  reason?: InvitationMailReason
}

const ASK_EVERY_MS = 2000
const ASK_FOR_MS = 20000

const wait = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms)
    signal.addEventListener('abort', () => {
      clearTimeout(timer)
      resolve()
    })
  })

/**
 * Asks what became of an invitation's email until there is a result, for 20
 * seconds at most (server/docs/specs/invitation-mail-result.md). A question
 * that fails is "not known", never success.
 */
export async function followInvitationMail(
  tenantSlug: string,
  invitationId: string,
  signal: AbortSignal
): Promise<InvitationMail> {
  for (let waited = 0; waited < ASK_FOR_MS; waited += ASK_EVERY_MS) {
    await wait(ASK_EVERY_MS, signal)
    if (signal.aborted) break
    try {
      const mail = await fetcherWithOptions<InvitationMail>(
        tenantEndpoints.invitationEmail(tenantSlug, invitationId),
        { signal }
      )
      if (mail.state !== 'sending') return mail
    } catch {
      return { state: 'unknown' }
    }
  }
  return { state: 'late' }
}
