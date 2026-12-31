import { errorClassOf } from '@/lib/client-errors'

import { SERVICE_UNAVAILABLE, UNREACHABLE } from './auth-error-codes'

/** Next's error for an answer that is not from the web app: a gateway's 502 page. */
const NOT_FROM_THE_APP = /unexpected response was received from the server/i

/**
 * The answer of a server action, or a refusal that says why there is none: the
 * request did not get through, or a gateway answered for a web server that is
 * down. The form then stays on the screen with what was typed. Any other error
 * goes on to the error page (a tab of an older version, a fault).
 */
export async function answerOrUnreachable<T>(
  answer: Promise<T>
): Promise<T | { success: false; code: string }> {
  try {
    return await answer
  } catch (error) {
    if (errorClassOf(error) === 'NetworkError') return { success: false, code: UNREACHABLE }
    if (error instanceof Error && NOT_FROM_THE_APP.test(error.message)) {
      return { success: false, code: SERVICE_UNAVAILABLE }
    }
    throw error
  }
}
