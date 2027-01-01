import type { ConsentRequest } from '../api/consent'

/** Why the person cannot press Allow; the page has words for each. */
export type WhyNotAllow =
  /** The organization refuses the application, or AI as a whole. */
  | 'blocked'
  /** The person is not on the list of who can use AI. */
  | 'noAI'
  /** Whether they are could not be read. */
  | 'accessUnread'
  /** The server lets this person give none of what was asked for. */
  | 'noneAllowed'
  /** Nothing was asked for that this page could give. */
  | 'nothingAsked'

export interface AllowState {
  /** The request at the chosen level. */
  request: Pick<ConsentRequest, 'blocked' | 'scopes'>
  /** The person's own access to AI, once it was read. */
  role?: string
  /** That read is over, with or without an answer. */
  accessRead: boolean
}

/**
 * The one reason that Allow cannot be pressed, the first that holds. Undefined
 * when it can be, and while the person's own access is still being read.
 */
export function whyNotAllow({ request, role, accessRead }: AllowState): WhyNotAllow | undefined {
  if (request.blocked) return 'blocked'
  if (role === 'none') return 'noAI'
  if (!role && accessRead) return 'accessUnread'
  if (request.scopes.some((s) => s.granted)) return undefined
  return request.scopes.length > 0 ? 'noneAllowed' : 'nothingAsked'
}
