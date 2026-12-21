/**
 * Owner confirmation (server/docs/architecture/owner-confirmation.md): the
 * values of GET /assets?owner_confirmation= and the two answers an owner gives.
 * due: the owners were asked and have not answered; disputed: an owner said
 * the asset is not theirs; open: either.
 */
export const OWNER_CONFIRMATION_STATES = ['due', 'disputed', 'open'] as const

export type OwnerConfirmationState = (typeof OWNER_CONFIRMATION_STATES)[number]

export function isOwnerConfirmationState(v: unknown): v is OwnerConfirmationState {
  return typeof v === 'string' && (OWNER_CONFIRMATION_STATES as readonly string[]).includes(v)
}

export type OwnerAnswer = 'mine' | 'not_mine'

/** The API takes at most this many assets in one answer. */
export const OWNER_ANSWER_BATCH = 200

/** Longest note the API accepts. */
export const OWNER_ANSWER_NOTE_MAX = 500
