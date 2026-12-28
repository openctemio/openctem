import errorsEn from '../../src/lib/i18n/dictionaries/en/errors.json'

/**
 * The texts the sign-in form shows for the API's 429, read from the catalog so
 * a rewording cannot break the match: with a waiting time ("Try again in 8
 * seconds.") up to the number, and without one in full.
 */
const LIMIT_TEXTS = [
  errorsEn['errors.auth.RATE_LIMIT_EXCEEDED'],
  errorsEn['errors.tooManyAttempts.seconds'].split('{count')[0],
  errorsEn['errors.tooManyAttempts.minutes'].split('{count')[0],
]

/** Whether the form refused because of the sign-in limit, not the password. */
export function saysSignInLimit(said: string): boolean {
  return LIMIT_TEXTS.some((text) => said.includes(text))
}
