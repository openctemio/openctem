/**
 * The words for a refused sign-in try (429): how long to wait, from the
 * answer's Retry-After (seconds or an HTTP date). Without a usable value the
 * text says to wait a minute. One wording for the sign-in form, the two-factor
 * step and the platform console.
 */

import type { Translate } from '@/lib/api/error-message'

/** A wait longer than this is not a rate limit: the general text is shown. */
const MAX_WAIT_SECONDS = 24 * 60 * 60

/** Retry-After as whole seconds, or undefined when it says nothing usable. */
export function retryAfterSeconds(
  value: string | null | undefined,
  now = Date.now()
): number | undefined {
  const text = value?.trim()
  if (!text) return undefined
  const seconds = /^\d+(\.\d+)?$/.test(text)
    ? Math.ceil(Number(text))
    : Math.ceil((Date.parse(text) - now) / 1000)
  return seconds > 0 && seconds <= MAX_WAIT_SECONDS ? seconds : undefined
}

export function tooManyAttemptsText(
  t: Translate,
  retryAfter: string | null | undefined,
  now = Date.now()
): string {
  const seconds = retryAfterSeconds(retryAfter, now)
  if (seconds === undefined) return t('errors.auth.RATE_LIMIT_EXCEEDED')
  return seconds < 60
    ? t('errors.tooManyAttempts.seconds', undefined, { count: seconds })
    : t('errors.tooManyAttempts.minutes', undefined, { count: Math.ceil(seconds / 60) })
}
