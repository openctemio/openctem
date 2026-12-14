'use client'

import { useTranslation } from '@/context/i18n-provider'

/**
 * A confirm button that stays off until a reason is typed says so. The
 * sentence is shown under the reason field (ReasonNeededHint) and named by
 * the field's and the button's aria-describedby, so sight and screen reader
 * get the same words. The button is not wrapped: it must stay the same
 * element when the reason arrives, or it would lose the focus.
 *
 * Returns the sentence while the reason is missing, undefined once it is
 * long enough.
 */
export function useReasonNeeded(text: string, minLength = 1): string | undefined {
  const { t } = useTranslation()
  if (text.trim().length >= Math.max(1, minLength)) return undefined
  return minLength > 1
    ? t(
        'confirm.reasonNeededMin',
        '{min, plural, one {Type a reason of at least # character to continue.} other {Type a reason of at least # characters to continue.}}',
        { min: minLength }
      )
    : t('confirm.reasonNeeded', 'Type a reason to continue.')
}

/** The sentence of useReasonNeeded under the reason field; nothing once the reason is there. */
export function ReasonNeededHint({ id, reason }: { id: string; reason?: string }) {
  if (!reason) return null
  return (
    <p id={id} className="text-cap text-muted-foreground" data-testid="reason-needed">
      {reason}
    </p>
  )
}
