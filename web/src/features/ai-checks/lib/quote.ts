import type { AnswerReason } from '../types'

export interface MarkedText {
  before: string
  marked: string
  after: string
}

/**
 * The text split around the part an AI answer quotes, or null when nothing
 * may be marked. The server says where the quote is, in characters. The mark
 * is drawn only when exactly the quote stands there: a mark on another line
 * would show evidence the AI never gave. The quote is never searched for.
 */
export function markQuote(
  text: string,
  { quote, start, end }: Pick<AnswerReason, 'quote' | 'start' | 'end'>
): MarkedText | null {
  if (start === null || end === null || start < 0 || end <= start) return null
  const chars = Array.from(text)
  const marked = chars.slice(start, end).join('')
  if (marked !== quote) return null
  return { before: chars.slice(0, start).join(''), marked, after: chars.slice(end).join('') }
}
