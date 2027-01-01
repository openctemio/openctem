/**
 * The message an administrator sends to whoever runs the company's Microsoft
 * directory or Google organization. It asks for no secret.
 */
import { HANDOVER_LETTERS } from './handover-letters'
import type { ReplyProvider } from './parse-reply'

export function buildHandoverMessage(input: {
  provider: ReplyProvider
  org: string
  host: string
  address: string
  /** The reader's language; English when there is no letter in it. */
  locale: string
  /** The name of this product on this installation. */
  product: string
}): string {
  const { provider, host, address, locale, product } = input
  const letters = HANDOVER_LETTERS[locale === 'vi' ? 'vi' : 'en']
  // The name of the organization is free text: it stays on one line.
  const org = input.org.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim()
  const vars: Record<string, string> = { product, host, address, org }
  // One pass, so braces inside a value are never read as variables.
  return letters[provider === 'entra_id' ? 'entra' : 'google'].replace(
    /\{(product|host|address|org)\}/g,
    (_, name: string) => vars[name]
  )
}
