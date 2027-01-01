import { formatNumber } from '@/lib/app-locale'

import type { ActLimit } from '../api/ai-acts'

/** One row: a number from the list, or the text of "Another number". */
export type LimitDraft = { chosen: number } | { typed: string }
export type LimitDrafts = Record<string, LimitDraft>

const LISTED: Record<ActLimit['per'], number[]> = { hour: [1000, 200], day: [50_000, 10_000] }

/** What a row offers: no limit, the default, then the usual numbers. */
export const listedLimits = (l: ActLimit): number[] => [
  ...new Set([0, l.default, ...LISTED[l.per]]),
]

const draftOf = (l: ActLimit): LimitDraft =>
  listedLimits(l).includes(l.limit) ? { chosen: l.limit } : { typed: formatNumber(l.limit) }

export const draftsOf = (limits: ActLimit[]): LimitDrafts =>
  Object.fromEntries(limits.map((l) => [l.key, draftOf(l)]))

/** "120000", "120,000" and "120.000" are one number; "1.5" and "0" are none. */
const WHOLE = /^(\d+|\d{1,3}([.,\s]\d{3})+)$/

/** The limit a row stands for; undefined when the typed text is not one. */
export function limitOf(draft: LimitDraft, max: number): number | undefined {
  if ('chosen' in draft) return draft.chosen
  const text = draft.typed.trim()
  const n = WHOLE.test(text) ? Number(text.replace(/\D/g, '')) : 0
  return n >= 1 && n <= max ? n : undefined
}

/** What is sent: only what differs from the default. */
export function limitSets(
  limits: ActLimit[],
  drafts: LimitDrafts,
  max: number
): Record<string, number> {
  const out: Record<string, number> = {}
  for (const l of limits) {
    const n = limitOf(drafts[l.key] ?? draftOf(l), max) ?? l.limit
    if (n !== l.default) out[l.key] = n
  }
  return out
}
