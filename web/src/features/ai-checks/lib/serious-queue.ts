import type { SeriousItem, SeriousPage } from '../types'

export const SERIOUS_PER_PAGE = 100

/**
 * The next findings of the one-by-one list this person has not had on the
 * screen. The list holds only what still waits, so a decision moves the rest
 * up: the page to read follows from how many were left for later, and what
 * was already shown is dropped.
 */
export async function nextSerious(
  read: (page: number) => Promise<SeriousPage>,
  shown: readonly SeriousItem[],
  decided: ReadonlySet<string>
): Promise<{ items: SeriousItem[]; total: number }> {
  const had = new Set(shown.map((f) => f.finding_id))
  const skipped = shown.filter((f) => !decided.has(f.finding_id)).length
  let page = Math.floor(skipped / SERIOUS_PER_PAGE) + 1
  for (;;) {
    const got = await read(page)
    const items = got.items.filter((f) => !had.has(f.finding_id))
    if (items.length > 0 || got.items.length < SERIOUS_PER_PAGE) return { items, total: got.total }
    page++
  }
}
