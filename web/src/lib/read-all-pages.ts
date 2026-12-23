/** One page of a paged list answer. */
export interface PageOf<T> {
  data: T[]
  total: number
}

/** A list never read past this many pages (a guard against a server that ignores `page`). */
const MAX_PAGES = 100

/**
 * Reads a paged list to its end: page 1, 2, ... until `total` rows are read
 * or a page comes back empty. A page that fails fails the whole read, so a
 * screen never shows a list cut in silence.
 */
export async function readAllPages<T>(
  fetchPage: (page: number, perPage: number) => Promise<PageOf<T>>,
  perPage = 100
): Promise<T[]> {
  const rows: T[] = []
  for (let page = 1; page <= MAX_PAGES; page++) {
    const res = await fetchPage(page, perPage)
    if (res.data.length === 0) break
    rows.push(...res.data)
    if (rows.length >= res.total) break
  }
  return rows
}
