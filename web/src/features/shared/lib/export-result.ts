/** What every export of a whole list says when the file is not the whole list. */
import { IncompleteReadError } from '@/lib/api/incomplete-read'
import { formatNumber } from '@/lib/app-locale'
import { formatTotal } from './capped-count'

type Translate = Parameters<typeof formatTotal>[2]

/** The file name of an export that stopped at its limit says so. */
export function exportFileName(name: string, rows: number, limited: boolean): string {
  return limited ? `${name}-first-${rows}` : name
}

/** Said before the download of an export that stopped at its limit. */
export function exportLimitedText(t: Translate, rows: number): string {
  return t(
    'common.exportResult.limited',
    'This file stops at row {count}. Narrow the filters to export the rest.',
    { count: formatNumber(rows) }
  )
}

/** Why no file was saved: how far a failed read came, else `fallback`. */
export function exportFailedText(t: Translate, error: unknown, fallback: string): string {
  if (!(error instanceof IncompleteReadError)) return fallback
  return t(
    'common.exportResult.stopped',
    'The export stopped at row {loaded} of {total}. No file was saved. Try again.',
    {
      loaded: formatNumber(error.loaded),
      total: formatTotal(error.total, error.totalCapped, t),
    }
  )
}
