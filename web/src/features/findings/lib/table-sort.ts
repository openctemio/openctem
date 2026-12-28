import type { SortingState } from '@tanstack/react-table'

/**
 * Table columns the API can sort by (FindingAllowedSortFields), keyed by column
 * id. Title, location and SLA have no server sort field, so those headers are
 * plain text rather than a control that reorders only the rows on screen.
 * `invert`: the API ranks critical / P0 first on *ascending* order, while the
 * table's "descending" means most important first.
 */
export const SORTABLE_COLUMNS: Record<string, { api: string; invert?: boolean }> = {
  severity: { api: 'severity', invert: true },
  priorityClass: { api: 'priority_class', invert: true },
  source: { api: 'source' },
  status: { api: 'status' },
  createdAt: { api: 'created_at' },
  // Due date: soonest (most overdue) first on ascending.
  slaStatus: { api: 'sla_deadline' },
}

/** The URL's API sort (`-created_at`, `severity,-created_at`) → table sorting state. */
export function parseSortParam(value: string): SortingState {
  const first = value.split(',')[0]?.trim()
  if (!first) return []
  const descending = first.startsWith('-')
  const key = first.replace(/^[-+]/, '')
  const entry = Object.entries(SORTABLE_COLUMNS).find(([, col]) => col.api === key)
  if (!entry) return []
  const [id, col] = entry
  // invert: the API ranks critical / P0 first ascending; the table calls that descending.
  return [{ id, desc: col.invert ? !descending : descending }]
}

/** The list's order with no `sort` in the URL: the server ranks priority first. */
export const DEFAULT_SORTING: SortingState = [{ id: 'priorityClass', desc: true }]

export const sameSorting = (a: SortingState, b: SortingState) =>
  a.length === b.length && a.every((s, i) => s.id === b[i]?.id && s.desc === b[i]?.desc)

/**
 * Table sorting → API `sort`, newest first inside one value. Least severe first
 * is the exact reverse, oldest first: the database can then read its severity
 * order backwards instead of every matching finding.
 */
export function toApiSort(sorting: SortingState): string | undefined {
  const first = sorting[0]
  const col = first ? SORTABLE_COLUMNS[first.id] : undefined
  if (!first || !col) return undefined
  const ascending = col.invert ? first.desc : !first.desc
  const primary = `${ascending ? '' : '-'}${col.api}`
  if (col.api === 'created_at') return primary
  return primary === '-severity' ? '-severity,created_at' : `${primary},-created_at`
}
