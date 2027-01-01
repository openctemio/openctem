import type { VisibilityState } from '@tanstack/react-table'

/**
 * Which columns the findings list shows. Finding (the title) and Priority are
 * always shown; the others are the person's choice and are saved with a view.
 * The URL holds the choice as `columns=<ids>` (the visible optional columns)
 * only when it differs from what the view, or the list's default, would show.
 */

/** Column ids a person can hide, in table order. */
export const OPTIONAL_COLUMNS = [
  'asset',
  'severity',
  'signals',
  'status',
  'slaStatus',
  'why',
  'turn',
  'lastChange',
  'source',
  'createdAt',
] as const

export type OptionalColumn = (typeof OPTIONAL_COLUMNS)[number]

/** Always shown: the finding and its priority. */
export const LOCKED_COLUMNS = ['title', 'priorityClass'] as const

/**
 * What the list shows with no choice made: severity, status, due date, the
 * reason and the last change beside the always-shown priority and title. The
 * asset is named on the line under the title (`titleTarget`); signals, whose
 * turn it is, the scanner and the first-seen date are a choice. The set is the
 * same in every view (the width decides).
 */
const BASE_VISIBLE: readonly OptionalColumn[] = [
  'severity',
  'status',
  'slaStatus',
  'why',
  'lastChange',
]

/**
 * The order a narrow frame drops columns in (column priority): the title
 * keeps its room, and severity, which people and their rules speak in, goes last.
 */
export const FINDINGS_DROP_ORDER = {
  lastChange: 1,
  signals: 2,
  why: 3,
  turn: 4,
  slaStatus: 5,
  severity: 6,
} as const

/**
 * Signals were always shown before they could be hidden, so a column choice
 * saved before then names neither `signals` nor this word and still shows them.
 * A choice saved since says which (`columnsToSave`, `serializeColumns`).
 */
export const HIDE_SIGNALS = 'hideSignals'

/** The optional columns of a saved or linked choice, reading an old one as it was shown. */
export function readSavedColumns(ids: readonly string[]): OptionalColumn[] {
  const named = ids.includes('signals') || ids.includes(HIDE_SIGNALS)
  return normalizeColumns(named ? ids : [...ids, 'signals'])
}

/** The columns as a choice to store: the visible ones, and whether signals are hidden. */
function withSignalsWord(cols: readonly string[]): string[] {
  const visible = normalizeColumns(cols)
  return visible.includes('signals') ? visible : [...visible, HIDE_SIGNALS]
}

/**
 * The line under a finding's title: the asset, then the place in it, when the
 * Asset column is hidden (a file path alone does not say which repository);
 * nothing when the Asset column already shows it.
 */
export function titleTarget(
  location: { full?: string } | null | undefined,
  visible: readonly string[]
): string {
  if (visible.includes('asset')) return ''
  return location?.full?.trim() ?? ''
}

/** The default columns (the same for every view). */
export function defaultColumns(): OptionalColumn[] {
  return [...BASE_VISIBLE]
}

/** The optional columns named in `ids`, in table order, ignoring anything else. */
export function normalizeColumns(ids: readonly string[] | undefined | null): OptionalColumn[] {
  const set = new Set(ids ?? [])
  return OPTIONAL_COLUMNS.filter((c) => set.has(c))
}

/** The `columns` URL param as a list, or undefined when it is absent. */
export function parseColumnsParam(raw: string | null | undefined): OptionalColumn[] | undefined {
  if (raw === null || raw === undefined) return undefined
  // An explicit empty value means "no optional column at all" (signals
  // included only when the link says so; an old link still shows them).
  return readSavedColumns(raw.split(',').filter(Boolean))
}

export const serializeColumns = (cols: readonly string[]) => withSignalsWord(cols).join(',')

export function sameColumns(a: readonly string[], b: readonly string[]): boolean {
  const x = normalizeColumns(a)
  const y = normalizeColumns(b)
  return x.length === y.length && x.every((c, i) => c === y[i])
}

/** The visibility map the table takes: every optional column on or off. */
export function visibilityOf(visible: readonly string[]): VisibilityState {
  const on = new Set(visible)
  return Object.fromEntries(OPTIONAL_COLUMNS.map((c) => [c, on.has(c)]))
}

/** The optional columns a visibility map shows, in table order. */
export function visibleFrom(state: VisibilityState): OptionalColumn[] {
  return OPTIONAL_COLUMNS.filter((c) => state[c] !== false)
}

/**
 * The columns a view saves: its optional columns plus the two locked ones, so
 * what is stored says everything the list showed.
 */
export function columnsToSave(visible: readonly string[]): string[] {
  return ['title', 'priorityClass', ...withSignalsWord(visible)]
}
