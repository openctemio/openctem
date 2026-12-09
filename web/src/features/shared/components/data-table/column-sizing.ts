/**
 * Content-aware column widths of the shared DataTable (`columnSizing="content"`).
 * Spec of record: docs/ui-style-contract.md, "Tables" (column sizing).
 *
 * A column declares what it holds (its kind), never a width in px. Each kind
 * has a floor, a cap and a flex weight (`KIND_SIZING`). The table measures the
 * header and the rows on screen (`measure-columns.ts`) and this module turns
 * those natural widths into one width per column for the frame:
 *
 * 1. Each column asks for its natural width clamped to [min, max].
 * 2. Room to spare: the columns whose content is longer than their cap grow
 *    toward their content (nothing is cut while there is room). Then the
 *    row's name (the `name` column) takes the rest: it is the one column
 *    that flexes, so the other columns and the row menu sit together at the
 *    row's end with no blank room before the menu (decision D6, 2026-12-03).
 *    No other column grows past its content. A table without a name column
 *    gives the rest to the row's end (the row menu column, else an empty end
 *    column, END_FILLER).
 * 3. Room short: the titles give way first, down to a readable width
 *    (titleComfort): no other column is cut while the name still has room
 *    to give (D6). Then the other flexible columns (free text, chips) down
 *    to their floor; then the other shrinkable columns (owner) down to
 *    theirs; only then the titles down to their floor (a title ends in an
 *    ellipsis with its full text in a tooltip). A column that holds a whole
 *    value (a chip, a date, a number, a status) never goes below its
 *    content. What is still missing, the frame scrolls.
 *
 * The row's own controls (the row menu, decision buttons: `RESERVED_KINDS`)
 * are reserved before any of this: their column is exactly as wide as its
 * measured buttons, past the kind's cap, and never gives way. A button cell
 * cannot end in an ellipsis; held under its content, its buttons were drawn
 * over the cell before it.
 *
 * Pure functions only: the same inputs always give the same widths, so a
 * resize recomputes without measuring again.
 */
import type { ColumnKind } from './column-meta'

export interface KindSizing {
  /** Floor in px (cell padding included). */
  min: number
  /** Cap in px for what the column asks before spare room is shared. */
  max: number
  /** Share of the spare room and of the shortfall; 0 = sized by its content. */
  weight: number
  /** May go below its content when room is short (it truncates or wraps). */
  shrink: boolean
}

/**
 * Floors, caps and weights per kind. Floors and caps hold the cell padding
 * (12 px at the row's ends, 6 px between cells); they bound what content
 * measuring may ask, they are not the widths themselves.
 */
export const KIND_SIZING: Record<ColumnKind, KindSizing> = {
  // The row's title: takes the spare room first and gives way first.
  name: { min: 192, max: 640, weight: 4, shrink: true },
  // Free text (a description, a source, a path): ellipsis + title when cut.
  text: { min: 96, max: 320, weight: 1, shrink: true },
  // A target name and its address: truncates in the middle of long hosts.
  asset: { min: 176, max: 360, weight: 2, shrink: true },
  // Chips that fold into "+N": never cut, they fold.
  tags: { min: 112, max: 280, weight: 1, shrink: true },
  // A person or team: wraps between words when narrow.
  owner: { min: 112, max: 240, weight: 0, shrink: true },
  // A status lozenge whole (a sub-status beside it truncates inside the cell).
  status: { min: 88, max: 260, weight: 0, shrink: false },
  'status-edit': { min: 120, max: 240, weight: 0, shrink: false },
  // Whole values: as wide as their longest value on screen.
  id: { min: 72, max: 240, weight: 0, shrink: false },
  priority: { min: 48, max: 112, weight: 0, shrink: false },
  risk: { min: 88, max: 176, weight: 0, shrink: false },
  severity: { min: 80, max: 160, weight: 0, shrink: false },
  'datetime-recent': { min: 80, max: 184, weight: 0, shrink: false },
  date: { min: 88, max: 160, weight: 0, shrink: false },
  due: { min: 88, max: 176, weight: 0, shrink: false },
  number: { min: 48, max: 136, weight: 0, shrink: false },
  signals: { min: 80, max: 240, weight: 0, shrink: false },
  masked: { min: 160, max: 280, weight: 0, shrink: false },
  select: { min: 40, max: 40, weight: 0, shrink: false },
  actions: { min: 0, max: 200, weight: 0, shrink: false },
  decisions: { min: 0, max: 400, weight: 0, shrink: false },
}

/**
 * The row's controls: buttons that are never cut, wrapped or capped. Their
 * column is reserved at its measured content before the other columns are
 * fitted (the kind's `max` does not hold it under its buttons).
 */
export const RESERVED_KINDS: ReadonlySet<ColumnKind> = new Set<ColumnKind>(['actions', 'decisions'])

/** The row's title kinds: they keep their floor whatever their content. */
export const TITLE_KINDS: ReadonlySet<ColumnKind> = new Set<ColumnKind>(['name', 'asset'])

/** The width a title column reaches before spare room goes to the row's end (px). */
export const TITLE_COMFORT = 240

/** The most a title column grows past its longest name to reach TITLE_COMFORT (px). */
export const TITLE_SLACK = 48

/**
 * The width a title column holds while any optional column is shown: the
 * width it reaches when room is spare (TITLE_COMFORT, but never more than
 * TITLE_SLACK past its longest name), so a narrower frame does not give a
 * title less than a wider one did. Whatever the data, a title is never left
 * under this while an optional column could still drop.
 */
export function titleComfort(natural: number): number {
  return Math.min(TITLE_COMFORT, Math.ceil(natural) + TITLE_SLACK)
}

/** The name floor on a narrow viewport: min(12rem, 36vw), as before. */
export function nameFloor(viewport: number): number {
  return viewport > 0 ? Math.min(192, Math.round(viewport * 0.36)) : 192
}

export interface SizingColumn {
  id: string
  kind: ColumnKind
  /** Measured width of the widest cell or the header (px, padding included). */
  natural?: number
  /** A page override: exactly this wide, never measured. */
  fixed?: number
  /** Page overrides of the kind's floor and cap. */
  min?: number
  max?: number
  /**
   * Measured: a cell of the column cannot end in an ellipsis (a chip, a time
   * beside a badge, text in an inline-flex box), so going below its content
   * would cut it bare. The column then never shrinks below its content,
   * whatever its kind (measure-columns.ts `uncut`).
   */
  whole?: boolean
}

/**
 * The key of the room a frame has over when the table has no row menu
 * column: the DataTable draws an empty end column that takes it, so no data
 * column is wider than what it holds.
 */
export const END_FILLER = '__end'

interface Resolved {
  id: string
  kind: ColumnKind
  natural: number
  desired: number
  floor: number
  weight: number
  shrink: boolean
  fixed: boolean
}

/**
 * Shares `amount` px among `items` by weight, each up to its `room`, refilling
 * from the others when one is full (water filling). Integer px; the result
 * never exceeds `amount` or an item's room.
 */
export function distribute(
  amount: number,
  items: readonly { id: string; weight: number; room: number }[]
): Map<string, number> {
  const out = new Map<string, number>()
  let left = Math.max(0, Math.floor(amount))
  let open = items.filter((i) => i.room > 0 && i.weight > 0)
  while (left > 0 && open.length > 0) {
    const total = open.reduce((s, i) => s + i.weight, 0)
    let given = 0
    const parts = open.map((i) => {
      const exact = (left * i.weight) / total
      const room = i.room - (out.get(i.id) ?? 0)
      const part = Math.min(Math.floor(exact), room)
      return { i, part, frac: exact - Math.floor(exact), room }
    })
    for (const p of parts) {
      out.set(p.i.id, (out.get(p.i.id) ?? 0) + p.part)
      given += p.part
    }
    // Rounding: whole px to the largest remainders that still have room.
    let rest = Math.min(left - given, left)
    if (given === 0 || rest > 0) {
      const byFrac = [...parts].sort((a, b) => b.frac - a.frac)
      for (const p of byFrac) {
        if (rest <= 0) break
        if ((out.get(p.i.id) ?? 0) < p.i.room) {
          out.set(p.i.id, (out.get(p.i.id) ?? 0) + 1)
          given++
          rest--
        }
      }
    }
    if (given === 0) break
    left -= given
    open = open.filter((i) => (out.get(i.id) ?? 0) < i.room)
  }
  return out
}

/**
 * The floor of a column: the page's `minWidth` (room it keeps for what its
 * cell folds, e.g. the status, the port and "+N" of service facts) or the
 * kind's. A page floor never holds a column wider than its measured content:
 * a list whose rows hold less leaves no blank column (owner 2026-11-30).
 */
function pageFloor(c: SizingColumn, kindMin: number): number {
  if (c.min === undefined) return Math.round(kindMin)
  if (c.natural === undefined || c.fixed !== undefined) return Math.round(c.min)
  return Math.round(Math.max(kindMin, Math.min(c.min, Math.ceil(c.natural))))
}

/**
 * One width (px) per column for a frame `frame` px wide, or `null` while the
 * frame or the columns are not measured yet (the table then keeps its kind
 * defaults). The widths sum to the frame when everything fits, to more when
 * the frame must scroll.
 */
export function allocateColumnWidths(
  columns: readonly SizingColumn[],
  frame: number,
  viewport = 0
): Map<string, number> | null {
  if (frame <= 0 || columns.length === 0) return null
  if (columns.some((c) => c.fixed === undefined && c.natural === undefined)) return null
  const cols: Resolved[] = columns.map((c) => {
    const kind = KIND_SIZING[c.kind]
    if (c.fixed !== undefined) {
      const w = Math.round(c.fixed)
      return {
        id: c.id,
        kind: c.kind,
        natural: w,
        desired: w,
        floor: w,
        weight: 0,
        shrink: false,
        fixed: true,
      }
    }
    const kindMin = c.kind === 'name' ? nameFloor(viewport) : kind.min
    const min = pageFloor(c, kindMin)
    const natural = Math.ceil(c.natural ?? min)
    // The row's controls are reserved whole: no cap holds them under their
    // buttons (they would be drawn over the cell before them).
    const max = RESERVED_KINDS.has(c.kind)
      ? Math.max(min, natural)
      : Math.max(min, Math.round(c.max ?? kind.max))
    // A column is as wide as its content (header included), up to its cap:
    // the kind's floor only bounds how far it may give way when room is
    // short, it never widens a column past what it holds (a "Fix" column of
    // "Yes" and "No" is not 96 px of blank).
    // A title (the row's name or asset) keeps its floor even when its names
    // are short: the page anatomy holds a list's title column at 160 px and
    // more from 1440 px, and optional columns drop before it goes under.
    const title = TITLE_KINDS.has(c.kind)
    const desired = Math.min(
      max,
      c.natural === undefined ? min : title ? Math.max(min, natural) : natural
    )
    // A whole value (by kind, or a cell that cannot end in an ellipsis)
    // never goes below its content (or its floor).
    const shrink = kind.shrink && !c.whole
    return {
      id: c.id,
      kind: c.kind,
      natural,
      desired,
      floor: shrink ? (title ? min : Math.min(min, desired)) : desired,
      weight: kind.weight,
      shrink,
      fixed: false,
    }
  })
  // A title that can be cut starts at its comfort (not under it): when room
  // is short the other columns give way first (the passes below), so the
  // title is held at titleComfort whenever the columns' floors fit, and the
  // drops (columnsToDrop) count it at that width. Never past its cap.
  const start = (c: Resolved, src: SizingColumn | undefined) => {
    if (c.fixed || !c.shrink || c.weight < 4 || src?.natural === undefined) return c.desired
    const max = Math.max(c.floor, Math.round(src.max ?? KIND_SIZING[c.kind].max))
    return Math.max(c.desired, Math.min(max, titleComfort(c.natural)))
  }
  const widths = new Map(cols.map((c, i) => [c.id, start(c, columns[i])]))
  const sum = () => [...widths.values()].reduce((s, w) => s + w, 0)
  let gap = Math.floor(frame) - sum()

  if (gap > 0) {
    // (a) Content longer than its cap: give it its content first, the other
    // values before the titles (a run count with its rate was cut beside a
    // long name that shared this room by its weight and took most of it).
    for (const titles of [false, true]) {
      const cut = cols
        .filter(
          (c) =>
            !c.fixed &&
            TITLE_KINDS.has(c.kind) === titles &&
            widths.get(c.id)! < c.natural &&
            c.natural > c.desired
        )
        .map((c) => ({
          id: c.id,
          weight: Math.max(1, c.weight),
          room: c.natural - widths.get(c.id)!,
        }))
      for (const [id, add] of distribute(gap, cut)) widths.set(id, widths.get(id)! + add)
      gap = Math.floor(frame) - sum()
      if (gap <= 0) break
    }
    // (b) The row's name takes what the frame has over (decision D6): it is
    // the one column that flexes, so the other columns, each as wide as its
    // content, and the row menu sit together at the row's end instead of
    // leaving blank room before the menu on a table of few columns. A page
    // cap (`maxWidth`) still bounds it. No other column grows past its
    // content (owner 2026-11-30, /assets: 250 px blank after Service facts).
    if (gap > 0) {
      const names = cols
        .filter((c) => !c.fixed && c.kind === 'name')
        .map((c, i) => {
          const cap = columns.find((s) => s.id === c.id)?.max
          const room = cap === undefined ? gap : Math.max(0, Math.round(cap) - widths.get(c.id)!)
          // The first name column takes it all when there are several.
          return { id: c.id, weight: i === 0 ? 1 : 0, room }
        })
      for (const [id, add] of distribute(gap, names)) widths.set(id, widths.get(id)! + add)
      gap = Math.floor(frame) - sum()
    }
    if (gap > 0) {
      // No name column, or it reached its page cap: the row menu column (its
      // button sits at the end), else an empty end column (END_FILLER).
      const end = cols.find((c) => c.id === 'actions')
      if (end) widths.set(end.id, widths.get(end.id)! + gap)
      else widths.set(END_FILLER, gap)
    }
    return widths
  }

  if (gap < 0) {
    // (0) The titles give way first, down to a readable width (their names
    // up to TITLE_COMFORT); (1) then the other flexible columns, to their
    // floor; (2) then the other shrinkable ones; (3) only then the titles,
    // down to their floor. Optional columns drop before (3) is reached
    // (columnsToDrop counts the title at that readable width or more).
    const titleIds = new Set(
      columns.filter((c) => TITLE_KINDS.has(c.kind) && c.fixed === undefined).map((c) => c.id)
    )
    // A title is held at the width it gets when room is spare (titleComfort),
    // not at its bare content: a frame short by a little must not leave a
    // title of short names under what a wider frame gave it.
    const readable = (c: Resolved) =>
      titleIds.has(c.id) ? Math.max(c.floor, titleComfort(c.natural)) : c.floor
    const passes: [(c: Resolved) => boolean, (c: Resolved) => number][] = [
      // (0) The titles first, down to a readable width: a type, a date, a
      // status or a schedule is never cut while the name still has room to
      // give (D6, /scans: "Workflow" and "Completed" cut beside a 520 px name).
      [(c) => titleIds.has(c.id), readable],
      [(c) => c.weight > 0 && !titleIds.has(c.id), (c) => c.floor],
      [(c) => c.weight === 0, (c) => c.floor],
      // The row's name is the last to give way: a second title column (the
      // asset beside a finding's title) goes to its floor before it.
      [(c) => titleIds.has(c.id) && c.kind !== 'name', (c) => c.floor],
      [(c) => titleIds.has(c.id), (c) => c.floor],
    ]
    for (const [pass, stop] of passes) {
      const need = -(Math.floor(frame) - sum())
      if (need <= 0) break
      const givers = cols
        .filter((c) => !c.fixed && c.shrink && pass(c))
        .map((c) => ({
          id: c.id,
          // In proportion to what it can give, the title (the heaviest
          // weight) giving the least: it is the row's name.
          weight: Math.max(0, widths.get(c.id)! - stop(c)) / Math.max(1, c.weight),
          room: Math.max(0, widths.get(c.id)! - stop(c)),
        }))
      for (const [id, take] of distribute(need, givers)) widths.set(id, widths.get(id)! - take)
    }
  }
  return widths
}

/**
 * Merges a new measurement into the kept natural widths without visible
 * jumps (hysteresis):
 * - a column measured for the first time takes its measurement;
 * - the title (a `name` or `asset` column) keeps its width once rows were
 *   measured: later pages, sorts and refreshes do not move it;
 * - every other column only grows (a relative time that became "less than
 *   a minute ago", a longer chip row on page 2 is shown whole, not cut), and only by more than `HYSTERESIS`
 *   px (a longer chip on page 2 is shown whole, a 1 px wobble is ignored).
 * Returns the same map when nothing changed.
 */
export const HYSTERESIS = 2

export function mergeNatural(
  kept: ReadonlyMap<string, number>,
  measured: ReadonlyMap<string, number>,
  kinds: ReadonlyMap<string, ColumnKind>,
  rowsMeasured: boolean
): ReadonlyMap<string, number> {
  let next: Map<string, number> | null = null
  for (const [id, w] of measured) {
    const prev = kept.get(id)
    let value: number | undefined
    if (prev === undefined) value = w
    else if (!rowsMeasured) value = undefined
    else {
      const kind = kinds.get(id)
      const title = kind === 'name' || kind === 'asset'
      if (!title && w > prev + HYSTERESIS) value = w
    }
    if (value !== undefined && value !== prev) {
      next ??= new Map(kept)
      next.set(id, value)
    }
  }
  return next ?? kept
}

/**
 * The title width optional columns must leave (px): below it, the next
 * optional column drops rather than cutting the title further.
 */
export const NAME_COMFORT = 320

/** The narrowest a column may get before the frame scrolls (px). */
export function columnFloor(c: SizingColumn, viewport = 0): number {
  if (c.fixed !== undefined) return Math.round(c.fixed)
  const kind = KIND_SIZING[c.kind]
  const min = pageFloor(c, c.kind === 'name' ? nameFloor(viewport) : kind.min)
  // The row's controls take their whole content, as in allocateColumnWidths.
  if (RESERVED_KINDS.has(c.kind))
    return c.natural === undefined ? min : Math.max(min, Math.ceil(c.natural))
  // A title that cannot end in an ellipsis holds its content, as in
  // allocateColumnWidths: the drops count the room it really takes.
  if (TITLE_KINDS.has(c.kind) && (!c.whole || c.natural === undefined)) return min
  if (TITLE_KINDS.has(c.kind))
    return Math.min(
      Math.max(min, Math.round(c.max ?? kind.max)),
      Math.max(min, Math.ceil(c.natural!))
    )
  if (kind.shrink && !c.whole)
    return c.natural === undefined ? min : Math.min(min, Math.ceil(c.natural))
  const max = Math.max(min, Math.round(c.max ?? kind.max))
  return Math.min(max, c.natural === undefined ? min : Math.ceil(c.natural))
}

/**
 * Column priority by content: the columns a frame `frame` px wide cannot
 * hold at their floors, dropped in priority order (`drop`, the column's
 * `meta.dropOrder`: 1 drops first, then 2; columns without one always stay) until the floors fit. A column
 * not measured yet counts at its kind floor and is checked again once
 * measured (before paint).
 */
export function columnsToDrop(
  columns: readonly (SizingColumn & { drop?: number; keep?: boolean })[],
  frame: number,
  viewport = 0
): Set<string> {
  const out = new Set<string>()
  if (frame <= 0) return out
  // An optional column shows only while the title keeps a readable width
  // (its content up to NAME_COMFORT): fuller titles before more columns.
  const room = (c: SizingColumn) =>
    c.kind === 'name' && c.fixed === undefined
      ? Math.max(
          columnFloor(c, viewport),
          Math.min(NAME_COMFORT, Math.ceil(c.natural ?? 0)),
          c.natural === undefined ? 0 : titleComfort(c.natural)
        )
      : columnFloor(c, viewport)
  let need = columns.reduce((s, c) => s + room(c), 0)
  const droppable = columns.filter((c) => c.drop !== undefined).sort((a, b) => a.drop! - b.drop!)
  for (const c of droppable) {
    if (need <= frame) break
    out.add(c.id)
    need -= room(c)
  }
  // Still no room: the other optional columns step aside too, from the
  // row's end (they stay under Display > Columns), before the frame scrolls
  // sideways and cuts a header at its edge. The title, the checkbox, the
  // row menu, decision buttons and a column the viewer turned on stay.
  const KEPT = new Set<ColumnKind>(['select', 'actions', 'decisions'])
  const first = columns.find((c) => c.kind !== 'select')?.id
  const rest = columns.filter(
    (c) =>
      c.id !== first &&
      c.drop === undefined &&
      !c.keep &&
      !TITLE_KINDS.has(c.kind) &&
      !KEPT.has(c.kind) &&
      !out.has(c.id)
  )
  for (const c of [...rest].reverse()) {
    if (need <= frame) break
    out.add(c.id)
    need -= room(c)
  }
  return out
}
