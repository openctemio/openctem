/**
 * A rule that chooses assets (server/docs/architecture/asset-selection.md):
 * the stored document, what the editor holds of it, and its text. The rule is
 * the filter of POST /assets/search. The editor knows one shape: every
 * condition must hold, and an asset that meets any exception is left out. A
 * rule of another shape (written through the API) is shown as such and kept.
 *
 * A reader who may not see an asset a condition names gets that condition
 * without its value, marked `value_hidden`. That is a view, never a rule: the
 * editor does not open it, and the API refuses it.
 */

export interface AssetSelectionDocument {
  v: 1
  filter: Record<string, unknown>
}

export type SelectionField =
  | 'tag'
  | 'tag_all'
  | 'type'
  | 'criticality'
  | 'exposure'
  | 'environment'
  | 'owner'
  | 'business_unit'
  | 'technology'
  | 'domain'
  | 'ip'

/** The fields the editor offers, in menu order. */
export const SELECTION_FIELDS: readonly SelectionField[] = [
  'tag',
  'tag_all',
  'type',
  'criticality',
  'exposure',
  'environment',
  'owner',
  'business_unit',
  'technology',
  'domain',
  'ip',
]

/** Fields that make no sense as an exception ("carries all of" is one of them already). */
export const EXCEPT_FIELDS: readonly SelectionField[] = SELECTION_FIELDS.filter(
  (f) => f !== 'tag_all'
)

export interface SelectionCondition {
  field: SelectionField
  values: string[]
  /** The value was left out for this reader; `values` is empty then. */
  hidden?: boolean
}

export interface SelectionDraft {
  include: SelectionCondition[]
  except: SelectionCondition[]
}

export const EMPTY_SELECTION_DRAFT: SelectionDraft = { include: [], except: [] }

/** Whether the draft states no condition (the API refuses such a rule). */
export function isSelectionEmpty(draft: SelectionDraft): boolean {
  return [...draft.include, ...draft.except].every((c) => c.values.length === 0)
}

const leaf = (c: SelectionCondition) => ({ field: c.field, op: 'in', value: [...c.values] })

/** The document of a draft, or null when it has no condition. */
export function draftToSelection(draft: SelectionDraft): AssetSelectionDocument | null {
  if (isSelectionEmpty(draft)) return null
  const all: Record<string, unknown>[] = [
    ...draft.include.filter((c) => c.values.length > 0).map(leaf),
    ...draft.except.filter((c) => c.values.length > 0).map((c) => ({ not: leaf(c) })),
  ]
  return { v: 1, filter: all.length === 1 ? all[0] : { all } }
}

/**
 * True when a condition was left out for this reader: the server keeps the
 * condition and marks it `value_hidden`. Takes a rule, or anything that holds
 * rules, such as the changes of an approval.
 */
export function hasHiddenCondition(rule: unknown): boolean {
  if (typeof rule !== 'object' || rule === null) return false
  if ('value_hidden' in rule) return true
  return Object.values(rule).some(hasHiddenCondition)
}

function readLeaf(node: unknown): { condition: SelectionCondition; negated: boolean } | null {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return null
  const o = node as Record<string, unknown>
  if ('not' in o) {
    const inner = Object.keys(o).length === 1 ? readLeaf(o.not) : null
    return inner && !inner.negated ? { ...inner, negated: true } : null
  }
  const { field, op } = o
  const hidden = 'value_hidden' in o
  const value = hidden ? [] : o.value
  if (
    typeof field !== 'string' ||
    !SELECTION_FIELDS.includes(field as SelectionField) ||
    !Array.isArray(value) ||
    !value.every((v): v is string => typeof v === 'string') ||
    (op !== 'in' && op !== 'not_in')
  ) {
    return null
  }
  return {
    condition: { field: field as SelectionField, values: value, ...(hidden && { hidden }) },
    negated: op === 'not_in',
  }
}

/** What the editor holds of a stored rule, or null when it cannot show it whole. */
export function selectionToDraft(
  doc: AssetSelectionDocument | null | undefined
): SelectionDraft | null {
  return hasHiddenCondition(doc) ? null : readSelection(doc)
}

/** The conditions of a rule to show, hidden ones too, or null for another shape. */
export function readSelection(
  doc: AssetSelectionDocument | null | undefined
): SelectionDraft | null {
  if (!doc) return EMPTY_SELECTION_DRAFT
  const filter = doc.filter ?? {}
  const nodes =
    Object.keys(filter).length === 1 && Array.isArray(filter.all)
      ? (filter.all as unknown[])
      : [filter]
  const draft: SelectionDraft = { include: [], except: [] }
  for (const node of nodes) {
    const read = readLeaf(node)
    if (!read) return null
    const list = read.negated ? draft.except : draft.include
    // The editor has one row per field: two rows of one field are another rule.
    if (list.some((c) => c.field === read.condition.field)) return null
    list.push(read.condition)
  }
  return draft
}

/** Whether two rules are the same document. */
export function sameSelection(
  a: AssetSelectionDocument | null | undefined,
  b: AssetSelectionDocument | null | undefined
): boolean {
  return stable(a ?? null) === stable(b ?? null)
}

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`
  if (v && typeof v === 'object') {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stable((v as Record<string, unknown>)[k])}`)
      .join(',')}}`
  }
  return JSON.stringify(v) ?? 'null'
}

/** Whether a rule reads a tag: imports can then add assets to it. */
export function selectionReadsTags(doc: AssetSelectionDocument | null | undefined): boolean {
  return !!doc && /"field":"tag(_all)?"/.test(JSON.stringify(doc))
}

/** Whether text is a domain name a rule takes (`*.` is implied: names below it match). */
export function isSelectionDomain(value: string): boolean {
  return (
    /^(?!-)[^\s/@:?#*%\\.]{1,63}(\.[^\s/@:?#*%\\.]{1,63})+$/.test(value) && !/^[\d.]+$/.test(value)
  )
}

/** Whether text is an address or a range a rule takes. The API checks it again. */
export function isSelectionRange(value: string): boolean {
  const [addr, bits, more] = value.split('/')
  if (more !== undefined || (bits !== undefined && !/^\d{1,3}$/.test(bits))) return false
  const v4 = addr.split('.')
  if (v4.length === 4 && v4.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) {
    return bits === undefined || Number(bits) <= 32
  }
  const v6 = /^[0-9a-f:]+$/i.test(addr) && addr.split(':').length >= 3 && !addr.includes(':::')
  return v6 && (bits === undefined || Number(bits) <= 128)
}
