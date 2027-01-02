import { SEVERITY_LEVELS } from '@/lib/severity'

/**
 * The one description of a change that waits for a person, as the server
 * worked it out (mcp_change_view.go). The confirmation page and the chat show
 * it with the same card (change-card.tsx).
 */
export interface ChangeView {
  act: string
  kind: string
  count: number
  ids?: string[]
  by_severity?: Record<string, number>
  examples?: ChangeRecord[]
  /** Each record has its own values; the person picks which to confirm. */
  by_record?: boolean
  fields?: ChangeField[]
  asks?: number
  left_out?: ChangeCount[]
  lost?: ChangeCount[]
  follows?: string[]
  undo: 'yes' | 'days' | 'no'
  undo_days?: number
  sends_to?: { name: string; outside?: boolean }[]
  sign_in_again?: boolean
  instead?: string
  filter?: string
  text?: string
}

export interface ChangeRecord {
  id: string
  name: string
  severity?: string
  fields?: ChangeField[]
  /** Where on its asset a finding of a pair is, and its status. */
  place?: string
  status?: string
  /** The finding this one is folded into; only in a change that makes pairs. */
  into?: ChangeRecord
  /** It becomes a request that another person decides. */
  asks?: boolean
  /** Why it starts unticked. */
  careful?: 'exploited' | 'critical'
}

export interface ChangeField {
  name: string
  type: string
  old?: ChangeValue[]
  /** Records with another value than the ones in old. */
  old_more?: number
  new: ChangeValue
  editable?: boolean
  choices?: ChangeValue[]
}

export interface ChangeValue {
  value?: string
  label?: string
  empty?: boolean
  /** A value that is a list: tags, targets, recipients. */
  values?: string[]
  count?: number
}

export interface ChangeCount {
  what: string
  count: number
}

export const CHANGE_CODE = 'mcp.change'

export const CHANGE_SEVERITIES: readonly string[] = [...SEVERITY_LEVELS, 'none']

type Check = (v: unknown) => boolean

const text: Check = (v) => typeof v === 'string'
const flag: Check = (v) => typeof v === 'boolean'
const amount: Check = (v) => typeof v === 'number' && Number.isInteger(v) && v >= 0
const list =
  (of: Check): Check =>
  (v) =>
    Array.isArray(v) && v.every(of)
/** An object with exactly these keys at most: an unknown one is not shown, so it is refused. */
const shape =
  (required: Record<string, Check>, optional: Record<string, Check> = {}): Check =>
  (v) => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return false
    const o = v as Record<string, unknown>
    return (
      Object.entries(required).every(([k, is]) => is(o[k])) &&
      Object.entries(o).every(([k, x]) => k in required || (k in optional && optional[k](x)))
    )
  }

const value = shape(
  {},
  { value: text, label: text, empty: flag, values: list(text), count: amount }
)
const field = shape(
  { name: text, type: text, new: value },
  { old: list(value), old_more: amount, editable: flag, choices: list(value) }
)
const counted = shape({ what: text, count: amount })
const severity: Check = (v) => CHANGE_SEVERITIES.includes(v as string)
const bySeverity: Check = (v) =>
  typeof v === 'object' &&
  v !== null &&
  Object.entries(v).every(([s, n]) => severity(s) && amount(n))

const side = { severity, place: text, status: text }

const record = shape(
  { id: text, name: text },
  {
    severity,
    fields: list(field),
    asks: flag,
    careful: (v) => v === 'exploited' || v === 'critical',
  }
)
const view = shape(
  { act: text, kind: text, count: amount, undo: (v) => v === 'yes' || v === 'days' || v === 'no' },
  {
    ids: list(text),
    by_severity: bySeverity,
    examples: list(
      shape(
        { id: text, name: text },
        { ...side, fields: list(field), into: shape({ id: text, name: text }, side) }
      )
    ),
    by_record: flag,
    fields: list(field),
    asks: amount,
    left_out: list(counted),
    lost: list(counted),
    follows: list(text),
    undo_days: amount,
    sends_to: list(shape({ name: text }, { outside: flag })),
    sign_in_again: flag,
    instead: text,
    filter: text,
    text,
  }
)

/** The limits and closed lists of the server; one file of examples tests both. */
const MAX_RECORDS = 200
const MAX_EXAMPLES = 10
// A card of tasks names every task of one call.
const MAX_TASK_EXAMPLES = 20
/** Pairs are all examples: each is only judged with both findings in sight. */
const MAX_PAIRS = 50
/** The change that folds each record into another one. */
export const PAIRS = 'finding.duplicate'
const KINDS =
  'finding task asset scan ticket request retest report schedule file plan answer check ai_run record'.split(
    ' '
  )
const TYPES = 'text person group status severity date tags reason choice number'.split(' ')

export const MISSING = '\u0000'

const knowsFields = (fields: ChangeField[], t: (key: string, fallback?: string) => string) =>
  fields.every(
    (f) => TYPES.includes(f.type) && t(`mcp.change.field.${f.name}`, MISSING) !== MISSING
  )

/**
 * The records of a change that the person picks from, or null when they are
 * not exactly those of the change or one cannot be shown in full.
 */
export function parseRecords(
  records: ChangeRecord[],
  v: ChangeView,
  t: (key: string, fallback?: string) => string
): ChangeRecord[] | null {
  const ids = new Set(v.ids)
  if (records.length !== v.count || !list(record)(records)) return null
  for (const r of records) {
    if (!ids.delete(r.id) || !r.fields?.length || !knowsFields(r.fields, t)) return null
  }
  return records
}

/**
 * The change of a stored message, or null when a value is missing, unknown,
 * has no words here or does not add up. Then the card cannot show the change
 * in full, and the page offers no Confirm.
 */
export function parseChange(
  item: { summary_code?: string; summary_params?: Record<string, unknown> },
  t: (key: string, fallback?: string) => string
): ChangeView | null {
  const params = item.summary_params ?? {}
  if (item.summary_code !== CHANGE_CODE || Object.keys(params).some((k) => k !== 'view'))
    return null
  if (!view(params.view)) return null
  const v = params.view as ChangeView
  const knows = (key: string) => t(`mcp.change.${key}`, MISSING) !== MISSING
  const fields = [...(v.fields ?? []), ...(v.examples ?? []).flatMap((e) => e.fields ?? [])]
  const examples = v.examples?.length ?? 0
  const severities = Object.values(v.by_severity ?? {})
  const pairs = v.act === PAIRS
  const whole = (e: ChangeRecord) =>
    pairs ? Boolean(e.into?.id && e.into.name) && e.into?.id !== e.id : e.into === undefined
  if (
    v.count < 1 ||
    v.count > MAX_RECORDS ||
    examples >
      Math.min(v.count, pairs ? MAX_PAIRS : v.kind === 'task' ? MAX_TASK_EXAMPLES : MAX_EXAMPLES) ||
    !KINDS.includes(v.kind) ||
    (v.asks ?? 0) > v.count ||
    (v.ids && v.ids.length !== v.count) ||
    (severities.length > 0 && severities.reduce((a, b) => a + b, 0) !== v.count) ||
    (v.undo === 'days' && !v.undo_days) ||
    // Every record can be read: here, or with "See all".
    (examples < v.count && !v.ids) ||
    // Values that differ from record to record are all shown: on the card, or
    // one by one in the list the person ticks.
    (!v.by_record && examples < v.count && v.examples?.some((e) => e.fields?.length)) ||
    (v.by_record && !v.ids) ||
    // A pair is only judged with both of its findings in sight.
    (pairs && (examples < v.count || Boolean(v.text))) ||
    !(v.examples ?? []).every(whole) ||
    !knows(`act.${v.act}`) ||
    (v.instead !== undefined && !knows(`act.${v.instead}`)) ||
    !knowsFields(fields, t) ||
    ![...(v.left_out ?? []), ...(v.lost ?? [])].every((c) => knows(`counted.${c.what}`)) ||
    !(v.follows ?? []).every((f) => knows(`follows.${f}`))
  )
    return null
  return v
}
