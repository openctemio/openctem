/**
 * The title suggested for a task made from a query: the query's conditions
 * in the reader's language, with the words the filter chips use for fields,
 * operators and values ("Known exploited (KEV)", never `is_in_kev`).
 *
 * It is built from the checked query's chips (one per top-level condition).
 * A query chips cannot show (an OR, a negation, a group) has no such
 * sentence: the caller then uses its plain default title.
 */
import type { ParseResult, QueryChip } from '@/features/query/api/query-api'
import type { FilterOp } from '@/features/findings/filters/model'

type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** The filter chips' own words (`useFilterLabels`). */
export interface TitleLabels {
  opLabel: (op: FilterOp, field: { type: string }) => string
  valueLabel: (field: { name: string; type: string }, value: string) => string
}

const MAX_TITLE = 300
// Joins regex alternatives; not a text separator.
const REGEX_ALTERNATION = '|'
const RELATIVE = /^[+-]?P\d+[DWMY]$/
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T[\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/
const TOKEN = /^[a-z][a-z0-9_]*$/
const OPS: ReadonlySet<string> = new Set([
  'in',
  'not_in',
  'eq',
  'ne',
  'gte',
  'gt',
  'lte',
  'lt',
  'contains',
  'is_null',
])

function lookup(t: Translate, key: string): string | undefined {
  const found = t(key, '\u0000')
  return found === '\u0000' || found === key ? undefined : found
}

/** "asset.type" and "is_in_kev" as words, when no label is known. */
function spelledOut(path: string): string {
  return path.replace(/[._]+/g, ' ').trim()
}

/** A label inside a sentence: "Severity" as "severity", "CVSS score" as it is. */
function inSentence(label: string): string {
  const [first, second] = [label.charAt(0), label.charAt(1)]
  if (!second || second !== second.toLowerCase() || second === second.toUpperCase()) return label
  return first.toLowerCase() + label.slice(1)
}

function fieldWords(t: Translate, path: string): string {
  const flat = path.replace(/\./g, '_')
  const label =
    lookup(t, `findings.filter.field.${path}`) ??
    lookup(t, `findings.filter.field.${flat}`) ??
    lookup(t, `findings.export.column.${flat}`) ??
    spelledOut(path)
  return inSentence(label)
}

function typeOf(values: unknown[]): string {
  if (values.every((v) => typeof v === 'boolean')) return 'boolean'
  if (values.every((v) => typeof v === 'number')) return 'number'
  if (values.every((v) => typeof v === 'string' && (RELATIVE.test(v) || ISO_DATE.test(v))))
    return 'date-time'
  // A token ("in_progress") is a choice with a label; anything else is shown as typed.
  if (values.every((v) => typeof v === 'string' && TOKEN.test(v))) return 'enum'
  return 'string'
}

function list(locale: string, items: string[], type: 'conjunction' | 'disjunction'): string {
  try {
    return new Intl.ListFormat(locale, { style: 'long', type }).format(items)
  } catch {
    return items.join(', ')
  }
}

function conditionWords(
  chip: QueryChip,
  t: Translate,
  locale: string,
  labels: TitleLabels
): string | null {
  if (chip.kind === 'text') {
    const words = String(chip.values?.[0] ?? '').trim()
    return words ? t('remediationQuery.create.titleText', undefined, { text: words }) : null
  }
  if (chip.kind !== 'condition' || !chip.field || !chip.op || !OPS.has(chip.op)) return null
  const op = chip.op as FilterOp
  const values = (chip.values ?? []).filter((v) => v !== null && v !== undefined)
  const name = chip.field.replace(/\./g, '_')
  const field = fieldWords(t, chip.field)
  if (op === 'is_null') {
    // "is empty"; its opposite has no chip word.
    return values[0] === false ? null : `${field} ${labels.opLabel(op, { type: 'string' })}`
  }
  if (values.length === 0) return null
  const type = typeOf(values)
  const said = values.map((v) => labels.valueLabel({ name, type }, String(v)))
  const joined = said.length > 1 ? list(locale, said, 'disjunction') : said[0]
  return `${field} ${labels.opLabel(op, { type })} ${joined}`
}

/**
 * "Fix findings where severity is Critical, known exploited (KEV) is Yes and
 * status is Confirmed", or null when the query has no such sentence.
 */
export function taskTitleFromQuery(
  parsed: Pick<ParseResult, 'chips' | 'advanced'>,
  t: Translate,
  locale: string,
  labels: TitleLabels
): string | null {
  if (parsed.advanced || parsed.chips.length === 0) return null
  const parts: string[] = []
  for (const chip of parsed.chips) {
    const words = conditionWords(chip, t, locale, labels)
    if (!words) return null
    parts.push(words)
  }
  const conditions = parts.length > 1 ? list(locale, parts, 'conjunction') : parts[0]
  return t('remediationQuery.create.titleWhere', undefined, { conditions }).slice(0, MAX_TITLE)
}

/**
 * The server's English description of a query ("findings where severity is
 * critical or is_in_kev is true"), with each field name it holds replaced by
 * the field's label. For a query that has no chip sentence, and for an
 * English reader only: the description is English prose. Text inside quotes
 * (a value) is left as typed.
 */
export function describedWithLabels(
  description: string,
  paths: readonly string[],
  t: Translate
): string {
  const known = [...paths].filter((p) => /[._]/.test(p)).sort((a, b) => b.length - a.length)
  if (known.length === 0) return description
  const escaped = known.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  const names = new RegExp(`(?<![\\w.])(${escaped.join(REGEX_ALTERNATION)})(?![\\w.])`, 'g')
  return description
    .split('"')
    .map((part, i) => (i % 2 === 1 ? part : part.replace(names, (path) => fieldWords(t, path))))
    .join('"')
}
