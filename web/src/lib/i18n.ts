import { DEFAULT_BRAND } from './brand'
import { formatNumber } from '@/lib/app-locale'

export const rtlLocales = new Set(['ar', 'he', 'fa', 'ur'])
export function getDirFromLocale(locale?: string): 'ltr' | 'rtl' {
  const code = (locale ?? defaultLocale).split('-')[0]
  return rtlLocales.has(code) ? 'rtl' : 'ltr'
}
/**
 * Locales a user can select (language switcher) and the proxy can detect.
 * Only locales with a catalog below: a locale without one would show English
 * text, and an RTL one (ar) would also flip the layout. Add a locale here once
 * its dictionary ships; RTL ones only once the layout has been checked RTL.
 */
export const supportedLocales = ['en', 'vi'] as const
export type SupportedLocale = (typeof supportedLocales)[number]
export const defaultLocale: SupportedLocale = 'en'

export function isSupportedLocale(value: unknown): value is SupportedLocale {
  return typeof value === 'string' && (supportedLocales as readonly string[]).includes(value)
}

// ============================================================
// Translation layer (lightweight, dependency-free)
// ============================================================

export type Dictionary = Record<string, string>
export type TranslateVars = Record<string, string | number>

// Catalogs are loaded on demand, one locale per page: each locale's catalog
// is its own chunk (./i18n/dictionaries/en.ts, vi.ts), so a page downloads
// only the language it renders instead of every catalog (about 400 KB
// gzipped each). The locale is fixed for the life of a page (switching
// reloads, see language-switcher.tsx), so one catalog is enough.
// I18nProvider waits for it before rendering; plain helpers read what is
// loaded through getDictionary().
const loaders: Record<SupportedLocale, () => Promise<Dictionary>> = {
  en: () => import('./i18n/dictionaries/en').then((m) => m.en),
  vi: () => import('./i18n/dictionaries/vi').then((m) => m.vi),
}
const loaded: Partial<Record<SupportedLocale, Dictionary>> = {}
const pending = new Map<SupportedLocale, Promise<Dictionary>>()
const EMPTY: Dictionary = Object.freeze({}) as Dictionary

/** The supported locale for a tag ("vi-VN" -> "vi"), English when unknown. */
export function catalogLocale(locale?: string): SupportedLocale {
  const code = (locale ?? defaultLocale).split('-')[0]
  return isSupportedLocale(code) ? code : defaultLocale
}

/**
 * Loads a locale's catalog once (same promise for every caller, so React's
 * `use()` can wait on it). A failed chunk load is forgotten so the next call
 * retries.
 */
export function loadDictionary(locale?: string): Promise<Dictionary> {
  const code = catalogLocale(locale)
  let p = pending.get(code)
  if (!p) {
    p = loaders[code]().then((dict) => {
      loaded[code] = dict
      return dict
    })
    p.catch(() => pending.delete(code))
    pending.set(code, p)
  }
  return p
}

/** Makes a catalog available synchronously (tests, and callers that already hold one). */
export function registerDictionary(locale: string, dict: Dictionary): void {
  const code = catalogLocale(locale)
  loaded[code] = dict
  pending.set(code, Promise.resolve(dict))
}

/** The catalog for a locale if it is loaded, else null. */
export function loadedDictionary(locale?: string): Dictionary | null {
  return loaded[catalogLocale(locale)] ?? null
}

/**
 * Returns the message catalog for a locale: the locale's own when loaded,
 * else English, else whichever catalog the page loaded, else an empty one
 * (keys then resolve to their fallback text).
 */
export function getDictionary(locale?: string): Dictionary {
  return loaded[catalogLocale(locale)] ?? loaded[defaultLocale] ?? Object.values(loaded)[0] ?? EMPTY
}

/**
 * Resolves a message key against a catalog with `{var}` interpolation.
 * Resolution order: catalog[key] → English catalog[key] (when loaded) →
 * `fallback` → `key`. en and vi hold the same keys (dictionaries.test.ts), so a
 * page that loaded only vi still finds every key. The English fallback means a key missing only from a non-English catalog
 * still renders sensible text, so translation can be filled in incrementally.
 */
export function translate(
  dict: Dictionary,
  key: string,
  fallback?: string,
  vars?: TranslateVars,
  locale: string = localeOf(dict)
): string {
  let str = dict[key] ?? loaded.en?.[key] ?? fallback ?? key
  // The brand variables default to the OpenCTEM brand; I18nProvider passes
  // the instance brand (src/context/i18n-provider.tsx).
  const all = { product: DEFAULT_BRAND.name, productShort: DEFAULT_BRAND.shortName, ...vars }
  str = applyPlurals(str, all, locale)
  // A variable the English string counts with (its plural selector) is a
  // count in every language: a Vietnamese "{count} tài sản" shows "12.840",
  // not "12840", though Vietnamese strings carry no plural block.
  // A page loads one catalog, so on a Vietnamese page the English string is
  // usually not there and the call's English fallback may predate its plural
  // block: then the usual count names are counts too.
  // Any other whole number of four digits or more is a quantity too ("{done}
  // of {total} steps", "{loaded} of {total}"), so a raw 2147483647 never
  // lands in a sentence beside a grouped 2,147,483,647; numbers that name
  // something (a port, a year, a version) are written as they are.
  const english = loaded.en?.[key]
  const counts = pluralNames(english ?? fallback ?? '')
  for (const name of COUNT_NAMES) counts.add(name)
  for (const [name, value] of Object.entries(all)) {
    str = str.split(`{${name}}`).join(shownVar(name, value, counts, locale))
  }
  return str
}

/** Variable names that hold a count wherever they appear. */
const COUNT_NAMES = ['count', 'total']

/**
 * Variable names whose number is an identifier, not a quantity: grouping
 * would turn port 8080 into "8,080" or the year 2026 into "2,026".
 */
const NOT_QUANTITY = new Set([
  'port',
  'year',
  'version',
  'v',
  'minVersion',
  'id',
  'code',
  'pid',
  'seq',
  'kid',
  'cve',
  'asn',
])

/** How one variable is written into a string. */
function shownVar(
  name: string,
  value: string | number,
  counts: Set<string>,
  locale: string
): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return String(value)
  if (counts.has(name)) return groupedNumber(value, locale)
  if (Number.isInteger(value) && Math.abs(value) >= 1000 && !NOT_QUANTITY.has(name)) {
    return groupedNumber(value, locale)
  }
  return String(value)
}

/** The variables a string selects plural branches with. */
function pluralNames(str: string): Set<string> {
  const names = new Set<string>()
  if (!str.includes('plural,')) return names
  for (const b of pluralBlocks(str)) names.add(b.name)
  return names
}

/** The locale a loaded catalog belongs to (English when it is not one of them). */
function localeOf(dict: Dictionary): string {
  for (const [code, d] of Object.entries(loaded)) if (d === dict) return code
  return defaultLocale
}

// ICU plural blocks: `{n, plural, one {# finding} other {# findings}}`.
// Branches are `=N` or a CLDR category (zero one two few many other); `#` is
// the number, grouped in the reader's locale ("12,840" / "12.840"). A branch
// may hold `{name}` placeholders and nested plural blocks: braces are matched
// by depth, so ` ({shared_count} of them on a shared edge)` is a branch like
// any other. A nested block's `#` is its own count. Vietnamese has only
// `other`, so one rule set (English) selects correctly for both shipped
// catalogs. A count passed as text ("12,840", "99+") still selects a branch,
// and `#` shows that text. `plural-strings.test.ts` fails on an English
// string that puts a count before a plural noun without a plural block.
const PLURAL_HEAD = /\{(\w+),\s*plural,\s*/y
const PLURAL_SELECTOR = /(=\d+|\w+)\s*/y
const pluralRules = new Intl.PluralRules('en')

/** A parsed `{name, plural, ...}` block: where it ends and its branch texts. */
export interface PluralBlock {
  name: string
  end: number
  branches: Map<string, string>
}

/** Index after the `}` closing the `{` at `open`, or -1 when it never closes. */
function closingBrace(str: string, open: number): number {
  let depth = 0
  for (let i = open; i < str.length; i++) {
    if (str[i] === '{') depth++
    else if (str[i] === '}' && --depth === 0) return i + 1
  }
  return -1
}

/** Parses the plural block starting at `at` (a `{`), or null when it is not one. */
export function parsePluralAt(str: string, at: number): PluralBlock | null {
  PLURAL_HEAD.lastIndex = at
  const head = PLURAL_HEAD.exec(str)
  if (!head) return null
  let i = PLURAL_HEAD.lastIndex
  const branches = new Map<string, string>()
  for (;;) {
    if (str[i] === '}') return branches.size > 0 ? { name: head[1], end: i + 1, branches } : null
    PLURAL_SELECTOR.lastIndex = i
    const sel = PLURAL_SELECTOR.exec(str)
    if (!sel) return null
    i = PLURAL_SELECTOR.lastIndex
    if (str[i] !== '{') return null
    const end = closingBrace(str, i)
    if (end < 0) return null
    branches.set(sel[1], str.slice(i + 1, end - 1))
    i = end
    while (/\s/.test(str[i] ?? '')) i++
  }
}

/** Every top-level plural block in a string, nested ones included through their branches. */
export function pluralBlocks(str: string): PluralBlock[] {
  const out: PluralBlock[] = []
  if (!str.includes('plural,')) return out
  for (let i = str.indexOf('{'); i >= 0; i = str.indexOf('{', i + 1)) {
    const block = parsePluralAt(str, i)
    if (!block) continue
    out.push(block)
    for (const text of block.branches.values()) out.push(...pluralBlocks(text))
    i = block.end - 1
  }
  return out
}

function groupedNumber(n: number, locale: string): string {
  return formatNumber(n, undefined, locale)
}

function countOf(raw: string | number): number {
  if (typeof raw === 'number') return raw
  return Number(raw.replace(/[\s,.\u00a0](?=\d{3}(\D|$))/g, ''))
}

function applyPlurals(str: string, vars: TranslateVars, locale: string): string {
  if (!str.includes('plural,')) return str
  let out = ''
  let last = 0
  for (let i = str.indexOf('{'); i >= 0; i = str.indexOf('{', i + 1)) {
    const block = parsePluralAt(str, i)
    if (!block) continue
    const raw = vars[block.name]
    if (raw === undefined) continue
    const n = countOf(raw)
    const category = Number.isNaN(n) ? 'other' : pluralRules.select(n)
    const branch =
      block.branches.get(`=${n}`) ??
      block.branches.get(category) ??
      block.branches.get('other') ??
      ''
    const shown = typeof raw === 'number' ? groupedNumber(raw, locale) : raw
    // Nested blocks first: their `#` is theirs, the one left is this block's.
    const text = applyPlurals(branch, vars, locale).split('#').join(shown)
    out += str.slice(last, i) + text
    last = block.end
    i = block.end - 1
  }
  return out + str.slice(last)
}
