/**
 * Guard: numbers and dates are written in the reader's language through the
 * format helpers (`@/lib/app-locale`, `@/lib/format-metric`,
 * `@/lib/format-date`), never with the browser's or a hard-coded locale.
 * A raw `toLocaleString()` printed "12840" or "Nov 18, 2026" on a Vietnamese
 * page.
 *
 * Counts, sizes and durations go through one formatter each: `formatNumber`
 * (exact, grouped) or `formatCount` (headline, compact), `formatBytes` and
 * `formatDuration`. A count printed straight into JSX showed "2147483647"
 * beside "2,147,483,647"; a hand-rolled size stopped at MB ("8589934592.0
 * MB") and a hand-rolled duration at hours ("640500h 15m"). The places not
 * moved yet are listed in `number-format-debt.json`; that list only goes down.
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import {
  formatDate,
  formatDateTime,
  formatNumber,
  formatTime,
  setAppLocale,
} from '@/lib/app-locale'
import debt from './number-format-debt.json'

const ROOTS = [join(process.cwd(), 'src'), join(process.cwd(), 'console', 'src')]
const HELPERS = new Set([
  'src/lib/app-locale.ts',
  'src/lib/format-metric.ts',
  'src/lib/format-date.ts',
])

/**
 * Machine formats that must not follow the reader: time-zone arithmetic reads
 * the parts of an en-US string, and en-CA gives a YYYY-MM-DD date.
 */
const FIXED_LOCALE_ALLOWED = new Set([
  'src/features/scans/lib/zoned-time.ts',
  'src/features/scan-windows/lib/schedule.ts',
  'src/features/scans/components/new-scan/schedule-step.tsx',
])

function sources(): string[] {
  const out: string[] = []
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name)
      if (statSync(full).isDirectory()) {
        if (!['__tests__', 'node_modules', '.next'].includes(name)) walk(full)
      } else if (/\.tsx?$/.test(name) && !/\.(test|spec)\.tsx?$/.test(name)) out.push(full)
    }
  }
  for (const root of ROOTS) walk(root)
  return out
}

describe('locale formatting', () => {
  const files = sources().map((f) => ({
    rel: relative(process.cwd(), f),
    src: readFileSync(f, 'utf8'),
  }))

  it('has no raw toLocaleString/toLocaleDateString/toLocaleTimeString outside the helpers', () => {
    const bad = files
      .filter(({ rel }) => !HELPERS.has(rel))
      .flatMap(({ rel, src }) =>
        src
          .split('\n')
          .map((line, i) => [line, i] as const)
          .filter(([line]) => /\.toLocale(Date|Time)?String\(/.test(line))
          .map(([, i]) => `${rel}:${i + 1}`)
      )
    expect(bad).toEqual([])
  })

  it('never formats with a hard-coded language', () => {
    const bad = files
      .filter(({ rel }) => !HELPERS.has(rel) && !FIXED_LOCALE_ALLOWED.has(rel))
      .flatMap(({ rel, src }) =>
        [...src.matchAll(/Intl\.\w+Format\(\s*['"](en|en-US|en-GB|vi)['"]/g)].map(
          (m) => `${rel}: ${m[0]}`
        )
      )
    expect(bad).toEqual([])
  })

  it('writes numbers and dates in the page language', () => {
    const d = new Date('2026-11-18T09:05:00Z')
    setAppLocale('en')
    expect(formatNumber(12840)).toBe('12,840')
    expect(formatDate(d, { dateStyle: 'medium', timeZone: 'UTC' })).toBe('Nov 18, 2026')
    setAppLocale('vi')
    expect(formatNumber(12840)).toBe('12.840')
    const vi = formatDate(d, { dateStyle: 'medium', timeZone: 'UTC' })
    expect(vi).not.toMatch(/Nov/)
    expect(vi).toContain('2026')
    expect(formatTime(d, { timeStyle: 'short', timeZone: 'UTC' })).toBe('09:05')
    expect(formatDateTime(null)).toBe('—')
    setAppLocale('en')
  })

  it('prints no count straight into JSX: it goes through formatNumber or formatCount', () => {
    expect(overDebt(files, RAW_COUNT, debt.rawCount)).toEqual([])
  })

  it('writes no size or duration by hand: formatBytes and formatDuration do', () => {
    expect(overDebt(files, HAND_UNITS, debt.handRolledUnits)).toEqual([])
  })

  it('catches the shapes it guards', () => {
    expect(RAW_COUNT.test('  cell: () => <span>{row.original.total_findings}</span>,')).toBe(true)
    expect(RAW_COUNT.test('            {count}')).toBe(true)
    expect(RAW_COUNT.test('<span>{formatNumber(row.original.assetCount)}</span>')).toBe(false)
    expect(RAW_COUNT.test('  const { count } = props')).toBe(false)
    expect(HAND_UNITS.test('return `${(bytes / 1024 / 1024).toFixed(1)} MB`')).toBe(true)
    expect(HAND_UNITS.test('return `${hours}h ${minutes % 60}m`')).toBe(true)
    expect(HAND_UNITS.test("return formatDuration(ms, { from: 'ms', parts: 2 })")).toBe(false)
  })
})

/**
 * A count-like value as a whole JSX child: `>{x.total_findings}<`, or `{count}`
 * alone on its line. The last name decides: ...Count, ..._count, ...Total,
 * total_..., count, total, and sizes (...Bytes, ..._size).
 */
const RAW_COUNT =
  /(?:>\s*|^\s*)\{((?:[\w?!]+\.)*(?:\w*(?:Count|_count|Total|_total)|count|total|total_\w+|total[A-Z]\w*|\w*_size|\w*Bytes|bytes|size))\}(?=\s*(?:<|$))/

/** A size or duration unit glued to an interpolation: `${n} MB`, `${h}h ${m}m`. */
const HAND_UNITS = /\} ?(?:B|KB|MB|GB|TB|KiB|MiB|GiB)`|\} ?(?:h|d) \$\{|\}[hd]`/

type Debt = Record<string, number>

/** Files whose hits exceed their debt, and debts that are now too high (lower them). */
function overDebt(files: { rel: string; src: string }[], re: RegExp, allowed: Debt): string[] {
  const found: Debt = {}
  for (const { rel, src } of files) {
    if (HELPERS.has(rel)) continue
    const n = src.split('\n').filter((line) => re.test(line)).length
    if (n > 0) found[rel] = n
  }
  const out: string[] = []
  for (const [rel, n] of Object.entries(found)) {
    const max = allowed[rel] ?? 0
    if (n > max) out.push(`${rel}: ${n} (debt ${max}); format it with the shared helper`)
  }
  for (const [rel, max] of Object.entries(allowed)) {
    if ((found[rel] ?? 0) < max)
      out.push(`${rel}: debt ${max}, now ${found[rel] ?? 0}; lower the debt`)
  }
  return out
}
