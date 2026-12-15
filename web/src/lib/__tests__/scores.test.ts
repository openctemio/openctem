import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { epssPair, knownCvss, knownEpssPercentile } from '../scores'

describe('known scores', () => {
  it('a missing CVSS stays missing, never 0', () => {
    expect(knownCvss(null)).toBeUndefined()
    expect(knownCvss(undefined)).toBeUndefined()
    expect(knownCvss(0)).toBeUndefined()
    expect(knownCvss(Number.NaN)).toBeUndefined()
    expect(knownCvss(9.8)).toBe(9.8)
  })

  it('a missing EPSS percentile stays missing, a placeholder 0 next to a real score too', () => {
    expect(knownEpssPercentile(null, 0.44)).toBeUndefined()
    expect(knownEpssPercentile(undefined, 0.44)).toBeUndefined()
    expect(knownEpssPercentile(0, 0.44)).toBeUndefined()
    expect(knownEpssPercentile(0, 0.0004)).toBe(0)
    expect(knownEpssPercentile(0, undefined)).toBe(0)
    expect(knownEpssPercentile(97.2, 0.44)).toBe(97.2)
  })

  it('a rank under 1 next to a 1% or higher probability is not shown as "0th percentile"', () => {
    expect(knownEpssPercentile(0.44, 0.44)).toBeUndefined()
    expect(knownEpssPercentile(0.97, 0.05)).toBeUndefined()
    expect(knownEpssPercentile(0.5, 0.0004)).toBe(0.5)
  })

  it('the EPSS pair comes from one record, never the finding score with the CVE rank', () => {
    // Finding has its own score but no rank: the CVE record's rank is not borrowed.
    expect(epssPair({ score: 0.44, percentile: null }, { score: 0.2, percentile: 96 })).toEqual({
      score: 0.44,
      percentile: undefined,
    })
    // Finding has no score: the CVE record's pair is used as a whole.
    expect(epssPair({ score: null, percentile: null }, { score: 0.2, percentile: 96 })).toEqual({
      score: 0.2,
      percentile: 96,
    })
    expect(epssPair({ score: undefined, percentile: undefined })).toEqual({
      score: undefined,
      percentile: undefined,
    })
  })
})

/**
 * Guard for the class: no web code may turn a nullable CVSS / EPSS score or
 * percentile into 0 before showing it (the audit found "Critical (0)" and
 * "0th percentile" for findings that had neither).
 */
function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) {
      if (name === '__tests__' || name === 'node_modules') continue
      walk(p, out)
    } else if (/\.(ts|tsx)$/.test(name) && !/\.test\.|api\.types/.test(name)) out.push(p)
  }
  return out
}

describe('nullable scores are never coerced to 0', () => {
  const banned =
    /(cvss|epss|percentile)[A-Za-z_]*(\)|\])?\s*(\?\?|\|\|)\s*0(?![.\d])|formatEpssPercentile\([^)]*,\s*0\)\s*(\?\?|\|\|)\s*0/i
  // Scores used for sorting or arithmetic where 0 is only a neutral fallback.
  const allowed = [
    'features/findings/lib/finding-intel.ts', // sort key
    'features/vulnerabilities/lib/vuln-page.ts', // threshold test
    'features/dashboard/hooks/use-dashboard-stats.ts', // average over zero findings
    'features/shared/components/epss-score-badge.tsx', // band lookup, guarded by the null branch
  ]
  it('finds no coercion in src', () => {
    const root = join(__dirname, '..', '..')
    const hits: string[] = []
    for (const f of walk(root)) {
      const rel = f.slice(root.length + 1)
      if (allowed.some((a) => rel.endsWith(a))) continue
      readFileSync(f, 'utf8')
        .split('\n')
        .forEach((line, i) => {
          if (banned.test(line)) hits.push(`${rel}:${i + 1}: ${line.trim()}`)
        })
    }
    expect(hits).toEqual([])
  })
})

/**
 * Same class, for a change in a count: "{delta} open" printed as "-922 open"
 * reads as minus 922 open findings. A count's change is a sentence ("922
 * fewer open than at the start"), never a signed number before a noun.
 */
describe('a change in a count is never a bare signed number before a noun', () => {
  it('has no "{delta} <noun>" string in the English dictionaries', () => {
    const dir = join(__dirname, '..', 'i18n', 'dictionaries', 'en')
    const hits: string[] = []
    for (const f of readdirSync(dir).filter((n) => n.endsWith('.json'))) {
      const d = JSON.parse(readFileSync(join(dir, f), 'utf8')) as Record<string, string>
      for (const [k, v] of Object.entries(d)) {
        if (
          typeof v === 'string' &&
          /^\{delta\}\s+(open|findings?|assets?|critical|high)\b/.test(v)
        )
          hits.push(`${f} ${k}: ${v}`)
      }
    }
    expect(hits).toEqual([])
  })
})
