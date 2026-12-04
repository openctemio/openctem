/**
 * A figure strip holds at most METRIC_STRIP_MAX tiles (page anatomy). The
 * strip warns at run time, but only on the page someone opens: the campaign
 * Findings tab shipped six tiles. This guard reads every literal
 * `MetricStripItem[] = [...]` list in the source and counts its tiles (the
 * object literals at its top level; a spread or a conditional entry counts as
 * one tile, the most it can add when it adds one).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import { METRIC_STRIP_MAX } from '@/features/shared/components/metric-strip'

const SRC = join(__dirname, '..', '..')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])
const LIST = /MetricStripItem\[\]\s*=\s*\[/g

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name)) return []
    return /\.tsx?$/.test(name) ? [path] : []
  })
}

/** Top-level entries of each literal tile list in a file (strings and comments skipped). */
export function tileCounts(source: string): number[] {
  const counts: number[] = []
  for (const m of source.matchAll(LIST)) {
    let i = (m.index ?? 0) + m[0].length
    let depth = 0
    let entries = 0
    let inEntry = false
    for (; i < source.length; i++) {
      const c = source[i]
      const next = source[i + 1]
      if (c === '/' && next === '/') {
        i = source.indexOf('\n', i)
        if (i < 0) break
        continue
      }
      if (c === '/' && next === '*') {
        i = source.indexOf('*/', i) + 1
        continue
      }
      if (c === "'" || c === '"' || c === '`') {
        const q = c
        for (i++; i < source.length && source[i] !== q; i++) if (source[i] === '\\') i++
        if (!inEntry && depth === 0) {
          inEntry = true
          entries++
        }
        continue
      }
      if (depth === 0 && c === ']') break
      if (depth === 0 && c === ',') {
        inEntry = false
        continue
      }
      if (depth === 0 && !inEntry && !/\s/.test(c)) {
        inEntry = true
        entries++
      }
      if ('{[('.includes(c)) depth++
      else if ('}])'.includes(c)) depth--
    }
    counts.push(entries)
  }
  return counts
}

describe('metric strip tile count', () => {
  it('counts the tiles of a literal list', () => {
    const src = `const items: MetricStripItem[] = [
      { key: 'a', label: t('x', 'A, B'), value: 1 },
      // a comment, with a comma
      { key: 'b', value: [1, 2].length },
      ...(more ? [{ key: 'c' }] : []),
    ]`
    expect(tileCounts(src)).toEqual([3])
  })

  it(`no page lists more than ${METRIC_STRIP_MAX} tiles`, () => {
    const over = sources(SRC).flatMap((file) =>
      tileCounts(readFileSync(file, 'utf8'))
        .filter((n) => n > METRIC_STRIP_MAX)
        .map((n) => `${relative(SRC, file)}: ${n} tiles`)
    )
    expect(over).toEqual([])
  })
})
