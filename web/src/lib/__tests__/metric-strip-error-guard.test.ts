/**
 * A strip of headline numbers over a read that can fail must say so: without
 * `error` a failed list shows "0" (the numbers look like data). Every
 * `<MetricStrip` in the source passes `error=` (or spreads props that do), or
 * carries a `metric-error-ok: <reason>` comment just above it when no read can
 * fail. The check reads each tag, so a new strip cannot skip the decision.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '..', '..')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name)) return []
    return /\.tsx$/.test(name) ? [path] : []
  })
}

/** The text of each `<MetricStrip ...>` opening tag, with the 4 lines above it. */
export function metricStripTags(source: string): { tag: string; above: string }[] {
  const out: { tag: string; above: string }[] = []
  for (const m of source.matchAll(/<MetricStrip\b/g)) {
    const start = m.index ?? 0
    let depth = 0
    let i = start + m[0].length
    for (; i < source.length; i++) {
      const c = source[i]
      if (c === '{') depth++
      else if (c === '}') depth--
      else if (c === '>' && depth === 0 && source[i - 1] !== '=') break
    }
    const above = source.slice(0, start).split('\n').slice(-5).join('\n')
    out.push({ tag: source.slice(start, i + 1), above })
  }
  return out
}

describe('MetricStrip error', () => {
  it('reads the opening tags', () => {
    const tags = metricStripTags('a\n<MetricStrip items={x.map((y) => y)} error={e} />\n')
    expect(tags).toHaveLength(1)
    expect(tags[0].tag).toContain('error={e}')
  })

  it('is passed by every strip, or marked metric-error-ok with a reason', () => {
    const bad: string[] = []
    for (const file of sources(SRC)) {
      const text = readFileSync(file, 'utf8')
      for (const { tag, above } of metricStripTags(text)) {
        const passes = /\berror=/.test(tag) || /\{\s*\.\.\./.test(tag)
        const marked = /metric-error-ok:\s*\S+/.test(above)
        if (!passes && !marked) bad.push(relative(SRC, file))
      }
    }
    expect(bad).toEqual([])
  })
})
