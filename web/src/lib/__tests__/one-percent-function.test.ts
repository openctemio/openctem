/**
 * One function writes a share: formatPercent (or formatRate, for 0..1) in
 * lib/format-metric. Rounded by hand, 99.96 read "100%" beside 21 late
 * findings. This looks for a percentage rounded in place, and for a bare value
 * with "%" behind it in the text of a page.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(process.cwd(), 'src')

/** Values somebody set or a tool reported, written as they are, and drawing. */
const ALLOWED: Record<string, string> = {
  'app/(dashboard)/(scoping)/business-services/page.tsx': 'a target, written as it was set',
  'app/(dashboard)/(validation)/controls/page.tsx': 'a reduction, written as it was set',
  'app/(dashboard)/settings/sla-policies/page.tsx': 'a threshold, written as it was set',
  'features/organization/components/risk-scoring-sections.tsx': 'weights, written as they are set',
  'features/vulnerabilities/components/vulnerability-filters.tsx': 'the filter as it was set',
  'features/priority-rules/lib/conditions.ts': 'a rule, written as it was set',
  'features/threat-intel/components/iocs-panel.tsx': 'whole numbers of the source',
  'features/assets/components/asset-risk-explanation.tsx': 'factors, written as they are set',
  'components/ui/markdown-editor.tsx': 'progress of one upload',
  'features/cycles/charter-outcome.ts': 'a target keeps its decimal; the ends use formatPercent',
  'features/findings/components/detail/overview-tab.tsx': 'the whole number of the source',
  'components/ui/sidebar.tsx': 'the width of a placeholder',
  'features/remediation-hub/components/task-bits.tsx': 'the width of a bar',
  'features/shared/components/progress-cell.tsx': 'the width of a bar',
  'lib/api/client.ts': 'an example in a comment',
  'lib/epss.ts': 'the one function for EPSS, with its own ends',
  'lib/format-metric.ts': 'the function itself',
}

const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : files(path)
    return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [path] : []
  })

/** Widths and positions are drawing, not text. */
const DRAWING = /(?:\b(?:width|height|left|right|top|bottom|insetInlineStart|inset|offset|transform)\b/
const BY_HAND = /(Math\.(round|floor)\(|toFixed\()[^`\n]*\)[^`\n]*\}%/
const BARE = /[\w)]\}%(?=<|\)|`|\s*$)/

export function handWritten(source: string): string[] {
  return source.split('\n').filter((l) => !DRAWING.test(l) && (BY_HAND.test(l) || BARE.test(l)))
}

/** A size, a stroke or a meter's value; "<1%" is none of them. */
const SIZED =
  /(?:\b(?:width|height|left|right|top|bottom|inset\w*|flexBasis|transform|stroke[A-Z]\w*|aria-value(?:now|min|max))|--[\w-]+)['"]?\s*[:=]/i
const TEXT_FN = /\bformat(Percent|Rate|EpssScore)\(/

/** Lines that draw with the text of a share: "<1%" and "7,5%" are no sizes. */
export function drawnFromText(source: string): string[] {
  return source.split('\n').filter((l) => SIZED.test(l) && TEXT_FN.test(l))
}

describe('shares are written by one function', () => {
  it('finds a share rounded by hand', () => {
    expect(handWritten('<b>{Math.round(rate)}%</b>')).toHaveLength(1)
    expect(handWritten('value: `${(100 * x).toFixed(1)}%`,')).toHaveLength(1)
    expect(handWritten('  ({percentage}%)')).toHaveLength(1)
    expect(handWritten('style={{ width: `${Math.round(p)}%` }}')).toHaveLength(0)
    expect(handWritten('<b>{formatPercent(rate)}</b>')).toHaveLength(0)
  })

  it('has none outside the values allowed above', () => {
    const found = files(SRC).flatMap((path) => {
      const name = relative(SRC, path)
      if (ALLOWED[name]) return []
      return handWritten(readFileSync(path, 'utf8')).map((l) => `${name}: ${l.trim()}`)
    })
    expect(found).toEqual([])
  })

  it('draws bars from the number, never from its text', () => {
    expect(drawnFromText('style={{ width: `${formatPercent(p)}` }}')).toHaveLength(1)
    expect(drawnFromText('aria-valuenow={formatRate(r)}')).toHaveLength(1)
    expect(drawnFromText("'--share': formatPercent(p),")).toHaveLength(1)
    expect(drawnFromText('style={{ width: `${p}%` }}')).toHaveLength(0)
    expect(drawnFromText('<b>{formatPercent(p)}</b>')).toHaveLength(0)
    const found = files(SRC).flatMap((path) =>
      drawnFromText(readFileSync(path, 'utf8')).map((l) => `${relative(SRC, path)}: ${l.trim()}`)
    )
    expect(found).toEqual([])
  })
})
