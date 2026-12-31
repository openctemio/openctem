import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

/* Inside a widget there is no hard frame and no box inside the card: tint and
   space group things, soft lines divide them. */

const dir = join(__dirname, '..')
const sources = readdirSync(dir)
  .filter((f) => f.endsWith('.tsx'))
  .map((f) => ({ file: f, text: readFileSync(join(dir, f), 'utf8') }))

/** The widget card itself, surfaces that float above it, and the posture grade
    square, whose thin edge carries its tone. */
const FRAMED = ['widget-frame.tsx', 'flow-parts.tsx', 'series-tooltip.tsx', 'posture-viz.tsx']

const found = (pattern: RegExp, skip: string[] = []) =>
  sources
    .filter((s) => !skip.includes(s.file))
    .flatMap((s) => (s.text.match(pattern) ?? []).map((m) => `${s.file}: ${m}`))

describe('soft frames in dashboard widgets', () => {
  it('draws no strong or double-weight frame', () => {
    expect(found(/(?<![\w:-])(@[\w[\]-]+:)?border-(border-strong|2)(?![\w-])/g)).toEqual([])
  })

  it('boxes nothing inside the widget card', () => {
    // A dashed box stays: it says something is missing or can be added.
    expect(found(/rounded(-[a-z0-9]+)? border(?![\w-])(?! border-dashed)[^"'`]*/g, FRAMED)).toEqual(
      []
    )
  })
})
