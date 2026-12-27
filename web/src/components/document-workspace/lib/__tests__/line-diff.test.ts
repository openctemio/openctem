import { describe, expect, it } from 'vitest'
import { diffLines, foldSame } from '../line-diff'

describe('diffLines', () => {
  it('pairs a changed line and marks the words that differ', () => {
    const d = diffLines('a\nold rule here\nc', 'a\nnew rule here\nc\nd')
    expect(d.added).toBe(2)
    expect(d.removed).toBe(1)
    expect(d.rows.map((r) => r.kind)).toEqual(['same', 'changed', 'same', 'added'])
    const row = d.rows[1]
    expect(row.left?.parts.filter((p) => p.changed).map((p) => p.text)).toEqual(['old'])
    expect(row.right?.parts.filter((p) => p.changed).map((p) => p.text)).toEqual(['new'])
    expect(d.rows[3].right?.line).toBe(4)
  })

  it('gives back both texts, whatever they are', () => {
    const texts = ['', '\n', 'a', 'a\nb\na\nb', 'b\na\n\nb', 'x\ny\nz\n']
    for (const a of texts)
      for (const b of texts) {
        const { rows } = diffLines(a, b)
        const side = (k: 'left' | 'right') =>
          rows.flatMap((r) => (r[k] ? [r[k].parts.map((p) => p.text).join('')] : [])).join('\n')
        expect(side('left')).toBe(a)
        expect(side('right')).toBe(b)
      }
  })

  it('answers quickly for two unlike texts of 5,000 lines', () => {
    const a = Array.from({ length: 5000 }, (_, i) => `left ${i}`).join('\n')
    const b = Array.from({ length: 5000 }, (_, i) => `right ${i}`).join('\n')
    const t0 = performance.now()
    expect(diffLines(a, b).added).toBe(5000)
    expect(performance.now() - t0).toBeLessThan(2000)
  })

  it('folds long unchanged stretches and keeps three lines around a change', () => {
    const a = Array.from({ length: 40 }, (_, i) => `l${i}`)
    const b = [...a]
    b[20] = 'changed'
    const folded = foldSame(diffLines(a.join('\n'), b.join('\n')).rows, 3)
    expect(folded.map((x) => ('hidden' in x ? x.hidden.length : x.kind))).toEqual([
      17,
      'same',
      'same',
      'same',
      'changed',
      'same',
      'same',
      'same',
      16,
    ])
  })
})
