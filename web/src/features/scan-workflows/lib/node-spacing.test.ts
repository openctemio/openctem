import { describe, expect, it } from 'vitest'
import { spreadColumns, spreadOverlapping } from './node-spacing'

const card = (id: string, x: number, y: number, height = 300) => ({
  id,
  x,
  y,
  width: 240,
  height,
})

describe('spreadOverlapping', () => {
  it('stacks parallel step cards that were laid out for a short card', () => {
    // The system "Code / CI" template: four parallel steps 103 px apart, cards about 300 px tall.
    const moved = spreadOverlapping(
      [card('a', 150, 100), card('b', 150, 203), card('c', 150, 306), card('d', 150, 409)],
      24
    )
    expect(Object.fromEntries(moved)).toEqual({ b: 424, c: 748, d: 1072 })
  })

  it('leaves cards that do not overlap where they are', () => {
    expect(spreadOverlapping([card('a', 0, 0, 100), card('b', 0, 110, 100)]).size).toBe(0)
    // Side by side in two columns.
    expect(spreadOverlapping([card('a', 0, 0), card('b', 300, 0)]).size).toBe(0)
  })

  it('a push that lands on another card moves past it too', () => {
    const moved = spreadOverlapping(
      [card('a', 0, 0, 200), card('b', 0, 150, 100), card('c', 0, 250, 100)],
      10
    )
    expect(Object.fromEntries(moved)).toEqual({ b: 210, c: 320 })
  })
})

describe('spreadColumns', () => {
  const w = (id: string, x: number, y = 0, width = 280) => ({ id, x, y, width, height: 200 })

  it('opens room for a connection label between columns saved 300 px apart', () => {
    // A system template: 280 px cards at x 100, 400, 700 (the third column has two rows).
    const moved = spreadColumns([w('a', 100), w('b', 400), w('c', 700), w('d', 700, 300)], 120)
    expect(Object.fromEntries(moved)).toEqual({ b: 500, c: 900, d: 900 })
  })

  it('keeps columns that are already far enough apart, and wider gaps after a move', () => {
    expect(spreadColumns([w('a', 0), w('b', 400), w('c', 800)], 120).size).toBe(0)
    const moved = spreadColumns([w('a', 0), w('b', 300), w('c', 1000)], 120)
    // b moves 100 right; c keeps its 420 px gap after b.
    expect(Object.fromEntries(moved)).toEqual({ b: 400, c: 1100 })
  })

  it('treats a card a few px off a column as part of it', () => {
    const moved = spreadColumns([w('a', 0), w('b', 300), w('c', 305, 300)], 120)
    expect(Object.fromEntries(moved)).toEqual({ b: 400, c: 405 })
  })
})
