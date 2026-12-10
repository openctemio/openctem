/**
 * A fitted flow view keeps every node clear of the canvas controls: the
 * zoom stack at the bottom left always, the full-screen button at the top
 * right when the canvas offers it.
 */
import { describe, it, expect } from 'vitest'
import { flowFitOptions, flowFitPadding } from '../flow-canvas'
import { FLOW_NODE_TEXT_PX, FLOW_TEXT_FLOOR_PX, readableFit, readableMinZoom } from '../flow-zoom'

const px = (v: string | number | undefined) => parseInt(String(v), 10)

describe('flowFitOptions', () => {
  it('reserves the zoom stack (12 px margin + 32 px buttons) on the left', () => {
    for (const full of [false, true]) {
      expect(px(flowFitOptions(full).padding.left)).toBeGreaterThanOrEqual(12 + 32 + 8)
    }
  })

  it('reserves the full-screen button row at the top only when it is shown', () => {
    expect(px(flowFitOptions(true).padding.top)).toBeGreaterThanOrEqual(12 + 32 + 8)
    expect(px(flowFitOptions(false).padding.top)).toBeLessThan(12 + 32)
  })

  it('never zooms past 1 to fill the view', () => {
    expect(flowFitOptions(false).maxZoom).toBe(1)
  })
})

describe('flowFitPadding', () => {
  it('is flowFitOptions in px', () => {
    expect(flowFitPadding(false)).toEqual({ top: 12, right: 12, bottom: 12, left: 56 })
    expect(flowFitPadding(true).top).toBe(56)
  })
})

describe('the canvas opening view (readableFit with the canvas padding)', () => {
  const box = { width: 880, height: 620 }

  it('keeps the ordinary centred fit when the graph fits at a readable zoom', () => {
    const vp = readableFit({ x: 0, y: 0, width: 700, height: 300 }, box, flowFitPadding(false))!
    expect(vp.zoom).toBe(1)
  })

  it('opens a wide graph at the readable zoom from its start, clear of the zoom stack', () => {
    // One path of five columns, 340 px apart: the fit would be about 0.5.
    const bounds = { x: -340, y: 0, width: 1540, height: 120 }
    const vp = readableFit(bounds, box, flowFitPadding(false))!
    expect(vp.zoom).toBe(readableMinZoom())
    // Node text (12 px lines) stays at the 12 px floor.
    expect(FLOW_NODE_TEXT_PX * vp.zoom).toBeGreaterThanOrEqual(FLOW_TEXT_FLOOR_PX)
    // The leftmost node starts right after the zoom stack's padding.
    expect(bounds.x * vp.zoom + vp.x).toBeCloseTo(px(flowFitOptions(false).padding.left))
    // Vertically centred in the frame.
    const top = bounds.y * vp.zoom + vp.y
    const bottom = top + bounds.height * vp.zoom
    expect(Math.abs(top - (box.height - bottom))).toBeLessThan(2)
  })
})
