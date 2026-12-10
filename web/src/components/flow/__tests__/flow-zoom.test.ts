/**
 * A fitted flow canvas never draws node text under 12 px. Fitting a large
 * workflow into its frame used to scale the step cards until their text
 * rendered at 3 to 8 px; the fit now stops at the readable zoom and the graph
 * is panned. Only the person's own zoom-out goes lower.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  FLOW_NODE_TEXT_PX,
  FLOW_TEXT_FLOOR_PX,
  readableFit,
  readableMinZoom,
  type FlowBounds,
} from '../flow-zoom'

const pad = { top: 16, right: 16, bottom: 16, left: 56 }

describe('readableFit', () => {
  // Frames from a phone canvas to a wide screen, graphs from one step to
  // a long workflow (scan workflow cards are 280 px wide).
  const boxes = [
    { width: 358, height: 480 },
    { width: 360, height: 300 },
    { width: 940, height: 760 },
    { width: 1580, height: 900 },
  ]
  const graphs: FlowBounds[] = [
    { x: 0, y: 0, width: 280, height: 220 },
    { x: 50, y: 100, width: 1210, height: 900 },
    { x: -400, y: -200, width: 4000, height: 600 },
    { x: 0, y: 0, width: 600, height: 5000 },
    { x: 0, y: 0, width: 12000, height: 9000 },
  ]

  it('never yields an effective node text size under 12 px', () => {
    for (const box of boxes) {
      for (const g of graphs) {
        const vp = readableFit(g, box, pad)!
        expect(FLOW_NODE_TEXT_PX * vp.zoom).toBeGreaterThanOrEqual(FLOW_TEXT_FLOOR_PX)
      }
    }
  })

  it('keeps the floor for a canvas whose smallest node text is another size', () => {
    const vp = readableFit({ x: 0, y: 0, width: 6000, height: 4000 }, boxes[2], pad, {
      nodeTextPx: 10,
      maxZoom: 2,
    })!
    expect(10 * vp.zoom).toBeGreaterThanOrEqual(FLOW_TEXT_FLOOR_PX)
    expect(readableMinZoom(10)).toBeCloseTo(1.2)
  })

  it('fits and centres a graph that fits, never larger than life', () => {
    const box = { width: 1000, height: 800 }
    const g = { x: 0, y: 0, width: 400, height: 200 }
    const vp = readableFit(g, box, pad)!
    expect(vp.zoom).toBe(1)
    const left = vp.x
    const right = box.width - (left + g.width)
    expect(Math.abs(left - pad.left - (right - pad.right))).toBeLessThan(1)
  })

  it('opens a wide graph from its start and a tall graph from its top', () => {
    const box = { width: 940, height: 760 }
    const wide = { x: -400, y: -200, width: 4000, height: 600 }
    const w = readableFit(wide, box, pad)!
    expect(wide.x * w.zoom + w.x).toBeCloseTo(pad.left)
    const tall = { x: 30, y: 40, width: 600, height: 5000 }
    const t = readableFit(tall, box, pad)!
    expect(tall.y * t.zoom + t.y).toBeCloseTo(pad.top)
  })

  it('places nothing for an empty graph or a hidden canvas', () => {
    expect(readableFit({ x: 0, y: 0, width: 0, height: 0 }, boxes[0], pad)).toBeNull()
    expect(readableFit(graphs[1], { width: 0, height: 0 }, pad)).toBeNull()
  })
})

describe('every flow canvas fits through readableFit', () => {
  const SRC = join(__dirname, '..', '..', '..')
  const OWN = new Set(['components/flow/readable-fit.tsx', 'components/flow/flow-zoom.ts'])
  function sources(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
      const path = join(dir, name)
      if (statSync(path).isDirectory()) return name === '__tests__' ? [] : sources(path)
      return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [path] : []
    })
  }
  const flowFiles = sources(SRC)
    .map((path) => ({ rel: relative(SRC, path), text: readFileSync(path, 'utf8') }))
    .filter((f) => f.text.includes("from '@xyflow/react'") && !OWN.has(f.rel))

  it('finds the canvases', () => {
    expect(flowFiles.length).toBeGreaterThan(3)
  })

  it('uses no library fit (the fitView prop or call), which may shrink text to a few px', () => {
    const offenders = flowFiles.filter((f) => /\bfitView\b/.test(f.text)).map((f) => f.rel)
    expect(offenders).toEqual([])
  })

  it('uses no library zoom stack with its own fit button', () => {
    const offenders = flowFiles.filter((f) => /<Controls\b/.test(f.text)).map((f) => f.rel)
    expect(offenders).toEqual([])
  })
})
