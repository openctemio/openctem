import { describe, it, expect } from 'vitest'
import {
  columnsToDrop,
  type SizingColumn,
} from '@/features/shared/components/data-table/column-sizing'
import type { DataTableColumnMeta } from '@/features/shared/components/data-table/column-meta'
import { closureColumns } from '../components/closure-columns'

// The list as a person who may decide sees it: the shared columns, the review
// mark, the selection box and the two buttons.
function sizing() {
  const shared = closureColumns((k) => k, {
    method: () => 'covered_scan',
    at: () => undefined,
    methodLabel: 'Why',
    atLabel: 'Scanned',
    atDropOrder: 3,
  })
  const cols: (SizingColumn & { drop?: number })[] = shared.map((c) => {
    const m = c.meta as DataTableColumnMeta
    return { id: c.id as string, kind: m.kind!, drop: m.dropOrder }
  })
  return [
    { id: 'select', kind: 'select' as const },
    ...cols,
    { id: 'review', kind: 'status' as const },
    { id: 'actions', kind: 'actions' as const, natural: 240 },
  ]
}

describe('closure columns', () => {
  // 1134 px is the table frame on a 1440 px screen beside the menu.
  it.each([1134, 900, 700])('keeps the machine name in a frame of %i px', (frame) => {
    const dropped = columnsToDrop(sizing(), frame, 1440)
    expect(dropped.has('asset')).toBe(false)
    expect(dropped.has('finding')).toBe(false)
    expect(dropped.has('actions')).toBe(false)
  })

  it('gives up the scan id and the tool before the reason', () => {
    const order = Object.fromEntries(sizing().map((c) => [c.id, (c as { drop?: number }).drop]))
    expect(order.scan).toBeLessThan(order.tool!)
    expect(order.tool).toBeLessThan(order.at!)
    expect(order.at).toBeLessThan(order.method!)
    expect(columnsToDrop(sizing(), 1134, 1440).has('method')).toBe(false)
  })
})
