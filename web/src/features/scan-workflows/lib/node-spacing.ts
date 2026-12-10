/**
 * Moves canvas nodes down until no two of them overlap.
 *
 * Saved and auto-laid-out positions assume a short step card, but a step card
 * grows with its tool, timeout and capability rows: on a template with four
 * parallel steps the cards were drawn on top of each other. The canvas calls
 * this once the cards are measured; a node that does not overlap keeps its
 * position. Columns too close for a connection label are moved apart by
 * `spreadColumns` below.
 */
export interface SpacedNode {
  id: string
  x: number
  y: number
  width: number
  height: number
}

export function spreadOverlapping(nodes: SpacedNode[], gap = 24): Map<string, number> {
  const moved = new Map<string, number>()
  const placed: SpacedNode[] = []
  const order = [...nodes].sort((a, b) => a.y - b.y || a.x - b.x)
  for (const n of order) {
    let y = n.y
    // Each push can create a new overlap with a node placed further down.
    for (let changed = true; changed;) {
      changed = false
      for (const p of placed) {
        const sideBySide = n.x < p.x + p.width && n.x + n.width > p.x
        const stacked = y < p.y + p.height && y + n.height > p.y
        if (sideBySide && stacked) {
          y = p.y + p.height + gap
          changed = true
        }
      }
    }
    if (y !== n.y) moved.set(n.id, y)
    placed.push({ ...n, y })
  }
  return moved
}

/**
 * Moves columns of canvas nodes right until each column starts `gap` px after
 * the widest card of the column before it.
 *
 * Saved template positions put columns 300 px apart for a 280 px card: the
 * 20 px left between them could not hold the label of the connection that
 * runs there, which then covered the step text (2026-12-09). A node joins the
 * column of the node before it when it starts within half a card of that
 * column; a column already far enough keeps its place, and every column after
 * a moved one moves by the same amount, so wider gaps stay as they were.
 */
export function spreadColumns(nodes: SpacedNode[], gap: number): Map<string, number> {
  const moved = new Map<string, number>()
  const order = [...nodes].sort((a, b) => a.x - b.x)
  let shift = 0
  let prevRight = -Infinity
  let i = 0
  while (i < order.length) {
    const first = order[i]
    const column: SpacedNode[] = []
    while (i < order.length && order[i].x - first.x < first.width / 2) column.push(order[i++])
    let x = first.x + shift
    if (x < prevRight + gap) {
      x = prevRight + gap
      shift = x - first.x
    }
    let right = -Infinity
    for (const n of column) {
      const nx = n.x + shift
      if (nx !== n.x) moved.set(n.id, nx)
      right = Math.max(right, nx + n.width)
    }
    prevRight = right
  }
  return moved
}
