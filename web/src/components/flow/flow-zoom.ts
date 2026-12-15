/**
 * The zoom a flow canvas fits its graph at. Fitting a large graph into its
 * frame used to shrink the node cards until their text was 3 to 8 px. A fit
 * now never goes below the readable zoom: the smallest node text stays at
 * least FLOW_TEXT_FLOOR_PX on screen, and a graph that does not fit at that
 * zoom opens from its start and is panned. Only the person's own zoom-out
 * goes lower (the canvas `minZoom`).
 */

/** No text on a fitted canvas is drawn smaller than this. */
export const FLOW_TEXT_FLOOR_PX = 12

/** The smallest text inside a node card of the flow canvases (the `text-cap` role). */
export const FLOW_NODE_TEXT_PX = 12

/** The smallest zoom at which text of `nodeTextPx` still renders at the floor. */
export function readableMinZoom(nodeTextPx: number = FLOW_NODE_TEXT_PX): number {
  return FLOW_TEXT_FLOOR_PX / nodeTextPx
}

export interface FlowPadding {
  top: number
  right: number
  bottom: number
  left: number
}

export interface FlowBounds {
  x: number
  y: number
  width: number
  height: number
}

export interface FlowViewport {
  x: number
  y: number
  zoom: number
}

/**
 * The view that fits `bounds` into `box` (both in px) inside `padding`.
 *
 * The zoom is the ordinary fit, capped at `maxZoom` and raised to the
 * readable minimum. On each axis the graph is centred when it fits at that
 * zoom; otherwise it starts at the padding edge (the left or the top, where
 * every path begins), so the rest is reached by panning. Null when there is
 * nothing to place.
 */
export function readableFit(
  bounds: FlowBounds,
  box: { width: number; height: number },
  padding: FlowPadding,
  { maxZoom = 1, nodeTextPx = FLOW_NODE_TEXT_PX }: { maxZoom?: number; nodeTextPx?: number } = {}
): FlowViewport | null {
  const w = box.width - padding.left - padding.right
  const h = box.height - padding.top - padding.bottom
  if (!(bounds.width > 0) || !(bounds.height > 0) || !(w > 0) || !(h > 0)) return null
  const minZoom = readableMinZoom(nodeTextPx)
  const fit = Math.min(w / bounds.width, h / bounds.height, maxZoom)
  const zoom = Math.max(fit, minZoom)
  const place = (start: number, size: number, room: number, origin: number) => {
    const drawn = size * zoom
    return (drawn <= room ? start + (room - drawn) / 2 : start) - origin * zoom
  }
  return {
    zoom,
    x: place(padding.left, bounds.width, w, bounds.x),
    y: place(padding.top, bounds.height, h, bounds.y),
  }
}
