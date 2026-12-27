/**
 * Two panes that scroll together: the editor and the preview of the same
 * text. The pane the person scrolls leads; the other follows to the same
 * line. Returns the function that stops it.
 */

interface Mark {
  line: number
  top: number
}

function marks(preview: HTMLElement): Mark[] {
  const base = preview.getBoundingClientRect().top - preview.scrollTop
  const parts = [...preview.querySelectorAll<HTMLElement>('[data-line]')]
  const out = parts.map((el) => ({
    line: Number(el.dataset.line),
    top: el.getBoundingClientRect().top - base,
  }))
  const last = parts.at(-1)
  if (last)
    out.push({
      line: Number(last.dataset.line) + Number(last.dataset.lines),
      top: last.getBoundingClientRect().bottom - base,
    })
  return out
}

/** Reads y at x from points that grow in both. */
export function between(points: readonly (readonly [number, number])[], x: number): number {
  if (points.length === 0) return 0
  let i = points.findIndex(([px]) => px > x)
  if (i === -1) return points[points.length - 1][1]
  if (i === 0) i = 1
  const [x0, y0] = points[i - 1]
  const [x1, y1] = points[i] ?? points[i - 1]
  return x1 === x0 ? y0 : y0 + ((Math.max(x, x0) - x0) / (x1 - x0)) * (y1 - y0)
}

export function scrollTogether(
  editor: HTMLElement,
  preview: HTMLElement,
  lines: {
    /** The line at the top of the editor, with a fraction. */
    top: () => number
    /** Scrolls the editor to such a line. */
    to: (line: number) => void
  }
): () => void {
  let leader: HTMLElement | null = null
  let frame = 0
  const follow = () => {
    frame = 0
    if (leader === editor) {
      const atEnd = editor.scrollTop + editor.clientHeight >= editor.scrollHeight - 2
      preview.scrollTop = atEnd
        ? preview.scrollHeight
        : between(
            marks(preview).map((m) => [m.line, m.top] as const),
            lines.top()
          )
    } else if (leader === preview) {
      lines.to(
        between(
          marks(preview).map((m) => [m.top, m.line] as const),
          preview.scrollTop
        )
      )
    }
  }
  const lead = (e: Event) => {
    leader = e.currentTarget as HTMLElement
  }
  const scrolled = (e: Event) => {
    if (e.currentTarget === leader && !frame) frame = requestAnimationFrame(follow)
  }
  // What the person touches leads; a scroll this code causes does not.
  const starts = [
    'pointerenter',
    'pointerdown',
    'wheel',
    'touchstart',
    'focusin',
    'keydown',
  ] as const
  for (const el of [editor, preview]) {
    for (const s of starts) el.addEventListener(s, lead, { passive: true })
    el.addEventListener('scroll', scrolled, { passive: true })
  }
  return () => {
    cancelAnimationFrame(frame)
    for (const el of [editor, preview]) {
      for (const s of starts) el.removeEventListener(s, lead)
      el.removeEventListener('scroll', scrolled)
    }
  }
}
