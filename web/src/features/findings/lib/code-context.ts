/**
 * Pure helpers of the shared code-context view: where a token sits in a line,
 * which lines show on a phone, and how the steps of a data flow group into
 * blocks. No React here; see components/detail/code-context.tsx.
 */

export type MarkKind = 'source' | 'propagation' | 'sink' | 'sanitizer'

export interface LineRange {
  from: number
  to: number
}

export interface CodeMark {
  /** File line the mark sits on. */
  line: number
  /** 1-based column of the first character. */
  startCol?: number
  /** 1-based column one past the last character. */
  endCol?: number
  /** The tool's token, searched in the line when there are no columns. */
  token?: string
  /** Step number shown in the gutter. */
  label?: string
  kind: MarkKind
}

/** The [start, end) character range of a mark in its line, or null. */
export function markRange(text: string, mark: CodeMark): { start: number; end: number } | null {
  const { startCol, endCol } = mark
  const token = mark.token?.trim()
  if (startCol && startCol > 0) {
    const start = startCol - 1
    if (endCol && endCol > startCol && endCol - 1 <= text.length) {
      return { start, end: endCol - 1 }
    }
    if (token && text.startsWith(token, start)) return { start, end: start + token.length }
  }
  if (!token) return null
  const at = text.indexOf(token)
  return at >= 0 ? { start: at, end: at + token.length } : null
}

/** A line split into plain and marked pieces; overlapping marks keep the first. */
export function lineSegments(
  text: string,
  marks: CodeMark[]
): Array<{ text: string; marked: boolean }> {
  const ranges = marks
    .map((m) => markRange(text, m))
    .filter((r): r is { start: number; end: number } => r !== null)
    .sort((a, b) => a.start - b.start)
  const out: Array<{ text: string; marked: boolean }> = []
  let pos = 0
  for (const r of ranges) {
    if (r.start < pos) continue
    if (r.start > pos) out.push({ text: text.slice(pos, r.start), marked: false })
    out.push({ text: text.slice(r.start, r.end), marked: true })
    pos = r.end
  }
  if (pos < text.length || out.length === 0) out.push({ text: text.slice(pos), marked: false })
  return out
}

export function inRanges(line: number, ranges: LineRange[]): boolean {
  return ranges.some((r) => line >= r.from && line <= r.to)
}

const HIDDEN_LINES = /^\s*\[hidden, ([1-9]\d{0,5}) lines\]\s*$/

/**
 * The file line of each line of a window. With `hiddenBlocks`, a line
 * `[hidden, 24 lines]` stands for 24 lines, so the ones after it keep their
 * real numbers. Only for the code of a leaked secret, where the platform wrote
 * that marker.
 */
export function fileLineNumbers(
  lines: string[],
  startLine: number,
  hiddenBlocks = false
): number[] {
  let n = startLine
  return lines.map((text) => {
    const at = n
    const hidden = hiddenBlocks ? HIDDEN_LINES.exec(text) : null
    n += hidden ? Number(hidden[1]) : 1
    return at
  })
}

/** True when a match holds no more than its mask (`----********`). */
export function isOnlyMask(text?: string): boolean {
  return /^[\s\-*"'`]*$/.test((text ?? '').replace(/\[(redacted secret|line hidden)\]/g, ''))
}

/**
 * The lines to show collapsed: every flagged or marked line with `pad` lines
 * either side. Returns the first and last file line, or null when nothing is
 * flagged or there is nothing to cut.
 */
export function collapsedWindow(
  startLine: number,
  lineCount: number,
  flagged: LineRange[],
  marks: CodeMark[],
  pad = 2
): LineRange | null {
  const hot = [...flagged.flatMap((r) => [r.from, r.to]), ...marks.map((m) => m.line)]
  if (hot.length === 0) return null
  const last = startLine + lineCount - 1
  const from = Math.max(startLine, Math.min(...hot) - pad)
  const to = Math.min(last, Math.max(...hot) + pad)
  if (from <= startLine && to >= last) return null
  return { from, to }
}

/** A step's code window: the lines of its context and the file line of the first. */
export interface StepWindow {
  path?: string
  startLine: number
  lines: string[]
}

export interface BlockStep {
  window?: StepWindow
  flagged: LineRange
  mark: CodeMark
}

export interface StepBlock {
  path?: string
  startLine: number
  code: string
  flagged: LineRange[]
  marks: CodeMark[]
  /** Indexes (in step order) of the steps this block shows. */
  stepIndexes: number[]
}

function touches(a: LineRange, b: LineRange): boolean {
  return a.from <= b.to + 1 && b.from <= a.to + 1
}

/**
 * Groups the steps of a data flow into code blocks, in step order. A step
 * joins the block before it when both are in the same file and their windows
 * overlap or touch (the block then holds the union of the windows by line
 * number). A step without a window gets no block (null in `blockOf`): the
 * caller renders it alone.
 */
export function groupStepBlocks(steps: BlockStep[]): {
  blocks: StepBlock[]
  blockOf: Array<number | null>
} {
  const blocks: StepBlock[] = []
  const lineMaps: Array<Map<number, string>> = []
  const blockOf: Array<number | null> = []
  // A step without a window ends the open block: later steps keep step order.
  let open = false
  steps.forEach((step, i) => {
    const w = step.window
    if (!w || w.lines.length === 0) {
      blockOf.push(null)
      open = false
      return
    }
    const range = { from: w.startLine, to: w.startLine + w.lines.length - 1 }
    let idx = blocks.length - 1
    const last = blocks[idx]
    let joins = false
    if (open && last && last.path === w.path) {
      const keys = [...lineMaps[idx].keys()]
      joins = touches({ from: Math.min(...keys), to: Math.max(...keys) }, range)
    }
    if (!joins) {
      blocks.push({
        path: w.path,
        startLine: w.startLine,
        code: '',
        flagged: [],
        marks: [],
        stepIndexes: [],
      })
      lineMaps.push(new Map())
      idx = blocks.length - 1
    }
    const map = lineMaps[idx]
    w.lines.forEach((text, k) => {
      const n = w.startLine + k
      if (!map.has(n)) map.set(n, text)
    })
    blocks[idx].flagged.push(step.flagged)
    blocks[idx].marks.push(step.mark)
    blocks[idx].stepIndexes.push(i)
    blockOf.push(idx)
    open = true
  })
  blocks.forEach((b, idx) => {
    const map = lineMaps[idx]
    const keys = [...map.keys()]
    const first = Math.min(...keys)
    const lastLine = Math.max(...keys)
    const lines: string[] = []
    for (let n = first; n <= lastLine; n++) lines.push(map.get(n) ?? '')
    b.startLine = first
    b.code = lines.join('\n')
  })
  return { blocks, blockOf }
}

/** The fields of a finding's own code location the view needs. */
export interface FindingCodeFields {
  startLine?: number
  endLine?: number
  startColumn?: number
  endColumn?: number
  snippet?: string
  contextSnippet?: string
  contextStartLine?: number
}

export interface FindingCodeView {
  code: string
  startLine: number
  flagged: LineRange[]
  marks: CodeMark[]
}

/**
 * What to show for a finding: its context when it has one (flagged lines
 * start_line..end_line), else its snippet (every line flagged), else null.
 * `preferSnippet` shows the snippet alone even when a context exists.
 */
export function findingCodeView(
  f: FindingCodeFields,
  preferSnippet = false
): FindingCodeView | null {
  const useContext = Boolean(f.contextSnippet) && !(preferSnippet && f.snippet)
  const code = useContext ? f.contextSnippet : f.snippet || f.contextSnippet
  if (!code) return null
  const first = f.startLine && f.startLine > 0 ? f.startLine : undefined
  const last = Math.max(f.endLine || first || 0, first || 0)
  const startLine = useContext
    ? f.contextStartLine || 1
    : f.snippet
      ? first || 1
      : f.contextStartLine || 1
  const count = code.split(/\r?\n/).length
  const flagged: LineRange[] = useContext
    ? first
      ? [{ from: first, to: last }]
      : []
    : [{ from: startLine, to: startLine + count - 1 }]
  const marks: CodeMark[] = []
  if (first && last === first && f.startColumn && f.endColumn) {
    marks.push({ line: first, startCol: f.startColumn, endCol: f.endColumn, kind: 'sink' })
  }
  return { code, startLine, flagged, marks }
}
