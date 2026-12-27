/**
 * Two texts side by side, line by line, with the words that differ marked.
 *
 * The lines go through Myers' algorithm. Beyond MAX_STEPS differences the
 * answer would take seconds and nobody could read it: what is left between
 * the equal start and end is then shown as replaced.
 */

export interface DiffPart {
  text: string
  changed: boolean
}

export interface DiffSide {
  /** 1-based line number. */
  line: number
  parts: DiffPart[]
}

export type DiffKind = 'same' | 'changed' | 'added' | 'removed'

export interface DiffRow {
  kind: DiffKind
  left?: DiffSide
  right?: DiffSide
}

export interface LineDiff {
  rows: DiffRow[]
  added: number
  removed: number
}

const MAX_STEPS = 1500
const MAX_WORDS = 400

type Op = 'same' | 'del' | 'ins'

function script(a: readonly string[], b: readonly string[], max: number): Op[] {
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let end = 0
  while (
    end < a.length - start &&
    end < b.length - start &&
    a[a.length - 1 - end] === b[b.length - 1 - end]
  )
    end++
  const same = (n: number): Op[] => Array.from({ length: n }, () => 'same')
  const middle = myers(a.slice(start, a.length - end), b.slice(start, b.length - end), max)
  return [...same(start), ...middle, ...same(end)]
}

function myers(a: readonly string[], b: readonly string[], max: number): Op[] {
  const n = a.length
  const m = b.length
  const replaced = (): Op[] => [
    ...Array.from({ length: n }, (): Op => 'del'),
    ...Array.from({ length: m }, (): Op => 'ins'),
  ]
  if (n === 0 || m === 0) return replaced()
  const limit = Math.min(n + m, max)
  const at = limit + 1
  const v = new Int32Array(2 * limit + 3)
  const trace: Int32Array[] = []
  for (let d = 0; d <= limit; d++) {
    trace.push(v.slice(at - d - 1, at + d + 2))
    for (let k = -d; k <= d; k += 2) {
      let x =
        k === -d || (k !== d && v[at + k - 1] < v[at + k + 1]) ? v[at + k + 1] : v[at + k - 1] + 1
      while (x < n && x - k < m && a[x] === b[x - k]) x++
      v[at + k] = x
      if (x < n || x - k < m) continue
      const ops: Op[] = []
      let cx = n
      let cy = m
      for (let step = d; step > 0; step--) {
        const saved = trace[step]
        const get = (kk: number) => saved[kk + step + 1]
        const ck = cx - cy
        const down = ck === -step || (ck !== step && get(ck - 1) < get(ck + 1))
        const pk = down ? ck + 1 : ck - 1
        const px = get(pk)
        const py = px - pk
        while (cx > px && cy > py) {
          ops.push('same')
          cx--
          cy--
        }
        ops.push(down ? 'ins' : 'del')
        cx = px
        cy = py
      }
      while (cx > 0) {
        ops.push('same')
        cx--
      }
      return ops.reverse()
    }
  }
  return replaced()
}

const words = (line: string): string[] => line.match(/[\p{L}\p{N}_]+|\s+|[^\p{L}\p{N}_\s]/gu) ?? []

const whole = (text: string, changed: boolean): DiffPart[] => (text ? [{ text, changed }] : [])

function wordParts(left: string, right: string): [DiffPart[], DiffPart[]] {
  const a = words(left)
  const b = words(right)
  if (a.length > MAX_WORDS || b.length > MAX_WORDS) return [whole(left, true), whole(right, true)]
  const out: [DiffPart[], DiffPart[]] = [[], []]
  const push = (side: 0 | 1, text: string, changed: boolean) => {
    const last = out[side].at(-1)
    if (last?.changed === changed) last.text += text
    else out[side].push({ text, changed })
  }
  let i = 0
  let j = 0
  for (const op of script(a, b, 2 * MAX_WORDS)) {
    if (op !== 'ins') push(0, a[i++], op === 'del')
    if (op !== 'del') push(1, b[j++], op === 'ins')
  }
  return out
}

export function diffLines(left: string, right: string): LineDiff {
  const a = left.split('\n')
  const b = right.split('\n')
  const rows: DiffRow[] = []
  let added = 0
  let removed = 0
  let i = 0
  let j = 0
  let dels: DiffSide[] = []
  let inss: DiffSide[] = []
  const flush = () => {
    const pairs = Math.min(dels.length, inss.length)
    for (let p = 0; p < pairs; p++) {
      const [l, r] = wordParts(a[dels[p].line - 1], b[inss[p].line - 1])
      rows.push({
        kind: 'changed',
        left: { line: dels[p].line, parts: l },
        right: { line: inss[p].line, parts: r },
      })
    }
    for (const l of dels.slice(pairs)) rows.push({ kind: 'removed', left: l })
    for (const r of inss.slice(pairs)) rows.push({ kind: 'added', right: r })
    dels = []
    inss = []
  }
  for (const op of script(a, b, MAX_STEPS)) {
    if (op === 'same') {
      flush()
      rows.push({
        kind: 'same',
        left: { line: i + 1, parts: whole(a[i++], false) },
        right: { line: j + 1, parts: whole(b[j++], false) },
      })
    } else if (op === 'del') {
      removed++
      dels.push({ line: i + 1, parts: whole(a[i++], true) })
    } else {
      added++
      inss.push({ line: j + 1, parts: whole(b[j++], true) })
    }
  }
  flush()
  return { rows, added, removed }
}

/** Unchanged rows between two changes, shown on request. */
export interface HiddenRows {
  hidden: DiffRow[]
}

/** Folds stretches of equal lines, keeping `around` lines beside each change. */
export function foldSame(rows: readonly DiffRow[], around: number): (DiffRow | HiddenRows)[] {
  const near = new Uint8Array(rows.length)
  rows.forEach((r, i) => {
    if (r.kind === 'same') return
    near.fill(1, Math.max(0, i - around), Math.min(rows.length, i + around + 1))
  })
  const out: (DiffRow | HiddenRows)[] = []
  rows.forEach((r, i) => {
    if (near[i]) {
      out.push(r)
      return
    }
    const last = out.at(-1)
    if (last && 'hidden' in last) last.hidden.push(r)
    else out.push({ hidden: [r] })
  })
  return out
}
