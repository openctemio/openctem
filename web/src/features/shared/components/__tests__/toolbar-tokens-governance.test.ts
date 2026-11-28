/**
 * Governance: what a list toolbar's filter tokens are made of.
 *
 * The list toolbar (`ListToolbar`, or `DataTable`'s `toolbarStart` /
 * `toolbarEnd`) sorts its tokens by their kit marks: on a phone the tokens
 * that filter stay under the Filters button and are counted on it, the others
 * move into the Filters sheet, where each is laid out as a full-width field.
 * A control without those marks breaks that: it is not counted, stays hidden
 * on a phone while it filters, or sits half-width in the sheet.
 *
 * Rules, over every .tsx file of the app and the admin console (tests
 * excluded), inside a toolbar slot (`toolbarStart={...}` / `toolbarEnd={...}`
 * props, `const toolbarStart... = ...` blocks, and `start` / `end` of a
 * `<ListToolbar>`):
 *
 *   1. No switch: an on/off filter is a `FilterToggle` token in the start
 *      slot (owner report 2026-11-28: two labelled switches ran to the edge
 *      beside the search on a phone). Never in the end slot either.
 *   2. A select in a toolbar is a `FilterSelect` token. Plain `SelectTrigger`s
 *      already there are listed in `RAW_SELECT_DEBT` with their count; the
 *      list only shrinks.
 */
import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')]

function walk(path: string, out: string[]) {
  let st
  try {
    st = statSync(path)
  } catch {
    return
  }
  if (st.isDirectory()) {
    for (const name of readdirSync(path)) {
      if (name === 'node_modules' || name === '__tests__' || name.startsWith('.')) continue
      walk(join(path, name), out)
    }
  } else if (path.endsWith('.tsx') && !/\.test\.tsx$/.test(path)) {
    out.push(path)
  }
}

const files: string[] = []
for (const root of ROOTS) walk(root, files)
const rel = (abs: string) => relative(WEB, abs).split(sep).join('/')

/** The balanced (...) or {...} block that opens at `from` (or the next opener). */
function blockAt(src: string, from: number): string {
  let i = from
  while (i < src.length && src[i] !== '{' && src[i] !== '(') i++
  const open = src[i]
  const close = open === '{' ? '}' : ')'
  let depth = 0
  for (let j = i; j < src.length; j++) {
    if (src[j] === open) depth++
    else if (src[j] === close && --depth === 0) return src.slice(i, j + 1)
  }
  return src.slice(i)
}

/** The opening tag that starts at `from`, its {...} attribute values whole. */
function openingTag(src: string, from: number): string {
  let depth = 0
  for (let j = from; j < src.length; j++) {
    if (src[j] === '{') depth++
    else if (src[j] === '}') depth--
    else if (src[j] === '>' && depth === 0) return src.slice(from, j + 1)
  }
  return src.slice(from)
}

/** Every toolbar slot block of a file. */
function toolbarBlocks(src: string): string[] {
  const out: string[] = []
  for (const m of src.matchAll(/\btoolbar(?:Start|End)\s*=\s*\{/g)) out.push(blockAt(src, m.index!))
  for (const m of src.matchAll(/\b(?:const|let)\s+toolbar(?:Start|End)\w*\s*(?::[^=]+)?=\s*/g))
    out.push(blockAt(src, m.index! + m[0].length))
  // A slot passed by name (`toolbarStart={filterSelects}`): the block it is declared with.
  for (const m of src.matchAll(
    /\b(?:toolbar(?:Start|End)|start|end)\s*=\s*\{\s*([A-Za-z_]\w*)\s*\}/g
  )) {
    if (/^toolbar(?:Start|End)/.test(m[1])) continue
    const decl = new RegExp(`\\b(?:const|let)\\s+${m[1]}\\s*(?::[^=]+)?=\\s*`).exec(src)
    if (decl) out.push(blockAt(src, decl.index + decl[0].length))
  }
  for (const m of src.matchAll(/<ListToolbar\b/g)) {
    const el = openingTag(src, m.index!)
    for (const a of el.matchAll(/\b(?:start|end)\s*=\s*\{/g)) out.push(blockAt(el, a.index!))
  }
  return out
}

const count = (blocks: string[], re: RegExp) =>
  blocks.reduce((n, b) => n + (b.match(re) ?? []).length, 0)

/** Plain selects in toolbars today: file -> count. Only shrinks. */
const RAW_SELECT_DEBT: Record<string, number> = {
  // Order of the cards on a phone (sort), not a row filter.
  'src/features/remediation-hub/components/fix-plan.tsx': 1,
  // Order of the rows (sort), not a row filter.
  'src/features/remediation-hub/components/tasks-view.tsx': 1,
  // Group by, a view of the same rows, not a row filter.
  'src/features/sensors/components/sensors-section.tsx': 1,
}

describe('toolbar tokens governance', () => {
  it('finds the blocks of every kind of toolbar slot', () => {
    const src = `
      const toolbarStart = (<><Switch /></>)
      const picks = (<SelectTrigger />)
      <DataTable toolbarStart={picks} />
      <DataTable toolbarEnd={<div><SelectTrigger /></div>} />
      <ListToolbar search={s} start={<FilterSelect />} end={<Switch />} />`
    const blocks = toolbarBlocks(src)
    expect(count(blocks, /<Switch\b/g)).toBe(2)
    expect(count(blocks, /<SelectTrigger\b/g)).toBe(2)
  })

  it('has no switch in a list toolbar (an on/off filter is a FilterToggle token)', () => {
    const offenders = files
      .map((f) => [rel(f), count(toolbarBlocks(readFileSync(f, 'utf8')), /<Switch\b/g)] as const)
      .filter(([, n]) => n > 0)
    expect(offenders).toEqual([])
  })

  it('draws a toolbar select as a FilterSelect token (plain select debt only shrinks)', () => {
    const found: Record<string, number> = {}
    for (const f of files) {
      const n = count(toolbarBlocks(readFileSync(f, 'utf8')), /<SelectTrigger\b/g)
      if (n > 0) found[rel(f)] = n
    }
    const grown = Object.entries(found).filter(([f, n]) => n > (RAW_SELECT_DEBT[f] ?? 0))
    expect(grown).toEqual([])
    const paid = Object.entries(RAW_SELECT_DEBT).filter(([f, n]) => (found[f] ?? 0) < n)
    // Lower the count (or drop the line) when a file pays its debt.
    expect(paid).toEqual([])
  })
})
