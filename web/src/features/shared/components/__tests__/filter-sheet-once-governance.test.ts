/**
 * Governance: a filter shows once in a list's filter sheet.
 *
 * `ListToolbar` lends its filter tokens (`toolbarStart`) to the top of the
 * list's `FilterSheet`. A page that also draws one of them among the sheet's
 * own contents shows it twice on a phone (owner report 2026-12-26: Practice
 * and State doubled on Findings). So nothing a list passes to its toolbar's
 * start may appear again in the children of its `FilterSheet`: not the same
 * component, and not a filter with the same label.
 *
 * "Add filter" is not lent content: it opens the same facets from 768 px, and
 * a phone has no Add filter.
 */
import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')]

function walk(path: string, out: string[]) {
  if (statSync(path).isDirectory()) {
    for (const name of readdirSync(path)) {
      if (name === 'node_modules' || name === '__tests__' || name.startsWith('.')) continue
      walk(join(path, name), out)
    }
  } else if (path.endsWith('.tsx')) {
    out.push(path)
  }
}
const files: string[] = []
for (const root of ROOTS) walk(root, files)
const rel = (abs: string) => relative(WEB, abs).split(sep).join('/')

/** The balanced (...) or {...} block at the first opener from `from`. */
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

/** What `const name = ...` holds: its JSX, for a function the JSX it returns. */
function declared(src: string, name: string): string {
  const m = new RegExp(`\\bconst ${name}\\s*(?::[^=]+)?=\\s*`).exec(src)
  if (!m) return ''
  let at = m.index + m[0].length
  const fn = /^\([^)]*\)\s*=>\s*/.exec(src.slice(at))
  if (fn) at += fn[0].length
  if (src[at] === '<') return src.slice(at, src.indexOf('\n\n', at))
  return src[at] === '(' || src[at] === '{' ? blockAt(src, at) : ''
}

const ADD_FILTER = /<(\w*AddFilter\w*)\b[\s\S]*?(?:<\/\1>|\/>)/g

/** `block` with every `{name}`, `{name(...)}` and `{x && name}` replaced by what it holds. */
function expand(src: string, block: string, depth = 4): string {
  if (depth === 0) return block
  return block
    .replace(ADD_FILTER, '')
    .replace(
      /\{(?:[^{}<>]*(?:&&|\?|:)\s*)?([a-z]\w*)(?:\([^{}<>()]*\))?\}/g,
      (whole, name: string) => {
        const held = declared(src, name)
        return held.includes('<') ? expand(src, held, depth - 1) : whole
      }
    )
}

/** The filters a list lends to its sheet, and what its sheet draws itself. */
function twice(src: string): string[] {
  const sheets = [...src.matchAll(/<FilterSheet\b[\s\S]*?<\/FilterSheet>/g)].map((m) =>
    expand(src, m[0].slice(m[0].indexOf('>\n')))
  )
  if (sheets.length === 0) return []
  const starts = [...src.matchAll(/\btoolbarStart(?:=|: )\{?/g)].map((m) => {
    const from = m.index + m[0].length
    const name = /^(\w+)\}/.exec(src.slice(from))?.[1]
    if (name) return expand(src, declared(src, name))
    // A property of an object: `toolbarStart: <Token />,`.
    const element = /^<.*(?=,\n)/.exec(src.slice(from))?.[0]
    return expand(src, element ?? blockAt(src, m.index))
  })
  for (const m of src.matchAll(/<ListToolbar\b[^>]*?\bstart=\{/g)) {
    starts.push(expand(src, blockAt(src, m.index + m[0].length - 1)))
  }
  const lent = starts.join('\n')
  const out = new Set<string>()
  for (const m of lent.matchAll(/<([A-Z]\w+)/g)) {
    if (/^(FilterSelect|FilterToggle)$/.test(m[1])) continue
    if (sheets.some((s) => new RegExp(`<${m[1]}\\b`).test(s))) out.add(`<${m[1]}>`)
  }
  for (const m of lent.matchAll(/\blabel=\{t\('([^']+)'/g)) {
    if (sheets.some((s) => new RegExp(`\\b(?:title|label)=\\{t\\('${m[1]}'`).test(s))) {
      out.add(m[1])
    }
  }
  return [...out]
}

describe('a filter shows once in the filter sheet', () => {
  it('sees a filter drawn by the toolbar and again by the sheet', () => {
    const page = (panel: string, start = '{toolbarStart}') => `
  const facetPanel = (inSheet: boolean) => (
    <FacetPanel>${panel}<FacetSection title={t('x.severity', 'Severity')} /></FacetPanel>
  )
  const toolbarStart = (
    <>
      <AddFilterPanel>{facetPanel(false)}</AddFilterPanel>
      {ready && <BaseChips a={b} />}
      <FilterSelect label={t('x.state', 'State')} />
    </>
  )
  return (<><DataTable toolbarStart=${start} />
    <FilterSheet open={open}
      title={t('x.filters', 'Filters')}
    >
      {facetPanel(true)}
    </FilterSheet></>)`
    expect(twice(page(''))).toEqual([])
    expect(twice(page(`{inSheet && <FacetSection title={t('x.state', 'State')} />}`))).toEqual([
      'x.state',
    ])
    expect(twice(page('<BaseChips a={b} inSheet />'))).toEqual(['<BaseChips>'])
  })

  it('holds on every list', () => {
    const withSheet = files.filter((f) => /<FilterSheet\b/.test(readFileSync(f, 'utf8')))
    // The scan is not inert.
    expect(withSheet.length).toBeGreaterThan(10)
    const offenders = files
      .map((f) => [rel(f), twice(readFileSync(f, 'utf8'))] as const)
      .filter(([, names]) => names.length > 0)
    expect(offenders).toEqual([])
  })
})
