/**
 * Scenarios for the literal UI text finder that the Activity sheet of a finding
 * exposed: text that reached the Vietnamese console in English because it was
 * written into a default value, a label table, a helper that returns words, or a
 * validation message, none of which the first finder looked at.
 */
import { describe, expect, it } from 'vitest'
import { findLiteralUiText, tableReferencesOutsideT, tablesShownRaw } from './literal-ui-text'

const texts = (file: string, src: string) => findLiteralUiText(file, src).map((f) => f.text)

describe('literal UI text finder, wider coverage', () => {
  it('finds a text prop given a default value', () => {
    const src = `export function Panel({ title = 'Activity', placeholder = 'Add a comment…' }: P) { return null }`
    expect(texts('p.tsx', src)).toEqual(['title = Activity', 'placeholder = Add a comment…'])
  })

  it('finds words in a label table whatever its keys are called', () => {
    const src = `const FILTER_LABELS: Record<Filter, string> = { all: 'All', comments: 'Comments' }`
    expect(texts('p.tsx', src)).toEqual(['all: All', 'comments: Comments'])
    expect(texts('labels.ts', src)).toEqual(['all: All', 'comments: Comments'])
  })

  it('finds words returned by a helper that formats text', () => {
    const src = `export function formatDay(d: number) { if (d === 0) return 'Today'; return 'Yesterday' }`
    expect(texts('feed.ts', src)).toEqual(['Today', 'Yesterday'])
    const arrow = `export const relativeLabel = (n: number) => (n ? 'Just now' : 'Never')`
    expect(texts('feed.ts', arrow)).toEqual(['Just now', 'Never'])
  })

  it('finds a word chosen into a label variable', () => {
    const src = `export function A() { const liveLabel = live === 'connected' ? 'Live' : 'Offline'; return null }`
    expect(texts('a.tsx', src)).toEqual(['Live', 'Offline'])
  })

  it('finds a counted phrase built with a template inside an array prop', () => {
    const src =
      'export const A = () => <Header meta={[subject, `${n} comment${n === 1 ? "" : "s"}`]} />'
    expect(texts('a.tsx', src)).toEqual(['comment'])
  })

  it('finds the fallback words of an error shown to the person', () => {
    const src = `async function f() { try { await g() } catch (e) { toast.error(getErrorMessage(e, 'Comment not saved')) } }`
    expect(texts('a.tsx', src)).toEqual(['Comment not saved'])
  })

  it('finds a validation message', () => {
    const src = `const s = z.object({ name: z.string().min(1, 'Name is required').email('Not an email') })`
    expect(texts('f.ts', src)).toEqual(['Name is required', 'Not an email'])
  })

  it('finds more props a person sees or hears', () => {
    const src = `export const A = () => <Box emptyTitle="Nothing here" aria-roledescription="slide" confirmLabel="Delete" />`
    expect(texts('a.tsx', src)).toEqual([
      'emptyTitle="Nothing here"',
      'aria-roledescription="slide"',
      'confirmLabel="Delete"',
    ])
  })

  it('lets a reviewed brand name, unit or acronym stand', () => {
    const src = `export const A = () => <><span title="GitHub" /><i>CVSS</i><b>MB</b><u title="Docker Hub" /></>`
    expect(texts('a.tsx', src)).toEqual([])
  })

  it('does not flag words that go through t(), keys or classes', () => {
    const src = `
      const LABELS = { all: t('activity.all', 'All') }
      export function formatDay() { return t('activity.today', 'Today') }
      export const A = () => <div className="flex items-center" data-slot="x">{t('a.b', 'Fine')}</div>
    `
    expect(texts('a.tsx', src)).toEqual([])
  })
})

describe('literal UI text finder, what it leaves alone', () => {
  it('skips class names and kebab-case ids returned by helpers', () => {
    const src = `export function textColor(x: number) { return x ? 'text-muted-foreground' : 'bg-red-500' }`
    expect(texts('c.ts', src)).toEqual([])
  })
})

describe('literal UI text finder, English fallback tables', () => {
  it('knows a table that is only the second argument of t()', () => {
    const src = `
      const SCAN_LABELS = { full: 'Full Scan' }
      export const label = (t: T, k: K) => t(\`scans.scanType.\${k}\`, SCAN_LABELS[k])
      export const pair = (t: T) => t(...ROW)
      import { SCAN_LABELS as Same } from './x'
      export { SCAN_LABELS }
    `
    expect([...tableReferencesOutsideT('a.ts', src, new Set(['SCAN_LABELS', 'ROW']))]).toEqual([])
  })

  it('follows a table through a local variable into t()', () => {
    const src = `
      const STATUS_TEXT = { open: 'Open' }
      export function f(t: T, s: S) {
        const en = STATUS_TEXT[s]
        return t(\`x.\${s}\`, en)
      }
      export function g(tr: T, s: S) {
        const english = STATUS_TEXT[s] ?? s
        return tr ? tr('k', english) : english
      }
    `
    expect([...tableReferencesOutsideT('a.ts', src, new Set(['STATUS_TEXT']))]).toEqual([
      'STATUS_TEXT',
    ])
  })

  it('lets a variable that only ever reaches t() prove its table', () => {
    const src = `
      const STATUS_TEXT = { open: 'Open' }
      export function f(t: T, s: S) {
        const en = STATUS_TEXT[s]
        return t(\`x.\${s}\`, en)
      }
    `
    expect([...tableReferencesOutsideT('a.ts', src, new Set(['STATUS_TEXT']))]).toEqual([])
  })

  it('does not count uses that read only the keys', () => {
    const src = `
      const CODE_TEXT = { a: 'Alpha' }
      export const CODES = Object.keys(CODE_TEXT)
      export const known = (c: string) => c in CODE_TEXT || has(CODE_TEXT, c)
      export const own = (c: string) => Object.prototype.hasOwnProperty.call(CODE_TEXT, c)
    `
    expect([...tableReferencesOutsideT('a.ts', src, new Set(['CODE_TEXT']))]).toEqual([])
  })

  it('proves a table that is tested for truth and then handed to t()', () => {
    const src = `
      const DESC = { a: 'Alpha' }
      const PAIR = { a: ['k.a', 'Alpha'] }
      export const f = (t: T, s: S) => {
        const en = DESC[s]
        return en ? t('x.' + s, en) : undefined
      }
      export const g = (t: T, s: S) => (DESC[s] ? t('y.' + s, DESC[s]) : s)
      export const h = (t: T, s: S) => {
        const [key, fallback] = PAIR[s]
        return t(key, fallback)
      }
    `
    expect([...tableReferencesOutsideT('a.ts', src, new Set(['DESC', 'PAIR']))]).toEqual([])
  })

  it('knows a table that is shown as it is', () => {
    const src = `
      const FILTER_LABELS = { all: 'All' }
      export const A = () => <b>{FILTER_LABELS.all}</b>
      type K = keyof typeof FILTER_LABELS
    `
    expect([...tableReferencesOutsideT('a.tsx', src, new Set(['FILTER_LABELS']))]).toEqual([
      'FILTER_LABELS',
    ])
  })

  it('tells which table a finding came from', () => {
    const src = `const FILTER_LABELS = { all: 'All', n: { x: 'Deep' } }; const a = ['k.b', 'Fallback']`
    expect(findLiteralUiText('a.ts', src).map((f) => f.table)).toEqual([
      'FILTER_LABELS',
      'FILTER_LABELS',
    ])
  })
})

describe('literal UI text finder, tables behind a helper', () => {
  const lib = `
    const KIND_TEXT = { a: 'Alpha' }
    const RAW_TEXT = { a: 'Beta' }
    const JSX_TEXT = { a: 'Gamma' }
    export function kindLabel(k: string) { return KIND_TEXT[k] ?? k }
    export const rawLabel = (k: string) => RAW_TEXT[k] ?? k
    export const Card = () => <b>{JSX_TEXT.a}</b>
  `
  const names = new Set(['KIND_TEXT', 'RAW_TEXT', 'JSX_TEXT'])

  it('proves a table whose helper is only called inside t()', () => {
    const user = `export const x = (t: T) => t('k.a', kindLabel('a')) + t('k.b', rawLabel('a'))`
    const shown = tablesShownRaw(
      new Map([
        ['lib.tsx', lib],
        ['user.ts', user],
      ]),
      names
    )
    expect([...shown].sort()).toEqual(['JSX_TEXT'])
  })

  it('counts a table whose helper is called outside t(), or never inside t() at all', () => {
    const user = `export const x = kindLabel('a'); export const y = (t: T) => t('k', rawLabel('a'))`
    const shown = tablesShownRaw(
      new Map([
        ['lib.tsx', lib],
        ['user.ts', user],
      ]),
      names
    )
    expect([...shown].sort()).toEqual(['JSX_TEXT', 'KIND_TEXT'])
  })

  it('follows the helper result through a local variable into t()', () => {
    const user = `export const x = (t: T) => { const label = kindLabel('a'); return t('k.a', label) }`
    const shown = tablesShownRaw(
      new Map([
        ['lib.tsx', lib],
        ['user.ts', user],
      ]),
      new Set(['KIND_TEXT'])
    )
    expect([...shown]).toEqual([])
  })

  it('counts a helper that is handed on as a value', () => {
    const user = `export const cols = [{ render: kindLabel }]`
    const shown = tablesShownRaw(
      new Map([
        ['lib.tsx', lib],
        ['user.ts', user],
      ]),
      new Set(['KIND_TEXT'])
    )
    expect([...shown]).toEqual(['KIND_TEXT'])
  })
})

describe('literal UI text finder, local tables', () => {
  it('counts only the declaring file for a table that is not exported', () => {
    const lib = `const title = { a: 'Alpha' }; export const f = (t: T) => t('k', title.a)`
    const other = `export const A = () => <b>{title}</b>`
    const files = new Map([
      ['lib.ts', lib],
      ['other.tsx', other],
    ])
    expect([...tablesShownRaw(files, new Set(['title']))]).toEqual(['title'])
    expect([...tablesShownRaw(files, new Set(['title']), new Map([['title', 'lib.ts']]))]).toEqual(
      []
    )
  })

  it('tells an exported table from a local one', () => {
    const src = `export const A_LABELS = { a: 'Alpha' }; const B_LABELS = { b: 'Beta' }`
    expect(findLiteralUiText('a.ts', src).map((f) => [f.table, f.exported])).toEqual([
      ['A_LABELS', true],
      ['B_LABELS', false],
    ])
  })
})

describe('literal UI text finder, objects with a text field', () => {
  const run = (src: string) => [...tableReferencesOutsideT('a.tsx', src, new Set(['ITEMS']))]

  it('findings of an object table carry the table name', () => {
    const src = `const ITEMS = [{ key: 'a', label: 'Alpha' }]`
    expect(findLiteralUiText('a.tsx', src).map((f) => [f.kind, f.table])).toEqual([
      ['property', 'ITEMS'],
    ])
  })

  it('proves a list whose label only reaches t() in a map callback', () => {
    const src = `
      const ITEMS = [{ key: 'a', label: 'Alpha' }]
      export const A = ({ t }: P) => (
        <ul>{ITEMS.map((i) => <li key={i.key}>{t('x.' + i.key, i.label)}</li>)}</ul>
      )
    `
    expect(run(src)).toEqual([])
  })

  it('follows filter then map, destructured parameters and for-of loops', () => {
    const src = `
      const ITEMS = [{ key: 'a', label: 'Alpha' }]
      export const A = ({ t }: P) =>
        ITEMS.filter((i) => i.key !== 'b').map(({ key, label }) => t('x.' + key, label))
      export function f(t: T) {
        for (const i of ITEMS) out.push(t('y.' + i.key, i.label))
        return Object.entries(ITEMS).map(([k, v]) => t('z.' + k, v.label))
      }
    `
    expect(run(src)).toEqual([])
  })

  it('counts a list whose label is shown as it is', () => {
    const src = `
      const ITEMS = [{ key: 'a', label: 'Alpha' }]
      export const A = () => <ul>{ITEMS.map((i) => <li key={i.key}>{i.label}</li>)}</ul>
    `
    expect(run(src)).toEqual(['ITEMS'])
    const spread = `
      const ITEMS = [{ key: 'a', label: 'Alpha' }]
      export const A = () => <ul>{ITEMS.map((i) => <Row {...i} />)}</ul>
    `
    expect(run(spread)).toEqual(['ITEMS'])
  })
})

describe('literal UI text finder, rows read for their other fields', () => {
  const run = (src: string) => [...tableReferencesOutsideT('a.tsx', src, new Set(['ROLES']))]
  it('proves a row of which only a non-text field is read', () => {
    const src = `
      const ROLES = { a: { label: 'Alpha', type: 'x' } }
      export function f(role: 'a') { const r = ROLES[role]; return make(r.type) }
    `
    expect(run(src)).toEqual([])
  })
  it('does not prove an aliased list that is mapped to the screen', () => {
    const src = `
      const ROLES = [{ label: 'Alpha' }]
      export const A = () => { const rows = ROLES; return <ul>{rows.map((r) => <li>{r.label}</li>)}</ul> }
    `
    expect(run(src)).toEqual(['ROLES'])
  })
})

describe('literal UI text finder, helpers handed the translator', () => {
  const lib = `
    const KIND_TEXT = { a: 'Alpha' }
    export function kindLabel(k: string, tr?: Tr) { return tr ? tr('k.' + k, KIND_TEXT[k]) : KIND_TEXT[k] }
  `
  it('proves a table when every caller hands its helper the translator', () => {
    const user = `export const x = (t: T) => kindLabel('a', t)`
    const shown = tablesShownRaw(
      new Map([
        ['lib.ts', lib],
        ['user.ts', user],
      ]),
      new Set(['KIND_TEXT'])
    )
    expect([...shown]).toEqual([])
  })
  it('counts the table when a caller does not', () => {
    const user = `export const x = () => <b>{kindLabel('a')}</b>`
    const shown = tablesShownRaw(
      new Map([
        ['lib.ts', lib],
        ['user.tsx', user],
      ]),
      new Set(['KIND_TEXT'])
    )
    expect([...shown]).toEqual(['KIND_TEXT'])
  })
})
