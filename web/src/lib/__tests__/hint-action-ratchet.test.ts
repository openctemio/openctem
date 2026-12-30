/**
 * A hint that tells the person to do something offers that one thing
 * (docs/ui-style-contract.md, "Empty"). The 2026-12-07 review found empty
 * states that said "Use Create team above" or "Run a workflow that crawls a
 * web service" with no button or link: on a phone the header's Create team is
 * an icon only, so the text pointed at a label nobody could see, and a
 * person had to find the page the text named by themselves.
 *
 * The shape: an `<EmptyState>` with no `action`, or a `DataTable` with an
 * `emptyDescription` and no `emptyState`, whose text (the English catalog
 * value of each `t()` key in it, else the fallback written there) has a
 * sentence that starts with a verb that names a step: "Create ...", "Add
 * ...", "Run ...", "Use ...", "turn on ...". Asking someone else ("Ask an
 * administrator") is not a step the page can offer and is not counted.
 *
 * The fix: pass the step as the `action` (a kit Button or a link to the page
 * that holds it), hidden from or disabled for a person who may not take it,
 * with the reason; for the page header's own action, `headerIconBelow` shows
 * it in the empty state only where the header shows an icon.
 *
 * Both apps are scanned (`web/src`, and `web/console/src` listed as
 * `console/src/...`). A ratchet keeps the debt from growing and makes it shrink:
 * - a file not in the baseline may add none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_HINT_ACTION_DEBT=1, the diff is reviewed):
 *   UPDATE_HINT_ACTION_DEBT=1 npx vitest run src/lib/__tests__/hint-action-ratchet.test.ts
 *
 * Escape hatch for text whose verb is not a step on this screen (an example
 * of what to type, a step that happens elsewhere): `hint-action-ok: <reason>`
 * on the line of the element or the line above it.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './hint-action-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DICT_EN = join(SRC, 'lib', 'i18n', 'dictionaries', 'en')
const DEBT_FILE = join(__dirname, 'hint-action-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

/** A sentence that starts with a step the person is told to take. */
const STEP =
  /(?:^|[.!?:]\s+)(?:use|click|press|tap|run|create|add|turn (?:it )?(?:on|off)|switch on|connect|import|generate|set up|invite|install|upload|enable|go to|open|choose|select|start|pair|register|link|crawl)\b/i

type Catalog = Record<string, string>

function catalog(): Catalog {
  const out: Catalog = {}
  for (const name of readdirSync(DICT_EN))
    if (name.endsWith('.json'))
      Object.assign(out, JSON.parse(readFileSync(join(DICT_EN, name), 'utf8')))
  return out
}

/** The JSX opening tags `<tag ...>` / `<tag ... />` in `source`, braces and strings respected. */
function openingTags(source: string, tag: string): { start: number; text: string }[] {
  const out: { start: number; text: string }[] = []
  let i = 0
  while ((i = source.indexOf(`<${tag}`, i)) !== -1) {
    if (!/[\s/>]/.test(source[i + tag.length + 1] ?? '')) {
      i += 1
      continue
    }
    let j = i + tag.length + 1
    let depth = 0
    let quote: string | null = null
    for (; j < source.length; j++) {
      const c = source[j]
      if (quote) {
        if (c === quote && source[j - 1] !== '\\') quote = null
        continue
      }
      // A comment between props ("the header's one main action") is not a string.
      if (c === '/' && source[j + 1] === '/') {
        const end = source.indexOf('\n', j)
        j = end === -1 ? source.length : end
        continue
      }
      if (c === '/' && source[j + 1] === '*') {
        const end = source.indexOf('*/', j + 2)
        j = end === -1 ? source.length : end + 1
        continue
      }
      if (c === '"' || c === "'" || c === '`') quote = c
      else if (c === '{') depth++
      else if (c === '}') depth--
      else if (c === '>' && depth === 0) break
    }
    out.push({ start: i, text: source.slice(i, j + 1) })
    i = j
  }
  return out
}

/** The English text of a block: catalog value of each `t()` key, else its fallback. */
function texts(block: string, dict: Catalog): string[] {
  const out: string[] = []
  for (const m of block.matchAll(
    /\bt\(\s*['"]([\w.-]+)['"](?:\s*,\s*(['"`])((?:\\.|(?!\2)[^\\])*)\2)?/g
  ))
    out.push(dict[m[1]] ?? m[3] ?? '')
  for (const m of block.matchAll(/\b(?:title|description|emptyDescription)=(['"])(.*?)\1/g))
    out.push(m[2])
  return out
}

/** Lines (1-based) where a hint names a step and offers nothing. */
export function stepsWithoutAction(source: string, dict: Catalog): number[] {
  const lines = source.split('\n')
  const found: number[] = []
  const check = (start: number, text: string) => {
    if (!texts(text, dict).some((s) => STEP.test(s))) return
    const line = source.slice(0, start).split('\n').length
    const near = `${lines[line - 2] ?? ''}\n${lines[line - 1] ?? ''}`
    if (!near.includes('hint-action-ok')) found.push(line)
  }
  for (const b of openingTags(source, 'EmptyState')) {
    if (/\b(?:action|onClearFilters)=|\bfiltered\b/.test(b.text)) continue
    check(b.start, b.text)
  }
  for (const b of openingTags(source, 'DataTable')) {
    if (/\bemptyState=/.test(b.text)) continue
    const m = b.text.match(/\bemptyDescription=/)
    if (!m || m.index === undefined) continue
    // Only the emptyDescription value: the rest of the table is not a hint.
    const rest = b.text.slice(m.index)
    const value = rest.slice(0, rest.search(/\n\s{2,}\w+=|\/?>$/) + 1 || undefined)
    check(b.start, value)
  }
  return found.sort((a, b) => a - b)
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** Tenant files keep their `web/src`-relative key; console files start `console/src/`. */
function key(file: string): string {
  return file.startsWith(CONSOLE_SRC) ? relative(WEB, file) : relative(SRC, file)
}

function census(dict: Catalog): Map<string, number[]> {
  const out = new Map<string, number[]>()
  for (const root of [SRC, CONSOLE_SRC].filter((d) => existsSync(d)))
    for (const file of sources(root)) {
      if (root === SRC && file.startsWith(CONSOLE_SRC)) continue
      const hits = stepsWithoutAction(readFileSync(file, 'utf8'), dict)
      if (hits.length) out.set(key(file), hits)
    }
  return out
}

describe('hint without its action finder', () => {
  const dict: Catalog = {
    'a.teams': 'Teams decide what members see. Use Create team above to add one.',
    'a.ask': 'You may not see scans. Ask your administrator for access.',
    'a.later': 'Leaked credentials appear here once imported.',
  }

  it('finds the shapes the review reported', () => {
    expect(
      stepsWithoutAction(`<EmptyState\n  title="No teams"\n  description={t('a.teams')}\n/>`, dict)
    ).toEqual([1])
    expect(
      stepsWithoutAction(
        `x\n<EmptyState title={t('scans.empty', 'No scans')} description={t('scans.hint', 'Create one with New scan.')} />`,
        dict
      )
    ).toEqual([2])
    expect(
      stepsWithoutAction(
        `<DataTable\n  columns={c}\n  emptyDescription={t('ci.hidden', 'Inactive ones are hidden: turn on Show inactive.')}\n/>`,
        dict
      )
    ).toEqual([1])
    // An apostrophe in a comment between the props does not hide the next prop.
    expect(
      stepsWithoutAction(
        `<EmptyState\n  description={t('a.teams')}\n  // the header's one main action\n/>\n<EmptyState title="x" action={b} />`,
        dict
      )
    ).toEqual([1])
  })

  it('leaves offered steps, asks, facts and marked lines alone', () => {
    expect(
      stepsWithoutAction(`<EmptyState description={t('a.teams')} action={button} />`, dict)
    ).toEqual([])
    expect(stepsWithoutAction(`<EmptyState description={t('a.ask')} />`, dict)).toEqual([])
    expect(stepsWithoutAction(`<EmptyState description={t('a.later')} />`, dict)).toEqual([])
    expect(
      stepsWithoutAction(
        `<DataTable emptyState={{ nothingYet: x }} emptyDescription={t('a.teams')} />`,
        dict
      )
    ).toEqual([])
    expect(
      stepsWithoutAction(
        `{/* hint-action-ok: an example of what to type */}\n<EmptyState description={t('v.hint', 'Use a CVE id such as CVE-2024-3094.')} />`,
        dict
      )
    ).toEqual([])
  })
})

describe('hint without its action ratchet', () => {
  const found = census(catalog())
  const baseline = debt as Record<string, number>

  if (process.env.UPDATE_HINT_ACTION_DEBT === '1') {
    const next = Object.fromEntries(
      [...found.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([f, l]) => [f, l.length])
    )
    writeFileSync(DEBT_FILE, `${JSON.stringify(next, null, 2)}\n`)
  }

  it('adds no hint that names a step without offering it', () => {
    const grown = [...found.entries()]
      .filter(([file, lines]) => lines.length > (baseline[file] ?? 0))
      .map(([file, lines]) => `${file}:${lines.join(',')}`)
    expect(
      grown,
      'Pass the step the text names as the EmptyState action (headerIconBelow for the header action), or mark it hint-action-ok: <reason>'
    ).toEqual([])
  })

  it('keeps the baseline as low as the code', () => {
    const stale = Object.entries(baseline)
      .filter(([file, count]) => (found.get(file)?.length ?? 0) < count)
      .map(([file, count]) => `${file}: ${count} -> ${found.get(file)?.length ?? 0}`)
    expect(stale, 'Lower the debt: UPDATE_HINT_ACTION_DEBT=1 npx vitest run <this file>').toEqual(
      []
    )
  })
})
