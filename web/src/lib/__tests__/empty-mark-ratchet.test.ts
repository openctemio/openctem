/**
 * An empty value is drawn by one component: `EmptyCell` in a table cell or a
 * key/value list, `EmptyState` for an empty section (decision D4). A mark
 * written by hand ("-", "—") looks different from its neighbour: Scan runs
 * showed Duration "-" beside Findings "—" on the same row. A word written by
 * hand as the empty value ("none", "No team", "Not reported") is the same
 * defect in another form: one row read Host "—", Version "Not reported",
 * Tools "none".
 *
 * Both apps are scanned: the tenant app (`web/src`) and the console
 * (`web/console/src`, its files listed as `console/src/...`). Two ratchets,
 * each with its own baseline, keep the hand-made empties from growing and
 * make them shrink:
 * - a file not in the baseline may add none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_EMPTY_MARK_DEBT=1, the diff is reviewed):
 *   UPDATE_EMPTY_MARK_DEBT=1 npx vitest run src/lib/__tests__/empty-mark-ratchet.test.ts
 *
 * Dash marks (`empty-mark-debt.json`): a dash or em dash as JSX text (`>—<`,
 * `>-<`) or as a fallback value (`?? '-'`, `|| '—'`, `? '—' :`, `: '-'`).
 *
 * Word marks (`empty-word-debt.json`): a word that stands in for a missing
 * value, as a fallback (`x ?? 'none'`, `x || t('k', 'No team')`) or as a
 * JSX child on its own line (`{t('k', 'Not reported')}`). The empty value is
 * `<EmptyCell title={...} />`, its title saying why this column is empty.
 * A word stays only where the word IS the value, and then one word per
 * meaning: "Unassigned" (never "Not assigned", "No owner"), which is not
 * counted.
 *
 * Escape hatch for a real exception (a dash that is a minus sign, a word that
 * is the value): `empty-mark-ok: <reason>` on the line.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './empty-mark-debt.json'
import wordDebt from './empty-word-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DEBT_FILE = join(__dirname, 'empty-mark-debt.json')
const WORD_DEBT_FILE = join(__dirname, 'empty-word-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

const JSX_MARK = />\s*[-—–]\s*</
const FALLBACK_MARK = /(\?\?|\|\||\?|:)\s*['"`][-—–]['"`]/

/**
 * Words that stand in for a missing value. "No <thing>" is one or two words
 * ("No team", "No due date" is caught as a fallback); a longer sentence ("No
 * members found") is an empty section, which is `EmptyState`'s job.
 */
const EMPTY_WORD = String.raw`(?:none|None|n\/a|N\/A|Not (?:set|reported|recorded|assigned|configured|known)|No [a-z]+(?: [a-z]+)?)`
const Q = String.raw`['"]`
const T_CALL = String.raw`t\(\s*${Q}[^'"]+${Q}\s*,\s*`
/** `x ?? t('k', 'No team')`, `x || 'No team'}`, `x ?? 'none'}` (a JSX child). */
const WORD_FALLBACK = new RegExp(
  String.raw`(?:\?\?|\|\|)\s*(?:${T_CALL}${Q}${EMPTY_WORD}${Q}\s*\)|${Q}${EMPTY_WORD}${Q}\s*\})`
)
/** `{t('k', 'Not reported')}` alone on its line, maybe in one span. */
const WORD_CHILD = new RegExp(
  String.raw`^\s*(?:<span[^>]*>)?\{${T_CALL}${Q}${EMPTY_WORD}${Q}\s*\)\}(?:<\/span>)?\s*$`
)
/** A sentence about an empty list ("No results found"), not an empty value. */
const SECTION_SENTENCE = new RegExp(String.raw`${Q}No [a-z]+ (?:found|yet|matches?|selected)${Q}`)
/** Code, not display text: a select value, a React key, a template key. */
const NOT_DISPLAY = /\b(?:value|key|title|placeholder|emptyMessage|aria-label)=|\$\{/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** Lines (1-based) where `hit` holds, skipping lines marked `empty-mark-ok`. */
function linesWhere(source: string, hit: (line: string) => boolean): number[] {
  return source
    .split('\n')
    .flatMap((line, i) => (!line.includes('empty-mark-ok') && hit(line) ? [i + 1] : []))
}

/** Lines (1-based) that draw an empty value as a hand-written dash. */
export function emptyMarks(source: string): number[] {
  return linesWhere(source, (line) => JSX_MARK.test(line) || FALLBACK_MARK.test(line))
}

/** Lines (1-based) that draw an empty value as a hand-written word. */
export function emptyWords(source: string): number[] {
  return linesWhere(
    source,
    (line) =>
      !NOT_DISPLAY.test(line) &&
      !SECTION_SENTENCE.test(line) &&
      (WORD_FALLBACK.test(line) || WORD_CHILD.test(line))
  )
}

/** Tenant files keep their `web/src`-relative key; console files start `console/src/`. */
function key(file: string): string {
  return file.startsWith(CONSOLE_SRC) ? relative(WEB, file) : relative(SRC, file)
}

function census(find: (source: string) => number[]): Map<string, number[]> {
  const out = new Map<string, number[]>()
  const roots = [SRC, CONSOLE_SRC].filter((d) => existsSync(d))
  for (const root of roots)
    for (const file of sources(root)) {
      // web/src holds no console file; skip the console root when walking web/src.
      if (root === SRC && file.startsWith(CONSOLE_SRC)) continue
      const hits = find(readFileSync(file, 'utf8'))
      if (hits.length) out.set(key(file), hits)
    }
  return out
}

describe('empty mark finder', () => {
  it('finds a dash drawn as an empty value, and nothing else', () => {
    expect(emptyMarks("<span>{d ? d.text : '-'}</span>")).toEqual([1])
    expect(emptyMarks('<span>—</span>')).toEqual([1])
    expect(emptyMarks("const v = x ?? '—'")).toEqual([1])
    expect(emptyMarks('<EmptyCell />')).toEqual([])
    expect(emptyMarks('const range = `${a} - ${b}`')).toEqual([])
    expect(emptyMarks("<span>{'-'}</span> {/* empty-mark-ok: a minus sign */}")).toEqual([])
  })

  it('finds a word drawn as an empty value, and nothing else', () => {
    // The shapes the 2026-12-07 review reported.
    expect(emptyWords("            {t('pentestCampaigns.list.noTeam', 'No team')}")).toEqual([1])
    expect(
      emptyWords("<span>{version ?? t('sensors.review.notReported', 'Not reported')}</span>")
    ).toEqual([1])
    expect(
      emptyWords("{group.owner || t('assetGroups.detail.notAssigned', 'Not assigned')}")
    ).toEqual([1])
    expect(emptyWords("<span>{row.tools || 'none'}</span>")).toEqual([1])
    expect(emptyWords("<p>{emptyText ?? 'No content'}</p>")).toEqual([1])
    expect(emptyWords("  <span className=\"text-xs\">{t('k.none', 'None')}</span>")).toEqual([1])
    // The one chosen word for "nobody owns it" is the value, not an empty mark.
    expect(emptyWords("{row.owner || t('crownJewels.unassigned', 'Unassigned')}")).toEqual([])
    // Code values, keys and empty-section sentences are not empty values.
    expect(emptyWords("value={groupBy ?? 'none'}")).toEqual([])
    expect(emptyWords("const g = gate ?? 'none'")).toEqual([])
    expect(emptyWords("t(`criticality.${c || 'none'}`, c || 'none')")).toEqual([])
    expect(emptyWords("    {t('org.roleAddMember.none', 'No members found')}")).toEqual([])
    expect(emptyWords("title: t('auditLog.empty', 'No audit events found'),")).toEqual([])
    expect(
      emptyWords("{x || t('k', 'No team')} {/* empty-mark-ok: the team is the value */}")
    ).toEqual([])
    expect(emptyWords("<EmptyCell title={t('k.noTeam', 'No team')} />")).toEqual([])
  })
})

function ratchet(
  name: string,
  find: (source: string) => number[],
  baseline: Record<string, number>,
  file: string
) {
  describe(`${name} ratchet`, () => {
    const found = census(find)

    if (process.env.UPDATE_EMPTY_MARK_DEBT === '1') {
      it('writes the baseline', () => {
        const next = Object.fromEntries(
          [...found.entries()]
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([f, hits]) => [f, hits.length])
        )
        writeFileSync(file, JSON.stringify(next, null, 2) + '\n')
      })
      return
    }

    it(`adds no hand-written ${name} (use EmptyCell with a title, or EmptyState)`, () => {
      const grown = [...found.entries()]
        .filter(([f, hits]) => hits.length > (baseline[f] ?? 0))
        .map(
          ([f, hits]) =>
            `${f}: ${hits.length} (allowed ${baseline[f] ?? 0}) at lines ${hits.join(', ')}`
        )
      expect(grown, grown.join('\n')).toEqual([])
    })

    it('keeps the baseline tight (lower it when a file got cleaner)', () => {
      const shrunk = Object.entries(baseline)
        .filter(([f, n]) => (found.get(f)?.length ?? 0) < n)
        .map(([f, n]) => `${f}: ${found.get(f)?.length ?? 0} (baseline ${n})`)
      expect(
        shrunk,
        'Run UPDATE_EMPTY_MARK_DEBT=1 npx vitest run src/lib/__tests__/empty-mark-ratchet.test.ts'
      ).toEqual([])
    })
  })
}

ratchet('empty mark', emptyMarks, debt as Record<string, number>, DEBT_FILE)
ratchet('empty word', emptyWords, wordDebt as Record<string, number>, WORD_DEBT_FILE)
