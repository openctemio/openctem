/**
 * An example value in an empty field reads as a hint ("e.g. semgrep"), not as
 * text someone typed. A placeholder is therefore either a translated sentence
 * (`placeholder={t(...)}`) or an example passed through useExamplePlaceholder
 * (`placeholder={example('semgrep')}`): never a bare literal.
 *
 * Fields written before the rule are listed in placeholder-literal-debt.json
 * with their count of literal placeholders:
 *
 * - a file that is not listed may have none;
 * - a listed file may not go above its count;
 * - a listed file that went below its count must lower it (regenerate with
 *   UPDATE_PLACEHOLDER_DEBT=1, then review the diff: counts only go down).
 *
 *   UPDATE_PLACEHOLDER_DEBT=1 npx vitest run src/features/shared/lib/__tests__/placeholder-hints.test.ts
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './placeholder-literal-debt.json'

const WEB = join(__dirname, '..', '..', '..', '..', '..')
const ROOTS = [join(WEB, 'src'), join(WEB, 'console', 'src')].filter((d) => existsSync(d))
const DEBT_FILE = join(__dirname, 'placeholder-literal-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** `placeholder="text"` or `placeholder={'text'}`: a literal with a letter or digit in it. */
const LITERAL_RE = /\bplaceholder=(?:"([^"]*)"|\{\s*(['"`])((?:(?!\2)[^$\\])*)\2\s*\})/g

export function literalPlaceholders(text: string): number {
  return [...text.matchAll(LITERAL_RE)].filter((m) => /[\p{L}\p{N}]/u.test(m[1] ?? m[3] ?? ''))
    .length
}

function measure(): Record<string, number> {
  const found: Record<string, number> = {}
  for (const root of ROOTS) {
    for (const file of sources(root)) {
      const n = literalPlaceholders(readFileSync(file, 'utf8'))
      if (n > 0) found[relative(WEB, file)] = n
    }
  }
  return Object.fromEntries(Object.entries(found).sort(([a], [b]) => a.localeCompare(b)))
}

describe('example placeholders read as hints', () => {
  it('finds a literal placeholder and ignores translated or hinted ones', () => {
    expect(literalPlaceholders('<Input placeholder="semgrep" />')).toBe(1)
    expect(literalPlaceholders("<Input placeholder={'tool --version'} />")).toBe(1)
    expect(literalPlaceholders('<Input placeholder="••••" />')).toBe(0)
    expect(literalPlaceholders("<Input placeholder={example('semgrep')} />")).toBe(0)
    expect(literalPlaceholders("<Input placeholder={t('a.b', 'Search')} />")).toBe(0)
  })

  it('no field shows a bare example beyond the recorded debt', () => {
    const current = measure()
    if (process.env.UPDATE_PLACEHOLDER_DEBT) {
      writeFileSync(DEBT_FILE, `${JSON.stringify(current, null, 2)}\n`)
      return
    }
    const recorded = debt as Record<string, number>
    const added = Object.entries(current)
      .filter(([file, n]) => n > (recorded[file] ?? 0))
      .map(([file, n]) => `${file}: ${n} literal placeholder(s), allowed ${recorded[file] ?? 0}`)
    expect(
      added,
      "use placeholder={example('…')} from useExamplePlaceholder, or a translated sentence"
    ).toEqual([])
    const stale = Object.entries(recorded)
      .filter(([file, n]) => (current[file] ?? 0) < n)
      .map(([file, n]) => `${file}: recorded ${n}, now ${current[file] ?? 0}`)
    expect(stale, 'lower the debt: run with UPDATE_PLACEHOLDER_DEBT=1').toEqual([])
  })
})
