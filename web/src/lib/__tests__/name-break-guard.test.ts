/**
 * Words never break inside themselves (acceptance review K1, UI review U37):
 * "Payments platform" read "Paym|ents platf|orm" on every asset phone card,
 * and a redirect address read "…/auth/callbac" / "k/google", because the
 * text carried `break-all`, which breaks a word at any letter even when a
 * separator or a space is free on the line.
 *
 * - Names, host names, e-mail addresses and URLs use `break-words` with
 *   `<BreakText>` (features/shared/components/break-text), which adds break
 *   opportunities at their separators only.
 * - Machine values in mono (URLs, environment variables, paths, keys,
 *   hashes) use `[overflow-wrap:anywhere]` with `<BreakText>`: they wrap at
 *   a separator first and inside a part only when that part alone is wider
 *   than the line. Mono is no exception any more: `break-all` is wrong for
 *   a URL or a variable name, and a hash wraps the same way without it.
 * - A block of several lines is `<CodeBlock>` (features/shared/components/
 *   code-block): commands scroll inside it, data wraps at spaces.
 *
 * Lines written before this rule are listed in name-break-debt.json with the
 * number of `break-all` lines each file still has. A file that is not listed
 * may have none; a listed file may not go above its count; a file that went
 * below its count lowers it (counts only go down):
 *
 *   UPDATE_NAME_BREAK_DEBT=1 npx vitest run src/lib/__tests__/name-break-guard.test.ts
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import debt from './name-break-debt.json'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const DEBT_FILE = join(__dirname, 'name-break-debt.json')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])
const ANYWHERE = /\bbreak-all\b|wordBreak:\s*['"]break-all/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx?$/.test(name) || name.endsWith('.d.ts')) return []
    return /\.tsx?$/.test(name) ? [path] : []
  })
}

/** Lines (1-based) that break words at any letter. A comment line is prose, not a class. */
export function anywhereBreaks(source: string): number[] {
  return source.split('\n').flatMap((line, i) => {
    const code = line.trim()
    if (code.startsWith('*') || code.startsWith('//') || code.startsWith('/*')) return []
    return ANYWHERE.test(line) ? [i + 1] : []
  })
}

function census(): Record<string, number> {
  const out: Record<string, number> = {}
  for (const file of [...sources(SRC), ...sources(CONSOLE_SRC)]) {
    const n = anywhereBreaks(readFileSync(file, 'utf8')).length
    if (n > 0) out[relative(WEB, file)] = n
  }
  return out
}

const baseline = debt as Record<string, number>

describe('words break only at separators', () => {
  it('flags break-all on a name and on a mono value alike', () => {
    expect(anywhereBreaks('<p className="break-all font-medium">{a.name}</p>')).toEqual([1])
    expect(anywhereBreaks('<code className="break-all font-mono">{url}</code>')).toEqual([1])
    expect(anywhereBreaks("<span style={{ wordBreak: 'break-all' }}>{v}</span>")).toEqual([1])
    expect(
      anywhereBreaks('<p className="break-words"><BreakText>{a.name}</BreakText></p>')
    ).toEqual([])
    expect(
      anywhereBreaks(
        '<code className="font-mono [overflow-wrap:anywhere]"><BreakText>{url}</BreakText></code>'
      )
    ).toEqual([])
    expect(anywhereBreaks(' * never `break-all`, which breaks a word')).toEqual([])
  })

  const found = census()

  if (process.env.UPDATE_NAME_BREAK_DEBT === '1') {
    it('writes the baseline', () => {
      for (const [file, n] of Object.entries(found)) {
        if (baseline[file] === undefined || n > baseline[file]) {
          throw new Error(
            `${file}: ${n} break-all lines, more than the ${baseline[file] ?? 0} allowed`
          )
        }
      }
      const sorted = Object.fromEntries(
        Object.entries(found).sort(([a], [b]) => a.localeCompare(b))
      )
      writeFileSync(DEBT_FILE, `${JSON.stringify(sorted, null, 2)}\n`)
    })
    return
  }

  it('no file outside the list breaks words at any letter', () => {
    const fresh = Object.entries(found)
      .filter(([file]) => baseline[file] === undefined)
      .map(([file]) => {
        const lines = anywhereBreaks(readFileSync(join(WEB, file), 'utf8'))
        return `${file}:${lines.join(',')}`
      })
    expect(
      fresh,
      'use [overflow-wrap:anywhere] with <BreakText> (mono values) or break-words with <BreakText> (names)'
    ).toEqual([])
  })

  it('no listed file gains a break-all line', () => {
    const grown = Object.entries(found)
      .filter(([file, n]) => baseline[file] !== undefined && n > baseline[file])
      .map(([file, n]) => `${file}: ${n} > ${baseline[file]}`)
    expect(grown).toEqual([])
  })

  it('a file that dropped break-all lowers its count (UPDATE_NAME_BREAK_DEBT=1)', () => {
    const stale = Object.entries(baseline)
      .filter(([file, n]) => (found[file] ?? 0) < n)
      .map(([file, n]) => `${file}: ${found[file] ?? 0} < ${n}`)
    expect(stale).toEqual([])
  })

  it('the console and the shared parts carry no debt', () => {
    const shared = Object.keys(baseline).filter(
      (file) => file.startsWith('console/') || file.startsWith('src/features/shared/')
    )
    expect(shared).toEqual([])
  })
})
