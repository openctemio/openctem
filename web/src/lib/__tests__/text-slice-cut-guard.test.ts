/**
 * A stored text is never cut by character count in the markup (UI review
 * class U06): `{tpl.description.slice(0, 160)}` ended template previews in
 * the middle of a word with no ellipsis ("can bypass author"), and a role
 * description lost everything past 200 characters with nothing to show it was
 * cut. A preview of a description, summary, body or message uses
 * `ClampedText` (features/shared/components/clamped-text): a line clamp with
 * an ellipsis, the whole text as its title and, outside a control, "Show more".
 *
 * Flags a JSX child expression that renders such a field through
 * `.slice(0, N)`, `.substring(0, N)` or `.substr(0, N)`. Cutting a value
 * before it is stored or sent (a form field, an aria-label of a name) is not
 * a JSX child and is not flagged. There is no debt: every line was fixed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '..', '..')
const WEB = join(SRC, '..')
const CONSOLE_SRC = join(WEB, 'console', 'src')
const SKIP_DIR = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries'])

const CUT =
  /\{[^{}]*\b(description|summary|body|message|preview|snippet|details?)\b[^{}]*\.(slice|substring|substr)\(\s*0\s*,\s*\d+\s*\)\s*\}/

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP_DIR.has(name) ? [] : sources(path)
    if (/\.(test|spec|stories)\.tsx$/.test(name)) return []
    return name.endsWith('.tsx') ? [path] : []
  })
}

/** Lines (1-based) that render a stored text cut by character count. */
export function textSliceCuts(source: string): number[] {
  return source.split('\n').flatMap((line, i) => {
    const code = line.trim()
    if (code.startsWith('*') || code.startsWith('//') || code.startsWith('/*')) return []
    return CUT.test(line) ? [i + 1] : []
  })
}

describe('stored texts are clamped, never cut with slice', () => {
  it('flags a description, summary or message cut in the markup', () => {
    expect(textSliceCuts("{tpl.description.replace(/[#*_`>]/g, '').slice(0, 160)}")).toEqual([1])
    expect(textSliceCuts('<p>{role.description.slice(0, 200)}</p>')).toEqual([1])
    expect(textSliceCuts('<span>{n.body.substring(0, 80)}</span>')).toEqual([1])
    expect(textSliceCuts('{event.message?.substr(0, 40)}')).toEqual([1])
  })

  it('leaves values cut before they are stored, ids and lists alone', () => {
    expect(textSliceCuts('setDescription(draft.slice(0, 10000))')).toEqual([])
    expect(textSliceCuts('aria-label={role.name.slice(0, 100)}')).toEqual([])
    expect(textSliceCuts('{location.commitSha.slice(0, 10)}')).toEqual([])
    expect(textSliceCuts('const reasons = summary.reasons.slice(0, 2).map(fn)')).toEqual([])
    expect(textSliceCuts(' * never `{x.description.slice(0, 9)}`')).toEqual([])
    expect(textSliceCuts('<ClampedText lines={2}>{tpl.description}</ClampedText>')).toEqual([])
  })

  it('no file renders a stored text cut by character count', () => {
    const found: string[] = []
    for (const file of [...sources(SRC), ...sources(CONSOLE_SRC)]) {
      for (const line of textSliceCuts(readFileSync(file, 'utf8')))
        found.push(`${relative(WEB, file)}:${line}`)
    }
    expect(found, 'use ClampedText instead of .slice(0, N) on a stored text').toEqual([])
  })
})
